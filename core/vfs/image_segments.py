"""
Pure-Python Forensic Image Helpers for XtractR.

Provides zero-dependency support for:
- EWF / EnCase multi-segment discovery (.e01-.e99 and alphabetic rollovers)
- Split-RAW multi-segment discovery & seamless read-only streaming (.001, .002, ...)
- MBR and GPT partition table parsing (with byte offsets)
- Virtual disk container header checks (VMDK, VHD, VHDX, QCOW2)
"""
from __future__ import annotations

import os
import re
import stat
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

_EWF_SIG = b"EVF\x09\r\n\xff\x00\x01"
_EWF_NUM_RE = re.compile(r"^\.e(0[1-9]|[1-9][0-9])$", re.IGNORECASE)
_EWF_ALPHA_RE = re.compile(r"^\.[e-z][a-z]{2}$", re.IGNORECASE)
_SPLIT_NUM_RE = re.compile(r"^\.(\d{3})$")
_SECTOR_SIZE = 512
_ALPHA_BASE_NUM = 100

# MBR partition type labels for common forensic filesystems
_MBR_TYPES: Dict[int, str] = {
    0x07: "NTFS/exFAT",
    0x0B: "FAT32-CHS",
    0x0C: "FAT32-LBA",
    0x0E: "FAT16-LBA",
    0x82: "Linux-Swap",
    0x83: "Linux",
    0x8E: "Linux-LVM",
    0xAF: "Apple-HFS+",
    0xEE: "GPT-Protective",
    0xEF: "EFI-System",
}

DISK_IMAGE_EXTENSIONS = frozenset({
    ".e01", ".ex01", ".raw", ".dd", ".img", ".001",
    ".vmdk", ".vhd", ".vhdx", ".qcow2", ".iso",
})


@dataclass
class PartitionEntry:
    index: int
    scheme: str  # "MBR" | "GPT"
    part_type: str
    start_lba: int
    sector_count: int
    offset_bytes: int
    size_bytes: int
    label: str = ""


def _parse_ewf_segment_number(suffix: str) -> Optional[int]:
    low = suffix.lower()
    m = _EWF_NUM_RE.match(low)
    if m:
        return int(m.group(1))
    a = _EWF_ALPHA_RE.match(low)
    if a:
        c0, c1, c2 = ord(low[1]), ord(low[2]), ord(low[3])
        return _ALPHA_BASE_NUM + (c0 - ord("e")) * 676 + (c1 - ord("a")) * 26 + (c2 - ord("a"))
    return None


def _verify_ewf_segment_header(path: str, expected_num: int) -> bool:
    """Confirm regular file with valid EVF magic and matching segment number."""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            return False
        with open(path, "rb") as fh:
            hdr = fh.read(11)
        if len(hdr) < 11 or hdr[:9] != _EWF_SIG:
            return False
        seg_num = int.from_bytes(hdr[9:11], "little")
        return seg_num == expected_num
    except OSError:
        return False


def discover_ewf_segments(anchor_path: str) -> List[str]:
    """
    Given an `.e01` (or any segment of an EWF set), return all validated,
    contiguous segment paths ordered by segment number.
    Skips symlinks and non-matching extension collisions on rollover segments.
    """
    abs_path = os.path.abspath(anchor_path)
    parent = os.path.dirname(abs_path)
    stem = os.path.splitext(os.path.basename(abs_path))[0].lower()

    found: Dict[int, str] = {}
    for entry in sorted(os.listdir(parent)):
        e_stem, e_ext = os.path.splitext(entry)
        if e_stem.lower() != stem:
            continue
        seg_num = _parse_ewf_segment_number(e_ext)
        if seg_num is None:
            continue
        full = os.path.join(parent, entry)
        if os.path.islink(full):
            continue
        if _verify_ewf_segment_header(full, seg_num):
            found[seg_num] = full

    if not found:
        return [abs_path] if os.path.isfile(abs_path) and not os.path.islink(abs_path) else []

    return [found[n] for n in sorted(found.keys())]


def discover_split_raw_segments(first_path: str) -> List[str]:
    """
    Discover contiguous split raw image parts (`image.001`, `image.002`, ...).
    Never follows symlinks inside evidence directories.
    """
    abs_path = os.path.abspath(first_path)
    parent = os.path.dirname(abs_path)
    base, ext = os.path.splitext(os.path.basename(abs_path))
    m = _SPLIT_NUM_RE.match(ext)
    if not m:
        return [abs_path] if os.path.isfile(abs_path) and not os.path.islink(abs_path) else []

    parts: Dict[int, str] = {}
    target_stem = base.lower()
    for entry in os.listdir(parent):
        e_stem, e_ext = os.path.splitext(entry)
        if e_stem.lower() != target_stem:
            continue
        pm = _SPLIT_NUM_RE.match(e_ext)
        if not pm:
            continue
        full = os.path.join(parent, entry)
        if os.path.islink(full) or not os.path.isfile(full):
            continue
        parts[int(pm.group(1))] = full

    if not parts:
        return []

    ordered: List[str] = []
    start = min(parts.keys())
    idx = start
    while idx in parts:
        ordered.append(parts[idx])
        idx += 1
    return ordered


class SplitRawStream:
    """
    Read-only seekable binary stream concatenating split raw segments
    (`.001`, `.002`, ...) transparently in constant memory.
    """

    def __init__(self, segment_paths: List[str]) -> None:
        if not segment_paths:
            raise FileNotFoundError("No split raw segments provided")
        self._paths = list(segment_paths)
        self._offsets: List[Tuple[int, int, str]] = []  # (start_off, size, path)
        total = 0
        for p in self._paths:
            if os.path.islink(p):
                raise PermissionError(f"Symlink forbidden in image set: {p}")
            sz = os.path.getsize(p)
            self._offsets.append((total, sz, p))
            total += sz
        self.size = total
        self._pos = 0
        self._closed = False
        self._cur_idx = -1
        self._cur_fh = None

    def _select_segment(self, offset: int) -> Optional[Tuple[int, int, int, str]]:
        for idx, (start, sz, path) in enumerate(self._offsets):
            if start <= offset < start + sz:
                return idx, start, sz, path
        return None

    def read(self, size: int = -1) -> bytes:
        if self._closed:
            raise ValueError("I/O operation on closed SplitRawStream")
        if self._pos >= self.size or size == 0:
            return b""
        remaining = (self.size - self._pos) if size is None or size < 0 else min(size, self.size - self._pos)
        chunks: List[bytes] = []
        while remaining > 0 and self._pos < self.size:
            sel = self._select_segment(self._pos)
            if sel is None:
                break
            idx, start, sz, path = sel
            if idx != self._cur_idx:
                if self._cur_fh is not None:
                    self._cur_fh.close()
                self._cur_fh = open(path, "rb")
                self._cur_idx = idx
            local_off = self._pos - start
            to_read = min(remaining, sz - local_off)
            self._cur_fh.seek(local_off)
            data = self._cur_fh.read(to_read)
            if not data:
                break
            chunks.append(data)
            self._pos += len(data)
            remaining -= len(data)
        return b"".join(chunks)

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = self._pos + offset
        elif whence == os.SEEK_END:
            target = self.size + offset
        else:
            raise ValueError(f"Invalid whence: {whence}")
        if target < 0:
            raise ValueError("Negative seek position")
        self._pos = min(target, self.size)
        return self._pos

    def tell(self) -> int:
        return self._pos

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def close(self) -> None:
        if self._cur_fh is not None:
            self._cur_fh.close()
            self._cur_fh = None
        self._closed = True

    def __enter__(self) -> "SplitRawStream":
        return self

    def __exit__(self, *_args) -> None:
        self.close()


def parse_mbr_partitions(sector0: bytes, sector_size: int = _SECTOR_SIZE) -> List[PartitionEntry]:
    """Parse classic 4-entry MBR partition table from sector 0."""
    if len(sector0) < 512 or sector0[510:512] != b"\x55\xaa":
        return []
    parts: List[PartitionEntry] = []
    for i in range(4):
        off = 446 + i * 16
        ptype = sector0[off + 4]
        start_lba, sector_cnt = struct.unpack_from("<II", sector0, off + 8)
        if ptype == 0 or sector_cnt == 0:
            continue
        label = _MBR_TYPES.get(ptype, f"Type-0x{ptype:02x}")
        parts.append(
            PartitionEntry(
                index=len(parts),
                scheme="MBR",
                part_type=label,
                start_lba=start_lba,
                sector_count=sector_cnt,
                offset_bytes=start_lba * sector_size,
                size_bytes=sector_cnt * sector_size,
                label=label,
            )
        )
    return parts


def parse_gpt_partitions(read_fn, sector_size: int = _SECTOR_SIZE) -> List[PartitionEntry]:
    """
    Parse GPT partition entries using a callable `read_fn(offset, size) -> bytes`.
    """
    hdr = read_fn(sector_size, 92)
    if len(hdr) < 92 or hdr[0:8] != b"EFI PART":
        return []
    entry_lba = struct.unpack_from("<Q", hdr, 72)[0]
    num_entries = struct.unpack_from("<I", hdr, 80)[0]
    entry_size = struct.unpack_from("<I", hdr, 84)[0]
    if entry_size < 128 or num_entries == 0 or num_entries > 256:
        return []

    table = read_fn(entry_lba * sector_size, num_entries * entry_size)
    parts: List[PartitionEntry] = []
    empty_guid = b"\x00" * 16

    for idx in range(num_entries):
        base = idx * entry_size
        if base + 128 > len(table):
            break
        type_guid = table[base:base + 16]
        if type_guid == empty_guid:
            continue
        first_lba, last_lba = struct.unpack_from("<QQ", table, base + 32)
        if last_lba < first_lba:
            continue
        name = table[base + 56:base + 128].decode("utf-16le", errors="ignore").split("\x00", 1)[0]
        count = last_lba - first_lba + 1
        parts.append(
            PartitionEntry(
                index=len(parts),
                scheme="GPT",
                part_type=type_guid.hex()[:16],
                start_lba=first_lba,
                sector_count=count,
                offset_bytes=first_lba * sector_size,
                size_bytes=count * sector_size,
                label=name,
            )
        )
    return parts


def detect_partitions_from_reader(read_fn, sector_size: int = _SECTOR_SIZE) -> List[PartitionEntry]:
    """Detect GPT partitions first, falling back to MBR partitions."""
    gpt = parse_gpt_partitions(read_fn, sector_size=sector_size)
    if gpt:
        return gpt
    sector0 = read_fn(0, sector_size)
    return parse_mbr_partitions(sector0, sector_size=sector_size)


def has_vhd_footer(file_path: str) -> bool:
    """Detect Microsoft VHD fixed/dynamic footer (`conectix` in last 512 bytes)."""
    try:
        sz = os.path.getsize(file_path)
        if sz < 512:
            return False
        with open(file_path, "rb") as fh:
            fh.seek(sz - 512)
            tail = fh.read(8)
        return tail == b"conectix"
    except OSError:
        return False
