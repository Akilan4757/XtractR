"""
Pure-Python Read-Only ISO-9660 Virtual Filesystem (`IsoVFS`) for XtractR.

Allows XtractR to walk, inspect, and stream files directly out of optical
`.iso` images on Windows and Linux with zero external dependencies (no `pytsk3`
or root mounting required).
"""
from __future__ import annotations

import io
import os
import struct
from typing import BinaryIO, Dict, Generator, List, Tuple

from .base import BaseVFS

_SECTOR_SIZE = 2048
_PVD_SECTOR = 16


class _IsoEntry:
    __slots__ = ("name", "lba", "size", "is_dir")

    def __init__(self, name: str, lba: int, size: int, is_dir: bool) -> None:
        self.name = name
        self.lba = lba
        self.size = size
        self.is_dir = is_dir


def _clean_iso_name(raw_name: bytes, is_dir: bool) -> str:
    txt = raw_name.decode("latin1", errors="ignore")
    # Strip ISO-9660 file version suffix (";1")
    if not is_dir and ";" in txt:
        txt = txt.split(";", 1)[0]
    if not is_dir and txt.endswith("."):
        txt = txt[:-1]
    return txt


class IsoVFS(BaseVFS):
    """Read-only pure-Python ISO-9660 filesystem backend."""

    def __init__(self, source_path: str) -> None:
        super().__init__(source_path)
        self._block_size = _SECTOR_SIZE
        self._entries: Dict[str, _IsoEntry] = {}
        self._children: Dict[str, List[str]] = {"": []}
        self._index_iso()

    def _read_sector(self, fh: BinaryIO, lba: int, count: int = 1) -> bytes:
        fh.seek(lba * self._block_size)
        return fh.read(count * self._block_size)

    def _parse_dir_records(self, buf: bytes) -> List[_IsoEntry]:
        out: List[_IsoEntry] = []
        pos = 0
        length = len(buf)
        while pos < length:
            rec_len = buf[pos]
            if rec_len == 0:
                # Advance to next 2048-byte sector boundary
                next_sec = ((pos // self._block_size) + 1) * self._block_size
                if next_sec <= pos:
                    break
                pos = next_sec
                continue
            if pos + rec_len > length or rec_len < 34:
                break
            lba = struct.unpack_from("<I", buf, pos + 2)[0]
            data_len = struct.unpack_from("<I", buf, pos + 10)[0]
            flags = buf[pos + 25]
            name_len = buf[pos + 32]
            raw_name = buf[pos + 33:pos + 33 + name_len]
            # Skip current (0x00) and parent (0x01) directory entries
            if raw_name in (b"\x00", b"\x01"):
                pos += rec_len
                continue
            is_dir = bool(flags & 0x02)
            name = _clean_iso_name(raw_name, is_dir)
            if name:
                out.append(_IsoEntry(name=name, lba=lba, size=data_len, is_dir=is_dir))
            pos += rec_len
        return out

    def _index_iso(self) -> None:
        with open(self.source_path, "rb") as fh:
            fh.seek(_PVD_SECTOR * _SECTOR_SIZE)
            pvd = fh.read(_SECTOR_SIZE)
            if len(pvd) < 190 or pvd[0] != 1 or pvd[1:6] != b"CD001":
                raise ValueError(f"Not a valid ISO-9660 image: {self.source_path}")

            logical_bs = struct.unpack_from("<H", pvd, 128)[0]
            if logical_bs in (512, 1024, 2048, 4096):
                self._block_size = logical_bs

            root_rec = pvd[156:190]
            root_lba = struct.unpack_from("<I", root_rec, 2)[0]
            root_size = struct.unpack_from("<I", root_rec, 10)[0]
            self._entries[""] = _IsoEntry(name="", lba=root_lba, size=root_size, is_dir=True)

            queue: List[Tuple[str, _IsoEntry]] = [("", self._entries[""])]
            while queue:
                rel_dir, d_entry = queue.pop(0)
                sectors = max(1, (d_entry.size + self._block_size - 1) // self._block_size)
                raw = self._read_sector(fh, d_entry.lba, sectors)[: d_entry.size]
                children = self._parse_dir_records(raw)
                child_names: List[str] = []
                for item in children:
                    child_path = f"{rel_dir}/{item.name}" if rel_dir else item.name
                    self._entries[child_path] = item
                    child_names.append(item.name)
                    if item.is_dir:
                        self._children.setdefault(child_path, [])
                        queue.append((child_path, item))
                self._children[rel_dir] = sorted(child_names)

    def _norm(self, path: str) -> str:
        clean = self._normalize_path(path.replace("\\", "/")).strip("/")
        return clean

    def listdir(self, path: str) -> List[str]:
        return list(self._children.get(self._norm(path), []))

    def is_file(self, path: str) -> bool:
        entry = self._entries.get(self._norm(path))
        return bool(entry and not entry.is_dir)

    def is_dir(self, path: str) -> bool:
        entry = self._entries.get(self._norm(path))
        return bool(entry and entry.is_dir)

    def open(self, path: str, mode: str = "rb") -> BinaryIO:
        if "w" in mode or "a" in mode or "+" in mode:
            raise PermissionError(f"Write access forbidden in IsoVFS: {path}")
        entry = self._entries.get(self._norm(path))
        if not entry or entry.is_dir:
            raise FileNotFoundError(f"File not found in ISO: {path}")
        with open(self.source_path, "rb") as fh:
            fh.seek(entry.lba * self._block_size)
            data = fh.read(entry.size)
        return io.BytesIO(data)

    def stat(self, path: str) -> dict:
        entry = self._entries.get(self._norm(path))
        if not entry:
            return {}
        return {
            "size": entry.size,
            "mtime": 0,
            "ctime": 0,
            "mode": 0o40555 if entry.is_dir else 0o100444,
        }

    def walk(self, top: str) -> Generator[Tuple[str, List[str], List[str]], None, None]:
        start = self._norm(top)
        if start not in self._children:
            return
        queue = [start]
        while queue:
            cur = queue.pop(0)
            dirs: List[str] = []
            files: List[str] = []
            for name in self._children.get(cur, []):
                full = f"{cur}/{name}" if cur else name
                ent = self._entries.get(full)
                if ent and ent.is_dir:
                    dirs.append(name)
                    queue.append(full)
                else:
                    files.append(name)
            yield cur, dirs, files
