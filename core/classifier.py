"""
Magic-byte Evidence & Artifact Classifier for XtractR.

Inspects binary headers and file structures rather than trusting extensions,
enabling detection of raw disk images, SQLite databases, archives, network
captures, executables, and extension-masqueraded files.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


# Binary signature table: (offset, magic_bytes, detected_kind)
_HEADER_SIGNATURES: Tuple[Tuple[int, bytes, str], ...] = (
    (0, b"SQLite format 3\x00", "sqlite"),
    (0, b"EVF\x09\x0d\x0a\xff\x00", "ewf_image"),
    (0, b"EVF2\x0d\x0a\x81\x00", "ewf_image"),
    (0, b"KDMV", "vmdk_image"),
    (0, b"# Disk DescriptorFile", "vmdk_image"),
    (0, b"vhdxfile", "vhdx_image"),
    (0, b"QFI\xfb", "qcow2_image"),
    (0, b"PK\x03\x04", "zip_archive"),
    (0, b"PK\x05\x06", "zip_archive"),
    (0, b"\x1f\x8b", "gzip_archive"),
    (0, b"BZh", "bzip2_archive"),
    (0, b"\x37\x7a\xbc\xaf\x27\x1c", "7z_archive"),
    (0, b"Rar!\x1a\x07", "rar_archive"),
    (0, b"\x0a\x0d\x0d\x0a", "pcapng"),
    (0, b"\xd4\xc3\xb2\xa1", "pcap"),
    (0, b"\xa1\xb2\xc3\xd4", "pcap"),
    (0, b"\x4d\x3c\xb2\xa1", "pcap"),
    (0, b"\xa1\xb2\x3c\x4d", "pcap"),
    (0, b"dex\n", "android_dex"),
    (0, b"\x7fELF", "elf_binary"),
    (0, b"MZ", "pe_executable"),
    (0, b"%PDF-", "pdf"),
    (0, b"\xff\xd8\xff", "jpeg"),
    (0, b"\x89PNG\r\n\x1a\n", "png"),
    (0, b"GIF87a", "gif"),
    (0, b"GIF89a", "gif"),
    (0, b"bplist00", "apple_bplist"),
    (0, b"<?xml", "xml"),
    (257, b"ustar", "tar_archive"),
)

# Known mobile forensic database roles (lowercase filename -> category)
MOBILE_DB_ROLES: Dict[str, str] = {
    "mmssms.db": "android_sms",
    "contacts2.db": "android_contacts",
    "calllog.db": "android_calls",
    "browser2.db": "android_aosp_browser",
    "accounts.db": "android_accounts",
    "downloads.db": "android_downloads",
    "calendar.db": "android_calendar",
    "msgstore.db": "whatsapp_messages",
    "wa.db": "whatsapp_contacts",
    "cache4.db": "telegram_cache",
    "signal.db": "signal_messages",
    "history": "chromium_history",
    "sms.db": "ios_sms",
    "callhistory.storedata": "ios_calls",
    "addressbook.sqlitedb": "ios_contacts",
    "manifest.db": "ios_backup_manifest",
    "knowledgec.db": "ios_knowledge",
    "photos.sqlite": "ios_photos",
    "notestore.sqlite": "ios_notes",
}

# Extensions mapped to their expected magic-byte kind(s) for masquerade detection
_EXPECTED_KINDS_BY_EXT: Dict[str, Tuple[str, ...]] = {
    ".jpg": ("jpeg",),
    ".jpeg": ("jpeg",),
    ".png": ("png",),
    ".gif": ("gif",),
    ".pdf": ("pdf",),
    ".zip": ("zip_archive", "android_apk"),
    ".apk": ("zip_archive",),
    ".jar": ("zip_archive",),
    ".db": ("sqlite",),
    ".sqlite": ("sqlite",),
    ".sqlite3": ("sqlite",),
    ".sqlitedb": ("sqlite",),
    ".dex": ("android_dex",),
    ".exe": ("pe_executable",),
    ".dll": ("pe_executable",),
    ".so": ("elf_binary",),
    ".pcap": ("pcap", "pcapng"),
    ".pcapng": ("pcapng",),
    ".e01": ("ewf_image",),
    ".ex01": ("ewf_image",),
    ".vmdk": ("vmdk_image",),
    ".vhd": ("vhd_image",),
    ".vhdx": ("vhdx_image",),
    ".qcow2": ("qcow2_image",),
    ".iso": ("optical_iso",),
    ".tar": ("tar_archive",),
    ".gz": ("gzip_archive",),
    ".tgz": ("gzip_archive",),
    ".7z": ("7z_archive",),
    ".rar": ("rar_archive",),
}

_SENSITIVE_EXEC_KINDS = {"pe_executable", "elf_binary", "android_dex"}


@dataclass
class ClassificationResult:
    path: str
    detected_kind: str
    extension: str
    size_bytes: int
    role: Optional[str] = None
    is_masqueraded: bool = False
    flags: List[str] = field(default_factory=list)


def _has_disk_partition_signature(head: bytes) -> bool:
    """Detect MBR boot signature (0x55AA at 510) or GPT header ('EFI PART' at 512)."""
    if len(head) >= 520 and head[512:520] == b"EFI PART":
        return True
    if len(head) >= 512 and head[510:512] == b"\x55\xaa":
        # Require at least one plausible MBR partition type byte to reduce false hits
        for entry_idx in range(4):
            off = 446 + entry_idx * 16
            ptype = head[off + 4]
            if ptype != 0:
                return True
    return False


def _has_optical_iso_signature(head: bytes) -> bool:
    """Detect ISO-9660 primary volume descriptor ('CD001' at sector 16)."""
    iso_offset = 16 * 2048 + 1
    return len(head) >= iso_offset + 5 and head[iso_offset:iso_offset + 5] == b"CD001"


def identify_bytes(head: bytes, filename: str = "") -> str:
    """Identify binary format from header bytes."""
    for offset, magic, kind in _HEADER_SIGNATURES:
        end = offset + len(magic)
        if len(head) >= end and head[offset:end] == magic:
            if kind == "zip_archive" and filename.lower().endswith(".apk"):
                return "android_apk"
            return kind

    if _has_disk_partition_signature(head):
        return "raw_disk_image"
    if _has_optical_iso_signature(head):
        return "optical_iso"

    return "unknown"


def classify_file(file_path: str) -> ClassificationResult:
    """
    Classify a file on disk using magic bytes, filename role lookup,
    and extension mismatch (masquerade) checks.
    """
    abs_path = os.path.abspath(file_path)
    if os.path.isdir(abs_path):
        return ClassificationResult(
            path=abs_path,
            detected_kind="directory",
            extension="",
            size_bytes=0,
        )

    size_bytes = os.path.getsize(abs_path)
    base_name = os.path.basename(abs_path).lower()
    ext = os.path.splitext(base_name)[1]

    # Read up to 34 KB (covers MBR/GPT and ISO-9660 sector 16)
    with open(abs_path, "rb") as fh:
        head = fh.read(34816)

    kind = identify_bytes(head, base_name)
    flags: List[str] = []

    if kind == "unknown" and ext == ".vhd":
        from .vfs.image_segments import has_vhd_footer
        if has_vhd_footer(abs_path):
            kind = "vhd_image"

    if kind == "unknown" and ext == ".001":
        kind = "split_raw_image"
        flags.append("split_image_segment")

    if kind == "unknown" and ext == ".bin" and size_bytes >= 50_000_000:
        kind = "raw_phone_dump"
        flags.append("large_raw_binary")

    role = MOBILE_DB_ROLES.get(base_name)
    if role and kind == "sqlite":
        flags.append("known_mobile_db")

    is_masqueraded = False
    expected = _EXPECTED_KINDS_BY_EXT.get(ext)
    if expected and kind != "unknown" and kind not in expected:
        is_masqueraded = True
        flags.append("extension_mismatch")
        if kind in _SENSITIVE_EXEC_KINDS:
            flags.append("disguised_executable")

    return ClassificationResult(
        path=abs_path,
        detected_kind=kind,
        extension=ext,
        size_bytes=size_bytes,
        role=role,
        is_masqueraded=is_masqueraded,
        flags=flags,
    )
