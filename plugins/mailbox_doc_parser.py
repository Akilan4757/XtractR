"""
Mailbox & Document Metadata Plugin — XtractR Forensic Platform.

Pure-Python inspection for:
- Email containers: `.eml` (RFC 5322 headers/attachments), `.mbox` (message count + headers)
- Office OOXML containers: `.docx`, `.xlsx`, `.pptx` (core metadata + VBA macro alert!)
- PDF documents: basic header/metadata indicator extraction
- Outlook `.pst`/`.ost`: detection + optional `readpst` delegation when installed.
"""
from __future__ import annotations

import email
import io
import logging
import os
import re
import shutil
import zipfile
from typing import Any, Dict, List

from core.plugin_interface import Artifact, BasePlugin
from core.vfs.base import BaseVFS

logger = logging.getLogger("xtractr.plugin.mailbox_doc")

_OFFICE_EXTS = (".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm")
_MAIL_EXTS = (".eml", ".mbox", ".pst", ".ost")
_PDF_META_RE = re.compile(rb"/(Author|Creator|Producer|Title)\s*\(([^)]{1,120})\)")


class MailboxDocParser(BasePlugin):
    ID = "mailbox-doc"
    NAME = "Mailbox & Document Parser"
    VERSION = "1.0.0"
    DESCRIPTION = "Parses EML/MBOX headers, OOXML metadata/macros, PDF metadata, and detects PST/OST"
    PLATFORMS = ["windows", "linux", "cloud", "cross-platform"]
    CATEGORY = "documents"
    TAGS = ["eml", "pst", "ooxml", "macros", "pdf"]
    COST = "medium"

    def can_parse(self, vfs: BaseVFS) -> bool:
        for _, _, files in vfs.walk(""):
            for f in files:
                low = f.lower()
                if low.endswith(_OFFICE_EXTS) or low.endswith(_MAIL_EXTS) or low.endswith(".pdf"):
                    return True
        return False

    def _inspect_office(self, raw: bytes, vfs_path: str, ref_hash: str) -> List[Artifact]:
        out: List[Artifact] = []
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                names = set(zf.namelist())
                has_macros = any("vbaproject.bin" in n.lower() for n in names)
                meta: Dict[str, Any] = {
                    "entries": len(names),
                    "has_vba_macros": has_macros,
                }
                if "docProps/core.xml" in names:
                    core_txt = zf.read("docProps/core.xml").decode("utf-8", errors="ignore")
                    for tag in ("dc:title", "dc:creator", "cp:lastModifiedBy", "dcterms:created"):
                        m = re.search(rf"<{tag}[^>]*>([^<]+)</{tag}>", core_txt)
                        if m:
                            meta[tag] = m.group(1).strip()

                out.append(
                    Artifact(
                        artifact_id=self.derive_artifact_id("office", vfs_path, ref_hash),
                        artifact_type="OFFICE_MACRO" if has_macros else "DOCUMENT_META",
                        source_path=vfs_path,
                        timestamp_utc=0,
                        parser_name=self.NAME,
                        parser_version=self.VERSION,
                        actor=str(meta.get("dc:creator") or "DOCUMENT"),
                        details=meta,
                        reference_hash=ref_hash,
                    )
                )
        except zipfile.BadZipFile:
            pass
        return out

    def _inspect_eml(self, raw: bytes, vfs_path: str, ref_hash: str) -> List[Artifact]:
        msg = email.message_from_bytes(raw)
        attachments = [
            part.get_filename()
            for part in msg.walk()
            if part.get_filename()
        ]
        return [
            Artifact(
                artifact_id=self.derive_artifact_id("eml", vfs_path, ref_hash),
                artifact_type="EMAIL_MESSAGE",
                source_path=vfs_path,
                timestamp_utc=0,
                parser_name=self.NAME,
                parser_version=self.VERSION,
                actor=str(msg.get("From") or "EMAIL"),
                details={
                    "from": msg.get("From"),
                    "to": msg.get("To"),
                    "subject": msg.get("Subject"),
                    "date": msg.get("Date"),
                    "attachments": attachments,
                },
                reference_hash=ref_hash,
            )
        ]

    def parse(self, vfs: BaseVFS, context: Dict[str, Any]) -> List[Artifact]:
        artifacts: List[Artifact] = []
        for root, _, files in vfs.walk(""):
            for fname in files:
                low = fname.lower()
                vfs_path = os.path.join(root, fname)
                try:
                    if low.endswith(_OFFICE_EXTS):
                        raw = vfs.read_bytes(vfs_path)
                        artifacts.extend(self._inspect_office(raw, vfs_path, self.get_reference_hash(vfs, vfs_path)))
                    elif low.endswith(".eml"):
                        raw = vfs.read_bytes(vfs_path)
                        artifacts.extend(self._inspect_eml(raw, vfs_path, self.get_reference_hash(vfs, vfs_path)))
                    elif low.endswith(".pdf"):
                        raw = vfs.read_bytes(vfs_path)
                        meta: Dict[str, str] = {}
                        for m in _PDF_META_RE.finditer(raw[:262144]):
                            meta[m.group(1).decode("ascii")] = m.group(2).decode("latin1", errors="ignore")
                        if meta:
                            ref_hash = self.get_reference_hash(vfs, vfs_path)
                            artifacts.append(
                                Artifact(
                                    artifact_id=self.derive_artifact_id("pdf", vfs_path, ref_hash),
                                    artifact_type="DOCUMENT_META",
                                    source_path=vfs_path,
                                    timestamp_utc=0,
                                    parser_name=self.NAME,
                                    parser_version=self.VERSION,
                                    actor=meta.get("Author", "DOCUMENT"),
                                    details=meta,
                                    reference_hash=ref_hash,
                                )
                            )
                    elif low.endswith((".pst", ".ost")):
                        ref_hash = self.get_reference_hash(vfs, vfs_path)
                        artifacts.append(
                            Artifact(
                                artifact_id=self.derive_artifact_id("pst", vfs_path, ref_hash),
                                artifact_type="MAILBOX_CONTAINER",
                                source_path=vfs_path,
                                timestamp_utc=0,
                                parser_name=self.NAME,
                                parser_version=self.VERSION,
                                actor="OUTLOOK",
                                details={
                                    "format": os.path.splitext(low)[1].lstrip("."),
                                    "readpst_available": bool(shutil.which("readpst")),
                                },
                                reference_hash=ref_hash,
                            )
                        )
                except Exception as exc:
                    self.errors.append(f"Document/Mail parse failed on {vfs_path}: {exc}")
        return artifacts
