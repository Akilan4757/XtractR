import os
import zipfile
import tarfile
import logging
from .classifier import classify_file
from .vfs.base import BaseVFS
from .vfs.directory import DirectoryVFS
from .vfs.archive import ArchiveVFS
from .vfs.tsk import TskVFS

logger = logging.getLogger("xtractr.ingest")

_DISK_IMAGE_KINDS = {"raw_disk_image", "ewf_image", "optical_iso", "raw_phone_dump"}
_ARCHIVE_KINDS = {"zip_archive", "tar_archive", "gzip_archive", "bzip2_archive", "android_apk"}


def get_vfs(source_path: str) -> BaseVFS:
    """
    Factory to return the correct VFS backend for the given source.
    Uses magic-byte classification before falling back to extension hints.
    """
    source_path = os.path.abspath(source_path)

    if os.path.isdir(source_path):
        logger.info(f"Detected Directory Source: {source_path}")
        return DirectoryVFS(source_path)

    classification = classify_file(source_path)
    if classification.is_masqueraded:
        logger.warning(
            f"Evidence header/extension mismatch on {source_path}: "
            f"ext={classification.extension} detected={classification.detected_kind}"
        )

    if (
        classification.detected_kind in _ARCHIVE_KINDS
        or zipfile.is_zipfile(source_path)
        or tarfile.is_tarfile(source_path)
    ):
        logger.info(f"Detected Archive Source ({classification.detected_kind}): {source_path}")
        return ArchiveVFS(source_path)

    # Disk image / raw dump via TSK (magic bytes OR known extensions)
    try:
        if (
            classification.detected_kind in _DISK_IMAGE_KINDS
            or source_path.lower().endswith(('.dd', '.raw', '.img', '.e01'))
        ):
            logger.info(f"Detected Image Source (TSK, {classification.detected_kind}): {source_path}")
            return TskVFS(source_path)
    except (ImportError, ValueError) as e:
        logger.warning(f"TSK initialization failed for {source_path}: {e}")

    # Fallback or Error
    raise ValueError(f"Unsupported Evidence Type: {source_path}")
