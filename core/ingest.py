import os
import zipfile
import tarfile
import logging
from .classifier import classify_file
from .vfs.base import BaseVFS
from .vfs.directory import DirectoryVFS
from .vfs.archive import ArchiveVFS
from .vfs.iso import IsoVFS
from .vfs.tsk import TskVFS
from .vfs.image_segments import DISK_IMAGE_EXTENSIONS

logger = logging.getLogger("xtractr.ingest")

_DISK_IMAGE_KINDS = {
    "raw_disk_image", "split_raw_image", "ewf_image",
    "vmdk_image", "vhd_image", "vhdx_image", "qcow2_image",
    "optical_iso", "raw_phone_dump",
}
_ARCHIVE_KINDS = {"zip_archive", "tar_archive", "gzip_archive", "bzip2_archive", "android_apk"}


def get_vfs(source_path: str) -> BaseVFS:
    """
    Factory to return the correct VFS backend for the given source.
    Uses magic-byte classification before falling back to extension hints.
    Supports directories, ZIP/TAR archives, pure-Python ISO-9660, RAW/DD/IMG,
    split RAW (.001+), EWF/E01, VMDK, VHD, VHDX, and QCOW2 disk images.
    """
    source_path = os.path.abspath(source_path)

    if os.path.isdir(source_path):
        logger.info(f"Detected Directory Source: {source_path}")
        return DirectoryVFS(source_path)

    classification = classify_file(source_path)
    ext = os.path.splitext(source_path)[1].lower()

    if classification.is_masqueraded:
        logger.warning(
            f"Evidence header/extension mismatch on {source_path}: "
            f"ext={classification.extension} detected={classification.detected_kind}"
        )

    # Pure-Python ISO-9660 reader MUST run before tarfile.is_tarfile() because
    # Python's tarfile module treats all-zero leading sectors as an empty TAR!
    if classification.detected_kind == "optical_iso" or ext == ".iso":
        try:
            logger.info(f"Detected Optical ISO Source (IsoVFS): {source_path}")
            return IsoVFS(source_path)
        except ValueError as iso_err:
            logger.debug(f"IsoVFS failed, falling back to TSK: {iso_err}")

    # Forensic disk images MUST also run before tarfile.is_tarfile() so raw/split
    # images starting with zeroed sectors are never misidentified as TAR archives.
    if classification.detected_kind in _DISK_IMAGE_KINDS or ext in DISK_IMAGE_EXTENSIONS:
        logger.info(f"Detected Disk Image Source (TSK, {classification.detected_kind}): {source_path}")
        return TskVFS(source_path)

    if (
        classification.detected_kind in _ARCHIVE_KINDS
        or zipfile.is_zipfile(source_path)
        or tarfile.is_tarfile(source_path)
    ):
        logger.info(f"Detected Archive Source ({classification.detected_kind}): {source_path}")
        return ArchiveVFS(source_path)

    # Fallback or Error
    raise ValueError(f"Unsupported Evidence Type: {source_path}")
