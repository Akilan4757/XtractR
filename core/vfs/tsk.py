import os
import logging
from typing import List, BinaryIO, Generator, Tuple, Optional, Dict, Any
from .base import BaseVFS
from .image_segments import (
    PartitionEntry,
    SplitRawStream,
    detect_partitions_from_reader,
    discover_ewf_segments,
    discover_split_raw_segments,
)

logger = logging.getLogger("xtractr.vfs.tsk")

try:
    import pytsk3
except ImportError:
    pytsk3 = None
    logger.warning("pytsk3 not installed. Image support disabled.")

try:
    import pyewf
except ImportError:
    pyewf = None


def _build_ewf_img_info(segment_paths: List[str]):
    """Wrap a multi-segment EWF/E01 handle as a `pytsk3.Img_Info` adapter."""
    if pyewf is None:
        raise ImportError(
            "EWF/E01 image support requires 'libewf-python' (pyewf). "
            "Install with: pip install libewf-python"
        )
    if pytsk3 is None:
        raise ImportError("pytsk3 environment missing")

    ewf_handle = pyewf.handle()
    ewf_handle.open(segment_paths)

    class _EwfImgInfo(pytsk3.Img_Info):
        def __init__(self, handle):
            self._ewf_handle = handle
            super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

        def close(self):
            self._ewf_handle.close()

        def read(self, offset, size):
            self._ewf_handle.seek(offset)
            return self._ewf_handle.read(size)

        def get_size(self):
            return self._ewf_handle.get_media_size()

    return _EwfImgInfo(ewf_handle), ewf_handle.get_media_size()


def _build_split_raw_img_info(segment_paths: List[str]):
    """Wrap contiguous split RAW segments (`.001`, `.002`, ...) for `pytsk3`."""
    if pytsk3 is None:
        raise ImportError("pytsk3 environment missing")
    stream = SplitRawStream(segment_paths)

    class _SplitRawImgInfo(pytsk3.Img_Info):
        def __init__(self, raw_stream: SplitRawStream):
            self._stream = raw_stream
            super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

        def close(self):
            self._stream.close()

        def read(self, offset, size):
            self._stream.seek(offset)
            return self._stream.read(size)

        def get_size(self):
            return self._stream.size

    return _SplitRawImgInfo(stream), stream.size


def _open_container_img_info(source_path: str, ext: str):
    """
    Open virtual disk containers (`.vmdk`, `.vhd`, `.vhdx`, `.qcow2`) via
    libyal Python bindings when installed, or return a clear install hint.
    """
    adapters = {
        ".vmdk": ("pyvmdk", "libvmdk-python"),
        ".vhd": ("pyvhdi", "libvhdi-python"),
        ".vhdx": ("pyvhdi", "libvhdi-python"),
        ".qcow2": ("pyqcow", "libqcow-python"),
    }
    mod_name, pkg_name = adapters[ext]
    try:
        mod = __import__(mod_name)
    except ImportError as exc:
        raise ImportError(
            f"{ext.upper()} disk container requires '{pkg_name}' ({mod_name}) "
            f"or pre-mounting read-only via xmount / qemu-nbd."
        ) from exc

    handle = mod.handle()
    handle.open(source_path)

    class _LibyalImgInfo(pytsk3.Img_Info):
        def __init__(self, h):
            self._handle = h
            super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

        def close(self):
            self._handle.close()

        def read(self, offset, size):
            self._handle.seek(offset)
            return self._handle.read(size)

        def get_size(self):
            return self._handle.get_media_size()

    return _LibyalImgInfo(handle), handle.get_media_size()


class TskVFS(BaseVFS):
    """
    Read-only VFS implementation for forensic disk images using SleuthKit (`pytsk3`).

    Supports:
    - Raw single-file images (`.dd`, `.raw`, `.img`, `.iso`)
    - Multi-segment EnCase EWF images (`.e01`, `.e02`..., `.eaa`+ rollovers via `pyewf`)
    - Multi-segment split RAW images (`.001`, `.002`, `.003`...)
    - Virtual disk containers (`.vmdk`, `.vhd`, `.vhdx`, `.qcow2` via libyal)
    - Automatic MBR / GPT partition discovery when `offset_byte=0` is a disk image
    """

    def __init__(self, source_path: str, offset_byte: Optional[int] = None, partition_index: Optional[int] = None):
        super().__init__(source_path)
        if not pytsk3:
            raise ImportError("pytsk3 environment missing")

        ext = os.path.splitext(self.source_path)[1].lower()
        self.image_format = "raw"
        self.segment_paths: List[str] = [self.source_path]
        self.media_size: int = 0
        self.partitions: List[PartitionEntry] = []
        self.selected_offset: int = 0

        if ext in (".e01", ".ex01"):
            self.image_format = "ewf"
            self.segment_paths = discover_ewf_segments(self.source_path)
            self.img_info, self.media_size = _build_ewf_img_info(self.segment_paths)
        elif ext == ".001":
            self.image_format = "split_raw"
            self.segment_paths = discover_split_raw_segments(self.source_path)
            self.img_info, self.media_size = _build_split_raw_img_info(self.segment_paths)
        elif ext in (".vmdk", ".vhd", ".vhdx", ".qcow2"):
            self.image_format = ext.lstrip(".")
            self.img_info, self.media_size = _open_container_img_info(self.source_path, ext)
        else:
            self.img_info = pytsk3.Img_Info(self.source_path)
            self.media_size = os.path.getsize(self.source_path)

        # Discover partitions (pure-Python MBR/GPT reader works across all adapters)
        try:
            self.partitions = detect_partitions_from_reader(lambda off, sz: self.img_info.read(off, sz))
        except Exception:
            self.partitions = []

        self.fs_info = self._mount_filesystem(offset_byte=offset_byte, partition_index=partition_index)
        self.root_dir = self.fs_info.open_dir(path="/")

    def _mount_filesystem(self, offset_byte: Optional[int], partition_index: Optional[int]):
        """Open filesystem at explicit offset, chosen partition, or auto-discovered offset."""
        if offset_byte is not None:
            try:
                self.selected_offset = offset_byte
                return pytsk3.FS_Info(self.img_info, offset=offset_byte)
            except IOError as e:
                raise ValueError(f"Could not open filesystem at offset {offset_byte}: {e}")

        if partition_index is not None:
            if not (0 <= partition_index < len(self.partitions)):
                raise ValueError(f"Partition index {partition_index} out of range (found {len(self.partitions)})")
            off = self.partitions[partition_index].offset_bytes
            self.selected_offset = off
            return pytsk3.FS_Info(self.img_info, offset=off)

        # Try direct filesystem at offset 0 first (superfloppy / logical partition image)
        try:
            self.selected_offset = 0
            return pytsk3.FS_Info(self.img_info, offset=0)
        except IOError:
            pass

        # Try TSK Volume_Info auto-discovery
        try:
            vol = pytsk3.Volume_Info(self.img_info)
            for part in vol:
                if part.len > 0:
                    off = part.start * vol.info.block_size
                    try:
                        fs = pytsk3.FS_Info(self.img_info, offset=off)
                        self.selected_offset = off
                        return fs
                    except IOError:
                        continue
        except IOError:
            pass

        # Try pure-Python MBR/GPT partition offsets
        for p in self.partitions:
            try:
                fs = pytsk3.FS_Info(self.img_info, offset=p.offset_bytes)
                self.selected_offset = p.offset_bytes
                return fs
            except IOError:
                continue

        raise ValueError(f"Could not locate a readable filesystem inside image: {self.source_path}")

    def list_partitions(self) -> List[Dict[str, Any]]:
        """Return detected MBR/GPT partition table metadata."""
        return [
            {
                "index": p.index,
                "scheme": p.scheme,
                "type": p.part_type,
                "label": p.label,
                "start_lba": p.start_lba,
                "offset_bytes": p.offset_bytes,
                "size_bytes": p.size_bytes,
            }
            for p in self.partitions
        ]

    def get_image_info(self) -> Dict[str, Any]:
        """Return structured forensic image container summary."""
        return {
            "source_path": self.source_path,
            "format": self.image_format,
            "segment_count": len(self.segment_paths),
            "segments": list(self.segment_paths),
            "media_size_bytes": self.media_size,
            "selected_offset_bytes": self.selected_offset,
            "partitions": self.list_partitions(),
        }

    def _get_file_object(self, path: str):
        path = self._normalize_path(path)
        if not path.startswith("/"): path = "/" + path
        try:
            return self.fs_info.open_dir(path=path)
        except IOError:
            try:
                return self.fs_info.open_file(path=path)
            except IOError:
                return None

    def listdir(self, path: str) -> List[str]:
        obj = self._get_file_object(path)
        if not obj: return []
        
        results = []
        # Check if directory
        if hasattr(obj, "iternames"): # It's a directory
            for f in obj:
                name = f.info.name.name.decode("utf-8")
                if name in [".", ".."]: continue
                results.append(name)
        return results

    def is_file(self, path: str) -> bool:
        obj = self._get_file_object(path)
        if not obj: return False
        return not hasattr(obj, "iternames") and obj.info.meta.type == pytsk3.TSK_FS_META_TYPE_REG

    def is_dir(self, path: str) -> bool:
        obj = self._get_file_object(path)
        if not obj: return False
        
        # pytsk3 directory object
        meta_type = obj.info.meta.type
        return meta_type == pytsk3.TSK_FS_META_TYPE_DIR

    def open(self, path: str, mode: str = "rb") -> BinaryIO:
        if "w" in mode or "a" in mode or "+" in mode:
            raise PermissionError(f"Write access forbidden in VFS: {path}")
        
        file_obj = self._get_file_object(path)
        if not file_obj or not hasattr(file_obj, "read_random"):
            raise FileNotFoundError(f"File not found in image: {path}")

        # Return a file-like wrapper for pytsk3 file object
        return TskFileWrapper(file_obj)

    def stat(self, path: str) -> dict:
        obj = self._get_file_object(path)
        if not obj: return {}
        
        meta = obj.info.meta
        return {
            "size": meta.size,
            "mtime": meta.mtime,
            "ctime": meta.crtime,
            "atime": meta.atime,
            "mode": meta.mode
        }

    def walk(self, top: str) -> Generator[Tuple[str, List[str], List[str]], None, None]:
        # Recursive walk logic for TSK
        # TSK directories are iterable
        
        queue = [top]
        
        while queue:
            current_path = queue.pop(0)
            dirs = []
            files = []
            
            try:
                directory = self._get_file_object(current_path)
                if not directory or not hasattr(directory, "iternames"): continue

                for entry in directory:
                    name = entry.info.name.name.decode("utf-8")
                    if name in [".", ".."]: continue
                    
                    if entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_DIR:
                        dirs.append(name)
                        queue.append(os.path.join(current_path, name))
                    elif entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_REG:
                        files.append(name)
                
                yield current_path, dirs, files

            except IOError:
                continue

class TskFileWrapper:
    """Read-only file-like object for pytsk3 file handles."""
    def __init__(self, tsk_file):
        self._file = tsk_file
        self._offset = 0
        self._size = tsk_file.info.meta.size

    def read(self, size: int = -1) -> bytes:
        if self._offset >= self._size or size == 0:
            return b""
        if size is None or size < 0:
            size = self._size - self._offset
        else:
            size = min(size, self._size - self._offset)
        data = self._file.read_random(self._offset, size)
        self._offset += len(data)
        return data

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 0:
            self._offset = max(0, offset)
        elif whence == 1:
            self._offset = max(0, self._offset + offset)
        elif whence == 2:
            self._offset = max(0, self._size + offset)
        return self._offset

    def tell(self) -> int:
        return self._offset

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()
