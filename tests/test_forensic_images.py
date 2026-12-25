"""
Comprehensive tests for XtractR's forensic image support:
- Multi-segment EWF (.e01-.e99 + .eaa alphabetic rollover) discovery & header validation
- Split-RAW (.001/.002/.003) discovery & seamless cross-boundary streaming
- Pure-Python MBR and GPT partition table parsing
- VMDK, VHD (footer), VHDX, QCOW2, EVF2/EX01, split-RAW classification
- Pure-Python ISO-9660 IsoVFS end-to-end walk/read via get_vfs()
"""
import os
import struct
import tempfile
import unittest

from core.classifier import classify_file
from core.ingest import get_vfs
from core.vfs.image_segments import (
    SplitRawStream,
    detect_partitions_from_reader,
    discover_ewf_segments,
    discover_split_raw_segments,
    has_vhd_footer,
    parse_mbr_partitions,
)
from core.vfs.iso import IsoVFS


def _make_ewf_segment(num: int) -> bytes:
    return b"EVF\x09\r\n\xff\x00\x01" + num.to_bytes(2, "little") + b"\x00" * 32


def _make_dir_record(lba: int, size: int, is_dir: bool, name: bytes) -> bytes:
    rec_len = 33 + len(name)
    if rec_len % 2 == 1:
        rec_len += 1
    rec = bytearray(rec_len)
    rec[0] = rec_len
    struct.pack_into("<II", rec, 2, lba, lba)  # little + big placeholder
    struct.pack_into(">I", rec, 6, lba)
    struct.pack_into("<I", rec, 10, size)
    struct.pack_into(">I", rec, 14, size)
    rec[25] = 0x02 if is_dir else 0x00
    rec[32] = len(name)
    rec[33:33 + len(name)] = name
    return bytes(rec)


def _build_synthetic_iso(filename: bytes, payload: bytes) -> bytes:
    """Build a minimal valid ISO-9660 image with 1 root dir containing 1 file."""
    bs = 2048
    img = bytearray(bs * 22)

    root_lba = 18
    sub_lba = 19
    file_lba = 20

    # Root directory sector: ".", "..", subdir "DOCS", file `filename;1`
    root_dir = (
        _make_dir_record(root_lba, bs, True, b"\x00")
        + _make_dir_record(root_lba, bs, True, b"\x01")
        + _make_dir_record(sub_lba, bs, True, b"DOCS")
        + _make_dir_record(file_lba, len(payload), False, filename + b";1")
    )
    img[root_lba * bs:root_lba * bs + len(root_dir)] = root_dir

    # Empty subdirectory
    sub_dir = _make_dir_record(sub_lba, bs, True, b"\x00") + _make_dir_record(root_lba, bs, True, b"\x01")
    img[sub_lba * bs:sub_lba * bs + len(sub_dir)] = sub_dir

    # File data
    img[file_lba * bs:file_lba * bs + len(payload)] = payload

    # Primary Volume Descriptor at sector 16
    pvd = bytearray(bs)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    struct.pack_into("<HH", pvd, 128, bs, bs)
    pvd[156:190] = _make_dir_record(root_lba, bs, True, b"\x00")[:34]
    img[16 * bs:17 * bs] = pvd

    return bytes(img)


class TestForensicImages(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_ewf_segment_discovery_including_rollover(self):
        e01 = os.path.join(self.tmpdir.name, "disk.e01")
        e02 = os.path.join(self.tmpdir.name, "disk.e02")
        eaa = os.path.join(self.tmpdir.name, "disk.eaa")
        bad = os.path.join(self.tmpdir.name, "disk.eab")  # wrong header -> must be skipped

        with open(e01, "wb") as fh:
            fh.write(_make_ewf_segment(1))
        with open(e02, "wb") as fh:
            fh.write(_make_ewf_segment(2))
        with open(eaa, "wb") as fh:
            fh.write(_make_ewf_segment(100))
        with open(bad, "wb") as fh:
            fh.write(b"NOT_AN_EWF_FILE")

        segs = discover_ewf_segments(e01)
        self.assertEqual(segs, [e01, e02, eaa])

    def test_split_raw_discovery_and_stream(self):
        parts = []
        payloads = [b"AAAA1111", b"BBBB2222", b"CCCC33"]
        for idx, data in enumerate(payloads, start=1):
            p = os.path.join(self.tmpdir.name, f"phone.{idx:03d}")
            with open(p, "wb") as fh:
                fh.write(data)
            parts.append(p)

        discovered = discover_split_raw_segments(parts[0])
        self.assertEqual(discovered, parts)

        with SplitRawStream(discovered) as stream:
            self.assertEqual(stream.size, 22)
            # Cross-boundary read spanning .001 -> .002 -> .003
            stream.seek(4)
            self.assertEqual(stream.read(14), b"1111BBBB2222CC")
            stream.seek(-4, os.SEEK_END)
            self.assertEqual(stream.read(), b"CC33")

    def test_mbr_and_gpt_partition_parsing(self):
        # MBR with NTFS partition starting at LBA 2048
        mbr = bytearray(512)
        mbr[446 + 4] = 0x07
        struct.pack_into("<II", mbr, 446 + 8, 2048, 4096)
        mbr[510:512] = b"\x55\xaa"
        parsed_mbr = parse_mbr_partitions(bytes(mbr))
        self.assertEqual(len(parsed_mbr), 1)
        self.assertEqual(parsed_mbr[0].part_type, "NTFS/exFAT")
        self.assertEqual(parsed_mbr[0].offset_bytes, 2048 * 512)

        # GPT disk with 1 entry named "Data"
        disk = bytearray(512 * 40)
        disk[512:520] = b"EFI PART"
        struct.pack_into("<Q", disk, 512 + 72, 2)  # entries at LBA 2
        struct.pack_into("<I", disk, 512 + 80, 4)  # 4 entries
        struct.pack_into("<I", disk, 512 + 84, 128)  # 128 bytes each
        e0 = 2 * 512
        disk[e0:e0 + 16] = b"\xaa" * 16  # non-empty type GUID
        struct.pack_into("<QQ", disk, e0 + 32, 34, 39)
        name = "Data".encode("utf-16le")
        disk[e0 + 56:e0 + 56 + len(name)] = name

        gpt_parts = detect_partitions_from_reader(lambda off, sz: bytes(disk[off:off + sz]))
        self.assertEqual(len(gpt_parts), 1)
        self.assertEqual(gpt_parts[0].scheme, "GPT")
        self.assertEqual(gpt_parts[0].label, "Data")
        self.assertEqual(gpt_parts[0].offset_bytes, 34 * 512)

    def test_virtual_disk_classification(self):
        vmdk = os.path.join(self.tmpdir.name, "vm.vmdk")
        with open(vmdk, "wb") as fh:
            fh.write(b"KDMV" + b"\x00" * 64)
        self.assertEqual(classify_file(vmdk).detected_kind, "vmdk_image")

        vhdx = os.path.join(self.tmpdir.name, "vm.vhdx")
        with open(vhdx, "wb") as fh:
            fh.write(b"vhdxfile" + b"\x00" * 64)
        self.assertEqual(classify_file(vhdx).detected_kind, "vhdx_image")

        qcow2 = os.path.join(self.tmpdir.name, "vm.qcow2")
        with open(qcow2, "wb") as fh:
            fh.write(b"QFI\xfb" + b"\x00" * 64)
        self.assertEqual(classify_file(qcow2).detected_kind, "qcow2_image")

        vhd = os.path.join(self.tmpdir.name, "vm.vhd")
        with open(vhd, "wb") as fh:
            fh.write(b"\x00" * 512 + b"conectix" + b"\x00" * 504)
        self.assertTrue(has_vhd_footer(vhd))
        self.assertEqual(classify_file(vhd).detected_kind, "vhd_image")

        split001 = os.path.join(self.tmpdir.name, "raw.001")
        with open(split001, "wb") as fh:
            fh.write(b"\x00" * 512)
        self.assertEqual(classify_file(split001).detected_kind, "split_raw_image")

    def test_pure_python_iso_vfs_end_to_end(self):
        iso_path = os.path.join(self.tmpdir.name, "evidence.iso")
        content = b"XtractR ISO forensic test payload!"
        with open(iso_path, "wb") as fh:
            fh.write(_build_synthetic_iso(b"README.TXT", content))

        vfs = get_vfs(iso_path)
        self.assertIsInstance(vfs, IsoVFS)
        self.assertTrue(vfs.is_dir("DOCS"))
        self.assertTrue(vfs.is_file("README.TXT"))
        self.assertEqual(vfs.read_bytes("README.TXT"), content)
        walked = list(vfs.walk(""))
        self.assertEqual(walked[0][0], "")
        self.assertIn("DOCS", walked[0][1])
        self.assertIn("README.TXT", walked[0][2])
        with self.assertRaises(PermissionError):
            vfs.open("README.TXT", "wb")


if __name__ == "__main__":
    unittest.main()
