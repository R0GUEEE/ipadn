#!/usr/bin/env python3
"""Regression tests for the IPA Mach-O encryption verifier."""
import io
import struct
import sys
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import fp_ipa_check

CPU_TYPE_ARM64 = 0x0100000C
MH_MAGIC_64 = 0xFEEDFACF
LC_ENCRYPTION_INFO_64 = 0x2C


def thin_macho(cryptid: int) -> bytes:
    cmd = struct.pack("<IIIIII", LC_ENCRYPTION_INFO_64, 20, 0x1000, 0x2000, cryptid, 0)
    header = struct.pack("<IIIIIIII", MH_MAGIC_64, CPU_TYPE_ARM64, 0, 2, 1, len(cmd), 0, 0)
    return header + cmd + b"\0" * 0x1000


def fat_macho(slices: list[bytes], wide: bool = False) -> bytes:
    magic = 0xCAFEBABF if wide else 0xCAFEBABE
    entry_size = 32 if wide else 20
    header = struct.pack(">II", magic, len(slices))
    offset = 8 + entry_size * len(slices)
    table = bytearray()
    body = bytearray()
    for index, data in enumerate(slices):
        if wide:
            table += struct.pack(">IIQQII", CPU_TYPE_ARM64, 0, offset, len(data), 12, 0)
        else:
            table += struct.pack(">IIIII", CPU_TYPE_ARM64, 0, offset, len(data), 12)
        body += data
        offset += len(data)
    return header + bytes(table) + bytes(body)


class FpIpaCheckTests(unittest.TestCase):
    def test_thin_encrypted(self):
        slices = fp_ipa_check.parse_slices(thin_macho(1))
        self.assertEqual(len(slices), 1)
        self.assertEqual(slices[0]["cryptid"], 1)

    def test_fat32_big_endian_arch_table_and_offset(self):
        # First slice is larger than 1 MiB so a prefix-only reader misses it.
        slices = [thin_macho(0) + b"\0" * (1 << 20), thin_macho(1)]
        blob = fat_macho(slices)
        def read_at(offset, length):
            return blob[offset:offset + length]
        found = fp_ipa_check.parse_slices(blob[:1 << 20], read_at)
        self.assertEqual([s.get("cryptid") for s in found], [0, 1])

    def test_fat64_big_endian_arch_table_and_offset(self):
        slices = [thin_macho(0) + b"\0" * (1 << 20), thin_macho(1)]
        blob = fat_macho(slices, wide=True)
        def read_at(offset, length):
            return blob[offset:offset + length]
        found = fp_ipa_check.parse_slices(blob[:1 << 20], read_at)
        self.assertEqual([s.get("cryptid") for s in found], [0, 1])

    def test_entitlements_blob(self):
        entitlements = b"<plist>test</plist>"
        blob = struct.pack(">II", 0xFADE7171, 8 + len(entitlements)) + entitlements
        sig = struct.pack(">III", 0xFADE0CC0, 12 + 8 + len(blob), 1)
        sig += struct.pack(">II", 5, 12 + 8)
        sig += blob
        cmd_placeholder = struct.pack("<IIIIII", 0x1D, 16, 0, len(sig), 0, 0)
        cmd = struct.pack("<IIIIII", 0x1D, 16, 32 + len(cmd_placeholder) + 8, len(sig), 0, 0)
        header = struct.pack("<IIIIIIII", MH_MAGIC_64, CPU_TYPE_ARM64, 0, 2, 1, len(cmd), 0, 0)
        macho = header + cmd + b"\0" * 8 + sig
        self.assertEqual(fp_ipa_check.entitlement_blob(macho), entitlements)

    def test_entitlements_blob_fat(self):
        entitlements = b"<plist>fat</plist>"
        blob = struct.pack(">II", 0xFADE7171, 8 + len(entitlements)) + entitlements
        sig = struct.pack(">III", 0xFADE0CC0, 12 + 8 + len(blob), 1)
        sig += struct.pack(">II", 5, 12 + 8) + blob
        cmd = struct.pack("<IIII", 0x1D, 16, 32 + 16 + 8, len(sig))
        header = struct.pack("<IIIIIIII", MH_MAGIC_64, CPU_TYPE_ARM64, 0, 2, 1, len(cmd), 0, 0)
        signed = header + cmd + b"\0" * 8 + sig
        fat = fat_macho([signed, thin_macho(1)])
        self.assertEqual(fp_ipa_check.entitlement_blob(fat), entitlements)

    def test_cli_detects_encrypted_fat_ipa(self):
        buffer = io.BytesIO()
        blob = fat_macho([thin_macho(0) + b"\0" * (1 << 20), thin_macho(1)])
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("Payload/App.app/App", blob)
        path = Path(self._temp_dir) / "fat.ipa"
        path.write_bytes(buffer.getvalue())
        # Invoke the CLI as a subprocess to verify the exit status contract.
        import subprocess
        result = subprocess.run([sys.executable, str(Path(fp_ipa_check.__file__)), str(path)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ENCRYPTED", result.stdout)

    @classmethod
    def setUpClass(cls):
        import tempfile
        cls._temp_dir_obj = tempfile.TemporaryDirectory()
        cls._temp_dir = cls._temp_dir_obj.name

    @classmethod
    def tearDownClass(cls):
        cls._temp_dir_obj.cleanup()


if __name__ == "__main__":
    unittest.main()
