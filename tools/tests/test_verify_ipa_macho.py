#!/usr/bin/env python3
"""Regression tests for IPA Mach-O inspection bounds."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'iPadn-iOS' / 'scripts'))
import verify_ipa


def thin_build_version(minos: int = 0x00100000, sdk: int = 0x001A0000) -> bytes:
    cmd = struct.pack('<IIIIII', verify_ipa.LC_BUILD_VERSION, 20, verify_ipa.PLATFORM_IOS, minos, sdk, 0)
    header = struct.pack('<IIIIIIII', verify_ipa.MH_MAGIC_64, 0x0100000C, 0, 2, 1, len(cmd), 0, 0)
    return header + cmd


class VerifyIpaMachOTests(unittest.TestCase):
    def test_valid_thin(self):
        versions = verify_ipa.inspect_macho_ios_versions(thin_build_version())
        self.assertEqual(versions, [{'minos': '16.0.0', 'sdk': '26.0.0'}])

    def test_truncated_fat_header_does_not_crash(self):
        blob = bytearray(64)
        struct.pack_into('>II', blob, 0, verify_ipa.FAT_MAGIC, 0xFFFFFFFF)
        self.assertEqual(verify_ipa.inspect_macho_ios_versions(bytes(blob)), [])

    def test_zero_size_load_command_does_not_hang(self):
        header = struct.pack('<IIIIIIII', verify_ipa.MH_MAGIC_64, 0x0100000C, 0, 2, 1, 8, 0, 0)
        self.assertEqual(verify_ipa.inspect_macho_ios_versions(header + struct.pack('<II', 0x99, 0)), [])

    def test_short_build_version_load_command(self):
        header = struct.pack('<IIIIIIII', verify_ipa.MH_MAGIC_64, 0x0100000C, 0, 2, 1, 12, 0, 0)
        self.assertEqual(verify_ipa.inspect_macho_ios_versions(header + struct.pack('<III', verify_ipa.LC_BUILD_VERSION, 12, 2)), [])

    def test_valid_fat32_and_fat64(self):
        thin = thin_build_version()
        for magic, entry_size, _offset_fmt in ((verify_ipa.FAT_MAGIC, 20, '>I'), (verify_ipa.FAT_MAGIC_64, 32, '>Q')):
            offset = 8 + entry_size
            fat = struct.pack('>II', magic, 1)
            if entry_size == 20:
                fat += struct.pack('>IIIII', 0x0100000C, 0, offset, len(thin), 12)
            else:
                fat += struct.pack('>IIQQII', 0x0100000C, 0, offset, len(thin), 12, 0)
            fat += thin
            self.assertEqual(verify_ipa.inspect_macho_ios_versions(fat), [{'minos': '16.0.0', 'sdk': '26.0.0'}])


if __name__ == '__main__':
    unittest.main()
