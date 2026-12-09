import hashlib
import io
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from pkg_metadata import PackageError, inspect_package


def package(cid=b'OWNED_TEST'):
    value = cid + b'\0'
    sfo = (struct.pack('<4s4I', b'\0PSF', 257, 36, 48, 1)
           + struct.pack('<HHIII', 0, 0x204, len(value), len(value), 0)
           + b'CONTENT_ID\0\0' + value)
    head = bytearray(192)
    payload = 256 + len(sfo)
    struct.pack_into('>4sHHIIIIQQQ', head, 0, b'\x7fPKG', 0x8000, 2, 192, 1, 64, 3,
                     payload + 16, payload, 16)
    head[48:58] = b'OWNED_TEST'
    record = struct.pack('>4I', 14, 56, 256, len(sfo)) + bytes(16) + hashlib.sha256(sfo).digest()
    return head + record + sfo + bytes(16)


def read(raw):
    return inspect_package(io.BytesIO(raw), raw[:192], len(raw))


class PackageTests(unittest.TestCase):
    def test_public_sfo_and_item_count(self):
        info = read(package())
        self.assertEqual(info['declared_items'], 3)
        self.assertEqual(info['param_sfo'], {'CONTENT_ID': 'OWNED_TEST'})

    def test_digest_and_identity(self):
        raw = package()
        raw[224] ^= 1
        with self.assertRaisesRegex(PackageError, 'digest'):
            read(raw)
        with self.assertRaisesRegex(PackageError, 'IDs disagree'):
            read(package(b'OTHER'))

    def test_table_sfo_and_payload_bounds(self):
        for field, value in ((12, 10), (16, 63), (196, 57), (200, 250), (204, 1024)):
            with self.subTest(field=field):
                raw = package()
                struct.pack_into('>I', raw, field, value)
                with self.assertRaises(PackageError):
                    read(raw)
        with self.assertRaisesRegex(PackageError, 'payload bounds'):
            read(package()[:-1])

    def test_invalid_sfo_key_and_value_even_with_matching_digest(self):
        for field, value in ((8, 35), (28, 0), (32, 1024)):
            with self.subTest(field=field):
                raw = package()
                struct.pack_into('<I', raw, 256 + field, value)
                raw[224:256] = hashlib.sha256(raw[256:-16]).digest()
                with self.assertRaises(PackageError):
                    read(raw)
