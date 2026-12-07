import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import firmware_inventory as firmware


class FirmwareToolChecks(unittest.TestCase):
    def check_tool(self, entry, tamper=False):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root/'wheels').mkdir()
            (root/'packages'/'tool').mkdir(parents=True)
            wheel = root/'wheels'/'test.whl'
            with zipfile.ZipFile(wheel, 'w') as archive:
                archive.writestr(entry, b'original')
            if entry == 'tool/module.py':
                (root/'packages'/entry).write_bytes(b'tampered' if tamper else b'original')
            expected = hashlib.sha256(wheel.read_bytes()).hexdigest()
            with patch.dict(firmware.WHEELS, {'test.whl':expected}, clear=True):
                return firmware.verify_tools(root)

    def test_verified_unpack(self):
        self.check_tool('tool/module.py')

    def test_modified_unpacked_code_rejected(self):
        with self.assertRaisesRegex(ValueError, 'unpacked tool mismatch'):
            self.check_tool('tool/module.py', tamper=True)

    def test_archive_escape_rejected(self):
        with self.assertRaisesRegex(ValueError, 'escapes packages'):
            self.check_tool('../outside.py')


if __name__ == '__main__':
    unittest.main()
