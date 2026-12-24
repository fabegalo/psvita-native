import hashlib
from pathlib import Path
import sys
import struct
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import firmware_inventory as firmware
from firmware_dependencies import dependencies
from test_content import elf


def bootimage():
    data=bytearray(640)
    struct.pack_into('<II',data,0,2,0x1010)
    struct.pack_into('<III',data,16,0x1040,0x1080,128)
    struct.pack_into('<III',data,28,0x1060,0x1100,128)
    data[64:64+len(b'os0:kd/one.skprx\0')]=b'os0:kd/one.skprx\0'
    data[96:96+len(b'os0:kd/two.skprx\0')]=b'os0:kd/two.skprx\0'
    data[128:256]=elf();data[256:384]=elf()
    info=dict(segments=[dict(address=0x1000,offset=0,filesz=len(data),flags=4)],
              exports=[dict(library=0x17e65bd7,symbols=[dict(nid=0x9c08e88a,address=0x1000,kind='variable')])])
    return data,info


def replace_bytes(data,offset,value):
    data[offset:offset+len(value)]=value


class FirmwareToolChecks(unittest.TestCase):
    def test_application_executables_are_converted_with_the_modules(self):
        names=('vs0/vsh/shell/shell.self','vs0/sys/a.SUPRX','os0/kd/a.skprx','vs0/app/TEST00001/eboot.bin','vs0/data/other.bin','vs0/app/a.rco')
        self.assertEqual([firmware.converted(Path(name)) for name in names],[True,True,True,True,False,False])

    def test_provider_candidates_are_kind_and_library_specific(self):
        symbol = dict(library=1, nid=2)
        caller = dict(path='caller', inventory=dict(imports=[symbol, dict(library=3, nid=2)],
                                                   variable_imports=[symbol]))
        export = dict(library=1, symbols=[dict(nid=2, kind='function')])
        modules = [caller] + [dict(path=p, inventory=dict(exports=[export])) for p in ('b', 'a')]
        groups = dict(dependencies(modules, ['caller']))['caller']
        self.assertEqual(groups[('a', 'b')], [(1, 2, 'function')])
        self.assertEqual(groups[()], [(3, 2, 'function'), (1, 2, 'variable')])
        for paths in (['absent'], ['caller']):
            with self.assertRaises(ValueError):
                list(dependencies(modules + [caller], paths))

    def test_bootimage_exported_directory(self):
        data,info=bootimage();entries=firmware.bootimage_entries(data,info)
        self.assertEqual([p.as_posix() for p,_,_ in entries],['os0/kd/one.skprx','os0/kd/two.skprx'])
        self.assertEqual(entries[0][1],elf())
        # Unreferenced magic does not create a directory entry.
        data[512:640]=elf();self.assertEqual(len(firmware.bootimage_entries(data,info)),2)

    def test_bootimage_invalid_ranges_paths_and_payloads(self):
        for mutation,error in (
            (lambda d:struct.pack_into('<I',d,0,129),'count'),
            (lambda d:struct.pack_into('<I',d,4,0x1fff),'range'),
            (lambda d:replace_bytes(d,64,b'os0:../outside.skprx\0'),'traversal'),
            (lambda d:replace_bytes(d,96,b'os0:kd/ONE.skprx\0'),'duplicate'),
            (lambda d:struct.pack_into('<I',d,32,0x1080),'overlapping'),
            (lambda d:struct.pack_into('<I',d,24,111),'range'),
            (lambda d:d.__setitem__(128,0),'ELF')):
            with self.subTest(error=error):
                data,info=bootimage();mutation(data)
                with self.assertRaisesRegex(ValueError,error):firmware.bootimage_entries(data,info)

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
