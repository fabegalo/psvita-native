import importlib.util
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
spec=importlib.util.spec_from_file_location('psvn',Path(__file__).resolve().parents[1]/'scripts/psvn.py')
psvn=importlib.util.module_from_spec(spec)
spec.loader.exec_module(psvn)

def elf():
    b=bytearray(128)
    b[:7]=b'\x7fELF\x01\x01\x01'
    struct.pack_into('<HHIIIIIHHHHHH',b,16,2,40,1,0x1001,52,0,0,52,32,1,0,0,0)
    struct.pack_into('<8I',b,52,1,96,0x1000,0x1000,16,16,5,1)
    return b

def module_with_variables():
    b=elf()+bytearray(256)
    struct.pack_into('<H',b,16,0xfe04)
    struct.pack_into('<I',b,24,32)
    struct.pack_into('<II',b,52+16,256,256)
    mi=96+32
    b[mi+4:mi+9]=b'probe'
    struct.pack_into('<II',b,mi+0x2c,128,164)
    struct.pack_into('<I',b,mi+0x44,1)
    struct.pack_into('<H',b,96+128,0x24)
    struct.pack_into('<I',b,96+128+8,1)
    struct.pack_into('<I',b,96+128+12,0x1234)
    struct.pack_into('<II',b,96+128+28,0x10b0,0x10b4)
    struct.pack_into('<II',b,96+176,0xabcd,0x10c0)
    return b

def title_sfo(title):
    value=title+b'\0'
    return struct.pack('<4s4I',b'\0PSF',0x101,36,48,1)+struct.pack('<HHIII',0,0x204,len(value),len(value),0)+b'TITLE_ID\0\0\0\0'+value

class ContentChecks(unittest.TestCase):
    def test_application_folder(self):
        with tempfile.TemporaryDirectory() as scratch:
            root=Path(scratch)/'OWND00001';(root/'sce_sys').mkdir(parents=True);(root/'sce_module').mkdir()
            (root/'eboot.bin').write_bytes(elf())
            with self.assertRaisesRegex(psvn.ContentError,'param.sfo'):psvn.application_folder(root)
            (root/'sce_sys/param.sfo').write_bytes(title_sfo(b'OWND00001'))
            (root/'sce_module/a.suprx').write_bytes(bytes(range(1,65)))
            info,converted=psvn.application_folder(root)
            self.assertEqual(converted,{})
            self.assertEqual((info['title_id'],info['modules']),('OWND00001',{'eboot.bin':'readable','sce_module/a.suprx':'encrypted file (PFS layer)'}))
            (root/'sce_sys/param.sfo').write_bytes(title_sfo(b'OWND00002'))
            with self.assertRaisesRegex(psvn.ContentError,'named OWND00002'):psvn.application_folder(root)
            (root/'sce_sys/param.sfo').write_bytes(b'\x5a'*64)
            with self.assertRaisesRegex(psvn.ContentError,'encrypted dump'):psvn.application_folder(root)
    def test_plain_elf(self):
        _,info=psvn.inspect(elf())
        self.assertEqual(info['entry'],0x1001)
    def test_truncated_program_headers(self):
        b=elf();struct.pack_into('<I',b,28,120)
        with self.assertRaises(psvn.ContentError):psvn.inspect(b)
    def test_filesz_greater_than_memsz(self):
        b=elf();struct.pack_into('<I',b,52+20,8)
        with self.assertRaisesRegex(psvn.ContentError,'memory size'):psvn.inspect(b)
    def test_wrong_machine(self):
        b=elf();struct.pack_into('<H',b,18,62)
        with self.assertRaises(psvn.ContentError):psvn.inspect(b)
    def test_wrapping_address(self):
        b=elf();struct.pack_into('<I',b,52+8,0xfffffff8)
        with self.assertRaises(psvn.ContentError):psvn.inspect(b)
    def test_writable_executable(self):
        b=elf();struct.pack_into('<I',b,52+24,7)
        with self.assertRaises(psvn.ContentError):psvn.inspect(b)
    def test_truncated_self(self):
        with self.assertRaises(psvn.ContentError):psvn.inspect(b'SCE\0'+b'\0'*40)
    def test_inventory_is_not_variable_binding(self):
        b=module_with_variables()
        _,info=psvn.inspect(b,inventory=True)
        self.assertEqual(info['import_libraries'][0]['variables'],1)
        self.assertEqual(info['import_libraries'][0]['tls_variables'],0)
        self.assertTrue(info['execution_blockers'])
        self.assertEqual(info['variable_imports'][0]['nid'],0xabcd)
        with self.assertRaisesRegex(psvn.ContentError,'provider binding'):psvn.inspect(b)
    def test_unknown_segment_attributes_inventory_only(self):
        b=elf();struct.pack_into('<I',b,52+24,0x8000005)
        _,info=psvn.inspect(b,inventory=True)
        self.assertEqual(info['segments'][0]['flags'],0x8000005)
        with self.assertRaisesRegex(psvn.ContentError,'segment attributes'):psvn.inspect(b)
    def test_module_start_export_preserves_isa_mode(self):
        b=module_with_variables();mi=128
        struct.pack_into('<II',b,mi+0x2c,0,0)
        struct.pack_into('<I',b,mi+0x44,0)
        struct.pack_into('<II',b,mi+0x24,128,160)
        b[224:256]=bytes(32);b[224]=32;struct.pack_into('<H',b,230,1)
        struct.pack_into('<II',b,248,0x10b0,0x10b4)
        struct.pack_into('<II',b,272,0x935cd196,0x1001)
        _,info=psvn.inspect(b)
        self.assertEqual(info['entry'],0x1001)
        struct.pack_into('<I',b,276,0x1005)
        with self.assertRaisesRegex(psvn.ContentError,'module-start export disagrees'):psvn.inspect(b)

if __name__=='__main__':unittest.main()
