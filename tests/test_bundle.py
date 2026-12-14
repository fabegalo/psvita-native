import hashlib
import json
from unittest.mock import patch
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import psvn
import usse
from make_shader_fixture import fixture


def module(library=0,nid=1,imports=None):
    data=bytearray(512);relocations=[]
    data[36:42]=b'module'
    struct.pack_into('<I',data,32+0x44,1)
    if library:
        struct.pack_into('<II',data,32+0x24,128,160)
        data[128]=32;struct.pack_into('<H',data,134,1)
        struct.pack_into('<4I',data,144,library,0,0x10b0,0x10b4)
        struct.pack_into('<II',data,176,nid,0x1001)
        relocations += [(152,176),(156,180),(180,1)]
    if imports:
        struct.pack_into('<II',data,32+0x2c,192,228)
        struct.pack_into('<H',data,192,36);struct.pack_into('<H',data,198,1)
        struct.pack_into('<I',data,204,imports[0])
        struct.pack_into('<II',data,212,0x10f0,0x10f4)
        struct.pack_into('<II',data,240,imports[1],0x1001)
        relocations += [(212,240),(216,244),(244,1)]
    header=bytearray(128);header[:7]=b'\x7fELF\x01\x01\x01'
    struct.pack_into('<HHIIIIIHHHHHH',header,16,0xfe04,40,1,32,52,0,0,52,32,2,0,0,0)
    struct.pack_into('<8I',header,52,1,128,0x1000,0,512,512,5,16)
    table=b''.join(struct.pack('<3I',2<<8,addend,offset) for offset,addend in relocations)
    struct.pack_into('<8I',header,84,0x60000000,640,0,0,len(table),0,0,4)
    return bytes(header+data+table)


def variable_module(provider=False):
    data=bytearray(module(0x123,3) if provider else module(imports=(0x123,3)))
    if provider:
        struct.pack_into('<HH',data,128+134,0,1)
        struct.pack_into('<I',data,668,400)
    else:
        struct.pack_into('<H',data,128+198,0);struct.pack_into('<I',data,128+200,1)
        struct.pack_into('<II',data,128+220,0x10f0,0x10f4)
        struct.pack_into('<I',data,668,272)
        struct.pack_into('<3I',data,128+272,12<<4,1|(2<<8),400)
    return bytes(data)


class BundleChecks(unittest.TestCase):
    def test_vs0_inventory(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(psvn,'ROOT',Path(tmp)):
            revision=Path(tmp)/'firmware'/'revision'
            root=revision/'vs0'
            root.mkdir(parents=True)
            file=root/'test.rco'
            file.write_bytes(b'RCOF')
            inventory=Path(tmp)/'inventory.json'
            inventory.write_text(json.dumps(dict(source=str(revision),files=[
                dict(path='vs0/test.rco',size=4,sha256=hashlib.sha256(b'RCOF').hexdigest())])))
            self.assertEqual(psvn.console_vs0(root,inventory),str(root.resolve()))
            file.write_bytes(b'xxxx')
            with self.assertRaises(psvn.ContentError):psvn.console_vs0(root,inventory)
            file.unlink()
            with self.assertRaises(psvn.ContentError):psvn.console_vs0(root,inventory)

    def test_gxp_relative_ranges_and_uniform_move(self):
        words=[0xfa44070000000000,0x38801521c3080000,0xfb275000a0200000]
        valid=fixture(0x190004,2,4,8,words)
        self.assertEqual(usse.primary_program(valid)[1],[f'    out[{4+i}]=sa[{i}];' for i in range(4)])
        with self.assertRaises(usse.ShaderError):usse.primary_program(fixture(0x190004,8,3,8,words))
        with self.assertRaises(usse.ShaderError):usse.primary_program(fixture(0x190004,8,4,7,words))
        for field in (0x24,0x2c,0x3c,0x40,0x44):
            corrupt=bytearray(valid)
            struct.pack_into('<I',corrupt,field,0xffffffff)
            with self.assertRaises(usse.ShaderError):usse.validate_image(corrupt)
        named=bytearray(valid)+bytearray(16)+b'name\0'
        struct.pack_into('<I',named,8,len(named))
        struct.pack_into('<II',named,0x24,1,len(valid)-0x28)
        struct.pack_into('<i',named,len(valid),16)
        usse.validate_image(named)
        named[-1]=1
        with self.assertRaises(usse.ShaderError):usse.validate_image(named)

    def test_packed_fragment_move_bounds_and_mask(self):
        def lower(word, pa=2, sa=4):
            return usse.primary_program(fixture(0x180001,pa,sa,0,[0xfa44070000000000,word]))[1]
        self.assertEqual(lower(0x38800422c4000040), ['    pa[1]=sa[3];'])
        with self.assertRaises(usse.ShaderError):lower(0x38800422c5000040,sa=3)
        with self.assertRaises(usse.ShaderError):lower(0x38800422c5000040,pa=1)
        with self.assertRaises(usse.ShaderError):lower(0x38800422c7000040)

    def test_audited_velf_bit_27_preserves_original_flags_and_relocations(self):
        data,info=self.root(imports=(0x123,3));dependency=bytearray(module(0x123,3))
        struct.pack_into('<I',dependency,52+24,0x08000005)
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)/'provider.elf';path.write_bytes(dependency)
            modules,bindings=psvn.bundle(data,info,[path])
            self.assertEqual(modules[1][1]['segments'][0]['flags'],0x08000005)
            self.assertEqual(bindings,{0x1000:0x82000001})
            self.assertEqual(path.read_bytes(),dependency)
            struct.pack_into('<I',dependency,52+24,0x10000005)
            with self.assertRaisesRegex(psvn.ContentError,'segment attributes'):psvn.inspect(dependency)
            struct.pack_into('<I',dependency,52+24,0x08000007)
            with self.assertRaisesRegex(psvn.ContentError,'executable permissions'):psvn.inspect(dependency)

    def test_velf_rx_reservation_precedes_next_module(self):
        data,info=self.root(imports=(2,2))
        with tempfile.TemporaryDirectory() as name:
            first=Path(name)/'first.elf';second=Path(name)/'second.elf'
            image=bytearray(module(1,1))
            struct.pack_into('<I',image,76,0x09d00005)
            first.write_bytes(image);second.write_bytes(module(2,2))
            modules,bindings=psvn.bundle(data,info,[first,second])
            self.assertEqual(bindings,{0x1000:0x82020001})
            self.assertEqual(modules[1][1]['segments'][0]['size'],512)
            struct.pack_into('<I',image,76,0x09d00006)
            with self.assertRaisesRegex(psvn.ContentError,'segment attributes'):psvn.inspect(image)

    def test_system_module_registration_requires_exact_prepared_dependency(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'library.elf';path.write_bytes(b'own')
            modules=[(b'',{}),(b'',dict(source=str(path)))]
            psvn.system_modules(modules,[f'0x80000008={path}'])
            self.assertEqual(modules[1][1]['system_id'],0x80000008)
            with self.assertRaisesRegex(psvn.ContentError,'one supplied'):psvn.system_modules(modules,[f'0x8000000c={path}'])
            modules=[(b'',{}),(b'',dict(source=str(path)))]
            with self.assertRaisesRegex(psvn.ContentError,'duplicate'):psvn.system_modules(modules,[f'8={path}',f'8={path}'])
            with self.assertRaisesRegex(psvn.ContentError,'requires'):psvn.system_modules(modules,['invalid'])
    def root(self,imports=None):
        data=module(imports=imports);_,info=psvn.inspect(data)
        info.update(sha256=hashlib.sha256(data).hexdigest(),profile='PCH-1000')
        return data,info

    def test_relocated_original_provider_preserves_thumb_mode(self):
        data,info=self.root(imports=(0x123,3));dependency=module(0x123,3)
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)/'provider.elf';path.write_bytes(dependency)
            modules,bindings=psvn.bundle(data,info,[path])
            self.assertEqual(bindings,{0x1000:0x82000001})
            self.assertEqual(modules[1][1]['entry'],0x82000001)
            self.assertEqual(modules[1][1]['relocation_count'],3)
            self.assertEqual(path.read_bytes(),dependency)

    def test_provider_initialization_order(self):
        data,info=self.root(imports=(1,1))
        with tempfile.TemporaryDirectory() as name:
            first=Path(name)/'first.elf';second=Path(name)/'second.elf'
            first.write_bytes(module(1,1,imports=(2,2)));second.write_bytes(module(2,2))
            modules,_=psvn.bundle(data,info,[first,second])
            self.assertEqual([Path(i['source']).name for _,i in modules[1:]],['second.elf','first.elf'])

    def test_cycle_and_duplicate_provider_rejected(self):
        data,info=self.root()
        with tempfile.TemporaryDirectory() as name:
            first=Path(name)/'first.elf';second=Path(name)/'second.elf'
            first.write_bytes(module(1,1,imports=(2,2)));second.write_bytes(module(2,2,imports=(1,1)))
            with self.assertRaisesRegex(psvn.ContentError,'cycle'):psvn.bundle(data,info,[first,second])
            second.write_bytes(module(1,1))
            with self.assertRaisesRegex(psvn.ContentError,'duplicate provider'):psvn.bundle(data,info,[first,second])
            with self.assertRaisesRegex(psvn.ContentError,'duplicate dependency'):psvn.bundle(data,info,[first,first])

    def test_unknown_root_relocation_rejected_before_execution(self):
        data,info=self.root(imports=(1,1));data=bytearray(data)
        struct.pack_into('<I',data,info['relocations'][0]['offset'],255<<8)
        with self.assertRaisesRegex(psvn.ContentError,'relocation'):psvn.bundle(data,info,[])

    def test_self_referential_provider_rejected(self):
        data=module(1,1,imports=(1,1));_,info=psvn.inspect(data)
        info.update(sha256=hashlib.sha256(data).hexdigest(),profile='PCH-1000')
        with self.assertRaisesRegex(psvn.ContentError,'self-referential'):psvn.bundle(data,info,[])

    def test_original_variable_provider_is_bound_before_aot(self):
        data=variable_module();_,info=psvn.inspect(data,inventory=True)
        info.update(sha256=hashlib.sha256(data).hexdigest(),profile='PCH-1000')
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)/'provider.elf';original=variable_module(True);path.write_bytes(original)
            modules,bindings=psvn.bundle(data,info,[path])
            self.assertEqual(psvn.u32(modules[0][0],128+400),0x82000190)
            self.assertEqual(modules[0][1]['variable_bindings'][0]['relocations'],1)
            self.assertFalse(modules[0][1]['execution_blockers'])
            self.assertEqual(bindings,{})
            self.assertEqual(path.read_bytes(),original)
            path.write_bytes(module(0x123,3))
            with self.assertRaisesRegex(psvn.ContentError,'unresolved variable'):psvn.bundle(data,info,[path])


if __name__=='__main__':unittest.main()
