import struct
import sys
from pathlib import Path
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import relocation as rel


def words(*values):return struct.pack('<'+'I'*len(values),*values)


class RelocationChecks(unittest.TestCase):
    def setUp(self):
        self.segments={0:dict(address=0x1000,size=256,data=bytes(256)),1:dict(address=0x2000,size=256,data=bytes(256))}

    def test_long_pair_and_continuations(self):
        head=(1<<4)|(47<<8)|(48<<20)|(4<<27)
        data=words(head,0x34,8,4|(8<<4)|(4<<27),5|(8<<4)|(4<<13)|(8<<18)|(4<<27))
        rows=rel.records(data,self.segments)
        self.assertEqual([r[1] for r in rows],[8,12,16,20,24,28,32,36])
        self.assertTrue(all(r[3:]==(1,0x34) for r in rows))

    def test_short_and_delta(self):
        rows=rel.records(words(1|(1<<4)|(2<<8)|(12<<20),0x44<<10,2|(3<<8)|(4<<16),0x88),self.segments)
        self.assertEqual(rows,[(0,12,2,1,0x44),(0,16,3,0,0x88)])

    def test_compressed_pointer_groups(self):
        data=bytearray(256)
        for at in [8,12,16,20,24]:struct.pack_into('<I',data,at,0x2030)
        self.segments[0]['data']=bytes(data)
        base=words(0|(2<<8),0,0)
        rows=rel.records(base+words(6|(8<<4),7|(1<<4),8|(1<<4),9|((1|(1<<2))<<4)),self.segments)
        self.assertEqual([r[1] for r in rows],[0,8,12,16,20,24])
        self.assertEqual(rows[-1],(0,24,2,1,0x30))

    def test_thumb_mov_pair(self):
        low=rel.patch_instruction(0x0000f240,47,0x89abcdef,0)
        high=rel.patch_instruction(0x0000f2c0,48,0x89abcdef,0)
        def immediate(w):return ((w&15)<<12)|(((w>>10)&1)<<11)|(((w>>28)&7)<<8)|((w>>16)&255)
        self.assertEqual(immediate(low),0xcdef)
        self.assertEqual(immediate(high),0x89ab)
        self.assertEqual(rel.patch_instruction(0xe3000000,43,0x12345678,0),0xe3050678)
        self.assertEqual(rel.patch_instruction(0xe3400000,44,0x12345678,0),0xe3410234)

    def test_relative_and_branch(self):
        self.assertEqual(rel.patch_instruction(0,3,0x3010,0x3000),16)
        self.assertEqual(rel.patch_instruction(0x80000000,42,0x2ff0,0x3000),0xfffffff0)
        self.assertEqual(rel.patch_instruction(0xeb000000,28,0x3010,0x3000),0xeb000004)
        self.assertEqual(rel.patch_instruction(0xf800f000,10,0x3010,0x3000),0xf808f000)
        self.assertEqual(rel.patch_instruction(0xb800f000,10,0x3011,0x3000),0xb808f000)
        self.assertEqual(rel.patch_instruction(0xe800f000,10,0x3010,0x3002),0xe806f000)
        self.assertEqual(rel.patch_instruction(0xfa000000,28,0x3012,0x3000),0xfb000004)

    def test_invalid_tables_and_opcode_rejected(self):
        for table in [b'\0',words(3),words(0,0),words(0|(2<<8),0,256),words(15)]:
            with self.subTest(table=table),self.assertRaises(rel.RelocationError):rel.records(table,self.segments)
        with self.assertRaises(rel.RelocationError):rel.patch_instruction(0,47,0,0)
        with self.assertRaises(rel.RelocationError):rel.patch_instruction(0,255,0,0)

    def variable_image(self):
        data=bytearray(256);struct.pack_into('<I',data,28,52)
        struct.pack_into('<8I',data,52,1,128,0x1000,0,128,256,6,16)
        info={'segments':[dict(address=0x1000,size=256,offset=128,filesz=128,flags=6,program_header=0)]}
        return data,info

    def test_variable_short_long_and_signed_addends(self):
        data,info=self.variable_image()
        data[128:152]=words(24<<4,1|(2<<8)|(0xfffc<<16),64,2|(3<<8),68,0xfffffff8)
        changed,count=rel.bind_variable(data,info,0x1000,0x82000000)
        self.assertEqual(count,2)
        self.assertEqual(rel.word(changed,192),0x81fffffc)
        self.assertEqual(rel.word(changed,196),(0x82000000-8-0x1044)&0xffffffff)
        self.assertEqual(rel.word(data,192),0)

    def test_variable_relocation_materializes_zero_fill(self):
        data,info=self.variable_image();data[128:140]=words(12<<4,1|(2<<8),160)
        changed,count=rel.bind_variable(data,info,0x1000,0x83000000)
        offset=rel.word(changed,56)
        self.assertEqual(count,1)
        self.assertEqual(rel.word(changed,68),256)
        self.assertEqual(rel.word(changed,offset+160),0x83000000)
        self.assertEqual(changed[offset:offset+128],data[128:])
        self.assertEqual(len(data),256)

    def test_invalid_variable_boundaries_and_records(self):
        for table in [words(4<<4|1),words(8<<4,1),words(12<<4,15,0),words(12<<4,1|(2<<8),256),words(16<<4,2|(2<<8)|(1<<16),64,0)]:
            data,info=self.variable_image();data[128:128+len(table)]=table
            with self.subTest(table=table),self.assertRaises(rel.RelocationError):rel.bind_variable(data,info,0x1000,0x82000000)

    def test_function_stub_reference_table(self):
        data,info=self.variable_image()
        data[144:152]=words(0x0c00f240,0x0c00f2c0)
        data[192:208]=words(0xe3e00000,0xe12fff1e,0xe1a00000,0x1060)
        data[208:224]=words(0xe3e00000,0xe12fff1e,0xe1a00000,0)
        data[224:252]=words(28<<4,1|(255<<8),0x40,1|(47<<8),0x10,1|(48<<8),0x14)
        info['imports']=[dict(address=0x1040),dict(address=0x1050)]
        changed,entries=rel.bind_function_references(bytes(data),info)
        def immediate(w):return ((w&15)<<12)|(((w>>10)&1)<<11)|(((w>>28)&7)<<8)|((w>>16)&255)
        self.assertEqual((immediate(rel.word(changed,144)),immediate(rel.word(changed,148))),(0x1040,0))
        self.assertEqual(entries,[(0x1011,0x1040,'code'),(0x1015,0x1040,'code')])
        self.assertEqual(changed[192:],bytes(data[192:]))
        data[244:252]=words(1|(47<<8),0x7e)
        with self.assertRaises(rel.RelocationError):rel.bind_function_references(bytes(data),info)

    def test_unplaced_rw_reservation_is_not_a_symbol_provider(self):
        data=bytearray(208);struct.pack_into('<I',data,28,52)
        struct.pack_into('<8I',data,52,1,128,0x1000,0,64,64,5,16)
        struct.pack_into('<8I',data,84,1,0,0,0,0,0,0x08100006,16)
        data[192:204]=words((1<<4)|(2<<8),0,8)
        info={'segments':[
            dict(address=0x1000,size=64,offset=128,filesz=64,flags=5,program_header=0),
            dict(address=0,size=0,offset=0,filesz=0,flags=0x08100006,program_header=1)],
            'relocations':[dict(offset=192,size=12,flags=0)]}
        self.assertEqual(rel.image_base(info),0x1000)
        with self.assertRaisesRegex(rel.RelocationError,'reference to an unplaced reservation'):
            rel.relocate(data,info,0x3000)

    def test_static_data_relocation_preserves_flags_and_bss(self):
        data=bytearray(288);struct.pack_into('<I',data,28,52)
        struct.pack_into('<8I',data,52,1,128,0x1000,0,64,64,5,16)
        struct.pack_into('<8I',data,84,1,192,0x2000,0,64,128,6,16)
        struct.pack_into('<8I',data,116,0x60000000,256,0,0,12,0,0x10000,4)
        data[256:268]=words((1<<16)|(2<<8),12,96)
        info={'segments':[
            dict(address=0x1000,size=64,offset=128,filesz=64,flags=5,program_header=0),
            dict(address=0x2000,size=128,offset=192,filesz=64,flags=6,program_header=1)],
            'relocations':[dict(offset=256,size=12,flags=0x10000)]}
        changed,count,entries=rel.relocate(data,info,0x3000)
        self.assertEqual(count,1)
        self.assertEqual(rel.word(changed,rel.word(changed,88)+96),0x300c)
        self.assertEqual(rel.word(changed,140),0x10000)
        self.assertEqual(rel.word(changed,100),128)
        self.assertEqual(rel.word(data,100),64)
        self.assertEqual(entries,[(0x4060,0x300c,'data')])

        info['segments'][0]['flags']=0x09d00005
        struct.pack_into('<I',data,76,0x09d00005)
        data[268:292]=words((1<<4)|(2<<8),4,8,(1<<16)|(3<<8),12,100)
        struct.pack_into('<I',data,132,36)
        info['relocations'][0]['size']=36
        changed,count,entries=rel.relocate(data,info,0x3000)
        self.assertEqual(count,3)
        self.assertEqual(rel.word(changed,92),0x21000)
        self.assertEqual(rel.word(changed,136),0x21004)
        self.assertEqual(rel.word(changed,rel.word(changed,88)+96),0x300c)
        self.assertEqual(rel.word(changed,rel.word(changed,88)+100),(0x300c-0x21064)&0xffffffff)
        self.assertEqual(entries,[(0x3008,0x21004,'data'),(0x21060,0x300c,'data')])
        with self.assertRaisesRegex(rel.RelocationError,'overflow'):
            rel.relocate(data,info,0xffff0000)


if __name__=='__main__':unittest.main()
