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


if __name__=='__main__':unittest.main()
