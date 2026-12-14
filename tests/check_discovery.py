"""Exercise offline cross-module discovery with project-owned ARM bytes."""
from pathlib import Path
import struct
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import psvn
from make_shader_fixture import examples


def image(base,entry,data,edges=(),exports=()):
    return bytes(data),dict(name=f'fixture-{base:x}',entry=entry,
        segments=[dict(address=base,offset=0,filesz=len(data),size=len(data),flags=5)],
        relocation_entries=edges,exports=exports)


root=bytearray(72);root[:8]=bytes.fromhex('01a0d0f800f000bf')
struct.pack_into('<II',root,8,0x1011,0x3000);root[16:18]=bytes.fromhex('00be')
root[48:52]=bytes.fromhex('00487047');struct.pack_into('<I',root,52,0x4010)
struct.pack_into('<II',root,64,0x1011,0x4000)
provider=bytearray(64);provider[:6]=bytes.fromhex('072070477047')
provider[16:20]=bytes.fromhex('00207047');provider[32:34]=bytes.fromhex('7047')
provider[8:16]=bytes.fromhex('1120704713207047');provider+=struct.pack('<6I',0,0,0,0x2009,2,0x200d)
modules=[image(0x1000,0x1001,root,[(0x1008,0x1011,'data'),(0x100c,0x3000,'data'),(0x1034,0x4010,'data'),(0x3000,0x1011,'data'),(0x3004,0x4000,'data')]),
         image(0x2000,0x2005,provider,[(0x400c,0x2009,'data'),(0x4014,0x200d,'data')],exports=[dict(library=1,symbols=[dict(kind='function',address=0x2011)])])]
for i,address in enumerate((0x3000,0x4000)):
    modules[i][1]['segments'][0].update(filesz=64,size=64)
    modules[i][1]['segments'].append(dict(address=address,offset=64,filesz=len(modules[i][0])-64,size=len(modules[i][0])-64,flags=6))
with tempfile.TemporaryDirectory() as directory:
    folder=Path(directory)
    # BX LR is first scanned unconditionally, then inside IT EQ. Only the
    # second visit can reach the following instruction. Keep both modes.
    mixed=image(0x1000,0x1001,bytes.fromhex('08bf7047704700bf1eff2fe1'))
    psvn.discover_entries([mixed],{},[0x1003,0x1008,0x1009],folder,Path(sys.argv[1]))
    sites={int(line.split()[1]) for line in (folder/'discovery_0.txt').read_text().splitlines() if line.startswith('code ')}
    assert {0x1001,0x1003,0x1005,0x1008,0x1009}<=sites
    psvn.discover_entries(modules,{0x1010:0x2001},[0x1031,0x2021],folder,Path(sys.argv[1]))
    reached=[{int(line.split()[1]) for line in (folder/f'discovery_{i}.txt').read_text().splitlines() if line.startswith('code ')} for i in range(2)]
    assert 0x1011 in reached[0] and 0x1010 not in reached[0]
    assert 0x1008 not in reached[0] and 0x1009 not in reached[0]
    assert {0x2001,0x2003,0x2005,0x200d,0x200f,0x2021}<=reached[1]
    assert 0x2009 not in reached[1]
    assert 0x2011 not in reached[1] and 0x2000 not in reached[1]
    assert modules[0][0]==root and modules[1][0]==provider
    psvn.discover_entries(modules,{0x1010:0x2001},[0x1031,0x2021,0x2009],folder,Path(sys.argv[1]))
    added={int(line.split()[1]) for line in (folder/'discovery_1.txt').read_text().splitlines() if line.startswith('code ')}
    assert {0x2009,0x200b}<=added and 0x2011 not in added
    for invalid in (0x1002,0x9001,0x100001001):
        try:psvn.discover_entries(modules,{},[invalid],folder,Path(sys.argv[1]))
        except psvn.ContentError:pass
        else:raise AssertionError('invalid explicit address/mode was accepted')

    # MOVW lr,#0x1000; MOVT lr,#0; ADD.W r0,lr,#8; STR r0,[r7]; BX lr.
    # Only a matching register and header select the relocated slot at 0x1008.
    for rn,header,stored in ((13,0,0),(14,1,0),(14,0,1),(14,0,0)):
        constructor=bytearray.fromhex('41f2000ec0f2000e0ef1080038607047')
        constructor[8]=rn
        constructor[12]|=stored
        caller=image(0x1000,0x1011,struct.pack('<4I',0,header,0x2009,0)+constructor,
                     [(0x1015,0x1000,'code'),(0x1008,0x2009,'data')])
        psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
        assert (0x2009 in modules[1][1]['aot_discovery']['entries'])==(rn==14 and not header and not stored)
    # ADDS r4,r0,#0; ADDS.W r0,r1,#8; STR r0,[r4]; MOVS r7,#0; STR r7,[r4,#4].
    # Reject clobbering the table or the saved object, and unrelated stores.
    for body,expected in (('041c11f10800206000276760',True),('011c11f10800206000276760',False),
                          ('041c11f1080020600f1c786800236360',True),('041c11f1080020600f1c7c6800236360',False),
                          ('041c11f1080020600c1c786800236360',False),('041c11f10800206000e0786800236360',False),
                          ('041c11f10800286000276760',False),('041c11f10800206000246460',False),
                          ('041c11f10800206000276f60',False),('041c11f10800206000276660',False)):
        caller=image(0x1000,0x1011,struct.pack('<4I',0,0,0x2009,0)+bytes.fromhex('41f20001c0f20001'+body+'7047'),
                     [(0x1015,0x1000,'code'),(0x1008,0x2009,'data')])
        psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
        assert (0x2009 in modules[1][1]['aot_discovery']['entries'])==expected
        assert 0x1000 not in caller[1]['aot_discovery']['entries']
    # The narrow ADDS r1,#8 publishes the table to a stack slot.
    caller=image(0x1000,0x1011,struct.pack('<4I',0,0,0x2009,0)+bytes.fromhex('41f20001c0f20001083101917047'),
                 [(0x1015,0x1000,'code'),(0x1008,0x2009,'data')])
    psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
    assert 0x2009 in modules[1][1]['aot_discovery']['entries']
    # STR r2,[r4,#12]; ADDS.W r0,r1,#8; STR r2,[r4,#16]; ADDS r5,r4,#4; STR r0,[r4].
    for tail,expected in (('2261251d2060',True),('2261201d2060',False),('226100e02060',False),
                          ('2261251d2860',False),('6261251d2060',False),('2361251d2060',False)):
        constructor=bytes.fromhex('41f20001c0f20001e26011f10800'+tail+'7047')
        caller=image(0x1000,0x1011,struct.pack('<4I',0,0,0x2009,0)+constructor,
                     [(0x1015,0x1000,'code'),(0x1008,0x2009,'data')])
        psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
        assert (0x2009 in modules[1][1]['aot_discovery']['entries'])==expected
    for body in ('041c0025a56011f108002060','e3680831f0603160','041c11f1080020605ff0ff35a560',
                 'e5600831256114f118002160','c4f890500831c4f8845014f18407c4f88010',
                 'c4f8605214f51576c4f854520831c4f85012',
                 '009e0831c4f89854301cc4f88c54c4f88814',
                 'c4f8dc5611f10803029e3c31c4f8e85614f5de60c4f8d836'):
        constructor=bytes.fromhex('41f20001c0f20001'+body+'7047')
        for delta in (0,4):
            data=bytearray(struct.pack('<4I',0,0,0x2009,0)+constructor)
            data[-4]^=delta
            caller=image(0x1000,0x1011,data,[(0x1015,0x1000,'code'),(0x1008,0x2009,'data')])
            psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
            assert (0x2009 in modules[1][1]['aot_discovery']['entries'])==(delta==0)
    # MOVW r0; MOVS r1,#0; STR r1,[r7,#8]; MOVT r0; STR r1,[r7,#4]; ADDS r0,#8; STR r0,[r7].
    # The member cleared before MOVT must use the same object and initializer.
    for early,expected in (('0021b960',True),('002100bf',False),('0021ba60',False),('0021b160',False),('0021f960',False)):
        constructor=bytes.fromhex('41f20000'+early+'c0f20000796008303860'+'704700bf00bf')
        caller=image(0x1000,0x1011,struct.pack('<4I',0,0,0x2009,0)+constructor,
                     [(0x1019,0x1000,'code'),(0x1008,0x2009,'data')])
        psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
        assert (0x2009 in modules[1][1]['aot_discovery']['entries'])==expected,early
    # MOVW r0; MOVS.W r9,#1; STRB.W r9,[r8,#0x65]; MOVT r0; STRB.W r9,[r8,#0x64];
    # MOVS.W r10,#0; STR.W r10,[r8,#0x68]; ADDS r0,#8; STR.W r0,[r8]. Reject another
    # object, no word member, an unset initializer and loads.
    for first,word,publish,expected in (('88f86490','c8f868a0','c8f80000',True),('88f86490','c8f868a0','c7f80000',False),
            ('88f86490','88f868a0','c8f80000',False),('88f86490','c8f868b0','c8f80000',False),
            ('98f86490','c8f868a0','c8f80000',False)):
        constructor=bytes.fromhex('41f200005ff0010988f86590c0f20000'+first+'5ff0000a'+word+'0830'+publish+'704700bf00bf')
        caller=image(0x1000,0x1011,struct.pack('<4I',0,0,0x2009,0)+constructor,
                     [(0x101d,0x1000,'code'),(0x1008,0x2009,'data')])
        psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
        assert (0x2009 in modules[1][1]['aot_discovery']['entries'])==expected,(first,word,publish)
    # MOVW r0; MOVT r0; VSTR d18,[r4,#376]; ADDS r0,#8; STR r0,[r4]. Reject VLDR,
    # a VSTR through the table register and publication through it.
    for store,publish,expected in (('c4ed5e2b','2060',True),('d4ed5e2b','2060',False),
                                   ('c0ed5e2b','2060',False),('c4ed5e2b','0060',False)):
        constructor=bytes.fromhex('41f20000c0f20000'+store+'0830'+publish+'704700bf00bf')
        caller=image(0x1000,0x1011,struct.pack('<4I',0,0,0x2009,0)+constructor,
                     [(0x1015,0x1000,'code'),(0x1008,0x2009,'data')])
        psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
        assert (0x2009 in modules[1][1]['aot_discovery']['entries'])==expected,(store,publish)
    # MOVW r0; MOVT r0; MOV r6,r10; ADDS r0,#8; STR.W r0,[r9]. Reject a copy into or
    # from the table register and publication at a member offset.
    for copy,publish,expected in (('5646','c9f80000',True),('5046','c9f80000',False),
                                  ('0646','c9f80000',False),('5646','c9f80400',False)):
        constructor=bytes.fromhex('41f20000c0f20000'+copy+'0830'+publish+'704700bf00bf')
        caller=image(0x1000,0x1011,struct.pack('<4I',0,0,0x2009,0)+constructor,
                     [(0x1015,0x1000,'code'),(0x1008,0x2009,'data')])
        psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
        assert (0x2009 in modules[1][1]['aot_discovery']['entries'])==expected,(copy,publish)
    # The published subobject must match the computed address and next field store.
    for member,next_field,expected in ((0x40,0x44,True),(0x44,0x44,False),(0x40,0x48,False)):
        body=f'c4f8305011f10802c4f8345014f1{member:02x}03c4f8485014f15400c4f84c50c4f85050c4f84020c4f8{next_field:02x}50'
        caller=image(0x1000,0x1011,struct.pack('<4I',0,0,0x2009,0)+bytes.fromhex('41f20001c0f20001'+body+'7047'),
                     [(0x1015,0x1000,'code'),(0x1008,0x2009,'data')])
        psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
        assert (0x2009 in modules[1][1]['aot_discovery']['entries'])==expected
    # Reusing the published register for a member address is safe, but
    # clobbering the base or initializer before the final store is not.
    for dest,field,expected in ((1,0x44,True),(4,0x44,False),(5,0x44,False),(1,0x48,False)):
        body=f'c4f850500831c4f8401014f154{dest:02x}c4f8{field:02x}50'
        caller=image(0x1000,0x1011,struct.pack('<4I',0,0,0x2009,0)+bytes.fromhex('41f20001c0f20001'+body+'7047'),
                     [(0x1015,0x1000,'code'),(0x1008,0x2009,'data')])
        psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
        assert (0x2009 in modules[1][1]['aot_discovery']['entries'])==expected
    # Sparse named descriptors have a gap before their callback fields.
    # No root, malformed names or missing relocations must not seed code.
    for omit,expected in (('none',True),('name',False),('slot',False),('root',False)):
        data=bytearray(128)
        data[:4]=bytes.fromhex('00487047' if omit!='root' else '00bf7047')
        data[88:96]=b'ONE\0TWO\0'
        if omit=='name':data[92]=0
        data[96:112]=bytes.fromhex('01207047022070470320704704207047')
        pointers={4:0x1008,8:0x1010,12:0x1034,44:0x1069,48:0x1070,80:0x106d}
        data[112:116]=bytes.fromhex('1eff2fe1') # Adjacent ARM pointer outside the Thumb run.
        struct.pack_into('<I',data,76,42) # Scalar payload terminates the second array.
        for at,label in ((16,88),(52,92)):
            data[at:at+4]=b'TEST'
            pointers.update({at+4:0x1000+label,at+16:0x1061,at+20:0x1065})
        for at,value in pointers.items():struct.pack_into('<I',data,at,value)
        caller=image(0x1000,0x1001,data,[(0x1000+a,v,'data') for a,v in pointers.items()
                                        if omit!='slot' or a!=72])
        psvn.discover_entries([caller],{},[],folder,Path(sys.argv[1]))
        assert (0x1061 in caller[1]['aot_discovery']['entries'])==expected
        assert (0x1069 in caller[1]['aot_discovery']['entries'])==expected
        assert 0x106d not in caller[1]['aot_discovery']['entries']
        assert 0x1070 not in caller[1]['aot_discovery']['entries']
    # High-register object base, STR.W of the vptr, MOVS.W zero and STRB.W.
    for body,expected in (('c9f800105ff0000a89f808a0',True),
                          ('c9f804105ff0000a89f808a0',False),
                          ('c9f800105ff0000989f80890',False),
                          ('c9f800105ff0000a88f808a0',False),
                          ('c9f800105ff0000a89f808b0',False)):
        constructor=bytes.fromhex('41f20001c0f200010831'+body+'7047')
        caller=image(0x1000,0x1011,struct.pack('<4I',0,0,0x2009,0)+constructor,
                     [(0x1015,0x1000,'code'),(0x1008,0x2009,'data')])
        psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
        assert (0x2009 in modules[1][1]['aot_discovery']['entries'])==expected
    # A relocated shader in RX is not an inferred ARM function. Explicit
    # control-flow evidence still takes precedence over the data classification.
    shader=examples()[0]
    for extra in ([],[0x1008]):
        caller=image(0x1000,0x1001,bytes.fromhex('0048704708100000')+shader,[(0x1004,0x1008,'data')])
        psvn.discover_entries([caller],{},extra,folder,Path(sys.argv[1]))
        assert (0x1008 in caller[1]['aot_discovery']['entries'])==bool(extra)
    # Vector immediate and lane shifts leave the scalar table pointer intact.
    for init,expected in (('0023',True),('0021',False)):
        body='c0ef1050'+init+'c0ef107080f8c1300831e0ffb04080f8b830e0efb165c0ef1000e0ffb2100160'
        constructor=bytes.fromhex('41f20001c0f20001'+body+'7047')
        caller=image(0x1000,0x1011,struct.pack('<4I',0,0,0x2009,0)+constructor,
                     [(0x1015,0x1000,'code'),(0x1008,0x2009,'data')])
        psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
        assert (0x2009 in modules[1][1]['aot_discovery']['entries'])==expected
    # Multiple initialized members share one base. A high-register MOV
    # can prepare an argument but must preserve the pending table.
    for move,expected in (('4146',True),('4346',False)):
        body='256211f10803656204f13408a56214f5b876656314f13007a56314f14800e563'+move+'2564e56222636560a5602360'
        caller=image(0x1000,0x1011,struct.pack('<4I',0,0,0x2009,0)+bytes.fromhex('41f20001c0f20001'+body+'7047'),
                     [(0x1015,0x1000,'code'),(0x1008,0x2009,'data')])
        psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
        assert (0x2009 in modules[1][1]['aot_discovery']['entries'])==expected
