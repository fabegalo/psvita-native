"""Exercise offline cross-module discovery with project-owned ARM bytes."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import psvn
from make_shader_fixture import examples


def image(base,entry,data,edges=(),exports=()):
    return bytes(data),dict(name=f'fixture-{base:x}',entry=entry,
        segments=[dict(address=base,offset=0,filesz=len(data),size=len(data),flags=5)],
        relocation_entries=edges,exports=exports,imports=())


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
    modules[0][1]['imports']=[dict(address=0x1010)]
    psvn.discover_entries(modules,{0x1010:0x2001},[0x1031,0x2021],folder,Path(sys.argv[1]))
    assert (folder/'relocations_0.txt').read_text(encoding='utf-8').splitlines()[-1]=='stub 4112' and 'stub' not in (folder/'relocations_1.txt').read_text(encoding='utf-8')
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

    # MOV PC alone is not proof of an unrolled divide. A broken index,
    # stride, shift, conditional subtract or truncated table must not
    # create an implicit entry. Use the owned execution fixture.
    fixture=folder/'divide.bin'
    subprocess.run([sys.executable,str(Path(__file__).with_name('make_fixture.py')),str(fixture)],check=True)
    template=fixture.read_bytes()[0x6d0:0x8f2]  # prologue, 32 steps and BX LR only
    for omit in ('','entry','index','stride','shift','subtract','truncated'):
        data=bytearray(template)
        if omit=='truncated':del data[-4:]
        if omit in ('index','stride','shift','subtract'):
            data[{'index':14,'stride':21,'shift':32+9*16+2,'subtract':32+31*16+12}[omit]]^=1
        part=image(0x1000,0x101b if omit=='entry' else 0x1001,data)
        psvn.discover_entries([part],{},[],folder,Path(sys.argv[1]))
        sites={int(l.split()[1]) for l in (folder/'discovery_0.txt').read_text().splitlines() if l.startswith('code ')}
        assert all(((0x1021+16*i) in sites)==(not omit) for i in range(32)),omit

    # D32: forward value tracking proves vtable publication. A relocated
    # MOVW/MOVT pair or literal names a table header; the value derived from it
    # is an address point after offset-to-top 0 (or the store displacement)
    # and a null type_info, and is stored to an object, a member subobject or
    # a frame slot. Byte sequences of the earlier peephole rules are kept; a
    # store already made is evidence whatever follows it, so cases they
    # rejected only for lack of a later member store are publications now.
    header=struct.pack('<4I',0,0,0x2009,0)
    pair=[(0x1011,0x1000,'code'),(0x1015,0x1000,'code'),(0x1008,0x2009,'data')]
    def published(body,table=header,relocations=pair,prefix='41f20001c0f20001'):
        caller=image(0x1000,0x1011,table+bytes.fromhex(prefix+body+'704700bf00bf'),relocations)
        psvn.discover_entries([caller,modules[1]],{},[],folder,Path(sys.argv[1]))
        return 0x2009 in modules[1][1]['aot_discovery']['entries']
    # MOVW lr; MOVT lr; ADD.W r0,lr,#8; STR r0,[r7]. Deriving from SP, a
    # type_info word or storing the unadjusted register is no evidence.
    for rn,typeinfo,stored,expected in ((14,0,0,True),(13,0,0,False),(14,1,0,False),(14,0,1,False)):
        table=struct.pack('<4I',0,typeinfo,0x2009,0)
        assert published(f'{rn:02x}f10800{0x38|stored:02x}60',table,prefix='41f2000ec0f2000e')==expected
    # ADDS r4,r0,#0; ADDS.W r0,r1,#8; STR r0,[r4|r5] publishes before later
    # stores, branches and clobbers. Clobbering r1 before deriving does not.
    for body,expected in (('041c11f10800206000276760',True),('011c11f10800206000276760',False),
                          ('041c11f1080020600f1c786800236360',True),('041c11f1080020600f1c7c6800236360',True),
                          ('041c11f1080020600c1c786800236360',True),('041c11f10800206000e0786800236360',True),
                          ('041c11f10800286000276760',True),('041c11f10800206000246460',True),
                          ('041c11f10800206000276f60',True),('041c11f10800206000276660',True)):
        assert published(body)==expected,body
    # A member starts at owner+0x60. STR.W r2,[r4,#0x60] followed by
    # STR.W r1,[r4,#0x74] publishes the secondary at relative offset 20.
    def paired(primary='c4f86020',secondary='c4f87410',top=-20,typeinfo=0,relocated=True,advance='1431'):
        table=struct.pack('<IIIi4I',0,0,0x2001,top,typeinfo,0x2009,0,0)
        code=bytes.fromhex('41f20001c0f2000111f10802'+advance+primary+secondary+'7047')
        refs=[(0x1021,0x1000,'code'),(0x1025,0x1000,'code'),(0x1014,0x2009,'data')]
        if relocated:refs.append((0x1008,0x2001,'data'))
        psvn.discover_entries([image(0x1000,0x1021,table+code,refs),modules[1]],{},[],folder,Path(sys.argv[1]))
        return 0x2009 in modules[1][1]['aot_discovery']['entries']
    assert paired()
    assert paired(primary='c4f860201431',advance='')  # delayed ADDS r1,#20
    assert paired(primary='c4f8602004f1640b')  # ADD.W r11,r4,#100 preserves r4
    assert not paired(primary='c4f8602004f16404') and not paired(primary='c4f860200434')
    assert not paired(primary='') and not paired(primary='c4f8602000bf')
    assert not paired(secondary='c5f87410') and not paired(secondary='c4f87810')
    assert not paired(top=-16) and not paired(typeinfo=1) and not paired(relocated=False)
    # ADDS r1,#8; STR r1,[sp,#4]: a local object or spill of the address point.
    assert published('08310191')
    # STR r2,[r4,#12]; ADDS.W r0,r1,#8; STR r2,[r4,#16]; ADDS r5,r4,#4; STR r0,[r4|r5].
    # Rewriting r0 or branching over the store removes the evidence.
    for tail,expected in (('2261251d2060',True),('2261201d2060',False),('226100e02060',False),
                          ('2261251d2860',True),('6261251d2060',True),('2361251d2060',True)):
        assert published('e26011f10800'+tail)==expected,tail
    # Copy constructors and member subobjects. Retargeting the final store to
    # another register keeps evidence only where it still stores the table.
    for body,shifted in (('041c0025a56011f108002060',False),('e3680831f0603160',False),
                         ('041c11f1080020605ff0ff35a560',True),('e5600831256114f118002160',False),
                         ('c4f890500831c4f8845014f18407c4f88010',True),('c4f8605214f51576c4f854520831c4f85012',True),
                         ('009e0831c4f89854301cc4f88c54c4f88814',True),
                         ('c4f8dc5611f10803029e3c31c4f8e85614f5de60c4f8d836',True)):
        for delta,expected in ((0,True),(4,shifted)):
            data=bytearray.fromhex(body);data[-2]^=delta
            assert published(data.hex())==expected,(body,delta)
    # Members initialized between MOVW and MOVT are independent of r0; a MOVS
    # into r0 there breaks the relocated pair.
    for early,expected in (('0021b960',True),('002100bf',True),('0021ba60',True),('0021b160',True),
                           ('0021f960',True),('0020b960',False)):
        assert published('41f20000'+early+'c0f20000796008303860',prefix='',
                         relocations=[(0x1011,0x1000,'code'),(0x1019,0x1000,'code'),(0x1008,0x2009,'data')])==expected,early
    # Flag bytes and a cleared word member around MOVT; storing r1 publishes nothing.
    for first,word,publish,expected in (('88f86490','c8f868a0','c8f80000',True),('88f86490','c8f868a0','c7f80000',True),
            ('88f86490','88f868a0','c8f80000',True),('88f86490','c8f868b0','c8f80000',True),
            ('98f86490','c8f868a0','c8f80000',True),('88f86490','c8f868a0','c8f80010',False)):
        assert published('41f200005ff0010988f86590c0f20000'+first+'5ff0000a'+word+'0830'+publish,prefix='',
                         relocations=[(0x1011,0x1000,'code'),(0x101d,0x1000,'code'),(0x1008,0x2009,'data')])==expected,(first,word,publish)
    # VSTR/VLDR leave core registers intact. Code cannot store into its RX
    # image, so a store through the table pointer contradicts the trace.
    for store,publish,expected in (('c4ed5e2b','2060',True),('d4ed5e2b','2060',True),
                                   ('c0ed5e2b','2060',False),('c4ed5e2b','0060',False)):
        assert published(store+'0830'+publish,prefix='41f20000c0f20000')==expected,(store,publish)
    # A copy from the table register keeps it; a copy into it does not.
    for copy,publish,expected in (('5646','c9f80000',True),('5046','c9f80000',False),
                                  ('0646','c9f80000',True),('5646','c9f80400',True)):
        assert published(copy+'0830'+publish,prefix='41f20000c0f20000')==expected,(copy,publish)
    # Subobjects and reused member-address registers publish at any member offset.
    for member,next_field in ((0x40,0x44),(0x44,0x44),(0x40,0x48)):
        assert published(f'c4f8305011f10802c4f8345014f1{member:02x}03c4f8485014f15400c4f84c50c4f85050c4f84020c4f8{next_field:02x}50')
    for dest,field in ((1,0x44),(4,0x44),(5,0x44),(1,0x48)):
        assert published(f'c4f850500831c4f8401014f154{dest:02x}c4f8{field:02x}50')
    # High-register object base, STR.W of the vptr, MOVS.W zero and STRB.W.
    for body in ('c9f800105ff0000a89f808a0','c9f804105ff0000a89f808a0','c9f800105ff0000989f80890',
                 'c9f800105ff0000a88f808a0','c9f800105ff0000a89f808b0'):
        assert published('0831'+body),body
    # Vector immediates and lane shifts leave the scalar table pointer intact.
    for init,expected in (('0023',True),('0021',False)):
        assert published('c0ef1050'+init+'c0ef107080f8c1300831e0ffb04080f8b830e0efb165c0ef1000e0ffb2100160')==expected
    # Multiple members share one base; a high-register MOV may not overwrite r3.
    for move,expected in (('4146',True),('4346',False)):
        assert published('256211f10803656204f13408a56214f5b876656314f13007a56314f14800e563'+move+'2564e56222636560a5602360')==expected
    # Calls preserve only callee-saved registers (AAPCS): BL; STR r1|r5,[r4].
    assert not published('083100f000f82160')
    assert published('083500f000f82560',prefix='41f20005c0f20005')
    # Paths are explored separately: BEQ skips the MOVS r1,#0 clobber.
    assert published('083100d000212160') and not published('083100bf00212160')
    # A secondary vptr matches offset-to-top -4 only at displacement 4.
    secondary=struct.pack('<4I',0xfffffffc,0,0x2009,0)
    for store,expected in (('6160',True),('a160',False),('2160',False)):
        assert published('0831'+store,secondary)==expected,store
    # Frame slots carry values: spill and reload into the secondary vptr,
    # unless a store through an unknown pointer may have rewritten the slot.
    assert published('08310191019a6260',secondary)
    assert not published('083101912b60019a6260',secondary)
    # Unmodeled instructions clobber exactly what their lowering writes.
    assert not published('083151432160') and published('083153432160')
    # ARM constructor: MOVW/MOVT r1; ADD r1,r1,#8|#4; STR r1,[r0]; BX lr.
    for adjust,expected in ((0xe2811008,True),(0xe2811004,False)):
        arm=image(0x1000,0x1010,header+struct.pack('<5I',0xe3011000,0xe3401000,adjust,0xe5801000,0xe12fff1e),
                  [(0x1010,0x1000,'code'),(0x1014,0x1000,'code'),(0x1008,0x2009,'data')])
        psvn.discover_entries([arm,modules[1]],{},[],folder,Path(sys.argv[1]))
        assert (0x2009 in modules[1][1]['aot_discovery']['entries'])==expected
    # LDR r1,[pc,#4] loads a relocated header pointer. Only a value derived
    # from the header proves the table and admits its ARM slot; a literal
    # naming the address point directly is an ordinary pointer.
    for literal,adjust,expected in ((0x1000,'0831',True),(0x1008,'00bf',False)):
        code=bytes.fromhex('0149'+adjust+'01607047')+struct.pack('<2I',literal,0)+struct.pack('<2I',0xe3e00000,0xe12fff1e)
        caller=image(0x1000,0x1011,header[:8]+struct.pack('<2I',0x1020,0)+code,[(0x1018,literal,'data'),(0x1008,0x1020,'data')])
        psvn.discover_entries([caller],{},[],folder,Path(sys.argv[1]))
        assert (0x1020 in caller[1]['aot_discovery']['entries'])==expected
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
    # A main image also prepares unreached pointers to its indexed functions, so the records below are a library's.
    stub=image(0x9000,0x9001,bytes.fromhex('704700bf'))
    def discover_record(data,pointers,omit,table,slot,entry):
        data[:4]=bytes.fromhex('00487047') if omit!='unreached' else bytes.fromhex('704700bf')
        data[16:24]=bytes.fromhex('7047704770477047')
        for at,value in pointers.items():struct.pack_into('<I',data,at,value)
        relocations=[(0x1000+a,v,'data') for a,v in pointers.items() if omit!='relocation' or a!=slot]
        starts=[0x1001,0x1011,0x1013,0x1015,0x1017,0x1020]
        if omit=='start':starts.remove(entry)
        for i,start in enumerate(starts):
            at=table+8*i
            struct.pack_into('<II',data,at,(start-0x1000-at)&0x7fffffff,1)
        mod=image(0x1000,0x1001,data,relocations)
        mod[1]['segments'][0]['program_header']=0
        if omit!='index':mod[1]['unwind']=dict(segment=0,module_info=32,exidx=[table,table+8*len(starts)])
        # Exercise malformed records directly. Only reachability requires a scanner subprocess.
        if omit not in ('','unreached'):
            code=mod[1]['segments'][0]
            refs={source:{target} for source,target,_ in relocations}
            layout=psvn.executable_text(data,mod[1],code)
            records=psvn.descriptor_callbacks(data,code,refs,layout)
            return {pc for entries in records.values() for pc in entries}
        psvn.discover_entries([stub,mod],{},[],folder,Path(sys.argv[1]))
        return set(mod[1]['aot_discovery']['entries'])
    # A record table with a name and a callback every 28 bytes is not a pointer run. The main image prepares its
    # callbacks by their exact indexed starts; an interior label, the other pointers and a library's table are not entries.
    for library in (False,True):
        data=bytearray(192)
        data[:4]=bytes.fromhex('704700bf');data[16:24]=bytes.fromhex('7047704770477047')
        pointers={100:0x1050,104:0x1011,128:0x1050,132:0x1015,156:0x1050,160:0x1013}
        for at,value in pointers.items():struct.pack_into('<I',data,at,value)
        starts=[0x1001,0x1011,0x1015,0x1020]
        for i,start in enumerate(starts):struct.pack_into('<II',data,40+8*i,(start-0x1000-40-8*i)&0x7fffffff,1)
        mod=image(0x1000,0x1001,data,[(0x1000+a,v,'data') for a,v in pointers.items()])
        mod[1]['segments'][0]['program_header']=0
        mod[1]['unwind']=dict(segment=0,module_info=32,exidx=[40,40+8*len(starts)])
        psvn.discover_entries([stub,mod] if library else [mod],{},[],folder,Path(sys.argv[1]))
        found=set(mod[1]['aot_discovery']['entries'])
        assert found==({0x1001} if library else {0x1001,0x1011,0x1015}),(library,found)
    # Indexed driver classes: two read-only records in a reached pointer
    # array, a null callback before request_size and a sentinel just beyond it.
    for omit in ('','index','name','relocation','start','pair','mandatory','stubs','unreached'):
        data=bytearray(384)
        pointers={4:0x1020,32:0x1030,36:0x10a0}
        if omit=='pair':del pointers[36]
        for offset in (48,160):
            struct.pack_into('<5I',data,offset,1,32,0,0x10000,0x20000)
            struct.pack_into('<3I',data,offset+36,32,24,16)
            pointers[offset+8]=0x1110
            pointers[offset+72]=0x1011
            pointers[offset+76]=0x1015
            pointers[offset+80]=0x1011
            pointers[offset+96]=0x1013
            pointers[offset+104]=0x1017
        data[272:277]=b'test\0'
        if omit=='mandatory':del pointers[48+80]
        if omit=='stubs':pointers[48+76]=0x1011
        if omit=='name':data[272]=0
        found=discover_record(data,pointers,omit,288,144,0x1013)
        assert (0x1013 in found)==(not omit) and 0x1017 not in found, (omit,found)
    # A fixed glyph class admits a null transform before the bounding box.
    # Require a reachable descriptor and a text start for every non-null slot.
    for omit in ('','index','size','tag','relocation','start','copy','unreached'):
        data=bytearray(160)
        struct.pack_into('<2I',data,32,16 if omit=='size' else 40,0 if omit=='tag' else 0x74657374)
        pointers={4:0x1020,40:0x1011,44:0x1011,48:0x1013,56:0x1015,64:0x1017}
        if omit=='copy':del pointers[48]
        found=discover_record(data,pointers,omit,96,56,0x1015)
        assert (0x1011 in found)==(not omit) and (0x1015 in found)==(not omit) and 0x1017 not in found, (omit,found)
    # Render method and nested raster table must agree on the same format.
    for omit in ('','name','format','relocation','start','render','unreached'):
        data=bytearray(224)
        struct.pack_into('<5I',data,32,2,64,0,0x10000,0x20000)
        struct.pack_into('<I',data,68,0x74657374)
        struct.pack_into('<I',data,96,0 if omit=='format' else 0x74657374)
        pointers={4:0x1020,40:0x1080,72:0x1011,88:0x1060,100:0x1013,112:0x1015,120:0x1017}
        data[128:133]=b'test\0'
        if omit=='name':data[128]=0
        if omit=='render':del pointers[72]
        found=discover_record(data,pointers,omit,160,88,0x1015)
        assert (0x1011 in found)==(not omit) and (0x1015 in found)==(not omit) and 0x1017 not in found, (omit,found)
    # A relocated shader in RX is not an inferred ARM function. Explicit
    # control-flow evidence still takes precedence over the data classification.
    shader=examples()[0]
    for extra in ([],[0x1008]):
        caller=image(0x1000,0x1001,bytes.fromhex('0048704708100000')+shader,[(0x1004,0x1008,'data')])
        psvn.discover_entries([caller],{},extra,folder,Path(sys.argv[1]))
        assert (0x1008 in caller[1]['aot_discovery']['entries'])==bool(extra)
    # D32 executable evidence. The module info's EHABI index ends the text at
    # the module info and lists function starts. Relocated addresses in
    # rodata or in the other ISA of their function are data, and direct flow
    # into rodata or out of the module is not followed. Without the index only
    # the Thumb bit admits a relocated address.
    def movw(top,rd,imm):
        return struct.pack('<2H',0xf240|top<<7|(imm>>11&1)<<10|imm>>12,(imm>>8&7)<<12|rd<<8|imm&255)
    # Reached MOVW/MOVT materializes the address of a null-prefixed
    # descriptor. All callbacks must match relocated EHABI starts.
    for omit in ('','index','unreached','scalar','prefix','relocation','label','single','writable','end','mode'):
        data=bytearray(152)
        data[:10]=movw(0,0,0x1030)+movw(1,0,0)+bytes.fromhex('7047')
        if omit=='unreached':data[28:30]=bytes.fromhex('7047')
        data[16:24]=bytes.fromhex('7047704770477047')
        edges=[(0x1001,0x1030,'code'),(0x1005,0x1030,'code')]
        for i,pc in enumerate((0x1011,0x1013,0x1015,0x1017)):
            if omit=='single' and i:break
            if omit=='mode' and not i:pc&=~1
            if omit=='label' and not i:pc=0x1019
            struct.pack_into('<I',data,60+4*i,pc)
            if (omit,i)!=('relocation',2):edges.append((0x103c+4*i,pc,'data'))
        if omit=='scalar':struct.pack_into('<I',data,56,42)
        if omit=='prefix':edges.append((0x1038,0,'data'))
        if omit=='end':struct.pack_into('<I',data,76,0x1011)
        for i,start in enumerate((0x1001,0x1011,0x1013,0x1015,0x1017,0x1020)):
            at=104+8*i
            struct.pack_into('<II',data,at,(start-0x1000-at)&0x7fffffff,1)
        mod=image(0x1000,0x101d if omit=='unreached' else 0x1001,data,edges)
        mod[1]['segments'][0]['program_header']=0
        if omit=='writable':mod[1]['segments'][0]['flags']=7
        if omit!='index':mod[1]['unwind']=dict(segment=0,module_info=32,exidx=[104,152])
        psvn.discover_entries([stub,mod],{},[],folder,Path(sys.argv[1]))
        found=set(mod[1]['aot_discovery']['entries'])-{mod[1]['entry']}
        assert found==({0x1011,0x1013,0x1015,0x1017} if not omit else set()),(omit,found)
    # Hand-written ARM may have no index row of its own. An explicit entry there is
    # followed as ARM up to the next indexed function; without one nothing is.
    for extra in ([],[0x1010]):
        data=bytearray(72);data[:2]=bytes.fromhex('7047');data[32:34]=bytes.fromhex('7047')
        struct.pack_into('<4I',data,16,0xe5900000,0xf2803e10,0xe1a00000,0xe1a00000)
        for i,start in enumerate((0x1001,0x1021)):
            at=56+8*i
            struct.pack_into('<II',data,at,(start-0x1000-at)&0x7fffffff,1)
        mod=image(0x1000,0x1001,data);mod[1]['segments'][0]['program_header']=0
        mod[1]['unwind']=dict(segment=0,module_info=48,exidx=[56,72])
        psvn.discover_entries([mod],{},extra,folder,Path(sys.argv[1]))
        sites={int(line.split()[1]) for line in (folder/'discovery_0.txt').read_text().splitlines() if line.startswith('code ')}
        assert sites-{0x1001,0x1021}==({0x1010,0x1014,0x1018,0x101c} if extra else set()),sites
    # The cmap format zero is a real record. Format 14 extends the
    # character lookup callbacks with five variation-selector operations.
    for omit in ('','unreached','order','size','format','methods','relocation','info','mode','end','anchor'):
        data=bytearray(288)
        data[:10]=movw(0,0,0x1020)+movw(1,0,0)+bytes.fromhex('7047')
        data[16:32]=bytes.fromhex('7047')*8
        edges=[(0x1001,0x1020,'code'),(0x1005,0x1020,'code')]
        for i,fmt in enumerate((0,4,14)):
            at=64+i*52
            if omit=='anchor' and i==2:break
            if i==1:fmt={'order':0,'format':7}.get(omit,fmt)
            struct.pack_into('<I',data,at,20 if omit=='size' and i==1 else 40)
            struct.pack_into('<I',data,at+40,fmt)
            pointers={32+i*4:0x1000+at,at+4:0x1011,at+12:0x1013,at+16:0x1015,at+44:0x1017,at+48:0x1019}
            if fmt==14:
                for k in range(20,40,4):pointers[at+k]=0x101b
                if omit=='methods':del pointers[at+32]
            if i==1 and omit=='info':del pointers[at+48]
            if i==1 and omit=='mode':pointers[at+44]=0x1016
            for off,value in pointers.items():
                struct.pack_into('<I',data,off,value)
                if not (omit=='relocation' and i==1 and off==at+12):edges.append((0x1000+off,value,'data'))
        if omit=='end':data[44]=1
        for i,start in enumerate((0x1001,0x1011,0x1013,0x1015,0x1017,0x1019,0x101b,0x1020)):
            at=224+i*8
            struct.pack_into('<II',data,at,(start-0x1000-at)&0x7fffffff,1)
        mod=image(0x1000,0x101f if omit=='unreached' else 0x1001,data,edges)
        code=mod[1]['segments'][0];code.update(program_header=0,flags=0x9d00005)
        mod[1]['unwind']=dict(segment=0,module_info=32,exidx=[224,288])
        psvn.discover_entries([stub,mod],{},[],folder,Path(sys.argv[1]))
        found=set(mod[1]['aot_discovery']['entries'])-{mod[1]['entry']}
        assert (found&{0x1013,0x1015,0x1017,0x1019,0x101b})==({0x1013,0x1015,0x1017,0x1019,0x101b} if not omit else set()),(omit,found)
    # Two 16-byte rows: a flag bit, then three callbacks. The ordinary pointer
    # walk reaches the first row alone; the unrelocated row after them is data.
    for omit in ('','unreached','index','flag','order','start','relocation','single'):
        data=bytearray(152)
        data[:10]=movw(0,0,0x1030)+movw(1,0,0)+bytes.fromhex('7047')
        data[16:32]=bytes.fromhex('7047')*8
        edges=[(0x1001,0x1030,'code'),(0x1005,0x1030,'code')]
        for row,flag in enumerate((1,{'flag':3,'order':1}.get(omit,2),4)):
            struct.pack_into('<I',data,48+16*row,flag)
            if row==2 or (omit=='single' and row):break
            for k in range(3):
                pc=0x101c if (omit,row,k)==('start',1,2) else 0x1011+2*(3*row+k)
                struct.pack_into('<I',data,52+16*row+4*k,pc|1)
                if (omit,row,k)!=('relocation',1,1):edges.append((0x1034+16*row+4*k,pc|1,'data'))
        for i,start in enumerate((0x1001,0x1011,0x1013,0x1015,0x1017,0x1019,0x101b)):
            at=96+8*i
            struct.pack_into('<II',data,at,(start-0x1000-at)&0x7fffffff,1)
        mod=image(0x1000,0x101f if omit=='unreached' else 0x1001,data,edges)
        mod[1]['segments'][0].update(program_header=0,flags=5)
        if omit!='index':mod[1]['unwind']=dict(segment=0,module_info=32,exidx=[96,152])
        psvn.discover_entries([stub,mod],{},[],folder,Path(sys.argv[1]))
        found=set(mod[1]['aot_discovery']['entries'])
        assert ({0x1017,0x1019,0x101b}<=found)==(not omit),(omit,found)
    # Three rows of a selector, a callback and an optional second one, or of a selector, a size, two callbacks and an
    # optional third; the all-zero row ends them. The ordinary pointer walk reaches the first row alone.
    for width,omit in ((w,o) for w in (3,5) for o in ('','unreached','index','repeat','end','start','relocation','short')):
        data=bytearray(192)
        data[:10]=movw(0,0,0x1030)+movw(1,0,0)+bytes.fromhex('7047')
        data[16:32]=bytes.fromhex('7047')*8
        edges=[(0x1001,0x1030,'code'),(0x1005,0x1030,'code')]
        rows=[(1,0x1011,0),(5,0x1013,0x1014 if omit=='start' else 0x1015),(1 if omit=='repeat' else 6,0x1017,0)]
        if width==5:rows=[(selector,0x2000,first,0x101b,second) for selector,first,second in rows]
        if omit=='short':rows.pop()
        for row,words in enumerate(rows+[(0,int(omit=='end'),*(0,)*(width-2))]):
            struct.pack_into(f'<{width}I',data,48+4*width*row,*words)
            for k in range(width//2,width):
                if words[k]>1 and (omit,row,k)!=('relocation',1,width-1):edges.append((0x1030+4*width*row+4*k,words[k],'data'))
        for i,start in enumerate((0x1001,0x1011,0x1013,0x1015,0x1017,0x1019,0x101b)):
            at=136+8*i
            struct.pack_into('<II',data,at,(start-0x1000-at)&0x7fffffff,1)
        mod=image(0x1000,0x101f if omit=='unreached' else 0x1001,data,edges)
        mod[1]['segments'][0].update(program_header=0,flags=5)
        if omit!='index':mod[1]['unwind']=dict(segment=0,module_info=32,exidx=[136,192])
        psvn.discover_entries([stub,mod],{},[],folder,Path(sys.argv[1]))
        found=set(mod[1]['aot_discovery']['entries'])
        assert ({0x1013,0x1015,0x1017}<=found)==(not omit),(omit,found)
    # Writable 12-byte request rows: a name, a length and its writer. The
    # row without a relocated name ends the array.
    for omit in ('','unreached','index','flags','name','text','limit','scalar','start','relocation','double','short'):
        data=bytearray(256)
        data[:10]=movw(0,0,0x3000)+movw(1,0,0)+bytes.fromhex('7047')
        data[16:26]=bytes.fromhex('7047')*5
        data[32:44]=b'ver\0sid\0nd\0\0'
        if omit=='text':data[37]=0x20
        edges=[(0x1001,0x3000,'code'),(0x1005,0x3000,'code')]
        for row in range(2 if omit=='short' else 3):
            name=0x1010 if (omit,row)==('name',1) else 0x1020+4*row
            pc=0x101a if (omit,row)==('start',1) else 0x1010+2*row
            struct.pack_into('<3I',data,128+12*row,name,0 if (omit,row)==('limit',1) else 8,pc|1)
            edges.append((0x3000+12*row,name,'data'))
            if (omit,row)!=('relocation',1):edges.append((0x3008+12*row,pc|1,'data'))
        struct.pack_into('<3I',data,164,1,8,0x1017)
        if omit!='relocation':edges.append((0x302c,0x1017,'data'))
        if omit=='scalar':edges.append((0x3010,8,'data'))
        if omit=='double':edges.append((0x3014,0x1011,'data'))
        for i,start in enumerate((0x1001,0x1011,0x1013,0x1015,0x1017)):
            at=64+8*i
            struct.pack_into('<II',data,at,(start-0x1000-at)&0x7fffffff,1)
        mod=image(0x1000,0x1019 if omit=='unreached' else 0x1001,data,edges)
        mod[1]['segments'][0].update(filesz=128,size=128,program_header=0,flags=5)
        mod[1]['segments'].append(dict(address=0x3000,offset=128,filesz=128,size=128,flags=7 if omit=='flags' else 6))
        if omit!='index':mod[1]['unwind']=dict(segment=0,module_info=32,exidx=[64,104])
        psvn.discover_entries([stub,mod],{},[],folder,Path(sys.argv[1]))
        found=set(mod[1]['aot_discovery']['entries'])-{mod[1]['entry']}
        assert found&{0x1011,0x1013,0x1015,0x1017}==({0x1011,0x1013,0x1015} if not omit else set()),(omit,found)
    # A default module list contains a hinter, service and renderer.
    # The hinter has three optional methods before load_glyph. The
    # service methods stop before the next separately referenced object.
    for omit in ('','unreached','index','flags','class','size','name','version','anchor','relocation','double',
                 'interface','label','mode','method','null','end','ps','ps-member','ps-reloc','ps-map','ps-variation','ps-mode'):
        data=bytearray(848 if omit.startswith('ps') else 512)
        data[:10]=movw(0,0,0x1020)+movw(1,0,0)+bytes.fromhex('7047')
        data[16:32]=bytes.fromhex('7047')*8
        targets={0x1020,0x114c}
        edges=[(0x1001,0x1020,'code'),(0x1005,0x1020,'code'),(0x100b,0x114c,'code')]
        pointers={32:0x1040,36:0x1070,40:0x10a0}
        for i,flags in enumerate((4,0,2)):
            at=64+48*i
            struct.pack_into('<5I',data,at,flags,64,0,0x10000,0x20000)
            pointers[at+8]=0x11a0+8*i
            data[416+8*i:420+8*i]=bytes((97+i,98,99,0))
        pointers.update({84:0x1120,88:0x1011,92:0x1013,132:0x1140,144:0x1017,
                         200:0x101b,216:0x1100,272:0x101b,300:0x1015,304:0x1019,
                         320:0x1017,324:0x1017,328:0x1017,332:0x1019})
        for at in (196,256):struct.pack_into('<I',data,at,0x74657374)
        if omit.startswith('ps'):
            pointers[132]=0x1200
            pointers.update({512:0x1220,516:0x1230,520:0x1264,524:0x1284,528:0x1015,532:0x12a0,536:0x1290})
            for at in range(544,668,4):pointers[at]=0x1011
            for i in range(4):
                at=688+40*i
                pointers[672+4*i]=0x1000+at
                data[at]=24
                for k in range(4,20,4):pointers[at+k]=0x1015
            if omit=='ps-member':del pointers[608]
            if omit=='ps-map':pointers[684]=0x1344
            if omit=='ps-variation':pointers[708]=0x1011
            if omit=='ps-mode':pointers[528]=0x1010
        if omit=='class':data[64]=8
        if omit=='size':data[68]=2
        if omit=='name':data[416]=0
        if omit=='version':data[82]=3
        if omit=='anchor':del pointers[200]
        if omit=='interface':del pointers[84]
        if omit=='double':edges.append((0x1058,0x1015,'data'))
        if omit=='label':pointers[300]=0x101d
        if omit=='mode':pointers[300]=0x1014
        if omit=='null':edges.append((0x1120,0,'data'))
        if omit=='end':data[44]=1
        for offset,value in pointers.items():
            struct.pack_into('<I',data,offset,value)
            if (omit,offset) not in (('relocation',88),('method',324),('ps-reloc',516)):
                edges.append((0x1000+offset,value,'data'))
        for i,start in enumerate((0x1001,0x1011,0x1013,0x1015,0x1017,0x1019,0x101b,0x1020)):
            at=448+i*8
            struct.pack_into('<II',data,at,(start-0x1000-at)&0x7fffffff,1)
        mod=image(0x1000,0x101f if omit=='unreached' else 0x1001,data,edges)
        code=mod[1]['segments'][0];code.update(program_header=0,flags=7 if omit=='flags' else 0x9d00005)
        if omit!='index':mod[1]['unwind']=dict(segment=0,module_info=32,exidx=[448,512])
        if omit in ('','unreached'):
            psvn.discover_entries([stub,mod],{},[],folder,Path(sys.argv[1]))
            found=set(mod[1]['aot_discovery']['entries'])-{mod[1]['entry']}
            assert found==({0x1011,0x1013,0x1015,0x1017,0x101b} if not omit else set()),(omit,found)
        else:
            refs={}
            for a,v,k in edges:
                if k=='data':refs.setdefault(a,set()).add(v)
            records=psvn.descriptor_callbacks(data,code,refs,psvn.executable_text(data,mod[1],code),targets)
            if omit.startswith('ps'):
                assert len(records[0x1070])==(49 if omit=='ps' else 1),(omit,records)
            else:assert 0x1040 not in records and 0x1070 not in records,(omit,records)
    # The CFF reader's pointer is already one record ahead. Only a
    # callback field carries a function pointer, and a full zero row ends it.
    for omit in ('','unreached','first','code','width','delta','count','reloc','end','truncated','mode','sibling'):
        data=bytearray(236)
        data[:10]=movw(0,0,0x105c)+movw(1,0,0)+bytes.fromhex('7047')
        data[16:24]=bytes.fromhex('7047704770477047')
        edges=[(0x1001,0x105c,'code'),(0x1005,0x105c,'code')]
        for i,start in enumerate((0x1001,0x1011,0x1013,0x1020)):
            at=32+8*i
            struct.pack_into('<II',data,at,(start-0x1000-at)&0x7fffffff,1)
        struct.pack_into('<7I',data,64,4,0x1001 if omit=='first' else 0x1000,0,4,0,0,0)
        struct.pack_into('<7I',data,92,6,0x2006,4,2 if omit=='width' else 4,0,0 if omit=='delta' else 10,1)
        for at,code,method in ((120,0x1005,0x1011),(148,0x1107,0x1013)):
            if at==148:
                if omit=='code':code=0x1005
                if omit=='mode':method=0x1012
                if omit=='sibling':code=0x4001
            struct.pack_into('<7I',data,at,7,code,0,0,method,0,int(omit=='count'))
            if omit!='reloc' or at!=148:edges.append((0x1010+at,method,'data'))
        if omit=='end':data[200]=1
        if omit=='truncated':del data[203:]
        mod=image(0x1000,0x1017 if omit=='unreached' else 0x1001,data,edges)
        mod[1]['segments'][0].update(program_header=0,flags=0x9d00005)
        mod[1]['unwind']=dict(segment=0,module_info=32,exidx=[32,64])
        psvn.discover_entries([stub,mod],{},[],folder,Path(sys.argv[1]))
        found=set(mod[1]['aot_discovery']['entries'])-{mod[1]['entry']}
        assert found==({0x1011,0x1013} if not omit else set()),(omit,found)
    # An initialized RW array is reached through a relocated MOVW/MOVT.
    # No callback after the terminal tag belongs to the array.
    for omit in ('','index','entry','flags','tag','scalar','relocation','double','mode','label','empty','pair','end','short'):
        data=bytearray(256)
        data[:10]=movw(0,0,0x3000)+movw(1,0,0)+bytes.fromhex('7047')
        data[16:26]=bytes.fromhex('70477047704770477047')
        data[28:30]=bytes.fromhex('7047')
        edges=[(0x1001,0x3000,'code'),(0x1005,0x3000,'code')]
        for i,tag in enumerate((1,7,1,0)):struct.pack_into('<I',data,128+32*i,tag)
        for offset,pc in ((24,0x1011),(48,0x1013),(52,0x1015),(92,0x1017),(116,0x1019)):
            if (omit,offset) in (('empty',92),('pair',52)):continue
            if offset==48 and omit=='mode':pc&=~1
            if offset==48 and omit=='label':pc=0x101b
            struct.pack_into('<I',data,128+offset,pc)
            if (omit,offset)!=('relocation',52):edges.append((0x3000+offset,pc,'data'))
        if omit=='tag':edges.append((0x3060,0,'data'))
        if omit=='scalar':struct.pack_into('<I',data,128+84,0x1011)
        if omit=='double':edges.append((0x3030,0x1011,'data'))
        for i,start in enumerate((0x1001,0x1011,0x1013,0x1015,0x1017,0x1019,0x1020)):
            at=64+8*i
            struct.pack_into('<II',data,at,(start-0x1000-at)&0x7fffffff,1)
        mod=image(0x1000,0x101d if omit=='entry' else 0x1001,data,edges)
        mod[1]['segments'][0].update(filesz=128,size=128,program_header=0)
        length={'end':96,'short':94}.get(omit,128)
        mod[1]['segments'].append(dict(address=0x3000,offset=128,filesz=length,size=128,flags=7 if omit=='flags' else 6))
        if omit!='index':mod[1]['unwind']=dict(segment=0,module_info=32,exidx=[64,120])
        psvn.discover_entries([stub,mod],{},[],folder,Path(sys.argv[1]))
        found=set(mod[1]['aot_discovery']['entries'])-{mod[1]['entry']}
        assert found==({0x1011,0x1013,0x1015,0x1017} if not omit else set()),(omit,found)
    # A range table follows indexed code. Allow gaps, repeated callbacks
    # and a null third slot. Never cross the all-zero terminal row.
    for omit in ('','entry','index','flags','order','low','high','bound','pair','single','mode','label',
                 'relocation','double','sentinel','tail','truncated'):
        data=bytearray(192)
        data[:10]=movw(0,0,0x1060)+movw(1,0,0)+bytes.fromhex('7047')
        data[16:26]=bytes.fromhex('70477047704770477047')
        data[28:30]=bytes.fromhex('7047')
        edges=[(0x1001,0x1060,'code'),(0x1005,0x1060,'code')]
        for i,tag in enumerate((1,4,7)):
            low=tag<<16
            if i==1 and omit=='order':low=0x10000
            at=96+i*20
            struct.pack_into('<II',data,at,low+(i==1 and omit=='low'),low+0xffff-(i==1 and omit=='high'))
            for off,pc in ((8,0x1011),(12,0x1013),(16,0x1015 if i!=1 else 0)):
                if not pc or (i==1 and omit=='pair' and off==12):continue
                if i==2 and off==16:pc={'mode':0x1016,'label':0x101b}.get(omit,0x1017)
                struct.pack_into('<I',data,at+off,pc)
                if (i,off,omit)!=(1,8,'relocation'):edges.append((0x1000+at+off,pc,'data'))
        if omit=='bound':edges.append((0x1078,0x4ffff,'data'))
        if omit=='double':edges.append((0x1068,0x1013,'data'))
        if omit=='single':data[116:136]=bytes(20);edges=[e for e in edges if not 0x1074<=e[0]<0x1088]
        if omit=='sentinel':edges.append((0x10a4,0,'data'))
        if omit=='tail':struct.pack_into('<I',data,172,1)
        if omit=='truncated':del data[175:]
        else:struct.pack_into('<I',data,176,0x1019);edges.append((0x10b0,0x1019,'data'))
        for i,start in enumerate((0x1001,0x1011,0x1013,0x1015,0x1017,0x1019,0x1020)):
            at=40+8*i
            struct.pack_into('<II',data,at,(start-0x1000-at)&0x7fffffff,1)
        mod=image(0x1000,0x101d if omit=='entry' else 0x1001,data,edges)
        mod[1]['segments'][0].update(program_header=0,flags=7 if omit=='flags' else 5)
        if omit!='index':mod[1]['unwind']=dict(segment=0,module_info=32,exidx=[40,96])
        psvn.discover_entries([stub,mod],{},[],folder,Path(sys.argv[1]))
        found=set(mod[1]['aot_discovery']['entries'])-{mod[1]['entry']}
        assert found==({0x1011,0x1013,0x1015,0x1017} if not omit else set()),(omit,found)
    def bl(at,target):
        delta=target-(at+4);s=delta>>24&1
        return struct.pack('<2H',0xf000|s<<10|delta>>12&0x3ff,
                           0xd000|(1-((delta>>23&1)^s))<<13|(1-((delta>>22&1)^s))<<11|delta>>1&0x7ff)
    rodata,thumb,inside,arm,tail=0x1060,0x1031,0x1034,0x1038,0x1065
    targets=(rodata,thumb,inside,arm,tail)
    text=b''.join(movw(0,r,t&0xffff)+movw(1,r,t>>16) for r,t in enumerate(targets))
    text+=bl(0x1028,0x9000)+bytes.fromhex('704700bf')
    text+=struct.pack('<H',0xe000|(0x1068-0x1034)//2)+bytes.fromhex('704700bf00bf')
    text=(text+struct.pack('<2I',0xe3e00000,0xe12fff1e)).ljust(0x60,b'\0')
    data=text+b'STRINGS\0'+bytes.fromhex('00207047')+bytes(4)
    for k,start in enumerate((0x1001,thumb,arm,rodata)):
        data+=struct.pack('<2I',(start-(0x1070+8*k))&0x7fffffff,1)
    relocations=[(0x1000+8*r+4*h|1,t,'code') for r,t in enumerate(targets) for h in (0,1)]
    for indexed in (True,False):
        module=image(0x1000,0x1001,data,relocations)
        if indexed:
            module[1]['segments'][0]['program_header']=0
            module[1]['unwind']=dict(segment=0,module_info=0x60,exidx=[0x70,0x90])
        psvn.discover_entries([module],{},[],folder,Path(sys.argv[1]))
        found=set(module[1]['aot_discovery']['entries'])
        report=(folder/'discovery_0.txt').read_text().split('\n')
        sites={int(line.split()[1]) for line in report if line.startswith('code ')}
        assert thumb in found and inside not in found and rodata not in found
        assert (arm in found)==indexed and (tail in found)!=indexed
        assert (0x1069 in sites)!=indexed and not any(line.startswith('edge ') for line in report)
    # Assembly helpers linked before the first index row are code when called directly, in Thumb only.
    data=bytes.fromhex('70477047')+struct.pack('<I',0xe12fff1e)+bytes(8)+bl(0x1010,0x1000)+bytes.fromhex('704700bf')
    data=data.ljust(0x60,b'\0')+struct.pack('<2I',(0x1011-0x1060)&0x7fffffff,1)
    module=image(0x1000,0x1011,data)
    module[1]['segments'][0]['program_header']=0
    module[1]['unwind']=dict(segment=0,module_info=0x40,exidx=[0x60,0x68])
    psvn.discover_entries([module],{},[],folder,Path(sys.argv[1]))
    sites={int(l.split()[1]) for l in (folder/'discovery_0.txt').read_text().splitlines() if l.startswith('code ')}
    assert {0x1001,0x1011,0x1015}<=sites and not {0x1003,0x1004}&sites,sites
    # An original firmware program also prepares what nothing names: its indexed Thumb functions and import stubs. A
    # word-aligned even start proves no ISA and stays with reachability.
    data=bytes.fromhex('704700bf704700bf')+struct.pack('<4I',0xe12fff1e,0xe3e00000,0xe12fff1e,0xe1a00000)
    data=data.ljust(0x60,b'\0')+b''.join(struct.pack('<2I',(start-(0x1060+8*k))&0x7fffffff,1) for k,start in enumerate((0x1001,0x1005,0x1008)))
    for indexed in (True,False):
        module=image(0x1000,0x1001,data)
        module[1]['segments'][0]['program_header']=0
        module[1]['unwind']=dict(segment=0,module_info=0x40,exidx=[0x60,0x78]);module[1]['imports']=[dict(library=1,nid=2,address=0x100c)]
        psvn.discover_entries([module],{},[],folder,Path(sys.argv[1]),indexed)
        assert set(module[1]['aot_discovery']['entries'])==({0x1001,0x1005,0x100c} if indexed else {0x1001}),module[1]['aot_discovery']
    # Switch tables named by ADR.W ahead of or behind the jump (whose offset uses the imm3 field) and by an ARM
    # LDR PC,[PC,r0,LSL #2]. Only relocated slots are targets.
    for at,entry,table,jump in ((0,0x1001,0x110,struct.pack('<4H',0xf20f,0x130c,0xf853,0xf020)),
                                (0x120,0x1121,0x10,struct.pack('<4H',0xf2af,0x1314,0xf853,0xf020)),
                                (0,0x1000,0x8,struct.pack('<2I',0x979ff100,0xe12fff1e))):
        for relocated in (True,False):
            data=bytearray(0x200);data[at:at+8]=jump;data[0x1f0:0x1f4]=bytes.fromhex('70477047')
            struct.pack_into('<3I',data,table,0x11f1,0x11f3,42)
            module=image(0x1000,entry,data,[(0x1000+table+4*k,0x11f1+2*k,'data') for k in range(2)] if relocated else [])
            psvn.discover_entries([module],{},[],folder,Path(sys.argv[1]))
            found=set(module[1]['aot_discovery']['entries'])-{entry}
            assert found==({0x11f1,0x11f3} if relocated else set()),(hex(entry),relocated,found)
