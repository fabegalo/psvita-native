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
from make_shader_fixture import EMIT, NOP, PHASE, controlled, dependent, fixture, modifiers, textured, three_source, transform, vmad, vmad2, vnmad, vpck


class PreparedArtifactChecks(unittest.TestCase):
    def test_translated_units_depend_only_on_the_native_interface(self):
        common=dict(compiler_sha256='a',headers_sha256='b',flags=['-g0','-O0','-ffp-model=strict'],target='linux-x64')
        identity=dict(common,native_header_sha256='c',module='x')
        native=dict(common,headers_sha256='c',flags=['-g0','-O2','-ffp-model=strict','-fstrict-aliasing'])
        split,small='native_81000000','linked/native_81000000'
        pieces=[split+'_part0',split+'_part1']
        options=psvn.native_object_options(identity,[split,small,*pieces,'load','linked/load','gxp_blocked','gxp0'])
        for unit in [split,small,*pieces]:self.assertEqual(options[unit],native)
        for unit in ['load','linked/load','gxp_blocked']:self.assertEqual(options[unit],common)
        self.assertEqual(options['gxp0'],dict(common,flags=['-g0','-O2','-ffp-model=strict']))
        changed=psvn.native_object_options(dict(identity,headers_sha256='d'),[split,'load'])
        self.assertEqual(changed[split]['headers_sha256'],'c');self.assertEqual(changed['load']['headers_sha256'],'d')

    def test_additional_entries_name_one_process_image(self):
        def modules(address):return [(b'',dict(segments=[dict(flags=5,address=address,filesz=0x100),dict(flags=6,address=address+0x1000,filesz=0x100)]))]
        images=[modules(0x81000000),modules(0x81002000)]
        entries=[psvn.process_entry(v) for v in ('0x81000005','1:0x81002008','1:0x81002003','1:0x81002003')]
        self.assertEqual(psvn.additional_entries(entries,images),[[0x81000005],[0x81002003,0x81002008]])
        self.assertEqual(psvn.additional_entries([],images),[[],[]])
        for value in ('2:0x81000005','1:0x81000005','0x81002003','0x81000006','0x81001001','0x81000101'):
            with self.assertRaises(psvn.ContentError):psvn.additional_entries([psvn.process_entry(value)],images)
        for value in ('0:0x81000005',':0x81000005','a:0x81000005','1:','-1:1'):
            with self.assertRaises(ValueError):psvn.process_entry(value)

    def test_linked_module_names_one_process_and_guest_path(self):
        self.assertEqual(psvn.linked_module('2:vs0:sys/external/one.suprx'),(2,'vs0:sys/external/one.suprx'))
        for value in ('vs0:sys/external/one.suprx','0:vs0:sys/one.suprx','1:vs0:../one.suprx','1:ux0:sys/one.suprx','1:vs0:sys/one.self'):
            with self.assertRaises(ValueError):psvn.linked_module(value)

    def test_streams_all_bytes_and_rejects_changed_tail(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact=Path(directory)/'image.exe'
            receipt=Path(directory)/'receipt.json'
            data=b'x'*(1024*1024)+b'1'
            artifact.write_bytes(data)
            identity={'module':'fixture'}
            receipt.write_text(json.dumps(dict(identity=identity,artifact_sha256=hashlib.sha256(data).hexdigest())))
            with patch.object(Path,'read_bytes',side_effect=AssertionError('whole-file read')):
                psvn.verify_prepared_artifact(receipt,artifact,identity)
                with self.assertRaisesRegex(psvn.ContentError,'different tools'):
                    psvn.verify_prepared_artifact(receipt,artifact,{'module':'different'})
                with artifact.open('r+b') as out:
                    out.seek(-1,2)
                    out.write(b'2')
                with self.assertRaisesRegex(psvn.ContentError,'integrity mismatch'):
                    psvn.verify_prepared_artifact(receipt,artifact,identity)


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
    def test_linked_firmware_image_uses_exact_inventory_path_and_content(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(psvn,'ROOT',Path(tmp)), \
             patch('firmware_inventory.process_auth_info',return_value={}):
            root=Path(tmp)/'firmware'/'revision';converted=Path(tmp)/'converted'
            path='vs0:system/owned.self';relative='vs0/system/owned.self'
            original=root/relative;original.parent.mkdir(parents=True)
            header=bytearray(256);header[:4]=b'SCE\0';struct.pack_into('<I',header,4,3)
            struct.pack_into('<Q',header,0x10,0xa0);struct.pack_into('<Q',header,0x38,0x80)
            struct.pack_into('<Q',header,0x80,0x210abcde12345678)
            original.write_bytes(header)
            elf=converted/(relative+'.elf');elf.parent.mkdir(parents=True)
            elf.write_bytes(module(imports=(0x123,3)))
            provider=elf.parent/'provider.suprx.elf';provider.write_bytes(module(0x123,3))
            inventory=converted/'inventory.json'
            def digest(file):return hashlib.sha256(file.read_bytes()).hexdigest()
            def record():
                entries=[dict(path=relative,elf_sha256=digest(elf),original_sha256=digest(original)),
                         dict(path='vs0/system/provider.suprx',elf_sha256=digest(provider))]
                inventory.write_text(json.dumps(dict(source=str(root),pup_sha256='ab'*32,modules=entries)))
            def select(value=path,main='cd'*32,supplied=(),offered=()):
                return psvn.linked_firmware_image(inventory,value,dict(profile='PCH-1000',sha256=main),supplied,offered)[0]
            record()
            first=select()
            self.assertEqual(first['path'],path)
            self.assertEqual(first['dependencies'][0]['sha256'],digest(provider))
            self.assertEqual(first,select())
            # The same image under a second path is linked once, by its first path.
            manifest=json.loads(inventory.read_bytes());original_manifest=inventory.read_bytes()
            copy=elf.parent/'second.suprx.elf';copy.write_bytes(provider.read_bytes())
            manifest['modules'].append(dict(path='vs0/system/second.suprx',elf_sha256=digest(copy)))
            inventory.write_text(json.dumps(manifest))
            self.assertEqual(select()['dependencies'],first['dependencies'])
            # Of different images with the same exports, the one whose path the importer names is linked.
            copy.write_bytes(copy.read_bytes().replace(b'module',b'edited'))
            manifest['modules'][-1]['elf_sha256']=digest(copy);inventory.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(psvn.ContentError,'duplicate provider'):select()
            plain=elf.read_bytes();name=b'vs0:system/second.suprx\0'
            elf.write_bytes(plain[:128+300]+name+plain[128+300+len(name):])
            manifest['modules'][0]['elf_sha256']=digest(elf);inventory.write_text(json.dumps(manifest))
            self.assertEqual([d['firmware_path'] for d in select()['dependencies']],['vs0:system/second.suprx'])
            elf.write_bytes(plain);copy.unlink();inventory.write_bytes(original_manifest)
            # A module loaded by system module ID is named explicitly and does not move the closure's images.
            loaded=elf.parent/'loaded.suprx.elf';loaded.write_bytes(module(0x456,5));manifest=json.loads(original_manifest)
            manifest['modules'].append(dict(path='vs0/system/loaded.suprx',elf_sha256=digest(loaded)));inventory.write_text(json.dumps(manifest))
            supplied=select(supplied=['vs0:system/loaded.suprx'])['dependencies']
            self.assertEqual(supplied[0]['relocated_sha256'],first['dependencies'][0]['relocated_sha256'])
            self.assertEqual([d['firmware_path'] for d in supplied],['vs0:system/provider.suprx','vs0:system/loaded.suprx'])
            with self.assertRaisesRegex(psvn.ContentError,'missing from the firmware inventory'):select(supplied=['vs0:system/absent.suprx'])
            # A module prepared for the main program also belongs to each program that names its path.
            offered=['vs0:system/loaded.suprx'];self.assertEqual(select(offered=offered)['dependencies'],first['dependencies'])
            name=b'\0vs0:system/loaded.suprx\0';elf.write_bytes(plain[:128+300]+name+plain[128+300+len(name):])
            manifest['modules'][0]['elf_sha256']=digest(elf);inventory.write_text(json.dumps(manifest))
            self.assertEqual([d['firmware_path'] for d in select(offered=offered)['dependencies']],['vs0:system/provider.suprx','vs0:system/loaded.suprx'])
            self.assertEqual(len(select()['dependencies']),1)
            elf.write_bytes(plain)
            loaded.unlink();inventory.write_bytes(original_manifest)
            self.assertIsNone(psvn.linked_application_sfo(inventory,first))
            sfo=original.parent/'sce_sys/param.sfo';sfo.parent.mkdir()
            keys=b'TITLE_ID\0CATEGORY\0ATTRIBUTE\0'
            values=b'TEST00001\0\0\0gda\0'+struct.pack('<I',0x1000)
            blob=(struct.pack('<4s4I',b'\0PSF',257,68,68+len(keys),3)
                  +struct.pack('<HHIII',0,0x204,10,12,0)+struct.pack('<HHIII',9,0x204,4,4,12)
                  +struct.pack('<HHIII',18,0x404,4,4,16)+keys+values)
            manifest=json.loads(inventory.read_bytes())
            def bind(data):
                sfo.write_bytes(data)
                manifest['files']=[dict(path='vs0/system/sce_sys/param.sfo',size=len(data),sha256=digest(sfo))]
                inventory.write_text(json.dumps(manifest))
                return select()
            selected=bind(blob)
            self.assertEqual(psvn.linked_application_sfo(inventory,selected),
                             (dict(title='TEST00001',category='gda',attribute=4096,attribute2=0,attribute_minor=0),blob))
            keys+=b'ATTRIBUTE2\0'
            with_second=(struct.pack('<4s4I',b'\0PSF',257,84,84+len(keys),4)+blob[20:68]
                         +struct.pack('<HHIII',28,0x404,4,4,20)+keys+values+struct.pack('<I',0x4021))
            self.assertEqual(psvn.linked_application_sfo(inventory,bind(with_second))[0]['attribute2'],0x4021)
            with_minor=(struct.pack('<4s4I',b'\0PSF',257,84,84+len(keys)+5,4)+with_second[20:84]
                        +keys.replace(b'ATTRIBUTE2',b'ATTRIBUTE_MINOR')+values+struct.pack('<I',3))
            self.assertEqual(psvn.linked_application_sfo(inventory,bind(with_minor))[0]['attribute_minor'],3)
            malformed=with_second[:70]+struct.pack('<H',0x004)+with_second[72:]
            with self.assertRaisesRegex(psvn.ContentError,'ATTRIBUTE2'):psvn.linked_application_sfo(inventory,bind(malformed))
            selected=bind(blob)
            with self.assertRaisesRegex(psvn.ContentError,'inventory changed'):psvn.linked_application_sfo(inventory,first)
            sfo.write_bytes(blob[:-1]+b'X')
            with self.assertRaisesRegex(psvn.ContentError,'identity mismatch'):psvn.linked_application_sfo(inventory,selected)
            with self.assertRaisesRegex(psvn.ContentError,'application fields'):
                psvn.linked_application_sfo(inventory,bind(blob.replace(b'TEST00001',b'TEST0000"')))
            record()
            alternate=converted/'other.json';alternate.write_bytes(inventory.read_bytes())
            with self.assertRaisesRegex(psvn.ContentError,'same firmware inventory'):
                psvn.linked_firmware_image(alternate,path,dict(profile='PCH-1000',sha256='cd'*32))
            for wrong in ('owned.self','vs0:../system/owned.self','vs0:elsewhere/owned.self','vs0:system/OWNED.self'):
                with self.assertRaises(psvn.ContentError):select(wrong)
            with self.assertRaises(psvn.ContentError):select(main=digest(elf))
            original.write_bytes(header+b'changed')
            with self.assertRaisesRegex(psvn.ContentError,'identity mismatch'):select()
            original.write_bytes(header)
            elf.write_bytes(elf.read_bytes().replace(b'module',b'edited'))
            with self.assertRaisesRegex(psvn.ContentError,'ELF changed'):select()
            record()
            second=select()
            self.assertNotEqual(first['module'],second['module'])
            provider.write_bytes(provider.read_bytes().replace(b'module',b'edited'))
            with self.assertRaisesRegex(psvn.ContentError,'no firmware inventory'):select()
            record()
            self.assertNotEqual(second['dependencies'],select()['dependencies'])

    def test_image_symbols_and_private_loader(self):
        def image(digit):
            return [(b'ABCD',dict(sha256=digit*64,entry=0x81000001,imports=[],
                     exports=[dict(library=0,symbols=[dict(nid=0x79f8e492,address=0x81000003,kind='function')])],
                     segments=[dict(address=0x81000000,flags=5,offset=0,size=4,filesz=4)]))]
        root=psvn.image_symbols(image('a'),primary=True)
        child=psvn.image_symbols(image('b'),primary=False)
        other=psvn.image_symbols(image('c'),primary=False)
        self.assertEqual(root[1],['native_81000000'])
        self.assertEqual(len({x[0] for x in (root,child,other)}),3)
        self.assertEqual(len({x[1][0] for x in (root,child,other)}),3)
        generated='\n'.join(psvn.process_loader(image('b'),{},[],None,{},{},*child))
        self.assertIn('void '+child[0]+'(Machine&m)',generated)
        self.assertIn('.execute='+child[1][0]+';',generated)
        self.assertIn(f'm.modules.back().stop={0x81000003}u;',generated)
        self.assertNotIn('m.gxm',generated)
        self.assertNotIn('main(',generated)
        modules=image('a')+image('b')+image('c')
        modules[1][1].update(firmware_path='os0:us/driver_us.suprx',lifecycle='preload')
        modules[2][1].update(firmware_path='os0:us/libkernel.suprx',lifecycle='preload')
        def ordered():
            return '\n'.join(psvn.process_loader(modules,{},[],None,{},{},"child",["a","b","c"],ordered_preload=True))
        code=ordered()
        self.assertLess(code.index('register_module_path(m,2u'),code.index('register_module_path(m,1u'))
        self.assertLess(code.index('.execute=b;'),code.index('.execute=c;'))
        # The libc of a package takes the place of the firmware row.
        modules[2][1]['firmware_path']='app0:sce_module/libc.suprx'
        code=ordered()
        self.assertLess(code.index('register_module_path(m,1u'),code.index('register_module_path(m,2u'))
        modules[2][1]['firmware_path']='os0:us/other.suprx'
        with self.assertRaisesRegex(psvn.ContentError,'unknown linked preload'):ordered()
        with self.assertRaises(psvn.ContentError):
            psvn.image_symbols(image('-'),primary=False)

    def test_firmware_modules_are_translated_once(self):
        def program(digit,entries):
            segment=dict(address=0x81000000,flags=5,offset=0,size=4,filesz=4)
            root=dict(sha256=digit*64,entry=0x81000001,imports=[],exports=[],segments=[segment],tls=dict(size=0))
            library=dict(root,sha256='e'*64,relocated_sha256='f'*64,shared=True,segments=[dict(segment,address=0x82000000)],
                         firmware_path='vs0:sys/external/library.suprx',lifecycle='preload',
                         aot_discovery=dict(entries=entries))
            return [(b'ABCD',root),(b'EFGH',library)]
        first,second=program('a',[0x82000001]),program('b',[0x82000001,0x82000003])
        names=[psvn.image_symbols(modules,primary=primary)[1] for modules,primary in ((first,True),(second,False))]
        self.assertEqual(names[0][1],names[1][1]);self.assertNotEqual(names[0][0],names[1][0])
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp);seen={}
            def translate(command,check):
                seen[command[4]]=Path(command[5]).read_text(encoding='utf-8').split();Path(command[3]).write_text('',encoding='utf-8')
            programs=[]
            for modules,symbols,name in zip((first,second),names,'ab'):
                directory=folder/name;directory.mkdir()
                for index in range(2):
                    (directory/f'entries_{index}.txt').write_text('0x81000001\n',encoding='utf-8')
                    (directory/f'relocations_{index}.txt').write_text('',encoding='utf-8')
                programs.append((modules,directory,symbols))
            with patch.object(psvn.subprocess,'run',translate):
                self.assertEqual([psvn.translate_image(*program,'aot') for program in programs],[['native_81000000']]*2)
                sources=psvn.translate_shared(programs,folder,'aot')
            self.assertEqual(sources,['shared/ffffffffffffffff/native_82000000','shared/ffffffffffffffff/data'])
            self.assertEqual(seen[names[0][1]],['0x82000001','0x82000003'])
            self.assertIn('{69,70,71,72}',(folder/(sources[1]+'.cpp')).read_text(encoding='utf-8'))
        for modules,symbols in zip((first,second),names):
            code='\n'.join(psvn.process_loader(modules,{},[],None,{},{},'load',symbols))
            self.assertIn(f'extern const uint8_t {psvn.shared_data(modules[1][1],0)}[];',code)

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
            file.write_bytes(b'RCOF');(root/'extra.db').write_bytes(b'SQLite')
            with self.assertRaises(psvn.ContentError):psvn.console_vs0(root,inventory)
            inventory.write_text(json.dumps(dict(source=str(revision),files=[
                dict(path='vs0/test.rco',size=4,sha256=hashlib.sha256(b'RCOF').hexdigest()),
                dict(path='vs0/extra.db',size=6,sha256=hashlib.sha256(b'SQLite').hexdigest())])))
            self.assertEqual(psvn.console_vs0(root,inventory),str(root.resolve()))

    def test_error_table_belongs_to_the_firmware(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(psvn,'ROOT',Path(tmp)):
            table=Path(tmp)/'firmware/revision/os0/kd/error_table.bin'
            table.parent.mkdir(parents=True);table.write_bytes(b'codes')
            inventory=Path(tmp)/'inventory.json'
            entry=dict(path='os0/kd/error_table.bin',size=5,sha256=hashlib.sha256(b'codes').hexdigest())
            def write(files,source='firmware/revision'):inventory.write_text(json.dumps(dict(source=str(Path(tmp)/source),files=files)))
            self.assertEqual(psvn.console_error_table(None),'')
            write([]);self.assertEqual(psvn.console_error_table(inventory),'')
            write([entry]);self.assertEqual(psvn.console_error_table(inventory),str(table.resolve()))
            table.write_bytes(b'other')
            with self.assertRaises(psvn.ContentError):psvn.console_error_table(inventory)
            outside=Path(tmp)/'elsewhere/os0/kd/error_table.bin'
            outside.parent.mkdir(parents=True);outside.write_bytes(b'codes');write([entry],'elsewhere')
            with self.assertRaises(psvn.ContentError):psvn.console_error_table(inventory)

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

    def test_usse_vmad_vpck_decode_and_stops(self):
        temp, out, pa, sa = 0, 1, 2, 3
        registers, lines = usse.primary_program(fixture(0x190000, 4, 16, 4, transform()))
        self.assertEqual(registers, (4, 16, 4, 0))
        self.assertIn('        const uint32_t v2=psvn::usse_fmad_f32(fi[2],sa[10],fi[6]);', lines)
        self.assertIn('        const uint32_t v1=psvn::usse_fmad_f32(fi[0],sa[3],fi[7]);', lines)
        self.assertEqual(lines[0], '    uint32_t fi[16]{};')

        def lower(*words, flags=0x190000, primary=4, secondary=8):
            return usse.primary_program(fixture(flags, primary, secondary, 4, [PHASE, *words, EMIT]))[1]

        load = vpck(6, 6, (temp, 124), (pa, 0), (pa, 1), 0b1111, (0, 1, 2, 3))
        stops = {
            'undefined internal register i0.x': [vmad((out, 0), (sa, 0), 0b0011)],
            'predicate 1': [load, vmad((out, 0), (sa, 0), 0b0011, gpi1=0, p=1)],
            r'out\[4\] exceeds': [load, vmad((out, 0), (sa, 0), 0b0011, gpi1=0, t=1)],
            'VMAD3 writes to W': [load, vmad((temp, 61), (sa, 0), 0b1000, gpi1=0, o=0)],
            'undefined VMAD3 swizzle': [load, vmad((out, 0), (sa, 0), 0b0011, gpi1=0, o=0, swizzle0=11, z=1)],
            'Z/W of a unified-store': [load, vmad((out, 0), (sa, 0), 0b0111, gpi1=0)],
            r'sa\[8\] exceeds': [load, vmad((out, 0), (sa, 4), 0b0011, gpi1=0)],
            'special source bank': [load, vmad((out, 0), (1, 5), 0b0011, gpi1=0, r=1)],
            'unwritten output register o2': [vpck(6, 6, (out, 0), (out, 1), (out, 1), 0b0001, (0, 0, 0, 0))],
            'F16 internal-register': [vpck(6, 5, (temp, 124), (pa, 0), (pa, 1), 0b0011, (0, 1, 0, 0))],
            'U8 to F32': [vpck(0, 6, (out, 0), (pa, 0), (pa, 1), 0b0001, (0, 0, 0, 0))],
            'VPCK scale': [vpck(6, 5, (out, 0), (pa, 0), (pa, 1), 0b0001, (0, 0, 0, 0), h=1)],
            'VDP clip plane': [load, vmad((out, 0), (sa, 0), 0b0011, gpi1=0) & ~(1 << 53) | 1 << 34],
            'leading single phase': [PHASE],
        }
        for reason, words in stops.items():
            with self.subTest(reason=reason), self.assertRaisesRegex(usse.ShaderError, reason):
                lower(*words)
        with self.assertRaisesRegex(usse.ShaderError, 'flags: buffer store'):
            lower(flags=0x190000 | 8 | 0x4000)
        # NOPs lower to nothing; PA-only programs without a default buffer drop SA space.
        program = fixture(0x1001, 4, 2, 0, [PHASE, NOP, vpck(6, 5, (pa, 0), (pa, 0), (pa, 1), 0b1111, (0, 1, 2, 3))])
        program = program[:0x64] + bytes(4) + program[0x68:]
        registers, lines = usse.primary_program(program)
        self.assertEqual(registers, (4, 0, 0, 0))
        self.assertEqual(lines[-3:], ['        pa[0]=v0|(v1<<16);', '        pa[1]=v2|(v3<<16);', '    }'])
        # One pair named by both sources is not four contiguous registers: selector 3 is its Y.
        lines = lower(vpck(6, 6, (out, 0), (pa, 0), (pa, 0), 0b0011, (0, 3, 0, 0)))
        self.assertIn('        const uint32_t v1=psvn::usse_move_f32(pa[1]);', lines)
        # Mask bit 1 alone writes the high half and keeps the low half.
        lines = lower(vpck(6, 5, (pa, 1), (pa, 0), (pa, 1), 0b0010, (0, 1, 0, 0)))
        self.assertIn('        pa[1]=(pa[1]&0xffffu)|(v0<<16);', lines)
        self.assertEqual(len(usse.primary_program(fixture(0x190000, 4, 8, 4, modifiers()))[1]), 56)
        lines = usse.primary_program(fixture(0x190000, 4, 8, 4, three_source()))[1]
        self.assertIn('        const uint32_t v0=psvn::usse_fmad_f32(pa[0],sa[2],sa[0]);', lines)
        self.assertIn('        const uint32_t v1=psvn::usse_fmad_f32((pa[2]&0x7fffffffu),(sa[7]^0x80000000u),(sa[2]&0x7fffffffu));', lines)
        three = {
            'F16 VMAD2 write mask bits 1 and 3': vmad2((out, 0), (1, 0), (sa, 1), (sa, 0), 0b0011, d=1),
            'predicate 2': vmad2((out, 0), (1, 0), (sa, 1), (sa, 0), 0b0011, p=2),
            'VMAD2 syncstart': vmad2((out, 0), (1, 0), (sa, 1), (sa, 0), 0b0011, y=1),
            'Z/W of a unified-store': vmad2((out, 0), (1, 0), (sa, 1), (sa, 0), 0b0100),
            'empty write mask': vmad2((out, 0), (1, 0), (sa, 1), (sa, 0), 0),
            'immediate source bank': vmad2((out, 0), (1, 0), (2, 1), (sa, 0), 0b0011, b=1),
            'undefined temporary register r0': vmad2((out, 0), (0, 0), (sa, 1), (sa, 0), 0b0011),
        }
        for reason, word in three.items():
            with self.subTest(reason=reason), self.assertRaisesRegex(usse.ShaderError, reason):
                lower(word)
        # V16NMAD MUL: one F16 product per written lane, rounded once; mask bits are lanes.
        registers, lines = usse.primary_program(textured())
        self.assertEqual(registers, (2, 2, 0, 0))
        self.assertIn('        const uint32_t v0=psvn::usse_round_f16(psvn::usse_f16(uint16_t((sa[0]&0xffffu)))*'
                      'psvn::usse_f16(uint16_t((pa[0]&0xffffu))));', lines)
        self.assertEqual(lines[-3:], ['        pa[0]=v0|(v1<<16);', '        pa[1]=v2|(v3<<16);', '    }'])
        lines = lower(vnmad(False, (2, 1), (3, 0), (2, 0), 0b0110, swizzle1=5 | 7 << 3 | 1 << 6 | 3 << 9, swizzle2=0, m=2, o=1))
        # Lane 1 = |1/2| * |pa0.x|, lane 2 = |sa0.y| * |pa0.x|; halves outside the mask are kept.
        self.assertIn('        const uint32_t v0=psvn::usse_round_f16(psvn::usse_f16(uint16_t((0x3800u&0x7fffu)))*'
                      'psvn::usse_f16(uint16_t(((pa[0]&0xffffu)&0x7fffu))));', lines)
        self.assertIn('        const uint32_t v1=psvn::usse_round_f16(psvn::usse_f16(uint16_t((((sa[0]>>16)&0xffffu)&0x7fffu)))*'
                      'psvn::usse_f16(uint16_t(((pa[0]&0xffffu)&0x7fffu))));', lines)
        self.assertIn('        pa[2]=(pa[2]&0xffffu)|(v0<<16);', lines)
        self.assertIn('        pa[3]=(pa[3]&0xffff0000u)|v1;', lines)
        lines = lower(vnmad(True, (1, 0), (2, 0), (3, 1), 0b0011, swizzle1=1 | 0 << 3, m=1))
        self.assertIn('        const uint32_t v1=psvn::usse_mul_f32((pa[0]^0x80000000u),sa[3]);', lines)
        move = 0x38800d0000000000 | (1 << 35) | (3 << 30) | (1 << 24) | (60 << 18)
        self.assertIn('        fi[0]=v0;', lower(move))
        for unsupported in (move | 1 << 48, move | 1 << 52, move | 1 << 56):
            with self.assertRaisesRegex(usse.ShaderError, 'instruction form'):
                lower(unsupported)
        with self.assertRaisesRegex(usse.ShaderError, 'write mask'):
            lower(move & ~(1 << 24))
        rom = vnmad(True, (1, 0), (1, 1), (2, 0), 3, op=1, b=1)
        code = '\n'.join(lower(rom))
        self.assertIn('usse_move_f32(0x00000000u)', code)
        self.assertIn('usse_move_f32(0x3f800000u)', code)
        with self.assertRaisesRegex(usse.ShaderError, 'special source bank'):
            lower(vnmad(True, (1, 0), (1, 1), (2, 0), 3, op=1, swizzle1=2, b=1))
        for number, words in {22: ('40490fdb', '3fc90fdb'), 24: ('40c90fdb', '41490fdb'), 29: ('39888889', '3b2aaaab')}.items():
            code = '\n'.join(lower(vnmad(True, (1, 0), (1, number), (2, 0), 3, op=1, b=1)))
            for word in words:
                self.assertIn(f'usse_move_f32(0x{word}u)', code)
        # VTST bit 54 is NOSCHED: the same program with it set lowers to the same lines.
        program = bytearray(controlled())
        at = next(i for i in range(0xc0, len(program) - 7, 8) if struct.unpack_from('<Q', program, i)[0] >> 59 == 9)
        expected = usse.primary_program(bytes(program))
        struct.pack_into('<Q', program, at, struct.unpack_from('<Q', program, at)[0] | 1 << 54)
        self.assertEqual(usse.primary_program(bytes(program)), expected)
        nmad = {
            'V16DSX is not implemented': vnmad(False, (2, 0), (3, 0), (2, 0), 0b1111, op=3),
            'V32DSY is not implemented': vnmad(True, (1, 0), (2, 0), (3, 0), 0b0001, op=4),
            'predicate 3': vnmad(False, (2, 0), (3, 0), (2, 0), 0b1111, p=3),
            'V16MUL syncstart': vnmad(False, (2, 0), (3, 0), (2, 0), 0b1111, y=1),
            'empty write mask': vnmad(False, (2, 0), (3, 0), (2, 0), 0),
            'V32MUL writes to Z/W': vnmad(True, (1, 0), (2, 0), (3, 0), 0b0100),
        }
        for reason, word in nmad.items():
            with self.subTest(reason=reason), self.assertRaisesRegex(usse.ShaderError, reason):
                lower(word)
        # F16 lanes of internal registers hold F32 values and round once to F32.
        self.assertIn('        fi[3]=v3;', lower(vnmad(False, (0, 60), (3, 0), (2, 0), 0b1111, op=6)))
        self.assertIn('psvn::usse_round_f32(std::max(', '\n'.join(lower(vnmad(False, (0, 60), (3, 0), (2, 0), 0b1111, op=6))))
        # Program flag bit 11 accompanies non-dependent texture units only.
        units = bytearray(textured())
        struct.pack_into('<I', units, 0x1c, 0)
        with self.assertRaisesRegex(usse.ShaderError, 'disagree with program flag bit 11'):
            usse.primary_program(bytes(units))
        struct.pack_into('<I', units, 0x1c, 2)
        with self.assertRaisesRegex(usse.ShaderError, 'dependent texture reads'):
            usse.primary_program(bytes(units))

    def test_dependent_sample(self):
        registers, lines = usse.primary_program(dependent())
        self.assertEqual(registers, (2, 2, 0, 0))
        self.assertTrue(any('usse_sample_2d(1,pa[0],pa[1])' in line for line in lines))
        for offset, mask, reason in ((0x84, 0x1000, 'table range'), (0xe0, 1, 'sampler mapping'),
                                     (0xe6, 2, 'sampler mapping'), (0xfc, 2, 'container layout'),
                                     (0xd0, 128, 'SMP source'), (0xd4, 1 << 8, 'SMP controls'),
                                     (0xd4, 1 << 5, 'SMP controls'), (0xdc, 1, 'WDF without a pending sample')):
            bad = bytearray(dependent())
            struct.pack_into('<I', bad, offset, struct.unpack_from('<I', bad, offset)[0] ^ mask)
            with self.subTest(offset=offset, mask=mask), self.assertRaisesRegex(usse.ShaderError, reason):
                usse.primary_program(bytes(bad))

    def test_gxp_discovery_scans_segments_and_keeps_stop_reasons(self):
        good = fixture(0x190000, 4, 16, 4, transform())
        bad = fixture(0x190000, 4, 16, 4, [PHASE, vmad((1, 0), (3, 0), 0b0011), EMIT])
        image = bytearray(0x40) + good + b'GXP\0' + bytes(8) + bad + bytes(2) + good
        segment = dict(address=0x81000000, offset=0x10, filesz=len(image) - 0x10)
        found = usse.discover([(bytes(image), dict(name='m', sha256='00', segments=[segment]))])
        self.assertEqual([record['address'] for _, record in found], [0x81000030, 0x81000030 + len(good) + 12])
        self.assertEqual([data for data, _ in found], [good, bad])
        with self.assertRaisesRegex(usse.ShaderError, 'undefined internal register i0.x'):usse.primary_program(bad)
        self.assertIn('gxm.blocked.push_back({image0,"say \\"no\\""});', usse.blocked_source([(b'G', 'say "no"')]))

    def test_linked_gxp_inventory_uses_content_across_private_address_spaces(self):
        shared = fixture(0x190000, 4, 16, 4, transform())
        unique = fixture(0x190000, 4, 16, 4, [PHASE, vmad((1, 0), (3, 0), 0b0011), EMIT])
        def module_image(name, data):
            segment = dict(address=0x81000000, offset=0, filesz=len(data))
            return data, dict(name=name, sha256=hashlib.sha256(data).hexdigest(), segments=[segment])
        parent = [module_image('shell', shared)]
        child = [module_image('app', unique), module_image('common', shared)]
        child[1][1]['segments'][0]['address'] = 0x82000000
        self.assertEqual([x[0] for x in psvn.shader_inventory(parent, [])], [shared])
        programs = list(psvn.shader_inventory(parent, [({}, child, {}, {}, {})]))
        self.assertEqual([(name, record['address'], data) for data, record, name in programs],
                         [('shell', 0x81000000, shared), ('app', 0x81000000, unique)])
        with self.assertRaisesRegex(usse.ShaderError, 'undefined internal register'):
            usse.generate(programs[1][0])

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

    def test_firmware_module_keeps_its_address_in_every_program(self):
        data,info=self.root(imports=(2,2))
        with tempfile.TemporaryDirectory() as name:
            root=Path(name).resolve();paths=[root/'vs0'/'a.suprx.elf',root/'vs0'/'b.suprx.elf',root/'own.elf']
            paths[0].parent.mkdir()
            for path,symbol in zip(paths,(1,2,3)):path.write_bytes(module(symbol,symbol))
            (root/'inventory.json').write_text(json.dumps(dict(modules=[
                dict(path='vs0/b.suprx'),dict(path='vs0/a.suprx'),dict(path='vs0/app/eboot.bin'),dict(path='vs0/absent.suprx')])),encoding='utf-8')
            layout=psvn.firmware_layout(root)
            self.assertEqual(layout,{paths[0]:0x82000000,paths[1]:0x82010000,None:0x82020000})
            alone,bindings=psvn.bundle(data,info,[paths[1]],None,layout)
            self.assertEqual(bindings,{0x1000:0x82010001})
            both,_=psvn.bundle(data,info,[paths[2],paths[1],paths[0]],None,layout)
            place=lambda modules:{Path(m['source']).name:(m['segments'][0]['address'],m.get('shared',False)) for _,m in modules[1:]}
            self.assertEqual(place(alone),{'b.suprx.elf':(0x82010000,True)})
            self.assertEqual(place(both),{'own.elf':(0x82020000,False),'b.suprx.elf':(0x82010000,True),'a.suprx.elf':(0x82000000,True)})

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
            with self.assertRaisesRegex(psvn.ContentError,'one executable segment'):psvn.inspect(image)

    def test_velf_rw_reservation_preserves_data_and_module_boundary(self):
        data,info=self.root(imports=(2,2))
        # This fixture has no relocations. Replace its empty relocation header with
        # an unaligned zero-fill RW LOAD ending exactly on a module boundary.
        image=bytearray(module())
        struct.pack_into('<8I',image,84,1,len(image),0x2ff0,0,0,0xe010,6,16)
        with tempfile.TemporaryDirectory() as name:
            first=Path(name)/'first.elf';second=Path(name)/'second.elf'
            second.write_bytes(module(2,2))
            for flags,next_entry in [(6,0x82010001),(0x08100006,0x82020001)]:
                struct.pack_into('<I',image,108,flags)
                first.write_bytes(image)
                modules,bindings=psvn.bundle(data,info,[first,second])
                segment=modules[1][1]['segments'][1]
                self.assertEqual((segment['address'],segment['size'],segment['flags']),(0x82001ff0,0xe010,flags))
                self.assertEqual(bindings,{0x1000:next_entry})
                self.assertEqual(first.read_bytes(),image)
            # A data reservation with no file bytes, memory or address must not
            # move the executable image to an address relative to zero.
            for flags,next_entry in [(6,0x82010001),(0x08100006,0x82010001),(0x09000006,0x82020001)]:
                struct.pack_into('<8I',image,84,1,0,0,0,0,0,flags,16)
                first.write_bytes(image)
                modules,bindings=psvn.bundle(data,info,[first,second])
                code,reservation=modules[1][1]['segments']
                self.assertEqual((code['address'],reservation['address'],reservation['size']),(0x82000000,0 if flags==6 else 0x82001000,0))
                self.assertEqual(bindings,{0x1000:next_entry})
            struct.pack_into('<I',image,108,0x18100006)
            with self.assertRaisesRegex(psvn.ContentError,'segment attributes'):psvn.inspect(image)
            struct.pack_into('<I',image,108,0x08100007)
            with self.assertRaisesRegex(psvn.ContentError,'executable permissions'):psvn.inspect(image)

    def test_sysmodule_table_reads_lists_in_load_order(self):
        # Own ELF with one segment at 0x81000000 laid out like the audited SceSysmodule 3.74 tables.
        image=bytearray(0x3000)
        def put(address,fmt,*values):struct.pack_into(fmt,image,address-0x81000000,*values)
        for index,(name,flags) in enumerate([(b'liba.suprx',0x11),(b'libb.suprx',0x1),(b'libc.suprx',0x5)],1):
            put(0x81001000+0x20*index,f'{len(name)+1}s',name);put(0x81002048+8*index,'<IHH',0x81001000+0x20*index,len(name)+1,flags)
        put(0x81002900,'<4B',1,2,3,2)
        put(0x81002488+8*1,'<IHH',0x81002900,2,1)   # public 1: liba, libb
        put(0x81002488+8*2,'<IHH',0x81002902,1,1)   # public 2: libc (record flag bit 2)
        put(0x81002488+8*3,'<IHH',0x81002901,1,0x5) # public 3: for system and non-game programs
        put(0x81002488+8*4,'<IHH',0,0,1)            # public 4: no module to load
        put(0x81002488+8*5,'<IHH',0x81002903,1,0x21) # public 5: for development consoles
        put(0x81002488+8*6,'<IHH',0x81002903,1,8)   # public 6: an unsupported caller class
        put(0x81002848+8*8,'<IHH',0x81002903,1,0x42) # internal 8: libb
        header=bytearray(52+32);header[:7]=b'\x7fELF\x01\x01\x01';struct.pack_into('<IHHH',header,28,52,0,0,0);struct.pack_into('<H',header,44,1)
        struct.pack_into('<8I',header,52,1,len(header),0x81000000,0x81000000,len(image),len(image),5,0x10)
        table=psvn.sysmodule_table(bytes(header+image))
        self.assertEqual(table,{1:dict(flags=1,paths=['vs0:sys/external/libb.suprx','vs0:sys/external/liba.suprx']),
                                3:dict(flags=5,paths=['vs0:sys/external/libb.suprx']),
                                4:dict(flags=1,paths=[]),
                                5:dict(flags=0x21,paths=[]),
                                0x80000008:dict(flags=0x42,paths=['vs0:sys/external/libb.suprx'])})
        with self.assertRaisesRegex(psvn.ContentError,'not ELF32'):psvn.sysmodule_table(b'own')

    def test_module_information_keeps_the_original_record(self):
        _,info=psvn.inspect(module(),inventory=True)
        self.assertEqual(info['module_info']['name'],info['name'])
        start,stop=0x81000101,0x81000201
        metadata=dict(segments=[dict(address=0x81000000,size=0x300,filesz=0x200,flags=5)],
                      module_info=dict(name='Own"Name',attribute=2,version=0x101,unwind=[1,2,3,4],tls=[5,6,7]),
                      exports=[dict(library=0,symbols=[dict(nid=0x935cd196,address=start,kind='function'),dict(nid=0x79f8e492,address=stop,kind='function')]),
                               dict(library=1,symbols=[dict(nid=0x913482a9,address=9,kind='function')])])
        self.assertEqual(psvn.module_information(metadata),
                         'm.modules.back().info=Module::Info{"Own\\"Name",2,257,'+f'{start}u,{stop}u,0u,'
                         '{1u,2u,3u,4u},{5u,6u,7u},{{2164260864u,768u,512u,5u}}};')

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
            # A weak import (attribute bit 3) without a provider keeps its linked value.
            weak=bytearray(data);struct.pack_into('<H',weak,128+196,8);_,info=psvn.inspect(bytes(weak),inventory=True)
            info.update(sha256=hashlib.sha256(weak).hexdigest(),profile='PCH-1000')
            self.assertTrue(info['variable_imports'][0]['weak'])
            linked=psvn.u32(weak,128+400)
            self.assertEqual(psvn.u32(psvn.bundle(bytes(weak),info,[path])[0][0][0],128+400),linked)
            path.write_bytes(original)
            self.assertEqual(psvn.u32(psvn.bundle(bytes(weak),info,[path])[0][0][0],128+400),0x82000190)

    def test_application_modules_replace_the_firmware_preloads(self):
        def classify(auth,libraries,mask=0,paths=('app0:sce_module/libc.suprx','app0:sce_module/libfios2.suprx','app0:sce_module/libult.suprx')):
            image=bytearray(0x80);struct.pack_into('<I',image,0,0x34);struct.pack_into('<I',image,0x24,0x1040);struct.pack_into('<I',image,0x40,mask)
            root=dict(name='game',auth_id=auth,import_libraries=[dict(library=l) for l in libraries],segments=[dict(address=0x1000,offset=0,filesz=0x80,size=0x80,flags=6)])
            modules=[(bytes(image),root)]+[(b'',dict(name=p,application_path=p)) for p in paths]
            self.assertEqual(psvn.module_lifecycles(modules,0x1000),(mask,{}))
            return [m['lifecycle'] for _,m in modules[1:]]
        game=0x210000101cc401f7
        self.assertEqual(classify(game,[0xbe43bb07]),['preload','preload','open'])
        self.assertEqual(classify(game,[0x3ad4d630]),['open','preload','open'])
        self.assertEqual(classify(game,[]),['open']*3)
        self.assertEqual(classify(game,[0xbe43bb07],0x10000),['open','preload','open'])
        with self.assertRaisesRegex(psvn.ContentError,'not a game'):classify(0x2800000000000001,[0xbe43bb07])
        with self.assertRaisesRegex(psvn.ContentError,'duplicated application module'):classify(game,[],paths=('app0:a','app0:a'))
        self.assertEqual([psvn.game_program(v) for v in (None,game,0x2f00000000000001,0x2f00000000000002,0x2200000000000000)],[False,True,True,False,False])

    def test_closure_of_an_application(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve();records=[]
            def add(path,data):
                elf=root/(path+'.elf');elf.parent.mkdir(parents=True,exist_ok=True);elf.write_bytes(data);records.append(dict(path=path,elf_sha256=hashlib.sha256(data).hexdigest()))
                return elf
            firmware_libc=add('vs0/sys/external/libc.suprx',module(0x55,1));other=add('vs0/sys/external/other.suprx',module(0x66,1)+b'x')
            (root/'inventory.json').write_text(json.dumps(dict(pup_sha256='ab'*32,modules=records)),encoding='utf-8')
            own=root/'own.elf';own.write_bytes(module(0x55,1)+b'own')
            info=lambda imports:dict(source=str(root/'eboot.elf'),sha256='00'*32,imports=imports,variable_imports=[]);(root/'eboot.elf').write_bytes(b'eboot')
            closure=lambda imports,paths,application:psvn.firmware_closure(info(imports),paths,root/'inventory.json',application)
            application={own:'app0:sce_module/libc.suprx'};libc,weak=dict(library=0x55,nid=1),dict(library=0x66,nid=1,weak=True)
            # The packaged libc replaces the firmware one; another module does not.
            self.assertEqual(closure([libc],[own],application),[own])
            self.assertEqual(closure([libc],[own],{own:'app0:sce_module/own.suprx'})[0],own)
            self.assertNotIn(firmware_libc,closure([libc],[own],application))
            # A weak import alone does not bring its provider in.
            self.assertEqual(closure([weak],[own],application),[own])
            self.assertEqual(closure([dict(library=0x66,nid=1)],[own],application),[own,other])

    def test_linked_application_is_named_by_its_card_path(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve();title=root/'app/TEST00001';(title/'sce_sys').mkdir(parents=True)
            elf=root/'eboot.elf';elf.write_bytes(module(imports=(0x55,1)))
            own=root/'own.elf';own.write_bytes(module(0x55,1))
            loaded=root/'vs0/sys/external/loaded.suprx.elf';loaded.parent.mkdir(parents=True);loaded.write_bytes(module(0x66,1)+b'x')
            inventory=root/'inventory.json'
            inventory.write_text(json.dumps(dict(pup_sha256='ab'*32,modules=[dict(path='vs0/sys/external/loaded.suprx',elf_sha256=hashlib.sha256(loaded.read_bytes()).hexdigest())])),encoding='utf-8')
            main=dict(elf=elf,auth_id=0x210000101cc401f7,capability=[0]*32,attribute=[0]*32,sha256='cd'*32)
            converted={'eboot.bin':main,'sce_module/own.suprx':dict(elf=own),'sce_sys/about/right.suprx':dict(blocker='unused')}
            record=dict(root=str(title),title_id='TEST00001',modules={'eboot.bin':'readable','sce_module/own.suprx':'readable','sce_sys/about/right.suprx':'encrypted'})
            select=lambda supplied=():psvn.linked_application_image(inventory,title,dict(profile='PCH-1000'),supplied)[0]
            with patch.object(psvn,'application_folder',return_value=(record,converted)):
                image=select()
                self.assertEqual(image['path'],'ux0:app/TEST00001/eboot.bin')
                self.assertEqual([d['firmware_path'] for d in image['dependencies']],['app0:sce_module/own.suprx'])
                self.assertEqual((image['process_metadata']['auth_id'],image['process_metadata']['self_sha256']),(main['auth_id'],'cd'*32))
                self.assertEqual([d['firmware_path'] for d in select(['vs0:sys/external/loaded.suprx'])['dependencies']],
                                 ['app0:sce_module/own.suprx','vs0:sys/external/loaded.suprx'])
                record['modules']['sce_module/own.suprx']='encrypted file (PFS layer)'
                with self.assertRaisesRegex(psvn.ContentError,'not fully decrypted'):select()

    def test_other_programs_of_an_application_are_images_of_their_own(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve();converted={}
            (root/'inventory.json').write_text(json.dumps(dict(pup_sha256='ab'*32,modules=[])),encoding='utf-8')
            for name in ('eboot.bin','second.self','loose.suprx','sce_module/own.suprx'):
                elf=root/(name+'.elf');elf.parent.mkdir(exist_ok=True);elf.write_bytes(module(0x55+len(converted),1))
                converted[name]=dict(elf=elf,auth_id=0x210000101cc401f7,capability=[0]*32,attribute=[0]*32,sha256='cd'*32)
            started={hashlib.sha256(converted[name]['elf'].read_bytes()).digest() for name in ('eboot.bin','second.self')};inspect=psvn.inspect
            def programs(data,**options):
                elf,info=inspect(data,**options)
                if hashlib.sha256(data).digest() in started:info['exports'].append(dict(library=0,symbols=[dict(nid=psvn.PROCESS_PARAM,kind='variable',address=0x81000000)]))
                return elf,info
            record=dict(root=str(root),title_id='TEST00001',modules={name:'readable' for name in converted})
            with patch.object(psvn,'inspect',side_effect=programs):
                self.assertEqual(psvn.application_programs(converted),['second.self'])
                self.assertEqual(sorted(psvn.application_images(record,converted)[3].values()),['app0:loose.suprx','app0:sce_module/own.suprx'])
            with patch.object(psvn,'application_folder',return_value=(record,converted)),patch.object(psvn,'application_programs',return_value=['second.self']):
                first,second=(psvn.linked_application_image(root/'inventory.json',root,dict(profile='PCH-1000'),program=name)[:2] for name in ('eboot.bin','second.self'))
        self.assertEqual((first[0]['path'],second[0]['path']),('ux0:app/TEST00001/eboot.bin','ux0:app/TEST00001/second.self'))
        # The programs share the translation of the package's modules.
        self.assertEqual([(m['relocated_sha256'],m['shared']) for _,m in first[1][1:]],[(m['relocated_sha256'],m['shared']) for _,m in second[1][1:]])
        self.assertEqual(len(first[1]),3)

    def test_application_brings_the_modules_it_loads_by_id(self):
        # Own Thumb code: a BLX to the ARM import stub after `movs r0,#1`, a BL to it after `movs r0,#4`, and a branch elsewhere.
        base,stub=0x81000000,0x81000100;code=bytearray(0x110)
        def branch(at,target,link):
            offset=target-((at+4)&~3 if not link else at+4);struct.pack_into('<HH',code,at-base,0xf000|offset>>12&0x3ff,(0xf800 if link else 0xe800)|offset>>1&0x7ff)
        struct.pack_into('<HH',code,0,0x2001,0xbf00);branch(base+4,stub,False)
        struct.pack_into('<H',code,8,0x2004);branch(base+10,stub,True)
        struct.pack_into('<H',code,14,0x2009);branch(base+16,stub-0x40,True)
        load=dict(library=0x03fcf19d,nid=0x79a0160a,address=stub)
        info=dict(imports=[load],variable_imports=[],segments=[dict(address=base,offset=0,filesz=len(code),flags=5)])
        self.assertEqual(psvn.requested_system_modules(bytes(code),info),{1,4})
        self.assertEqual(psvn.requested_system_modules(bytes(code),dict(info,imports=[dict(load,nid=5)])),set())
        # An internal ID is `movs r2,#0x12` completed by `movt r2,#0x8000`, in an image that imports an internal loader.
        internal=bytearray(code);struct.pack_into('<HHHH',internal,0x40,0x2212,0xbf00,0xf2c8,0x0200)
        self.assertEqual(psvn.requested_system_modules(bytes(internal),dict(info,imports=[load,dict(load,nid=0xc3c26339,address=stub+16)])),{1,4,0x80000012})
        self.assertEqual(psvn.requested_system_modules(bytes(internal),info),{1,4})
        # A list on the stack for an internal loader: `movs r0,#0x19` and `str r0,[sp,#20]` before the call, not `movs r0,#3`.
        listed=dict(info,imports=[dict(load,nid=0x2399bf45)]);plain,code=code,bytearray(0x110)
        struct.pack_into('<HHHH',code,0,0x2019,0x9005,0x2003,0x68f0);branch(base+8,stub,False)
        self.assertEqual(psvn.requested_system_modules(bytes(code),listed),{0x19});code=plain
        self.assertEqual(psvn.requested_dialogs(dict(imports=[dict(library=0xe537816c,nid=0x755ff270),dict(library=1,nid=0x1e7043bf)])),
                         ['vs0:sys/external/libcdlg_msg.suprx'])
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve();records=[]
            for name,library in (('a',0x55),('b',0x66),('c',0x77)):
                elf=root/f'vs0/sys/external/{name}.suprx.elf';elf.parent.mkdir(parents=True,exist_ok=True);elf.write_bytes(module(library,1))
                records.append(dict(path=f'vs0/sys/external/{name}.suprx',elf_sha256='00'))
            (root/'inventory.json').write_text(json.dumps(dict(pup_sha256='ab'*32,modules=records)),encoding='utf-8')
            (root/'eboot.elf').write_bytes(code);info.update(source=str(root/'eboot.elf'),sha256='00'*32)
            path='vs0:sys/external/{}.suprx'.format
            table={1:dict(flags=1,paths=[path('a'),path('b')]),2:dict(flags=1,paths=[path('c')]),4:dict(flags=1,paths=[])}
            with patch.object(psvn,'firmware_system_modules',return_value=table):
                added=psvn.firmware_closure(info,[],root/'inventory.json',{root/'own.elf':'app0:own.suprx'})
            # Every module of a requested list joins, imported or not; the other list stays out.
            self.assertEqual([p.name for p in added],['a.suprx.elf','b.suprx.elf'])

    def test_main_module_tls_template_is_registered_by_the_loader(self):
        main=dict(sha256='ab'*32,entry=0x1001,exports=[],imports=[],segments=[dict(program_header=0,address=0x1000,offset=0,filesz=64,size=64,flags=5)],
                  tls=dict(segment=0,address=32,filesz=4,size=8))
        emit=lambda:psvn.process_loader([(bytes(64),main)],{},None,None,{},{},'load',['module0'])
        self.assertIn('initialize_process_tls(m,4128u,4u,8u);','\n'.join(emit()))
        main['tls']=dict(segment=0,address=62,filesz=4,size=8)
        with self.assertRaisesRegex(psvn.ContentError,'TLS template'):emit()
        main['tls']=dict(segment=0,address=0,filesz=0,size=0)
        self.assertNotIn('initialize_process_tls','\n'.join(emit()))


    def test_module_lifecycle_follows_inventory_paths_and_preload_inhibit(self):
        # SceProcessParam at 0x1000 (size 0x34); +0x24 points to the inhibit word at 0x1040.
        image=bytearray(0x80);struct.pack_into('<I',image,0,0x34);struct.pack_into('<I',image,0x24,0x1040)
        root=dict(name='root',segments=[dict(address=0x1000,offset=0,filesz=0x80,size=0x80,flags=6)])
        with tempfile.TemporaryDirectory() as folder:
            folder=Path(folder);records=[];dependencies=[]
            for path in ('os0/us/libkernel.suprx','vs0/sys/external/libshellsvc.suprx','vs0/sys/external/libpaf.suprx','vs0/sys/external/np_common_ps4.suprx'):
                elf=folder/(path+'.elf');elf.parent.mkdir(parents=True,exist_ok=True);data=path.encode();elf.write_bytes(data)
                digest=hashlib.sha256(data).hexdigest();records.append(dict(path=path,elf_sha256=digest))
                dependencies.append((b'',dict(name=path,source=str(elf),sha256=digest)))
            (folder/'inventory.json').write_text(json.dumps(dict(pup_sha256='ab'*32,modules=records)),encoding='utf-8')
            def classify(mask):
                struct.pack_into('<I',image,0x40,mask)
                modules=[(bytes(image),root)]+[(data,dict(metadata)) for data,metadata in dependencies]
                self.assertEqual(psvn.module_lifecycles(modules,0x1000),(mask,{}))
                return [(m['firmware_path'],m['lifecycle'],m['firmware_revision']) for _,m in modules[1:]]
            self.assertEqual(classify(0x790000),[('os0:us/libkernel.suprx','preload','ab'*32),('vs0:sys/external/libshellsvc.suprx','open','ab'*32),
                                                 ('vs0:sys/external/libpaf.suprx','open','ab'*32),('vs0:sys/external/np_common_ps4.suprx','open','ab'*32)])
            self.assertEqual(classify(0)[1][1],'preload')
            self.assertEqual(psvn.preload_inhibit(bytes(image),root,None),0)
            # A name-gated preload entry and a module without an inventory record stop.
            elf=folder/'vs0/sys/external/libc.suprx.elf';elf.write_bytes(b'libc');digest=hashlib.sha256(b'libc').hexdigest()
            (folder/'inventory.json').write_text(json.dumps(dict(pup_sha256='ab'*32,modules=records+[dict(path='vs0/sys/external/libc.suprx',elf_sha256=digest)])),encoding='utf-8')
            struct.pack_into('<I',image,0x40,0)
            with self.assertRaisesRegex(psvn.ContentError,'preload condition'):
                psvn.module_lifecycles([(bytes(image),root),(b'',dict(name='libc',source=str(elf),sha256=digest))],0x1000)
            with self.assertRaisesRegex(psvn.ContentError,'no firmware inventory identity'):
                psvn.module_lifecycles([(bytes(image),root),(b'',dict(name='libc',source=str(elf),sha256='00'*32))],0x1000)


if __name__=='__main__':unittest.main()
