"""Owned registry format fixtures, not proprietary configuration or keys."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import psvn
import registry_defaults as registry
from test_content import elf


KEY=bytes(range(16))


def config(value=0):
    fields=['0','4','1']+['0']*12+[str(value)]
    return '[BASE\n1=CONFIG/\n2=ACCESSIBILITY/\n3=large_text\n[REG-BAS\n/1/2/3='+':'.join(fields)+':\n'


def encode(text):return b';# owned fixture\n'+bytes(value^KEY[index%16] for index,value in enumerate(text.encode()))


def module():
    data=elf()+bytearray(4096-128);struct.pack_into('<II',data,52+16,4000,4000)
    struct.pack_into('<I',data,96,7);data[100:104]=bytes([0,1,0,0])
    for at,value in ((352,b'/CONFIG/ACCESSIBILITY\0'),(608,b'large_text\0'),(4000,KEY)):data[at:at+len(value)]=value
    return data


TABLES=dict(ids=0x1000,records=0x1004,categories=0x1100,names=0x1200,count=1)


class RegistryDefaultsChecks(unittest.TestCase):
    def values(self,text):
        data,info=psvn.inspect(module(),inventory=True)
        return registry.integer_parameters(data,info,registry.defaults(encode(text),KEY),**TABLES)

    def test_original_value_and_ambiguous_context(self):
        values,unresolved=self.values(config(-1));self.assertEqual(values[0]['value'],0xffffffff);self.assertFalse(unresolved)
        overlay=config(1).split('[REG-BAS\n',1)[1]
        values,unresolved=self.values(config()+'[REG-J1\n'+overlay)
        self.assertFalse(values);self.assertIn('context',unresolved[0]['reason'])

    def test_parameter_bindings_follow_the_explicit_console_region(self):
        overlay=config(1).split('[REG-BAS\n',1)[1]
        settings=registry.defaults(encode(config()+'[REG-J1\n'+overlay+'[REG-UC2\n'+overlay.replace(':1:',':5:')),KEY)
        data,info=psvn.inspect(module(),inventory=True)
        for product,expected in ((0x103,1),(0x104,5),(0x105,0)):
            values,unresolved=registry.integer_parameters(data,info,settings,**TABLES,product_code=product)
            self.assertEqual(values,[dict(id=7,value=expected,category='/CONFIG/ACCESSIBILITY',name='large_text')]);self.assertFalse(unresolved)
        with self.assertRaises(psvn.ContentError):registry.integer_parameters(data,info,settings,**TABLES,product_code=0x102)

    def test_console_clock_offset_persists_and_can_be_pinned(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            clock=Path(directory)/'console'/'clock.txt'
            self.assertEqual(psvn.console_clock(clock,123),(123,0))
            self.assertRegex(clock.read_text(),r'^psvn-clock 2 0 [0-9]+\n$')
            clock.write_text('psvn-clock 1 -60000000\n')
            now=psvn.UNIX_EPOCH_TICK+psvn.time.time_ns()//1000
            self.assertLess(abs(psvn.console_clock(clock)[0]-(now-60000000)),5000000)
            self.assertLess(abs(int(clock.read_text().split()[3])-now),5000000)
            # The counter runs from the recorded start, whatever the date offset.
            started=now-86400000000;clock.write_text(f'psvn-clock 2 -60000000 {started}\n')
            self.assertLess(abs(psvn.console_clock(clock)[1]-86400000000),5000000)
            # The original setter's change moves the offset once; a pinned session's change is dropped.
            change=Path(directory)/'clock-change.txt'
            for text,pinned,offset in (('5000000\n',None,-55000000),('7\n',1,-55000000)):
                change.write_text(text);psvn.keep_clock_change(clock,change,pinned)
                self.assertFalse(change.exists());psvn.keep_clock_change(clock,change,pinned)
                self.assertEqual(clock.read_text(),f'psvn-clock 2 {offset} {started}\n')
            change.write_text('soon\n')
            with self.assertRaisesRegex(ValueError,'clock change'):psvn.keep_clock_change(clock,change,None)
            clock.write_text('psvn-clock 1 x\n')
            with self.assertRaisesRegex(ValueError,'unsupported'):psvn.console_clock(clock)
            with self.assertRaisesRegex(ValueError,'local storage'):psvn.console_clock(Path(directory).parents[2]/'clock.txt')

    def test_console_idstorage_accepts_only_hashed_or_absent_leaves(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            store,output=Path(directory)/'idstorage',Path(directory)/'idstorage.txt'
            self.assertEqual(psvn.console_idstorage(store,output),'')
            store.mkdir();leaf=bytes(range(256))*2;(store/'0100.bin').write_bytes(leaf)
            digest=psvn.hashlib.sha256(leaf).hexdigest()
            (store/'leaves.txt').write_text(f'psvn-idstorage-leaves 1\n0x116 absent\n0x100 {digest}\n')
            self.assertEqual(psvn.console_idstorage(store,output),str(output))
            self.assertEqual(output.read_text(),f'psvn-idstorage 1\n0x100 {leaf.hex()}\n0x116 absent\n')
            for bad,reason in ((f'0x100 {"0"*64}','SHA-256'),('0xfff0 absent','out of range'),('0x116 absent\n0x116 absent','duplicate'),('0x116 zero','absent')):
                (store/'leaves.txt').write_text(f'psvn-idstorage-leaves 1\n{bad}\n')
                with self.assertRaisesRegex(ValueError,reason):psvn.console_idstorage(store,output)
            with self.assertRaisesRegex(ValueError,'local storage'):psvn.console_idstorage(Path(directory).parents[2]/'idstorage',output)

    def test_console_emmc_declares_only_absent_sdstor_partitions(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            store,output=Path(directory)/'emmc',Path(directory)/'emmc.txt'
            self.assertEqual(psvn.console_emmc(store,output),'')
            store.mkdir();(store/'partitions.txt').write_text('psvn-emmc-partitions 1\nuserext absent\n')
            self.assertEqual(psvn.console_emmc(store,output),str(output))
            self.assertEqual(output.read_text(),'psvn-emmc 1\nuserext absent\n')
            for bad in ('entire absent','userext present','userext absent\nuserext absent','userext'):
                (store/'partitions.txt').write_text(f'psvn-emmc-partitions 1\n{bad}\n')
                with self.assertRaisesRegex(ValueError,'invalid partition map'):psvn.console_emmc(store,output)
            with self.assertRaisesRegex(ValueError,'local storage'):psvn.console_emmc(Path(directory).parents[2]/'emmc',output)

    def test_console_tm0_declares_only_absent_relative_files(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            store,emmc,output=Path(directory)/'tm0',Path(directory)/'emmc',Path(directory)/'tm0.txt'
            self.assertEqual(psvn.console_tm0(store,emmc,output),'')
            store.mkdir();(store/'files.txt').write_text('psvn-tm0-files 1\nutoken/utoken.dat absent\n')
            self.assertEqual(psvn.console_tm0(store,emmc,output),str(output))
            self.assertEqual(output.read_text(),'psvn-tm0 1\nutoken/utoken.dat absent\n')
            for bad in ('utoken/utoken.dat present','utoken/utoken.dat','/utoken.dat absent','utoken//x absent','../x absent',
                        'tm0:utoken absent','a\\b absent','utoken absent\nutoken absent','x'*65+' absent'):
                (store/'files.txt').write_text(f'psvn-tm0-files 1\n{bad}\n')
                with self.assertRaisesRegex(ValueError,'invalid tm0 line'):psvn.console_tm0(store,emmc,output)
            (store/'files.txt').write_text('psvn-tm0-files 2\n')
            with self.assertRaisesRegex(ValueError,'unsupported tm0 manifest'):psvn.console_tm0(store,emmc,output)
            (store/'files.txt').write_text('psvn-tm0-files 1\nutoken/utoken.dat absent\n')
            emmc.mkdir();(emmc/'partitions.txt').write_text('psvn-emmc-partitions 1\nvtrm absent\n')
            with self.assertRaisesRegex(ValueError,'vtrm partition is declared absent'):psvn.console_tm0(store,emmc,output)
            with self.assertRaisesRegex(ValueError,'local storage'):psvn.console_tm0(Path(directory).parents[2]/'tm0',emmc,output)

    def test_console_system_version_from_the_bound_pup(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            base=Path(directory);saved=psvn.LOCAL;psvn.LOCAL=base
            try:
                def pup(word,text,os0=None):
                    # An owned PUP container: header, entry table, version.txt (0x100) and the os0 package (type 1).
                    head=bytearray(0x80);head[:6]=b'SCEUF\0';struct.pack_into('<QQ',head,0x10,word,2)
                    part=bytearray(0xa4);struct.pack_into('<4sIIIQ',part,0,b'SCE\0',3,0x30040,0,0x20)
                    struct.pack_into('<II8xQQQ',part,0x20,4,1,os0 or word&0xffffffff,4,4);struct.pack_into('<4Q',part,0x70,0,4,1,1)
                    return bytes(head)+struct.pack('<8Q',0x100,0xc0,len(text),0,0x303,0xc0+len(text),0xa4,2)+text+bytes(part)
                def bind(data):
                    source=base/'PSVUPDAT.PUP';source.write_bytes(data);digest=hashlib.sha256(data).hexdigest()
                    (base/'catalog').mkdir(exist_ok=True);(base/'catalog'/(digest+'.json')).write_text(json.dumps(dict(source=str(source))))
                    inventory=base/'inventory.json';inventory.write_text(json.dumps(dict(pup_sha256=digest)));return inventory,digest
                snvs,output=base/'snvs',base/'system-version.txt'
                inventory,digest=bind(pup(0x0008b9e803650000,b'3.65\n'))
                self.assertEqual(psvn.console_system_version(snvs,None,output),'')
                self.assertEqual(psvn.console_system_version(snvs,inventory,output),str(output))
                self.assertEqual(output.read_text(),f'psvn-system-version 1\nversion 0x03650000\nsource pup\nfirmware-sha256 {digest}\n')
                inventory,_=bind(pup(0x03740000,b'3.74\n',0x03730000))
                with self.assertRaisesRegex(ValueError,'os0 package version'):psvn.console_system_version(snvs,inventory,output)
                inventory,_=bind(pup(0x03740000,b'3.73\n'))
                with self.assertRaisesRegex(ValueError,'disagrees with its version.txt'):psvn.console_system_version(snvs,inventory,output)
                inventory,_=bind(pup(0x037a0000,b'3.7a\n'))
                with self.assertRaisesRegex(ValueError,'not BCD'):psvn.console_system_version(snvs,inventory,output)
                inventory,_=bind(pup(0x03740000,b'3.74\n'));(base/'PSVUPDAT.PUP').write_bytes(pup(0x03740000,b'3.74\n')+b'x')
                with self.assertRaisesRegex(ValueError,'SHA-256 mismatch'):psvn.console_system_version(snvs,inventory,output)
                inventory.write_text(json.dumps(dict(pup_sha256='0'*64)))
                with self.assertRaisesRegex(ValueError,'not cataloged'):psvn.console_system_version(snvs,inventory,output)
                snvs.mkdir()
                with self.assertRaisesRegex(ValueError,'SNVS'):psvn.console_system_version(snvs,inventory,output)
            finally:psvn.LOCAL=saved

    def test_console_identities_are_private_and_opt_in(self):
        self.assertEqual(psvn.console_identity(None),'')
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            path=Path(directory)/'identity'
            for size in (15,17):
                path.write_bytes(bytes(size))
                with self.assertRaisesRegex(ValueError,'16-byte'):psvn.console_identity(path)
            path.write_bytes(bytes(range(16)))
            self.assertEqual(psvn.console_identity(path),str(path.resolve()))
            self.assertEqual(path.read_bytes(),bytes(range(16)))
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'identity'
            path.write_bytes(bytes(range(16)))
            with self.assertRaisesRegex(ValueError,'ignored'):psvn.console_identity(path)

    def test_console_system_data_has_its_own_bound_pup(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);saved=psvn.ROOT;psvn.ROOT=base
            try:
                head=bytearray(0x80);head[:6]=b'SCEUF\0';struct.pack_into('<QQ',head,0x10,0x03730000,3)
                def part(number,version=0x01000010):
                    buf=bytearray(0xa4)
                    struct.pack_into('<4sIIIQ',buf,0,b'SCE\0',3,0x30040,0,0x20)
                    struct.pack_into('<II8xQQQ',buf,0x20,4,0x17,version,4,4)
                    struct.pack_into('<4Q',buf,0x70,4*(number-1),4,number,2)
                    return bytes(buf)
                data=bytes(head)+struct.pack('<4Q',0x100,0xe0,5,0)
                data+=struct.pack('<4Q',0x302,0xe5,0xa4,2)+struct.pack('<4Q',0x303,0x189,0xa4,2)
                data+=b'3.73\n'+part(1)+part(2)
                digest=hashlib.sha256(data).hexdigest()
                mount=base/'firmware'/('sa0-'+digest)/'sa0';mount.mkdir(parents=True)
                source=mount.parent/'PSP2UPDAT.PUP';output=base/'sa0-version.txt'
                self.assertEqual(psvn.console_sa0_version(None,output),'')
                self.assertEqual(psvn.console_sa0_version(mount,output),'')
                source.write_bytes(data)
                self.assertEqual(psvn.console_sa0_version(mount,output),str(output))
                self.assertEqual(output.read_text(),f'psvn-sa0-version 1\nversion 0x01000010\nsource pup\nfirmware-sha256 {digest}\n')
                entries=psvn.pup_metadata(source,head,len(data))['entries']
                for tail in (part(1),part(2,0x01000011)):
                    source.write_bytes(data[:-0xa4]+tail)
                    with self.assertRaises(psvn.ContentError):psvn.spkg_version(source,entries,0x17)
                source.write_bytes(data[:-0x148]+part(1,0x01000011)+part(2,0x01000011))
                self.assertEqual(psvn.spkg_version(source,entries,0x17),0x01000011)
                for bad in (entries[:1],entries[:2],entries[:2]+[dict(entries[2],size=0x22)]):
                    with self.assertRaises(psvn.ContentError):psvn.spkg_version(source,bad,0x17)
                source.write_bytes(data+b'x')
                with self.assertRaisesRegex(ValueError,'SHA-256 mismatch'):psvn.console_sa0_version(mount,output)
                with self.assertRaisesRegex(ValueError,'installed partition'):psvn.console_sa0_version(base,output)
            finally:psvn.ROOT=saved

    def test_console_ur0_starts_empty_once_and_is_never_reinitialised(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            base=Path(directory);emmc=base/'emmc';first,second=base/'a'/'ur0',base/'b'/'ur0'
            self.assertEqual(psvn.console_ur0(first,emmc),str(first.resolve()))
            self.assertEqual((base/'a'/'ur0.entries').read_bytes(),
                             b'psvn-exfat-entries 3\nvolume exfat virtual 32768 4194304 512 64 65519 3 3\nroot 1 3\nnext 1\n')
            self.assertEqual(list(first.iterdir()),[])
            (base/'a'/'ur0.entries').write_bytes(b'psvn-exfat-entries 3\nvolume exfat virtual 32768 4194304 512 64 65519 3 3\nroot 1 6\nnext 1\nd 6 1 1 3 1 0 app\n')
            self.assertEqual(psvn.console_ur0(first,emmc),str(first.resolve()))
            self.assertIn(b'app',(base/'a'/'ur0.entries').read_bytes())
            with self.assertRaisesRegex(ValueError,'explicit migration'):psvn.console_ur0(first,emmc,sectors=0x100000)
            psvn.console_ur0(second,emmc,0x40,0x100000)
            self.assertIn(b'virtual 64 1048576 512 64 16379 3 3',(base/'b'/'ur0.entries').read_bytes())
            self.assertEqual(list(second.iterdir()),[])
            (base/'b'/'ur0.entries').write_bytes(b'psvn-exfat-entries 2\nnext 1\n')
            with self.assertRaisesRegex(ValueError,'migrate it'):psvn.console_ur0(second,emmc)
            with self.assertRaisesRegex(ValueError,'under 1 MiB'):psvn.console_ur0(base/'c'/'ur0',emmc,0,2047)
            self.assertFalse((base/'c'/'ur0').exists())
            (base/'a'/'ur0.entries').unlink()
            with self.assertRaisesRegex(ValueError,'never reinitialised'):psvn.console_ur0(first,emmc)
            self.assertTrue(first.is_dir())
            emmc.mkdir();(emmc/'partitions.txt').write_text('psvn-emmc-partitions 1\nuser absent\n')
            with self.assertRaisesRegex(ValueError,'declares absent'):psvn.console_ur0(second,emmc)
            with self.assertRaisesRegex(ValueError,'local storage'):psvn.console_ur0(Path(directory).parents[2]/'ur0',emmc)

    def test_console_vd0_starts_empty_once_and_is_never_reinitialised(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            base=Path(directory);emmc=base/'emmc';first,second=base/'a'/'vd0',base/'b'/'vd0'
            self.assertEqual(psvn.console_vd0(first,emmc),str(first.resolve()))
            # 32 MiB virtual profile laid out by the formatter rules: 8 reserved sectors, 32-sector FATs, 8179 clusters.
            fresh=b'psvn-exfat-entries 3\nvolume fat16 virtual 4227072 65536 512 8 8179 8 32 512\nroot 0 0\nnext 1\n'
            self.assertEqual((base/'a'/'vd0.entries').read_bytes(),fresh)
            self.assertEqual(list(first.iterdir()),[])
            (base/'a'/'vd0.entries').write_bytes(fresh.replace(b'root 0 0',b'root 0 2')+b'd 6 1 1 0 1 2 NETWORK network\n')
            self.assertEqual(psvn.console_vd0(first,emmc),str(first.resolve()))
            self.assertIn(b'network',(base/'a'/'vd0.entries').read_bytes())
            with self.assertRaisesRegex(ValueError,'explicit migration'):psvn.console_vd0(first,emmc,sectors=0x20000)
            psvn.console_vd0(second,emmc,0x40,0x20000)
            self.assertIn(b'volume fat16 virtual 64 131072 512 8 16363 8 64 512',(base/'b'/'vd0.entries').read_bytes())
            with self.assertRaisesRegex(ValueError,'too small'):psvn.console_vd0(base/'c'/'vd0',emmc,0,0x7000)
            with self.assertRaisesRegex(ValueError,'too large'):psvn.console_vd0(base/'c'/'vd0',emmc,0,0x81000)
            self.assertFalse((base/'c'/'vd0').exists())
            (base/'a'/'vd0.entries').unlink()
            with self.assertRaisesRegex(ValueError,'never reinitialised'):psvn.console_vd0(first,emmc)
            self.assertTrue(first.is_dir())
            emmc.mkdir();(emmc/'partitions.txt').write_text('psvn-emmc-partitions 1\nvshdata absent\n')
            with self.assertRaisesRegex(ValueError,'declares absent'):psvn.console_vd0(second,emmc)
            with self.assertRaisesRegex(ValueError,'local storage'):psvn.console_vd0(Path(directory).parents[2]/'vd0',emmc)

    def test_console_ud0_uses_the_updater_layout(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            base=Path(directory);emmc=base/'emmc';ud0=base/'ud0'
            self.assertEqual(psvn.console_ud0(ud0,emmc),str(ud0.resolve()))
            # 256 MiB virtual profile with 16 KiB clusters: metadata and both FATs aligned to one cluster.
            fresh=b'psvn-exfat-entries 3\nvolume fat16 virtual 4292608 524288 512 32 16378 32 64 512\nroot 0 0\nnext 1\n'
            self.assertEqual((base/'ud0.entries').read_bytes(),fresh)
            self.assertEqual(psvn.console_ud0(ud0,emmc),str(ud0.resolve()))
            (base/'ud0.entries').unlink()
            with self.assertRaisesRegex(ValueError,'never reinitialised'):psvn.console_ud0(ud0,emmc)
            emmc.mkdir();(emmc/'partitions.txt').write_text('psvn-emmc-partitions 1\nupdater absent\n')
            self.assertEqual(psvn.console_ud0(base/'other',emmc),'')
            self.assertFalse((base/'other').exists())

    def test_console_tm0_volume_is_kept_beside_the_declarations(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            base=Path(directory);emmc=base/'emmc';tm0=base/'tm0';tm0.mkdir()
            self.assertEqual(psvn.console_tm0_volume(tm0,emmc),str(tm0.resolve()/'volume'))
            self.assertTrue((tm0/'volume.entries').read_bytes().startswith(b'psvn-exfat-entries 3\nvolume fat16 virtual 4816896 65536 512 8 '))
            emmc.mkdir();(emmc/'partitions.txt').write_text('psvn-emmc-partitions 1\nvtrm absent\n')
            self.assertEqual(psvn.console_tm0_volume(base/'other',emmc),'')
            self.assertFalse((base/'other').exists())

    def test_sa0_is_bound_to_one_installed_revision(self):
        with tempfile.TemporaryDirectory() as directory:
            original=psvn.ROOT
            self.addCleanup(setattr,psvn,'ROOT',original)
            psvn.ROOT=Path(directory)
            root=psvn.ROOT/'firmware'/'revision'/'sa0'
            root.mkdir(parents=True)
            self.assertEqual(psvn.console_sa0(root),str(root.resolve()))
            outside=psvn.ROOT/'sa0'
            outside.mkdir()
            for bad in (outside,root.parent):
                with self.assertRaisesRegex(ValueError,'installed partition'):psvn.console_sa0(bad)

    def test_preinstall_data_requires_an_explicit_nonconflicting_mount(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory)
            self.addCleanup(setattr,psvn,'LOCAL',psvn.LOCAL)
            psvn.LOCAL=base/'.local'
            emmc=psvn.LOCAL/'console'/'emmc';emmc.mkdir(parents=True)
            pd0=psvn.LOCAL/'recovery'/'pd0';pd0.mkdir(parents=True)
            self.assertEqual(psvn.console_pd0(None,emmc),'')
            with self.assertRaises(psvn.ContentError):psvn.console_pd0(pd0,emmc)
            (pd0/'data').mkdir()
            (base/'pd0'/'data').mkdir(parents=True)
            with self.assertRaises(psvn.ContentError):psvn.console_pd0(base/'pd0',emmc)
            self.assertEqual(psvn.console_pd0(pd0,emmc),str(pd0.resolve()))
            (emmc/'partitions.txt').write_text('psvn-emmc-partitions 1\npidata absent\n')
            with self.assertRaisesRegex(psvn.ContentError,'absent pidata'):psvn.console_pd0(pd0,emmc)

    def test_console_media_declares_only_empty_sdstor_slots(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            store,output=Path(directory)/'media',Path(directory)/'media.txt'
            self.assertEqual(psvn.console_media(store,output),'')
            store.mkdir();(store/'slots.txt').write_text('psvn-media-slots 1\nmcd empty\ngcd empty\n')
            self.assertEqual(psvn.console_media(store,output),str(output))
            self.assertEqual(output.read_text(),'psvn-media 1\ngcd empty\nmcd empty\n')
            (store/'slots.txt').write_text('psvn-media-slots 1\nmcd virtual\ngcd empty\n')
            self.assertEqual(psvn.console_media(store,output),str(output))
            self.assertEqual(output.read_text(),'psvn-media 1\ngcd empty\n')
            for bad in ('gcd virtual','xmc empty','mcd card.img','mcd empty\nmcd empty','mcd'):
                (store/'slots.txt').write_text(f'psvn-media-slots 1\n{bad}\n')
                with self.assertRaisesRegex(ValueError,'invalid media slot'):psvn.console_media(store,output)
            with self.assertRaisesRegex(ValueError,'local storage'):psvn.console_media(Path(directory).parents[2]/'media',output)

    def test_console_card_exists_only_for_a_declared_virtual_slot(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            media,card=Path(directory)/'media',Path(directory)/'ux0'
            media.mkdir();(media/'slots.txt').write_text('psvn-media-slots 1\nmcd empty\n')
            self.assertEqual(psvn.console_card(card,media),'')
            self.assertFalse(card.exists())
            with self.assertRaisesRegex(ValueError,'mcd virtual'):psvn.console_card(card,media,0x100000)
            (media/'slots.txt').write_text('psvn-media-slots 1\nmcd virtual\n')
            self.assertEqual(psvn.console_card(card,media,0x100000),str(card.resolve()))
            manifest=card.parent/'ux0.entries';text=manifest.read_bytes()
            self.assertIn(b'volume exfat virtual 32768 1048576 ',text)
            self.assertEqual(psvn.console_card(card,media),str(card.resolve()))
            self.assertEqual(manifest.read_bytes(),text)
            with self.assertRaisesRegex(ValueError,'explicit migration'):psvn.console_card(card,media,0x200000)
            manifest.unlink()
            with self.assertRaisesRegex(ValueError,'never reinitialised'):psvn.console_card(card,media)

    def test_console_store_is_created_once_from_invariant_keys(self):
        keys=registry.invariant_keys(registry.defaults(encode(config(-1)),KEY))
        self.assertEqual(keys,[('/CONFIG/ACCESSIBILITY/large_text',0xffffffff)])
        overlay=config(1).split('[REG-BAS\n',1)[1]
        settings=registry.defaults(encode(config()+'[REG-J1\n'+overlay+'[REG-UC2\n'+overlay.replace(':1:',':5:')),KEY)
        self.assertEqual(registry.invariant_keys(settings),[])
        self.assertEqual(registry.invariant_keys(settings,0x103),[('/CONFIG/ACCESSIBILITY/large_text',1)])
        self.assertEqual(registry.invariant_keys(settings,0x104),[('/CONFIG/ACCESSIBILITY/large_text',5)])
        self.assertEqual(registry.invariant_keys(settings,0x105),[('/CONFIG/ACCESSIBILITY/large_text',0)])
        with self.assertRaises(psvn.ContentError):registry.invariant_keys(settings,0x102)
        watched=config().replace('=0:4:1:0:0:','=0:4:1:32:44:').split('[REG-BAS\n',1)[1]
        overlaid=registry.defaults(encode(config()+'[REG-UC2\n'+watched),KEY);key=[('/CONFIG/ACCESSIBILITY/large_text',0)]
        self.assertEqual(registry.key_attributes(overlaid,key,0x104),[('/CONFIG/ACCESSIBILITY/large_text',32,44)])
        self.assertEqual(registry.key_attributes(overlaid,key,0x103),[('/CONFIG/ACCESSIBILITY/large_text',0,0)])
        with self.assertRaisesRegex(ValueError,'differ'):registry.key_attributes(overlaid,key)
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            store=Path(directory)/'console'/'registry.txt';record=dict(source_sha256='ab'*32,product_code=0x104,keys=keys,strings=[('/CONFIG/NP/env',b'np\0')])
            self.assertEqual(psvn.registry_store(store,record),store.resolve())
            self.assertEqual(store.read_text(),f'psvn-registry 4 {"ab"*32} 0x104\nint /CONFIG/ACCESSIBILITY/large_text 4294967295\nstr /CONFIG/NP/env 6e7000\n')
            store.write_text(f'psvn-registry 4 {"ab"*32} 0x104\nint /CONFIG/ACCESSIBILITY/large_text 1\nstr /CONFIG/NP/env 737000\n')
            psvn.registry_store(store,record)
            self.assertIn('large_text 1\nstr /CONFIG/NP/env 737000\n',store.read_text())
            with self.assertRaisesRegex(ValueError,'other firmware'):psvn.registry_store(store,dict(record,source_sha256='cd'*32))
            with self.assertRaisesRegex(ValueError,'product code'):psvn.registry_store(store,dict(record,product_code=0x108))
            with self.assertRaisesRegex(ValueError,'local storage'):psvn.registry_store(Path(directory).parents[2]/'registry.txt',record)
            attributes=psvn.registry_attributes(Path(directory)/'attributes.txt',dict(record,attributes=[('/CONFIG/ACCESSIBILITY/large_text',0,4,8224,0,0),('/CONFIG/NP/env',1,3,32,0,0)]))
            self.assertEqual(attributes.read_text(),f'psvn-registry-attributes 2 {"ab"*32}\n/CONFIG/ACCESSIBILITY/large_text 0 4 8224 0 0\n/CONFIG/NP/env 1 3 32 0 0\n')

    def test_string_defaults_follow_the_default_source_field(self):
        def key(name,size,source,text,access=32,cached=0):
            return f'/1/{name}='+':'.join(['1',str(size),str(cached),str(access)]+['0']*10+[str(source),text])+':\n'
        base='[BASE\n1=CONFIG/\n2=text\n3=blank\n4=user\n5=odd\n6=region\n'
        good=key(2,3,1,'np')+key(3,16,0,'0')+key(4,8,128,'0')+key(6,3,1,'us')
        settings=registry.defaults(encode(base+'[REG-BAS\n'+good+'[REG-UC2\n'+key(6,3,1,'ca',access=16,cached=1)),KEY)
        self.assertEqual(registry.string_keys(settings,0x104),[('/CONFIG/blank',bytes(16)),('/CONFIG/region',b'ca\0'),('/CONFIG/text',b'np\0')])
        self.assertEqual(registry.string_keys(settings,0x103)[1],('/CONFIG/region',b'us\0'))
        self.assertNotIn('/CONFIG/user',dict(registry.string_keys(settings,0x104)),'a generated user name is never fabricated')
        self.assertEqual(registry.key_records(settings,['/CONFIG/region','/CONFIG/text'],0x104),[('/CONFIG/region',1,3,16,0,1),('/CONFIG/text',1,3,32,0,0)])
        for bad in (key(5,3,0,'x'),key(5,3,2,'x'),key(5,2,1,'abc'),key(5,0x7c1,0,'0')):
            with self.assertRaises(psvn.ContentError):registry.string_keys(registry.defaults(encode(base+'[REG-BAS\n'+bad),KEY),0x104)

    def test_integer_store_migrates_once_and_keeps_every_value(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            store=Path(directory)/'registry.txt'
            record=dict(source_sha256='ab'*32,product_code=0x104,keys=[('/CONFIG/SYSTEM/initialize',0)],strings=[('/CONFIG/NP/env',b'np\0')])
            old=f'psvn-registry 2 {"ab"*32} 0x104\nint /CONFIG/SYSTEM/initialize 1\nint /CONFIG/X/user 7\n'
            store.write_text(old)
            psvn.registry_store(store,record)
            self.assertEqual(store.read_text(),f'psvn-registry 4 {"ab"*32} 0x104\nint /CONFIG/SYSTEM/initialize 1\nint /CONFIG/X/user 7\nstr /CONFIG/NP/env 6e7000\n')
            self.assertEqual((Path(directory)/'registry.txt.v2').read_text(),old)
            migrated=store.read_text();psvn.registry_store(store,record);self.assertEqual(store.read_text(),migrated)
            # An interrupted migration (backup written, store still version 2) resumes; another backup is never overwritten.
            store.write_text(old);psvn.registry_store(store,record);self.assertEqual(store.read_text(),migrated)
            store.write_text(old.replace(' 7\n',' 8\n'))
            with self.assertRaisesRegex(ValueError,'other content'):psvn.registry_store(store,record)
            self.assertEqual(store.read_text(),old.replace(' 7\n',' 8\n'))
            (Path(directory)/'registry.txt.v2').unlink()
            for bad in (f'psvn-registry 2 {"ab"*32} 0x104\nstr /CONFIG/NP/env 00\n',f'psvn-registry 2 {"ab"*32} 0x104\nint /CONFIG/NP/env 1\n',f'psvn-registry 2 {"cd"*32} 0x104\n'):
                store.write_text(bad)
                with self.assertRaises(ValueError):psvn.registry_store(store,record)
                self.assertEqual(store.read_text(),bad)
                self.assertFalse((Path(directory)/'registry.txt.v2').exists())

    def test_binary_defaults_and_version_3_store_migration(self):
        def key(name,size,source,value,kind=2):
            return f'/1/{name}='+':'.join([str(kind),str(size),'1','16']+['0']*10+[str(source),value])+':\n'
        base='[BASE\n1=CONFIG/\n2=account\n3=serial\n4=filled\n5=bad\n'
        settings=registry.defaults(encode(base+'[REG-BAS\n'+key(2,8,0,'0')+key(3,32,129,'0')+key(4,3,0,'171')),KEY)
        self.assertEqual(registry.binary_keys(settings,0x104),[('/CONFIG/account',bytes(8)),('/CONFIG/filled',b'\xab'*3)])
        self.assertNotIn('/CONFIG/serial',dict(registry.binary_keys(settings,0x104)),'a generated serial is never fabricated')
        self.assertEqual(registry.key_records(settings,['/CONFIG/account'],0x104),[('/CONFIG/account',2,8,16,0,1)])
        for bad in (key(5,3,0,'256'),key(5,3,0,'x'),key(5,0x7c1,0,'0')):
            with self.assertRaises(psvn.ContentError):registry.binary_keys(registry.defaults(encode(base+'[REG-BAS\n'+bad),KEY),0x104)
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            store=Path(directory)/'registry.txt'
            record=dict(source_sha256='ab'*32,product_code=0x104,keys=[('/CONFIG/SYSTEM/initialize',0)],strings=[('/CONFIG/NP/env',b'np\0')],binaries=[('/CONFIG/NP/account_id',bytes(8))])
            old=f'psvn-registry 3 {"ab"*32} 0x104\nint /CONFIG/SYSTEM/initialize 1\nstr /CONFIG/NP/env 737000\n'
            store.write_text(old);psvn.registry_store(store,record)
            self.assertEqual(store.read_text(),f'psvn-registry 4 {"ab"*32} 0x104\nint /CONFIG/SYSTEM/initialize 1\nstr /CONFIG/NP/env 737000\nbin /CONFIG/NP/account_id 0000000000000000\n')
            self.assertEqual((Path(directory)/'registry.txt.v3').read_text(),old)
            migrated=store.read_text();psvn.registry_store(store,record);self.assertEqual(store.read_text(),migrated)
            for bad in (old+'bin /CONFIG/NP/account_id 00\n',old.replace('str /CONFIG/NP/env','bin /CONFIG/NP/env')):
                (Path(directory)/'registry.txt.v3').unlink(missing_ok=True);store.write_text(bad)
                with self.assertRaises(ValueError):psvn.registry_store(store,record)
                self.assertEqual(store.read_text(),bad)
            store.unlink();psvn.registry_store(store,record)
            self.assertTrue(store.read_text().endswith('str /CONFIG/NP/env 6e7000\nbin /CONFIG/NP/account_id 0000000000000000\n'))

    def test_invalid_paths_layout_and_table_ranges(self):
        with self.assertRaisesRegex(ValueError,'unknown name'):self.values(config().replace('/1/2/3=','/1/9/3='))
        with self.assertRaisesRegex(ValueError,'duplicate'):self.values(config()+config().split('[REG-BAS\n',1)[1])
        with self.assertRaisesRegex(ValueError,'layout'):self.values(config().replace('0:4:1:','0:4:'))
        data,info=psvn.inspect(module(),inventory=True)
        with self.assertRaisesRegex(ValueError,'file-backed'):registry.integer_parameters(data,info,{},**dict(TABLES,ids=0xffffffff))
        with self.assertRaisesRegex(ValueError,'key'):registry.defaults(b'input',b'short')

    def test_binary_and_string_bindings_keep_generated_defaults_out_of_the_store(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            root=Path(directory);paths=[root/name for name in ('defaults','key','module')]
            path_name='/CONFIG/ACCESSIBILITY/large_text'
            binding={7:path_name}
            for kind,enabled,source,expected in [(2,1,0,binding),(2,0,0,{}),(2,1,129,{}),
                                                 (1,1,1,binding),(1,0,1,{}),(1,1,128,binding)]:
                fields=[str(kind),'8','1','16']+['0']*10+[str(source),'15']
                text=config().split('/1/2/3=',1)[0]+'/1/2/3='+':'.join(fields)+':\n'
                image=module();image[101]=enabled
                for path,data in zip(paths,(encode(text),KEY,image)):path.write_bytes(data)
                data,info=psvn.inspect(image,inventory=True)
                values,unresolved=registry.integer_parameters(data,info,registry.defaults(encode(text),KEY),**TABLES)
                self.assertFalse(values)
                record=dict(schema_version=1,inputs=[dict(path=str(p.resolve()),sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in paths],tables=TABLES,values=values,unresolved=unresolved)
                manifest=root/'receipt.json';manifest.write_text(json.dumps(record))
                result=psvn.registry_manifest(manifest,0x104)
                self.assertEqual(result['bindings'],expected)
                if kind==1:
                    self.assertEqual(result['strings'],[(path_name,b'15\0')] if source==1 else [])
                    if source==128:self.assertEqual(result['attributes'],[])

    def test_playstation_tv_defaults_replace_the_base_ones(self):
        def fields(value):return ['0','4','1','8224','0']+['0']*9+['1',str(value),'']
        rows={'/CONFIG/POWER_SAVING/suspend_interval':{'REG-BAS':fields(180),'REG-BAS_D':fields(7200)},'/CONFIG/SOUND/avls':{'REG-BAS':fields(0)}}
        self.assertEqual(registry.invariant_keys(registry.dolce_settings(rows),0x104),[('/CONFIG/POWER_SAVING/suspend_interval',7200),('/CONFIG/SOUND/avls',0)])
        self.assertEqual(registry.invariant_keys(rows,0x104)[0][1],180)
        rows['/CONFIG/SOUND/avls'].update({'REG-BAS_D':fields(1),'REG-UC2':fields(2)})
        with self.assertRaisesRegex(ValueError,'both a Dolce and a region'):registry.dolce_settings(rows)

    def test_terminal_category_ranges_are_bounded_and_unambiguous(self):
        def fields(kind,size,source,value):
            return {'REG-BAS':[str(kind),str(size),'0','16416','0']+['0']*9+[str(source),str(value),'']}
        rows={'/A/B/C/00-07/id':fields(0,4,1,13),'/A/B/C/08-10/name':fields(1,12,0,0),
              '/A/B/C/99-99/blob':fields(2,6,0,0)}
        values,attrs=registry.ranged_defaults(rows,0x104,12)
        expected={f'/A/B/C/{i:02d}/id':13 for i in range(8)}
        expected.update({f'/A/B/C/{i:02d}/name':bytes(12) for i in range(8,11)})
        expected['/A/B/C/99/blob']=bytes(6)
        self.assertEqual(dict(values),expected)
        self.assertEqual(attrs[-1],('/A/B/C/99/blob',2,6,16416,0,0))
        for path in ['/A/B/C/01/id','/A/B/C/07-09/id','/A/B/C/10-08/id']:
            with self.assertRaises(psvn.ContentError):registry.ranged_defaults({**rows,path:fields(0,4,1,9)},0x104,64)
        with self.assertRaisesRegex(psvn.ContentError,'budget'):registry.ranged_defaults(rows,0x104,11)
        skipping={path:fields(0,4,1,9) for path in ('/A/B/C/1-10/id','/A/B/C/01-100/id','/A/B/00-09/C/id')}
        skipping['/A/B/C/00-03/generated']=fields(1,17,128,0)
        skipping['/A/B/C/00-03/cache']=fields(1,17,0,0)
        skipping['/A/B/C/00-03/cache']['REG-BAS'][2]='1'
        skipping['/A/B/C/00-03/overlay']={**fields(2,4,0,0),'REG-UC2':fields(2,4,0,0)['REG-BAS']}
        self.assertEqual(registry.ranged_defaults(skipping,0x104,64),([],[]))

    def test_nested_category_ranges_are_one_based_inclusive_and_independent(self):
        def flags(cached='1'):
            return {'REG-BAS':['0','4',cached,'32','0']+['0']*9+['1','0','']}
        rows={'/A/B/01-30/C/flag':flags(),'/A/B/01-30/D/port':flags('0')}
        rows['/A/B/01-30/D/port']['REG-BAS'][15]='8080'
        values,attrs=registry.ranged_defaults(rows,0x104,60,nested=True)
        self.assertEqual(len(values),60)
        self.assertEqual(dict(values)['/A/B/01/C/flag'],0)
        self.assertEqual(dict(values)['/A/B/30/D/port'],8080)
        self.assertEqual(attrs[0],('/A/B/01/C/flag',0,4,32,0,1))
        with self.assertRaisesRegex(psvn.ContentError,'budget'):registry.ranged_defaults(rows,0x104,59,nested=True)
        with self.assertRaisesRegex(psvn.ContentError,'collides'):
            registry.ranged_defaults({**rows,'/A/B/01/C/flag':flags()},0x104,60,nested=True)
        self.assertEqual(registry.ranged_defaults({'/A/B/01-30/C/flag':flags('2')},0x104,60,nested=True),([],[]))

    def test_range_records_only_on_fresh_creation(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            root=Path(directory);store=root/'registry.txt';attrs=root/'attrs'
            key='/A/B/name';row=(key,1,17,32,0,1)
            record=dict(source_sha256='ab'*32,product_code=0x104,keys=[],strings=[],attributes=[],first_boot=(key,[row]))
            settings={'/A/B/C/00-01/x':{'REG-BAS':['2','3','0','16416','0']+['0']*11+['']}}
            extended=dict(record,ranged=registry.ranged_defaults(settings,0x104,2))
            for version,value in [(4,''),(5,'str '+key+' 4100\n')]:
                old=(f'psvn-registry {version} '+record['source_sha256']+' 0x104\n'+value).encode()
                store.write_bytes(old)
                old_attrs=psvn.registry_attributes(attrs,record,store).read_bytes()
                self.assertEqual(psvn.registry_store(store,extended).read_bytes(),old)
                self.assertEqual(psvn.registry_attributes(attrs,extended,store).read_bytes(),old_attrs)
            store.unlink()
            new=psvn.registry_store(store,extended).read_bytes()
            self.assertTrue(new.endswith(b'bin /A/B/C/00/x 000000\nbin /A/B/C/01/x 000000\n'))
            new_attrs=psvn.registry_attributes(attrs,extended,store).read_bytes()
            self.assertIn(b'/A/B/C/01/x 2 3 16416 0 0\n',new_attrs)
            full=dict(extended,nested=([('/A/B/01/C/x',0),('/A/B/02/C/x',1)],
                                       [(f'/A/B/{i:02d}/C/x',0,4,32,0,1) for i in (1,2)]))
            self.assertEqual(psvn.registry_store(store,full).read_bytes(),new)
            self.assertEqual(psvn.registry_attributes(attrs,full,store).read_bytes(),new_attrs)
            fresh=psvn.registry_store(root/'new.txt',full)
            self.assertIn(b'/A/B/02/C/x 0 4 32 0 1',psvn.registry_attributes(attrs,full,fresh).read_bytes())
            fresh.write_bytes(fresh.read_bytes().split(b'int /A/B/02/C/x ')[0])
            with self.assertRaisesRegex(psvn.ContentError,'incomplete'):psvn.registry_attributes(attrs,full,fresh)
            updated=new.replace(b'00/x 000000',b'00/x 123456')
            store.write_bytes(updated)
            self.assertEqual(psvn.registry_store(store,extended).read_bytes(),updated)
            self.assertEqual(psvn.registry_attributes(attrs,extended,store).read_bytes(),new_attrs)
            longest=b'bin /'+b'A'*281+b' '+b'00'*0x7c0+b'\r\n'
            store.write_bytes(updated+longest)
            self.assertEqual(psvn.registry_attributes(attrs,extended,store).read_bytes(),new_attrs)
            store.write_bytes(updated+longest[:-2]+b'ff\n')
            with self.assertRaisesRegex(psvn.ContentError,'budget'):psvn.registry_attributes(attrs,extended,store)
            store.write_bytes(updated+b'int /A 1\n'*4094)
            with self.assertRaisesRegex(psvn.ContentError,'budget'):psvn.registry_attributes(attrs,extended,store)
            store.write_bytes(new.split(b'bin /A/B/C/01/x')[0])
            with self.assertRaisesRegex(psvn.ContentError,'incomplete'):psvn.registry_attributes(attrs,extended,store)

    def test_only_a_new_store_can_request_a_verified_generator(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            root=Path(directory);store=root/'registry.txt';attrs=root/'attrs'
            key='/CONFIG/X/generated'
            settings={key:{'REG-BAS':['1','17','1','32','0']+['0']*9+['128','0','']}}
            elf=bytearray(4096);info={'segments':[dict(address=0x81014800,filesz=len(elf),offset=0)]}
            def layout():return registry.first_boot_layout(elf,info,settings,[(key,None)],[],0x104)
            self.assertIsNone(layout())
            elf[4:11]=b'%s%03d\0';elf[0xb80:0xb85]=b'user\0';struct.pack_into('<I',elf,0xb78,0x8100bf39)
            self.assertEqual(layout(),(key,[(key,1,17,32,0,1)]))
            record=dict(source_sha256='ab'*32,product_code=0x104,keys=[],strings=[],attributes=[],first_boot=layout())
            psvn.registry_store(store,record)
            self.assertTrue(store.read_text().endswith('str '+key+' @80\n'))
            self.assertIn('attributes 3 ',psvn.registry_attributes(attrs,record,store).read_text())
            for version,value in [(4,''),(5,'str '+key+' 4100\n')]:
                prior=(f'psvn-registry {version} '+record['source_sha256']+' 0x104\n'+value).encode()
                store.write_bytes(prior);psvn.registry_store(store,record)
                self.assertEqual(store.read_bytes(),prior)
                self.assertIn('attributes '+str(version-2)+' ',psvn.registry_attributes(attrs,record,store).read_text())
            settings[key]['REG-UC2']=settings[key]['REG-BAS']
            self.assertIsNone(layout(),'an unaudited cache overlay must not activate first boot')

    def test_manifest_recomputes_values_and_hashes_sources(self):
        psvn.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=psvn.LOCAL) as directory:
            root=Path(directory);paths=[root/name for name in ('defaults','key','module')]
            for path,data in zip(paths,(encode(config()),KEY,module())):path.write_bytes(data)
            values,unresolved=self.values(config())
            record=dict(schema_version=1,inputs=[dict(path=str(p.resolve()),sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in paths],tables=TABLES,values=values,unresolved=unresolved)
            manifest=root/'receipt.json';manifest.write_text(json.dumps(record))
            self.assertEqual(psvn.registry_manifest(manifest)['values'],values)
            record['values'][0]['value']=1;manifest.write_text(json.dumps(record))
            with self.assertRaisesRegex(ValueError,'does not match'):psvn.registry_manifest(manifest)
            paths[0].write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'identity'):psvn.registry_manifest(manifest)
