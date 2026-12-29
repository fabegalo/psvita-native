from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import ur0_volume as volume


class Ur0VolumeTests(unittest.TestCase):
    def test_formatter_layout(self):
        # 3.74 planner: FatOffset aligns A+24 to 64 sectors, two FATs, 32 KiB clusters, two bitmaps + up-case in use.
        layout=volume.exfat_layout(0x8000,0x400000)
        self.assertEqual((layout['fat_offset'],layout['fat_length'],layout['heap_offset'],layout['cluster_count']),(64,512,1088,65519))
        self.assertEqual((layout['system_clusters'],layout['root_reserved']),(3,3))
        self.assertEqual(volume.exfat_layout(1,0x100000)['fat_offset'],63)
        big=volume.exfat_layout(0,0x4000000)  # 32 GiB: bitmaps of 4 clusters each
        self.assertEqual((big['bitmap_clusters'],big['system_clusters']),(4,9))
        with self.assertRaisesRegex(volume.VolumeError,'1 MiB'):volume.exfat_layout(0,2047)

    def test_entry_sets_and_placement(self):
        self.assertEqual([volume.entry_slots(n) for n in ('a','x'*15,'x'*16,'\U0001f600'*8)],[3,3,4,4])
        # First fit before the end marker; otherwise at the free run ending there, with growth for the new marker.
        self.assertEqual(volume.place([(0,3),(6,9)],9,1,3),(3,9,1))
        self.assertEqual(volume.place([(0,3)],3,1,3),(3,6,1))
        self.assertEqual(volume.place([(0,1021)],1021,1,3),(1021,1024,2))

    def test_migration_keeps_every_entry(self):
        text=('psvn-exfat-entries 2\nnext 3\nd 6 20 20 app\nd 6 30 30 ci\nd 6 30 30 ci/file\n'
              'f 6 40 50 1 8 99 ci/file/r.dat\nd 6 20 20 shell\nf 6 60 60 2 0 98 a long name over fifteen units.txt\n')
        migrated=volume.migrate_text(text,0x8000,0x400000).split('\n')
        self.assertEqual(migrated[:4],['psvn-exfat-entries 3','volume exfat virtual 32768 4194304 512 64 65519 3 3','root 1 17','next 3'])
        self.assertEqual(migrated[4:10],['d 6 20 20 3 1 0 app','d 6 30 30 9 1 3 ci','d 6 30 30 0 1 3 ci/file','f 6 40 50 0 1 8 99 ci/file/r.dat',
                                         'd 6 20 20 6 1 0 shell','f 6 60 60 12 2 0 98 a long name over fifteen units.txt'])

    def test_migration_is_explicit_and_kept(self):
        volume.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=volume.LOCAL) as directory:
            root=Path(directory)/'ur0';root.mkdir()
            manifest=Path(directory)/'ur0.entries';manifest.write_bytes(b'psvn-exfat-entries 2\nnext 1\nd 6 1 1 app\n')
            volume.migrate(root,0x8000,0x400000)
            self.assertEqual((Path(directory)/'ur0.entries.v2').read_bytes(),b'psvn-exfat-entries 2\nnext 1\nd 6 1 1 app\n')
            self.assertIn('d 6 1 1 3 1 0 app',manifest.read_text())
            self.assertIn('origin virtual',volume.describe(root))
            self.assertIn('used 5 clusters',volume.describe(root))
            with self.assertRaisesRegex(volume.VolumeError,'already carries'):volume.migrate(root,0x8000,0x400000)
            (Path(directory)/'ur0.journal').write_bytes(b'x')
            with self.assertRaisesRegex(volume.VolumeError,'interrupted'):volume.migrate(root,0x8000,0x400000)

    def test_installation_shares_the_files_in_one_transaction(self):
        volume.LOCAL.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=volume.LOCAL) as directory:
            base=Path(directory);tree=base/'tree';app=tree/'app/OWNG00001'
            (app/'sce_sys').mkdir(parents=True);(app/'sce_sys/param.sfo').write_bytes(b'sfo');(app/'eboot.bin').write_bytes(b'x'*40000);(app/'sce_sys/icon0.png').write_bytes(b'png')
            (tree/'license/app/OWNG00001').mkdir(parents=True);(tree/'license/app/OWNG00001/own.rif').write_bytes(b'r')
            card=base/'ux0'
            self.assertEqual(volume.install(card,tree,'OWNG00001'),6)
            lines=(base/'ux0.entries').read_text().split('\n')
            self.assertEqual((lines[2],lines[3]),('root 1 12','next 7'))
            self.assertEqual([line.rpartition(' ')[2] for line in lines[4:] if line],['app','app/OWNG00001','app/OWNG00001/eboot.bin','app/OWNG00001/sce_sys',
                'app/OWNG00001/sce_sys/icon0.png','app/OWNG00001/sce_sys/param.sfo','appmeta','appmeta/OWNG00001','appmeta/OWNG00001/icon0.png','appmeta/OWNG00001/param.sfo','license','license/app','license/app/OWNG00001','license/app/OWNG00001/own.rif'])
            self.assertTrue((card/'0000000000000001').samefile(app/'eboot.bin'));self.assertFalse((base/'ux0.journal').exists())
            self.assertIn('used 19 clusters',volume.describe(card)) # 3 system, 1 root, 8 directories and 7 for the files
            with self.assertRaisesRegex(volume.VolumeError,'already on the card'):volume.install(card,tree,'OWNG00001')
            # The Shell gave the card its identity: a second application takes it away, and the Shell registers both.
            manifest=base/'ux0.entries';text=manifest.read_text().replace('next 7','next 8').rstrip('\n')
            manifest.write_bytes((text+'\nf 6 1 1 12 7 3 1 id.dat\n').encode());(card/'0000000000000007').write_bytes(b'MID')
            (tree/'app/OWNG00002/sce_sys').mkdir(parents=True);(tree/'app/OWNG00002/sce_sys/param.sfo').write_bytes(b'sfo')
            self.assertEqual(volume.install(card,tree,'OWNG00002'),2)
            self.assertNotIn('id.dat',manifest.read_text());self.assertFalse((card/'0000000000000007').exists())
            self.assertIn('app/OWNG00002/sce_sys/param.sfo',manifest.read_text())
            (app/'eboot.bin').write_bytes(bytes(1<<20))
            with self.assertRaisesRegex(volume.VolumeError,'does not fit'):volume.install(base/'small',tree,'OWNG00001',0,2112)


if __name__=='__main__':
    unittest.main()
