"""First setup from synthetic files: no firmware, key or external tool is used."""
import contextlib
import hashlib
import io
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import firmware_setup
import psvn
import session


def short(name, attributes, cluster, size=0, case=0):
    base, extension = (name, '') if name.startswith('.') else name.partition('.')[::2]
    return struct.pack('<8s3sBB13xHI', base.encode().ljust(8), extension.encode().ljust(3), attributes, case, cluster, size)


def long(name):
    units = (name + '\0').encode('utf-16-le')
    count = -(-len(units) // 26)
    units = units.ljust(count * 26, b'\xff')
    result = b''
    for part in range(count, 0, -1):
        text = units[(part - 1) * 26:part * 26]
        result += bytes([part | (0x40 if part == count else 0)]) + text[:10] + b'\x0f\0\0' + text[10:22] + b'\0\0' + text[22:]
    return result


def image(directory=None, table=None, cut=0):
    """One 512-byte cluster per file or folder part: kd/ (2) with a long name split over 4 -> 3, and an empty folder (5)."""
    big = bytes(range(256)) * 3
    root = short('OS0', 8, 0) + short('KD', 0x10, 2, case=8) + short('VOID', 0x10, 5) + short('NONE.BIN', 0x20, 0)
    inside = (short('.', 0x10, 2) + short('..', 0x10, 0) + b'\xe5' + short('GONE', 0x20, 3)[1:] +
              long('A long file name.skprx') + short('ALONGF~1.SKP', 0x20, 4, len(big)) + short('REG.DB0', 0x20, 6, 5, case=0x18))
    clusters = [(directory or inside), big[512:], big[:512], b'', b'hello']
    boot = bytearray(512)
    struct.pack_into('<HBHBHHBH', boot, 11, 512, 1, 1, 1, 16, 64, 0xf8, 1)
    boot[0x36:0x3e] = b'FAT16   '
    boot[0x1fe:] = b'\x55\xaa'
    chain = table or [0xfff8, 0xffff, 0xffff, 0xffff, 3, 0xffff, 0xffff]
    data = bytes(boot) + struct.pack(f'<{len(chain)}H', *chain).ljust(512, b'\0') + root.ljust(512, b'\0')
    data += b''.join(cluster.ljust(512, b'\0') for cluster in clusters)
    return data[:len(data) - cut]


def exfat(valid=700, chain=(0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 6, 3, 0xffffffff)):
    """One 512-byte cluster per part: root (2), a chained file (5 -> 6 -> 3) and data/ (4) with a contiguous file (7, 8)."""
    big = bytes(range(256)) * 5

    def entry(name, attributes, first, size, contiguous, valid):
        text = name.encode('utf-16-le')
        names = [b'\xc1\0' + text[n:n + 30].ljust(30, b'\0') for n in range(0, len(text), 30)]
        return (struct.pack('<BB2xH26x', 0x85, 1 + len(names), attributes) +
                struct.pack('<BBxB4xQ4xIQ', 0xc0, 3 if contiguous else 1, len(name), valid, first, size) + b''.join(names))

    root = (b'\x81' + bytes(31) + b'\x05' + bytes(31) + entry('data', 0x10, 4, 512, True, 512) +
            entry('a file name of two parts.bin', 0x20, 5, len(big), False, len(big)))
    clusters = [root, big[1024:], entry('home.at9', 0x20, 7, 800, True, valid) + entry('empty', 0x20, 0, 0, False, 0),
                big[:512], big[512:1024], b'm' * 512, b'm' * 512]
    boot = bytearray(512)
    boot[:11] = b'\xeb\x76\x90EXFAT   '
    struct.pack_into('<5I', boot, 80, 1, 1, 2, len(clusters), 2)
    boot[108:111] = bytes((9, 0, 1))
    boot[0x1fe:] = b'\x55\xaa'
    table = struct.pack(f'<{len(chain) + 1}I', *chain, 0xffffffff).ljust(512, b'\0')
    return bytes(boot) + table + b''.join(cluster.ljust(512, b'\0') for cluster in clusters)


def pup(folder, name, version, kinds):
    """A PUP with version.txt and one package header per SPKG type."""
    package = [struct.pack('<4sIIIQQ', b'SCE\0', 3, 0x30040, 0, 0x20, 0x40) + struct.pack('<IB3x', 0, kind) + bytes(64) for kind in kinds]
    entries = [(0x100, version.encode() + b'\n')] + [(0x300 + n, data) for n, data in enumerate(package)]
    head, body = bytearray(0x80), b''
    head[:6] = b'SCEUF\0'
    struct.pack_into('<QQ', head, 0x10, 0x03740000, len(entries))
    start = 0x80 + 32 * len(entries)
    for kind, data in entries:
        head += struct.pack('<4Q', kind, start + len(body), len(data), 2)
        body += data
    path = folder / name
    path.write_bytes(bytes(head) + body)
    return path


class FirmwareSetupTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        quiet = contextlib.redirect_stdout(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)
        shell = session.profile()
        for target, name, value in ((psvn, 'ROOT', self.root), (psvn, 'LOCAL', self.root / '.local'), (session, 'ROOT', self.root),
                                    (session, 'profile', lambda: shell)):
            change = patch.object(target, name, value)
            change.start()
            self.addCleanup(change.stop)

    def test_reads_every_file_and_folder_of_a_partition(self):
        self.assertEqual(dict(firmware_setup.fat16_files(image())), {
            'kd': None, 'kd/A long file name.skprx': bytes(range(256)) * 3, 'kd/reg.db0': b'hello', 'VOID': None, 'NONE.BIN': b''})

    def test_refuses_damaged_or_unsafe_partitions(self):
        loop = [0xfff8, 0xffff, 0xffff, 4, 3, 0xffff, 0xffff]
        for damaged, reason in ((b'\0' * 1024, 'FAT16 image'), (image(table=loop), 'damaged'), (image(cut=600), 'cut off'),
                                (image(long('../escape') + short('ESCAPE', 0x20, 6, 5)), 'not supported'),
                                (image(long('NUL.txt') + short('NUL.TXT', 0x20, 6, 5)), 'not supported')):
            with self.subTest(reason=reason), self.assertRaisesRegex(psvn.ContentError, reason):
                list(firmware_setup.fat16_files(damaged))

    def test_extraction_completes_an_interrupted_run_and_never_replaces_a_file(self):
        target = self.root / 'os0'
        self.assertEqual(firmware_setup.extract(image(), target), 3)
        self.assertTrue((target / 'VOID').is_dir())
        (target / 'kd/reg.db0').unlink()
        firmware_setup.extract(image(), target)
        self.assertEqual((target / 'kd/reg.db0').read_bytes(), b'hello')
        (target / 'kd/reg.db0').write_bytes(b'other')
        with self.assertRaisesRegex(psvn.ContentError, 'already exists'):
            firmware_setup.extract(image(), target)
        self.assertEqual((target / 'kd/reg.db0').read_bytes(), b'other')

    def test_recognizes_files_by_content(self):
        self.assertEqual(firmware_setup.recognize(pup(self.root, 'a.PUP', '3.74', [1, 10, 10])), 'system')
        self.assertEqual(firmware_setup.recognize(pup(self.root, 'b.PUP', '3.73', [23])), 'data')
        self.assertEqual(firmware_setup.recognize(pup(self.root, 'c.PUP', '3.70', [24])), 'preinstalled')
        with self.assertRaisesRegex(psvn.ContentError, 'no part'):
            firmware_setup.recognize(pup(self.root, 'c.PUP', '3.74', [9]))
        (self.root / 'd.PUP').write_bytes(b'something else')
        with self.assertRaisesRegex(psvn.ContentError, 'not a PS Vita firmware file'):
            firmware_setup.recognize(self.root / 'd.PUP')

    def test_another_firmware_version_changes_nothing(self):
        with self.assertRaisesRegex(psvn.ContentError, r'software 3\.60; the launcher needs the full 3\.74'):
            firmware_setup.install_system(pup(self.root, 'old.PUP', '3.60', [1, 10]), session.profile())
        self.assertEqual([path.name for path in self.root.iterdir()], ['old.PUP'])

    def test_system_data_is_used_only_when_complete(self):
        source = pup(self.root, 'PSP2UPDAT.PUP', '3.73', [23])
        folder = self.root / 'firmware' / ('sa0-' + hashlib.sha256(source.read_bytes()).hexdigest())
        with patch.object(firmware_setup, 'decrypt_package', return_value=image(cut=600)), self.assertRaises(psvn.ContentError):
            firmware_setup.install_data(source)
        self.assertFalse((folder / 'sa0').exists())
        with patch.object(firmware_setup, 'decrypt_package', return_value=image()):
            firmware_setup.install_data(source)
        self.assertEqual((folder / 'sa0/kd/reg.db0').read_bytes(), b'hello')
        self.assertEqual((folder / 'PSP2UPDAT.PUP').read_bytes(), source.read_bytes())

    def test_exfat_partitions_are_read_like_the_others(self):
        files = dict(firmware_setup.partition_files(exfat()))
        self.assertEqual(files, {'data': None, 'data/home.at9': b'm' * 700 + bytes(100), 'data/empty': b'',
                                 'a file name of two parts.bin': bytes(range(256)) * 5})
        end = 0xffffffff
        for damaged in (exfat(valid=900), exfat(chain=(end, end, end, end, end, 5, 3, end)),
                        exfat(chain=(end, end, end, end, end, 6, 90, end)), exfat()[:-600]):
            with self.assertRaisesRegex(psvn.ContentError, 'damaged|cut off'):
                list(firmware_setup.partition_files(damaged))

    def test_only_the_data_of_the_preinstalled_partition_is_used(self):
        source = pup(self.root, 'PSP2UPDAT.PUP', '3.70', [24])
        with patch.object(firmware_setup, 'decrypt_package', return_value=image()):
            with self.assertRaisesRegex(psvn.ContentError, 'no preinstalled'):
                firmware_setup.install_preinstalled(source)
            self.assertFalse(any((self.root / 'firmware').glob('pd0*/pd0')))
        with patch.object(firmware_setup, 'decrypt_package', return_value=exfat()):
            firmware_setup.install_preinstalled(source)
        folder, = (self.root / 'firmware').glob('pd0-*/pd0')
        self.assertEqual([path.name for path in folder.iterdir()], ['data'])
        self.assertEqual((folder / 'data/home.at9').stat().st_size, 800)

    def test_tools_are_downloaded_verified_and_unpacked(self):
        wheel = io.BytesIO()
        with zipfile.ZipFile(wheel, 'w') as archive:
            archive.writestr('sceutils/__init__.py', '')
        (self.root / 'tool.whl').write_bytes(wheel.getvalue())
        pins = {'tool.whl': hashlib.sha256(wheel.getvalue()).hexdigest()}
        entry = dict(url=(self.root / 'tool.whl').as_uri(), sha256=pins['tool.whl'], size=len(wheel.getvalue()))
        with patch.dict(firmware_setup.firmware_inventory.SOURCES, {'tool.whl': entry}, clear=True), contextlib.redirect_stdout(io.StringIO()), patch.dict(firmware_setup.firmware_inventory.WHEELS, pins, clear=True):
            self.assertFalse(firmware_setup.tools_present())
            firmware_setup.download_tools()
            self.assertTrue(firmware_setup.tools_present())
            firmware_setup.firmware_inventory.verify_tools(firmware_setup.tools_folder())
            with self.assertRaisesRegex(psvn.ContentError, 'pinned'):
                firmware_setup.install_tool('tool.whl', b'changed')

    def test_new_console_is_accepted_and_never_replaces_another(self):
        self.assertEqual([firmware_setup.create_console(), firmware_setup.create_console()], ['pch-1000', 'pch-1000-2'])
        first, second = (psvn.LOCAL / 'consoles' / name for name in ('pch-1000', 'pch-1000-2'))
        output = self.root / 'state.txt'
        psvn.console_idstorage(first / 'idstorage', output)
        psvn.console_emmc(first / 'emmc', output)
        psvn.console_tm0(first / 'tm0', first / 'emmc', output)
        self.assertEqual(psvn.media_slots(first / 'media'), {'mcd': 'virtual', 'gcd': 'empty'})
        psvn.console_identity(first / 'openpsid.bin')
        psvn.console_identity(first / 'consoleid.bin', 'ConsoleId')
        self.assertNotEqual((first / 'openpsid.bin').read_bytes(), (second / 'openpsid.bin').read_bytes())
        name = firmware_setup.create_console(preinstalled=True)
        self.assertEqual(psvn.declared_absent(psvn.LOCAL / 'consoles' / name / 'emmc'), {'userext'})
        self.assertEqual(psvn.console_model(psvn.LOCAL / 'consoles' / name / 'model.txt'), 'pch-1000')
        found = session.select_console(None)
        self.assertEqual((found['card'], found['titles'], found['problem']), (True, [], ''))

    def test_slim_console_has_an_internal_memory_card(self):
        self.assertEqual(firmware_setup.create_console('pch-2000', preinstalled=True), 'pch-2000')
        folder = psvn.LOCAL / 'consoles/pch-2000'
        self.assertEqual(psvn.declared_absent(folder / 'emmc'), set())
        self.assertEqual(psvn.console_model(folder / 'model.txt'), 'pch-2000')
        self.assertEqual((session.select_console(None)['model'], session.select_console(None)['problem']), ('pch-2000', ''))
        with self.assertRaisesRegex(psvn.ContentError, 'unknown console model'):
            firmware_setup.create_console('pch-3000')

    def test_playstation_tv_console(self):
        self.assertEqual(firmware_setup.create_console('vte-1000', preinstalled=True), 'vte-1000')
        self.assertEqual(psvn.declared_absent(psvn.LOCAL / 'consoles/vte-1000/emmc'), set())
        self.assertEqual((session.select_console(None)['model'], session.select_console(None)['problem']), ('vte-1000', ''))

    def test_model_file(self):
        folder = psvn.LOCAL / 'consoles/old'
        folder.mkdir(parents=True)
        self.assertEqual(psvn.console_model(folder / 'model.txt'), 'pch-1000')  # created before the choice existed
        for text in ('', 'psvn-console-model 1\npch-3000\n', 'psvn-console-model 2\npch-2000\n', 'psvn-console-model 1\npch-2000 x\n'):
            (folder / 'model.txt').write_text(text)
            with self.assertRaisesRegex(psvn.ContentError, 'console model'):
                psvn.console_model(folder / 'model.txt')

    def test_create_console_needs_the_firmware_files(self):
        with patch.object(session, 'tools', return_value=dict(ready=False, problem='')), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(session.SessionError, 'firmware files'):
                session.create_console('pch-2000')
            self.assertEqual(session.consoles(), [])
            steps = [dict(id=name, done=True) for name in ('system', 'data')] + [dict(id='preinstalled', done=False)]
            with patch.object(session, 'setup_steps', return_value=steps):
                session.create_console('pch-2000')
        self.assertEqual([(item['id'], item['model']) for item in session.consoles()], [('pch-2000', 'pch-2000')])
        self.assertEqual(psvn.declared_absent(psvn.LOCAL / 'consoles/pch-2000/emmc'), {'pidata'})

    def test_setup_reports_what_is_missing_and_keeps_what_is_done(self):
        steps = lambda: {step['id']: step['done'] for step in session.status()['setup']}
        self.assertFalse(any(steps()[name] for name in ('converter', 'system', 'data', 'preinstalled', 'console')))
        with patch.object(session.toolchain, 'prepare') as compiler, patch.object(session, 'tools', return_value=dict(ready=False, problem='')), \
                patch.object(firmware_setup, 'download_tools') as converter:
            session.setup([])  # nothing chosen yet: the tools install by themselves
        self.assertEqual((compiler.call_count, converter.call_count), (1, 1))
        self.assertFalse(steps()['console'])  # not before the firmware: its partitions depend on the chosen files
        for name in ('system', 'data'):
            done = {'system': False, 'data': False, name: True}
            with patch.object(session, 'setup_steps', return_value=[dict(id=key, done=value, optional=False) for key, value in dict(done, compiler=True, converter=True, console=False).items()]):
                session.setup([])
        self.assertEqual(session.consoles(), [])

        def ready(*_):
            return [dict(id=name, done=True, optional=False) for name in ('compiler', 'converter', 'system', 'data')] + [
                dict(id='preinstalled', done=False, optional=True), dict(id='console', done=bool(session.consoles()), optional=False)]
        with patch.object(session, 'setup_steps', side_effect=ready):
            session.setup([])
            session.setup([])
        self.assertEqual(len(session.consoles()), 1)
        self.assertEqual(psvn.declared_absent(psvn.LOCAL / 'consoles/pch-1000/emmc'), {'userext', 'pidata'})


if __name__ == '__main__':
    unittest.main()
