"""The launcher's session script against synthetic files. No firmware, game, licence or compiler is needed."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import session
import toolchain
import ur0_volume

spec = importlib.util.spec_from_file_location('launcher_fixtures', ROOT / 'launcher/tests/make_fixtures.py')
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
CONTENT = 'EP0000-TEST00003_00-SYNTHETICCONTENT'


class SessionTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.local = fixtures.make(self.root)
        for module in (session.psvn, ur0_volume):
            local = patch.object(module, 'LOCAL', self.local)
            local.start()
            self.addCleanup(local.stop)

    def console(self, name, card='virtual'):
        path = self.local / 'consoles' / name
        for part in ('idstorage', 'emmc', 'tm0', 'media'):
            (path / part).mkdir(parents=True)
        (path / 'media/slots.txt').write_text(f'psvn-media-slots 1\ngcd empty\nmcd {card}\n')
        return path

    def firmware(self):
        """An empty converted firmware of the profile's revision, with its original folder."""
        folder = self.local / 'firmware' / session.profile()['firmware']
        (self.root / 'original/vs0').mkdir(parents=True)
        folder.mkdir(parents=True)
        (folder / 'registry.defaults.json').write_text('{}')
        (folder / 'inventory.json').write_text(json.dumps(dict(source=str(self.root / 'original'))))
        return folder

    def test_profile_is_complete(self):
        shell = session.profile()
        self.assertRegex(shell['firmware'], '^[0-9a-f]{64}$')
        self.assertEqual(len(shell['modules']), len(set(shell['modules'])))
        self.assertLessEqual({int(n) for n in shell['entries']}, set(range(len(shell['processes']) + 1)))
        for lines in shell['entries'].values():
            for pc in ' '.join(lines).split():
                self.assertRegex(pc, '^[0-9a-f]{8}$')

    def test_identify(self):
        def record(path):
            return session.identify(str(path))
        game = record(self.local / 'ux0/app/TEST00001/sce_sys/param.sfo')
        self.assertEqual((game['ok'], game['status'], game['title'], game['headerTitle'], game['system']),
                         (True, 'ready', 'Launcher Test', 'TEST00001', 'vita'))
        self.assertIn(dict(label='Firmware the game requires', value='3.01'), game['details'])
        blocked = record(self.local / 'ux0/app/TEST00002/sce_sys/param.sfo')
        self.assertEqual((blocked['status'], blocked['reason']), ('unsupported', dict(code='encrypted-executable', arg='eboot.bin')))
        self.assertTrue(record(self.root / 'content/a save/sce_sys/param.sfo')['skip'])
        self.assertEqual(record(self.root / 'content/homebrew/Launcher Homebrew.self')['system'], 'homebrew')
        for bad in ('content/games/Broken.pkg', 'content/games/notes.txt', 'content/games/none.pkg'):
            self.assertFalse(record(self.root / bad)['ok'])

    def test_package_states_follow_license_and_installation(self):
        path = self.root / 'content/games/Launcher Package.pkg'
        self.assertEqual(session.identify(str(path))['reason'], dict(code='needs-license', arg=''))
        license_data = bytearray(512)
        license_data[0:8] = bytes.fromhex('0001000100010002')
        license_data[8:16] = session.package_install.OFFLINE_ACCOUNT.to_bytes(8, 'little')
        license_data[0x10:0x10 + len(CONTENT)] = CONTENT.encode()
        license_data[0x50:0x60] = bytes(range(16))
        (path.parent / 'other.bin').write_bytes(bytes(512))
        (path.parent / 'work.bin').write_bytes(license_data)
        found = session.identify(str(path))
        self.assertEqual((found['kind'], found['status'], found['reason']), ('game', 'package', {}))
        self.assertIn(dict(label='License', value='work.bin'), found['details'])
        (self.local / 'ux0/app/TEST00003').mkdir()
        self.assertEqual(session.identify(str(path))['kind'], 'package')

    def test_console_choice(self):
        with self.assertRaisesRegex(session.SessionError, 'No console'):
            session.select_console(None)
        self.console('a-empty-slot', 'empty')
        self.assertEqual(session.select_console(None)['id'], 'a-empty-slot')
        self.console('b-card')
        games = self.console('c-games')
        ur0_volume.install(games / 'ux0', self.local / 'ux0', 'TEST00001')
        chosen = session.select_console(None)
        self.assertEqual((chosen['id'], chosen['card'], chosen['titles']), ('c-games', True, ['TEST00001']))
        self.assertEqual(session.select_console('b-card')['titles'], [])
        with self.assertRaisesRegex(session.SessionError, 'was not found'):
            session.select_console('../c-games')
        with self.assertRaisesRegex(session.SessionError, 'no memory card'):
            session.place_on_card('TEST00001', session.select_console('a-empty-slot'))

    def test_preparing_and_playing_select_the_same_images(self):
        base, path = self.firmware(), self.console('c')
        (path / 'openpsid.bin').write_bytes(bytes(16))
        console = session.select_console('c')
        prepare = session.shell_arguments('prepare', 'TEST00001', console)
        play = session.shell_arguments('run', 'TEST00001', console, 'software', 0)
        self.assertEqual(play[1:len(prepare)], prepare[1:])
        extra = play[len(prepare):]
        self.assertEqual(extra[:4], ['--seconds', '0', '--renderer', 'software'])
        self.assertEqual(extra[extra.index('--memory-card') + 1], str(path / 'ux0'))
        self.assertEqual(extra[extra.index('--open-psid') + 1], str(path / 'openpsid.bin'))
        self.assertNotIn('--console-id', extra)
        self.assertEqual(prepare[1], str(base / 'vs0/vsh/shell/shell.self.elf'))
        shell = session.profile()
        self.assertEqual(sum(a.startswith('--entry=') for a in prepare), sum(len(' '.join(v).split()) for v in shell['entries'].values()))
        self.assertNotIn('--linked-application', session.shell_arguments('prepare', '', console))

    def test_play_needs_an_installed_game_on_the_card(self):
        self.firmware()
        self.console('c')
        with patch.object(session, 'tools', return_value=dict(ready=True)), patch.object(session, 'run_psvn') as run, \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(session.SessionError, 'not installed'):
                session.session('play', 'TEST00009', None)
            with self.assertRaisesRegex(session.SessionError, 'prepare it first'):
                session.session('play', 'TEST00001', None)
            run.assert_not_called()
            session.session('prepare', 'TEST00001', None)  # places it on the card
            session.session('play', 'TEST00001', None)
        self.assertEqual([call.args[0][0] for call in run.call_args_list], ['prepare', 'run'])
        with patch.object(session, 'tools', return_value=dict(ready=False, problem='no compiler')), patch.object(session, 'run_psvn') as run, \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(session.SessionError, 'no compiler'):
                session.session('play', 'TEST00001', None)
            run.assert_not_called()
            session.session('prepare', 'TEST00001', None)  # installs what is missing
            with patch.object(session.toolchain, 'supported', return_value=False), self.assertRaisesRegex(session.SessionError, 'no compiler'):
                session.session('prepare', 'TEST00001', None)

    def test_homebrew_prepares_without_the_options_of_the_shell(self):
        homebrew = next(self.root.rglob('*.self'))
        with patch.object(session.psvn, 'prepare') as prepare:
            session.run_psvn(['prepare', str(homebrew)])
        args = prepare.call_args.args[0]
        self.assertEqual([*args.module, *args.linked_application, *args.linked_module], [])

    def test_prepared_artifacts_are_current_only_with_the_same_tools(self):
        host = dict(runtime='r', compiler_sha256='c')
        shell = dict(path='vs0:app/NPXS10015/eboot.bin')

        def artifact(name, **identity):
            folder = self.local / 'prepared' / name
            folder.mkdir(parents=True)
            (folder / 'receipt.json').write_text(json.dumps(dict(identity=identity, objects={'x': 1}), indent=2))
            (folder / f'psvita-native{session.toolchain.EXECUTABLE}').write_bytes(b'x')
        game = dict(path='ux0:app/TEST00001/eboot.bin')
        artifact('old', linked_applications=[{}], linked_processes=[shell, game], runtime='older', compiler_sha256='c')
        artifact('new', linked_applications=[{}], linked_processes=[shell, game], **host)
        artifact('alone', linked_applications=[], linked_processes=[shell], runtime='older', compiler_sha256='c')
        artifact('homebrew', module='ab' * 32, **host)
        (self.local / 'prepared/half').mkdir()
        (self.local / 'prepared/half/receipt.json').write_text('{"identity": {')
        found = session.prepared(host)
        self.assertEqual({key: value['current'] for key, value in found.items()}, {'TEST00001': True, '': False, 'ab' * 32: True})
        self.assertFalse(any(value['current'] for value in session.prepared(None).values()))

    def test_saves_and_export(self):
        path = self.console('c')
        ur0_volume.install(path / 'ux0', self.local / 'ux0', 'TEST00001')
        manifest = path / 'ux0.entries'
        lines = manifest.read_text(encoding='utf-8').rstrip('\n').split('\n')
        for name in ('user', 'user/00', 'user/00/savedata', 'user/00/savedata/TEST00001'):
            lines.append(f'd 6 20 20 3 1 0 {name}')
        lines.append(f'f 6 40 50 3 {0xabc} 5 {116444736000000000 + 20_000_000} user/00/savedata/TEST00001/data.bin')
        manifest.write_bytes(('\n'.join(lines) + '\n').encode())
        (path / 'ux0' / f'{0xabc:016x}').write_bytes(b'saved')
        console = session.select_console('c')
        found = session.saves(console)
        self.assertEqual([(s['name'], s['title'], s['size'], s['files'], s['modified']) for s in found], [('TEST00001', 'Launcher Test', 5, 1, 2000)])
        session.export_save(console, 'TEST00001', self.root / 'out')
        self.assertEqual((self.root / 'out/TEST00001/data.bin').read_bytes(), b'saved')
        for name, message in (('TEST00001', 'already exists'), ('../TEST00001', 'no save'), ('OTHER0000', 'no save')):
            with self.assertRaisesRegex(session.SessionError, message):
                session.export_save(console, name, self.root / 'out')

    def test_missing_firmware_is_named(self):
        with patch.object(session, 'tools', return_value=dict(ready=False, problem='', items=[])):
            report = session.status()
        self.assertEqual((report['firmware'], report['problem']), (None, 'Firmware 3.74 is not converted yet'))

    def test_every_stage_is_translated(self):
        translated = json.loads((ROOT / 'launcher/i18n/pt_BR.json').read_text(encoding='utf-8'))
        source = (ROOT / 'launcher/src/launcher.cpp').read_text(encoding='utf-8')
        stages = set(re.findall(r"stage\('([^']+)'\)", (ROOT / 'scripts/session.py').read_text(encoding='utf-8')))
        stages |= set(re.findall(r'QStringLiteral\("([^"]+…)"\)', source)) | {'Building the runtime', 'Building the translator'}
        stages |= {f'{step} the {name}' for step in ('Downloading', 'Installing') for name in toolchain.NAMES.values()}
        self.assertGreater(len(stages), 15)
        self.assertEqual(sorted(stages - set(translated)), [])


if __name__ == '__main__':
    unittest.main()
