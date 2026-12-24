"""The self-installed tools: only pinned bytes are used, and every supported computer has its package."""
import contextlib
import hashlib
import http.server
import io
import os
from pathlib import Path
import re
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import toolchain


def llvm_archive(path):
    """The layout of the official archive: one program under several names, and much that is not needed."""
    with tarfile.open(path, 'w:xz') as archive:
        def add(name, data=b'', **fields):
            entry = tarfile.TarInfo('LLVM-1/' + name)
            entry.size, entry.mode = len(data), 0o755
            for key, value in fields.items():
                setattr(entry, key, value)
            archive.addfile(entry, io.BytesIO(data))
        shared = 'bin/clang++' + toolchain.EXECUTABLE
        add(shared, b'program')
        add(toolchain.CLANG_PROGRAM, type=tarfile.LNKTYPE, linkname='LLVM-1/' + shared)
        add('bin/lldb', b'large')
        add('lib/clang/1/include/stddef.h', b'header')


class ToolchainChecks(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        silent = contextlib.redirect_stdout(io.StringIO())
        silent.__enter__()
        self.addCleanup(silent.__exit__, None, None, None)
        for name, value in (('LOCAL', self.root), ('time', type('Clock', (), dict(sleep=staticmethod(lambda _: None), time=staticmethod(time.time))))):
            replaced = patch.object(toolchain, name, value)
            replaced.start()
            self.addCleanup(replaced.stop)

    def test_every_supported_computer_has_its_pinned_packages(self):
        hosts = set(toolchain.TARGETS)
        for name, package in toolchain.PACKAGES.items():
            for host, entry in package.items():
                if host != 'version':
                    self.assertIn(host, hosts)
                    self.assertRegex(entry['sha256'], '^[0-9a-f]{64}$')
                    self.assertRegex(entry['url'], '^https://(github.com|files.pythonhosted.org)/')
                    self.assertGreater(entry['size'], 0)
        for host in hosts - {'windows-arm64'}:  # no pinned SDL2 build there yet
            with patch.object(toolchain, 'HOST', host):
                self.assertTrue(toolchain.supported(), host)
        self.assertEqual({host for host in hosts if host not in toolchain.PACKAGES['llvm']}, {'macos-x64', 'macos-arm64'})

    def test_download_resumes_and_accepts_only_the_pinned_bytes(self):
        data = os.urandom(3 << 20)
        ranges = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                start = int((re.match(r'bytes=(\d+)-', self.headers.get('Range') or '') or [0, 0])[1])
                ranges.append(start)
                self.send_response(206 if start else 200)
                self.send_header('Content-Length', str(len(data) - start))
                self.end_headers()
                # The first transfer breaks off halfway.
                self.wfile.write(data[start:] if start or len(ranges) > 1 else data[:len(data) // 2])
                self.close_connection = True

            def log_message(self, *_):
                pass
        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        entry = dict(url=f'http://127.0.0.1:{server.server_port}/tool.bin', size=len(data), sha256=hashlib.sha256(data).hexdigest())
        toolchain.fetch(entry, self.root / 'tool.bin', 'tool')
        self.assertEqual((self.root / 'tool.bin').read_bytes(), data)
        self.assertEqual(len(ranges), 2)
        self.assertGreater(ranges[1], 0)
        with self.assertRaisesRegex(toolchain.ToolError, 'not the pinned file'):
            toolchain.fetch(dict(entry, sha256='0' * 64), self.root / 'other.bin', 'tool')
        self.assertEqual([path.name for path in self.root.iterdir()], ['tool.bin'])

    def test_tools_are_installed_once_and_whole(self):
        llvm_archive(self.root / 'llvm.tar.xz')
        data = (self.root / 'llvm.tar.xz').read_bytes()
        entry = dict(url=(self.root / 'llvm.tar.xz').as_uri(), size=len(data), sha256=hashlib.sha256(data).hexdigest())
        with patch.dict(toolchain.PACKAGES, llvm={'version': toolchain.PACKAGES['llvm']['version'], toolchain.HOST: entry}), \
                patch.object(toolchain, 'supported', return_value=True):
            folder = toolchain.install('llvm')
            self.assertEqual((folder / toolchain.CLANG_PROGRAM).read_bytes(), b'program')
            self.assertEqual({path.name for path in folder.rglob('*') if path.is_file()}, {Path(toolchain.CLANG_PROGRAM).name, 'stddef.h'})
            self.assertEqual([path.name for path in (self.root / 'tools').iterdir()], [folder.name])  # neither archive nor leftovers
            with patch.object(toolchain, 'fetch', side_effect=AssertionError):
                self.assertEqual(toolchain.install('llvm'), folder)

    def test_an_archive_cannot_leave_its_folder(self):
        with zipfile.ZipFile(self.root / 'tool.whl', 'w') as archive:
            archive.writestr('../outside', 'x')
        with self.assertRaisesRegex(toolchain.ToolError, 'leaves its folder'):
            toolchain.unpack(self.root / 'tool.whl', self.root / 'target')
        self.assertFalse((self.root / 'outside').exists())

    def test_only_old_leftovers_are_removed(self):
        for name in ('.new-old', '.new-current', 'kept'):
            (self.root / name).mkdir()
        os.utime(self.root / '.new-old', (0, 0))
        os.utime(self.root / 'kept', (0, 0))
        toolchain.discard_leftovers(self.root)
        self.assertEqual({path.name for path in self.root.iterdir()}, {'.new-current', 'kept'})

    def test_the_runtime_has_the_files_the_tests_are_built_from(self):
        text = (toolchain.ROOT / 'CMakeLists.txt').read_text(encoding='utf-8')
        listed = re.search(r'add_library\(psvn_runtime STATIC([^)]*)\)', text)[1]
        own = {name for name in listed.split() if name.startswith('src/')}
        built = {path.relative_to(toolchain.ROOT).as_posix() for path, _ in toolchain.units(toolchain.RUNTIME)}
        self.assertEqual({name for name in built if name.startswith('src/')}, own)
        for library in ('libatrac9', 'libxaac', 'openh264'):
            self.assertTrue(any(name.startswith(f'third_party/{library}/') for name in built), library)


if __name__ == '__main__':
    unittest.main()
