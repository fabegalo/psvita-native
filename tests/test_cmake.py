"""A damaged offline archive or an older build must not enter the release."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import bootstrap_cmake
import package


class CMakeTests(unittest.TestCase):
    def test_bad_offline_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            archive = cache / f'cmake-{bootstrap_cmake.VERSION}-{bootstrap_cmake.host_asset()}'
            archive.write_bytes(b'invalid')
            with self.assertRaisesRegex(RuntimeError, 'SHA-256 mismatch'):
                bootstrap_cmake.ensure_cmake(cache)
            self.assertEqual(list(cache.iterdir()), [archive])

    def test_package_rejects_other_cmake_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'CMakeCache.txt').write_text(
                'CMAKE_BUILD_TYPE:STRING=Release\nQt6_DIR:PATH=qt\n'
                'CMAKE_CACHE_MAJOR_VERSION:INTERNAL=3\nCMAKE_CACHE_MINOR_VERSION:INTERNAL=31\n'
                'CMAKE_CACHE_PATCH_VERSION:INTERNAL=12\n', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'configured with CMake'):
                package.launcher(root, root)
