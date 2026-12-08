"""Offline object integrity and reuse; no guest execution is certified here."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import aot_cache


class NativeObjectCacheChecks(unittest.TestCase):
    def test_reuse_rejects_changed_inputs_and_corruption(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'native.cpp';target=root/'native.obj';cache=root/'cache'
            source.write_bytes(b'original');calls=[]
            def compile_object(src,dest):
                calls.append(src.read_bytes());dest.write_bytes(b'object:'+src.read_bytes())
            identity={'compiler':'one','headers':'one'}
            first=aot_cache.compile_cached(source,target,cache,identity,compile_object)
            self.assertFalse(first['cache_hit'])
            second=aot_cache.compile_cached(source,target,cache,identity,compile_object)
            self.assertTrue(second['cache_hit']);self.assertEqual(len(calls),1)
            # Fresh compilation atomically replaces a local hard link, preserving old variants.
            previous=root/'previous.obj';aot_cache.replace_link(target,previous)
            source.write_bytes(b'changed')
            third=aot_cache.compile_cached(source,target,cache,identity,compile_object)
            self.assertFalse(third['cache_hit']);self.assertEqual(previous.read_bytes(),b'object:original')
            self.assertEqual((cache/first['key']/'object.obj').read_bytes(),b'object:original')
            fourth=aot_cache.compile_cached(source,target,cache,dict(identity,compiler='two'),compile_object)
            self.assertFalse(fourth['cache_hit']);self.assertNotEqual(third['key'],fourth['key'])
            (cache/fourth['key']/'object.obj').write_bytes(b'corrupt')
            repaired=aot_cache.compile_cached(source,target,cache,dict(identity,compiler='two'),compile_object)
            self.assertFalse(repaired['cache_hit']);self.assertEqual(target.read_bytes(),b'object:changed')
            self.assertEqual(len(calls),4)

    def test_source_changed_during_compilation_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'native.cpp';target=root/'native.obj'
            source.write_bytes(b'before');target.write_bytes(b'previous')
            def compile_object(src,dest):
                dest.write_bytes(b'object');src.write_bytes(b'after')
            with self.assertRaisesRegex(aot_cache.CacheError,'source changed'):
                aot_cache.compile_cached(source,target,root/'cache',{},compile_object)
            self.assertEqual(target.read_bytes(),b'previous')
            self.assertFalse(list(root.glob('.o-*')))

    def test_path_outside_owned_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            with self.assertRaises(aot_cache.CacheError):aot_cache.bounded(root/'cache',root/'other')
