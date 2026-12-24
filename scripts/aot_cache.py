"""Verified, console-independent native object reuse during offline preparation."""
import hashlib
import json
import os
import shutil
from pathlib import Path
import tempfile


class CacheError(OSError):
    pass


def path_order(path):
    """One order of files on every system: only Windows ignores the case when it compares paths. Module addresses depend on it."""
    return [part.lower() for part in path.parts],path.parts


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


def bounded(root,path):
    if not path.resolve().is_relative_to(root.resolve()):
        raise CacheError('native cache path escapes its owned directory')


def replace_link(source,target):
    descriptor,name=tempfile.mkstemp(prefix='.l-',dir=target.parent)
    os.close(descriptor);temporary=Path(name);temporary.unlink()
    try:
        try:os.link(source,temporary)
        except OSError:shutil.copyfile(source,temporary)
        temporary.replace(target)
    finally:temporary.unlink(missing_ok=True)


def compile_cached(source,target,cache,identity,compile_object):
    source_hash=digest(source)
    key=hashlib.sha256(json.dumps(identity,sort_keys=True).encode()+b'\0'+source.name.encode()+b'\0'+source_hash.encode()).hexdigest()
    cache.mkdir(parents=True,exist_ok=True);entry=cache/key;bounded(cache,entry)
    receipt=entry/'receipt.json';binary=entry/'object.obj';record=None
    bounded(cache,receipt);bounded(cache,binary)
    try:
        if receipt.stat().st_size<=65536 and 0<binary.stat().st_size<=512*1024*1024:
            candidate=json.loads(receipt.read_text(encoding='utf-8'))
            if candidate['identity']==identity and candidate['source_sha256']==source_hash and candidate['object_sha256']==digest(binary):record=candidate
    except (OSError,ValueError,KeyError,TypeError):pass
    if record is not None:
        try:
            replace_link(binary,target)
        except OSError:
            # An unavailable cache still supports ordinary offline compilation.
            pass
        else:
            if digest(target)!=record['object_sha256'] or digest(source)!=source_hash:raise CacheError('native cache inputs changed during reuse')
            return dict(record,key=key,cache_hit=True)
    descriptor,name=tempfile.mkstemp(prefix='.o-',suffix='.obj',dir=target.parent)
    os.close(descriptor);temporary=Path(name)
    stage=None
    try:
        compile_object(source,temporary)
        if digest(source)!=source_hash:raise CacheError('native source changed during compilation')
        if not 0<temporary.stat().st_size<=512*1024*1024:raise CacheError('native object exceeds preparation budget')
        record=dict(identity=identity,source_sha256=source_hash,object_sha256=digest(temporary))
        stage=Path(tempfile.mkdtemp(prefix='.p-',dir=cache));bounded(cache,stage)
        try:
            try:os.link(temporary,stage/'object.obj')
            except OSError:shutil.copyfile(temporary,stage/'object.obj')
            (stage/'receipt.json').write_text(json.dumps(record,sort_keys=True)+'\n',encoding='utf-8')
            try:stage.rename(entry)
            except OSError:
                if not entry.is_dir():raise
        except OSError:
            pass
        temporary.replace(target)
        return dict(record,key=key,cache_hit=False)
    finally:
        temporary.unlink(missing_ok=True)
        if stage is not None and stage.exists():
            bounded(cache,stage)
            for filename in ('object.obj','receipt.json'):(stage/filename).unlink(missing_ok=True)
            stage.rmdir()
