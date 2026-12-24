"""Offline conversion/inventory of an extracted user firmware; never executes it.

Use the separately downloaded, pinned sceutils wheels in --tools. No tool code,
keys, originals or converted modules are redistributed by this project.
"""
import argparse
import hashlib
import io
import json
import re
from pathlib import Path, PurePosixPath
import stat
import struct
import sys
import zipfile

import aot_cache
import psvn
import toolchain

# The files toolchain.json pins for this Python.
SOURCES = {toolchain.filename(entry): entry for entry in (toolchain.PACKAGES[name].get(toolchain.interpreter()) for name in ('sceutils', 'pycryptodomex')) if entry}
WHEELS = {name: entry['sha256'] for name, entry in SOURCES.items()}


def converted(path):
    """Modules, and the main executable of an application, which carries no SELF suffix."""
    return path.suffix.lower() in ('.self', '.suprx', '.skprx') or path.name.lower() == 'eboot.bin'


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def verify_tools(folder):
    packages = folder / 'packages'
    for name, expected in WHEELS.items():
        wheel = folder / 'wheels' / name
        if digest(wheel) != expected:
            raise psvn.ContentError(f'tool wheel integrity mismatch: {name}')
        with zipfile.ZipFile(wheel) as archive:
            for entry in archive.infolist():
                target = (packages / entry.filename).resolve()
                if not target.is_relative_to(packages.resolve()):
                    raise psvn.ContentError('tool archive path escapes packages')
                if not entry.is_dir() and target.read_bytes() != archive.read(entry):
                    raise psvn.ContentError(f'unpacked tool mismatch: {entry.filename}')
    return packages


def optional_auth_info(data):
    """Read the two 256-bit permission records from decrypted SELF metadata."""
    result={};offset=0;types=set()
    while offset<len(data):
        kind,size,more=struct.unpack('<IIQ',psvn.span(data,offset,16))
        if kind in types or size<16 or size%16 or more not in (0,1):
            raise psvn.ContentError('invalid SELF optional metadata record')
        types.add(kind);payload=psvn.span(data,offset+16,size-16);offset+=size
        if bool(more)!=(offset<len(data)):raise psvn.ContentError('SELF optional metadata chain mismatch')
        if kind in (1,3):
            if len(payload)!=32:raise psvn.ContentError('unsupported SELF permission layout')
            result['capability' if kind==1 else 'attribute']=payload
    if len(result)!=2:raise psvn.ContentError('SELF permission record missing')
    return result


def process_auth_info(data,tools,license_key=None):
    """Decrypt only offline, using the same immutable tools as module inventory.
    An application SELF also needs the key of its installed licence."""
    packages=verify_tools(tools);sys.path.insert(0,str(packages))
    from sceutils import keys
    from sceutils.scetypes import SceHeader,SelfType,KeyType,MetadataInfo,MetadataHeader
    from Cryptodome.Cipher import AES
    keys.use_keys('keys_external.py')
    psvn.self_auth_id(data);header=SceHeader.unpack(io.BytesIO(data))
    app=psvn.u64(data,0x38);version=psvn.u64(data,app+16);kind=SelfType(psvn.u32(data,app+12))
    if (kind==SelfType.APP)!=(license_key is not None):raise psvn.ContentError('only an application SELF takes a licence key')
    if not 0<header.header_length<=1024*1024:raise psvn.ContentError('SELF metadata exceeds header budget')
    encrypted=psvn.span(data,header.metadata_offset+48,header.header_length-header.metadata_offset-48)
    if len(encrypted)<96 or len(encrypted)%16:raise psvn.ContentError('invalid encrypted SELF metadata size')
    key,iv=keys.SCE_KEYS.get(KeyType.METADATA,header.sce_type,version,header.key_revision,kind)
    first=encrypted[:64]
    if license_key is not None:
        npdrm,vector=keys.SCE_KEYS.get(KeyType.NPDRM,header.sce_type,version,int(header.key_revision>=2),kind)
        first=AES.new(AES.new(npdrm,AES.MODE_CBC,vector).decrypt(license_key),AES.MODE_CBC,vector).decrypt(first)
    info=MetadataInfo.unpack(AES.new(key,AES.MODE_CBC,iv).decrypt(first))
    decoded=AES.new(info.key,AES.MODE_CBC,info.iv).decrypt(encrypted[64:])
    metadata=MetadataHeader.unpack(psvn.span(decoded,0,32))
    if metadata.section_count>32 or metadata.key_count>1024:raise psvn.ContentError('SELF metadata table exceeds budget')
    start=32+metadata.section_count*48+metadata.key_count*16
    return optional_auth_info(psvn.span(decoded,start,metadata.opt_header_size))


def bootimage_entries(elf,info):
    """Read the exported bootfs directory, never scan payload bytes for ELF magic."""
    entries=[symbol['address'] for library in info['exports'] if library['library']==0x17e65bd7
             for symbol in library['symbols'] if symbol['nid']==0x9c08e88a and symbol['kind']=='variable']
    if len(entries)!=1:raise psvn.ContentError('bootimage directory export missing or ambiguous')
    def offset(address,size):
        matches=[s['offset']+address-s['address'] for s in info['segments']
                 if s['flags']&4 and s['address']<=address and address+size<=s['address']+s['filesz']]
        if len(matches)!=1:raise psvn.ContentError('bootimage directory range outside file-backed memory')
        return matches[0]
    header=offset(entries[0],8);count=psvn.u32(elf,header);table=psvn.u32(elf,header+4)
    if not 0<count<=128:raise psvn.ContentError('bootimage directory count outside budget')
    directory=offset(table,count*12);names=set();ranges=[];result=[]
    for index in range(count):
        item=directory+index*12;name_address=psvn.u32(elf,item);address=psvn.u32(elf,item+4);size=psvn.u32(elf,item+8)
        name=bytearray()
        for n in range(256):
            value=elf[offset(name_address+n,1)]
            if not value:break
            name.append(value)
        else:raise psvn.ContentError('unterminated bootimage path')
        try:name=name.decode('ascii')
        except UnicodeError as exc:raise psvn.ContentError('invalid bootimage path encoding') from exc
        if not re.fullmatch(r'os0:[A-Za-z0-9_./-]+',name):raise psvn.ContentError('unsupported bootimage device/path')
        relative=PurePosixPath(name[4:])
        if not relative.parts or relative.is_absolute() or any(p in ('.','..') for p in name[4:].split('/')) or relative.as_posix()!=name[4:]:
            raise psvn.ContentError('bootimage path traversal/noncanonical path')
        if any(p.endswith('.') or p.split('.')[0].upper() in {'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))} for p in relative.parts):
            raise psvn.ContentError('bootimage path is not representable on the host')
        canonical=relative.as_posix().casefold()
        if canonical in names:raise psvn.ContentError('duplicate bootimage path')
        names.add(canonical)
        if not 0<size<=256*1024*1024:raise psvn.ContentError('bootimage payload outside module budget')
        start=offset(address,size)
        if any(start<end and previous<start+size for previous,end in ranges):raise psvn.ContentError('overlapping bootimage payloads')
        ranges.append((start,start+size));payload=psvn.span(elf,start,size)
        _,metadata=psvn.inspect(payload,inventory=True)
        result.append((Path('os0')/relative,payload,metadata))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--pup', type=Path, required=True)
    args = parser.parse_args()
    if args.source.is_symlink() or getattr(args.source.lstat(), 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise psvn.ContentError('firmware root reparse point unsupported')
    source = args.source.resolve(strict=True)
    if not source.is_relative_to((psvn.ROOT / 'firmware').resolve()):
        raise psvn.ContentError('select extracted originals inside firmware/')
    packages = verify_tools(args.tools.resolve())
    sys.path.insert(0, str(packages))
    from sceutils import keys, self2elf
    keys.use_keys('keys_external.py')
    target = psvn.LOCAL / 'firmware' / digest(args.pup)
    target.mkdir(parents=True, exist_ok=True)
    record = dict(pup_sha256=digest(args.pup), source=str(source), tools=WHEELS,
                  status='offline conversion and inventory; no firmware executed', files=[], modules=[])
    for path in sorted(source.rglob('*'), key=aot_cache.path_order):
        if path.is_symlink() or getattr(path.lstat(), 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise psvn.ContentError('firmware links/reparse points unsupported')
        if not path.is_file():
            continue
        relative = path.relative_to(source)
        record['files'].append(dict(path=relative.as_posix(), sha256=digest(path), size=path.stat().st_size))
        if not converted(path):
            continue
        out = target / (relative.as_posix() + '.elf')
        out.parent.mkdir(parents=True, exist_ok=True)
        module = dict(path=relative.as_posix(), original_sha256=record['files'][-1]['sha256'])
        try:
            if path.stat().st_size > 256*1024*1024:
                raise psvn.ContentError('module expansion/import budget exceeded')
            with path.open('rb') as inf, out.open('wb') as outf:
                self2elf(inf, outf, silent=True)
            if out.stat().st_size > 256*1024*1024:
                raise psvn.ContentError('converted module over budget')
            module['elf_sha256'] = digest(out)
            _, module['inventory'] = psvn.inspect(out.read_bytes(), inventory=True)
        except (ValueError, OSError, KeyError, IndexError, EOFError) as exc:
            module['blocker'] = str(exc)
        record['modules'].append(module)
        if module.get('inventory',{}).get('name')=='SceKernelBootimage':
            for embedded,payload,metadata in bootimage_entries(out.read_bytes(),module['inventory']):
                relative=Path('bootimage')/embedded
                destination=(target/(relative.as_posix()+'.elf')).resolve()
                if not destination.is_relative_to(target.resolve()):raise psvn.ContentError('bootimage output escapes firmware derivatives')
                destination.parent.mkdir(parents=True,exist_ok=True);destination.write_bytes(payload)
                record['modules'].append(dict(path=relative.as_posix(),container=module['path'],
                    container_elf_sha256=module['elf_sha256'],elf_sha256=hashlib.sha256(payload).hexdigest(),inventory=metadata))
    providers = {}
    for module in record['modules']:
        for library in module.get('inventory', {}).get('exports', []):
            for symbol in library['symbols']:
                providers.setdefault((library['library'], symbol['nid']), []).append(module['path'])
    for module in record['modules']:
        info = module.get('inventory', {})
        imports = info.get('imports', []) + info.get('variable_imports', [])
        module['unresolved_symbols'] = [dict(library=i['library'], nid=i['nid']) for i in imports
                                       if (i['library'], i['nid']) not in providers]
    receipt = target / 'inventory.json'
    receipt.write_text(json.dumps(record, indent=2)+'\n', encoding='utf-8')
    print(f'Inventoried {len(record["files"])} files, {len(record["modules"])} modules: {receipt}')
    shell = next((m for m in record['modules'] if m['path'] == 'vs0/vsh/shell/shell.self'), None)
    if shell:
        info = shell.get('inventory', {})
        print(json.dumps(dict(shell=info.get('name'), functions=len(info.get('imports', [])),
                              variables=len(info.get('variable_imports', [])),
                              unresolved=len(shell['unresolved_symbols']),
                              blockers=info.get('execution_blockers', [])+([shell['blocker']] if 'blocker' in shell else []))))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError) as exc:
        print(f'PSVN_BLOCKED: {exc}', file=sys.stderr)
        sys.exit(3)
