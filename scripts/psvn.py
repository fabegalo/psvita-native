"""Read-only Vita import and offline native preparation. No runtime compiler path."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import re
import shutil
from pathlib import Path
import struct
import subprocess
import sys
import time
import zlib
import relocation
import aot_cache
import usse

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / '.local'


class ContentError(ValueError):
    pass


def span(data, offset, length):
    if offset < 0 or length < 0 or offset > len(data) or length > len(data)-offset:
        raise ContentError(f'truncated range: {offset:#x}+{length:#x}')
    return data[offset:offset+length]


def u16(data, off):
    return struct.unpack('<H', span(data, off, 2))[0]


def u32(data, off):
    return struct.unpack('<I', span(data, off, 4))[0]


def u64(data, off):
    return struct.unpack('<Q', span(data, off, 8))[0]


def plain_elf(data):
    if data[:4] != b'SCE\0':
        return data
    if u32(data, 4) != 3:
        raise ContentError('unsupported SELF version')
    elf_off, ph_off, seg_off = (u64(data, p) for p in (0x40, 0x48, 0x58))
    header = span(data, elf_off, 52)
    if header[:7] != b'\x7fELF\x01\x01\x01':
        raise ContentError('SELF is not ELF32 little-endian version 1')
    n, entsize = u16(header, 44), u16(header, 42)
    if not 0 < n <= 32 or entsize != 32:
        raise ContentError('unsupported SELF segment table')
    expected = u64(data, 0x18)
    if expected > 256*1024*1024 or expected < 52:
        raise ContentError('SELF expansion exceeds 256 MiB import budget')
    out = bytearray(expected)
    out[:52] = header
    table = span(data, ph_off, n*32)
    dst_ph = u32(header, 28)
    span(out, dst_ph, len(table))
    out[dst_ph:dst_ph+len(table)] = table
    for i in range(n):
        p = table[i*32:(i+1)*32]
        off, size = u32(p, 4), u32(p, 16)
        at = seg_off + i*32
        stored, length, compression, encryption = (u64(data, at+j*8) for j in range(4))
        if encryption != 2:
            raise ContentError(f'encrypted SELF segment {i}; provide an authorized decrypted module')
        if not size:
            continue
        src = span(data, stored, length)
        span(out, off, size)
        if compression == 2:
            decoder = zlib.decompressobj()
            src = decoder.decompress(src, size+1)
            if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
                raise ContentError('invalid or oversized SELF zlib stream')
        elif compression != 1:
            raise ContentError('unknown SELF compression')
        if len(src) != size:
            raise ContentError('SELF expanded size mismatch')
        out[off:off+size] = src
    # SELF often omits non-loadable debug sections. Do not claim those bytes exist.
    struct.pack_into('<I', out, 32, 0)
    struct.pack_into('<HHH', out, 46, 0, 0, 0)
    return bytes(out)


def inspect(data, inventory=False):
    elf = plain_elf(data)
    span(elf, 0, 52)
    if elf[:7] != b'\x7fELF\x01\x01\x01' or u16(elf, 18) != 40 or u32(elf, 20) != 1:
        raise ContentError('requires ELF32 little-endian ARM version 1')
    kind = u16(elf, 16)
    if kind not in (2, 0xfe04):
        raise ContentError(f'unsupported ELF type {kind:#x}')
    phoff, n = u32(elf, 28), u16(elf, 44)
    if u16(elf, 40) != 52 or u16(elf, 42) != 32 or not 0 < n <= 32:
        raise ContentError('invalid ELF header or program header count/size')
    span(elf, phoff, n*32)
    segments = []
    blockers = []
    relocations = []
    for i in range(n):
        p = phoff+i*32
        typ, off, va, _, size, mem, flags, align = struct.unpack('<8I', span(elf,p,32))
        span(elf,off,size)
        if typ != 1:
            if typ == 0x60000000:
                relocations.append(dict(offset=off,size=size,flags=flags))
            continue
        if size > mem or va+mem > 0x100000000 or mem > 128*1024*1024:
            raise ContentError('invalid LOAD file/memory size')
        # SCE VELF packs file segments independently of their virtual alignment.
        if align and (align & (align-1) or (kind == 2 and (off-va) % align)):
            raise ContentError('invalid LOAD alignment')
        if flags & 3 == 3:
            raise ContentError('unsupported executable permissions')
        # Modulemgr 3.74 0x8100082a..0x81000836 retains the low byte and bits 20..26;
        # VELF bit 27 has no mapped permission/segment field. Preserve it in the inventory.
        allowed=0x08000007 if kind==0xfe04 else 7
        if kind==0xfe04 and flags&7==5:allowed|=0x07f00000
        if flags & ~allowed:
            if not inventory:raise ContentError(f'unsupported segment attributes {flags:#x}')
            blockers.append(f'unsupported segment attributes {flags:#x}')
        if any(va < s['address']+s['size'] and s['address'] < va+mem for s in segments):
            raise ContentError('overlapping LOAD segments')
        segments.append(dict(address=va,size=mem,flags=flags,offset=off,filesz=size,program_header=i))
    code = [s for s in segments if s['flags'] & 1]
    if len(code) != 1:
        raise ContentError('one executable segment supported; multiple segments require explicit AOT support')
    def va(address, length):
        for s in segments:
            if address >= s['address'] and address+length <= s['address']+s['filesz']:
                return span(elf,s['offset']+address-s['address'],length)
        raise ContentError(f'unbacked module pointer {address:#x}+{length:#x}')
    entry = u32(elf,24)
    imports = []
    variable_imports = []
    libraries = []
    exports = []
    name = 'ARM-ELF'
    tls = dict(address=0,filesz=0,size=0)
    if kind != 2:
        index, rel = entry>>30, entry & 0x3fffffff
        s=next((s for s in segments if s['program_header']==index),None)
        if s is None:
            raise ContentError('invalid module-info segment index')
        mi = va(s['address']+rel, 0x5c)
        name = mi[4:31].split(b'\0',1)[0].decode('ascii','strict')
        start = u32(mi,0x44)
        if start == 0xffffffff:
            if not inventory:raise ContentError('module has no start entry; dependency loading required')
            blockers.append('module has no start entry; dependency loading required')
            entry=None
        else:entry = s['address']+start
        tls = dict(address=u32(mi,0x38),filesz=u32(mi,0x3c),size=u32(mi,0x40))
        if tls['filesz']>tls['size']:raise ContentError('invalid TLS template size')
        if tls['size']:blockers.append('static module TLS template binding not implemented')
        p,end=u32(mi,0x24),u32(mi,0x28)
        if p>end or end>s['filesz']:raise ContentError('out-of-range export table')
        while p<end:
            raw=va(s['address']+p,32)
            if raw[0]!=32 or end-p<32:raise ContentError('unsupported export entry size')
            nf,nv,nt=u16(raw,6),u16(raw,8),u16(raw,10)
            count=nf+nv+nt
            nids=va(u32(raw,24),count*4) if count else b''
            addresses=va(u32(raw,28),count*4) if count else b''
            exports.append(dict(library=u32(raw,16),symbols=[
                dict(nid=u32(nids,j*4),address=u32(addresses,j*4),
                     kind='function' if j<nf else 'variable' if j<nf+nv else 'tls')
                for j in range(count)]))
            p+=32
        starts=[symbol['address'] for library in exports if library['library']==0 for symbol in library['symbols']
                if symbol['nid']==0x935cd196 and symbol['kind']=='function']
        if len(starts)>1:raise ContentError('duplicate module-start export')
        if starts:
            if entry is None or (starts[0]&~1)!=(entry&~1):raise ContentError('module-start export disagrees with module-info offset')
            entry=starts[0]
        p,end = u32(mi,0x2c),u32(mi,0x30)
        if p>end or end>s['filesz']:
            raise ContentError('inverted/out-of-range import table')
        while p<end:
            raw=va(s['address']+p,4)
            size=u16(raw,0)
            if size not in (0x24,0x34) or size>end-p:
                raise ContentError('invalid import entry size')
            raw=va(s['address']+p,size)
            nf=u16(raw,6)
            nv,nt=(u32(raw,8),0) if size==0x24 else (u16(raw,8),u16(raw,10))
            if nv or nt:
                if not inventory:raise ContentError('variable/TLS imports require provider binding support')
                blockers.append('variable/TLS imports require provider binding support')
            lib_off=0xc if size==0x24 else 0x10
            lib=u32(raw,lib_off)
            libraries.append(dict(library=lib,functions=nf,variables=nv,tls_variables=nt))
            if inventory:
                for count,nid_at,entry_at,category in ((nv,0x1c if size==0x24 else 0x24,0x20 if size==0x24 else 0x28,'variable'),(nt,0x2c,0x30,'tls')):
                    if not count:continue
                    nids=va(u32(raw,nid_at),count*4)
                    entries=va(u32(raw,entry_at),count*4)
                    variable_imports.extend(dict(library=lib,nid=u32(nids,j*4),entry=u32(entries,j*4),kind=category) for j in range(count))
            no=0x14 if size==0x24 else 0x1c
            nids,stubs=(va(u32(raw,no),nf*4),va(u32(raw,no+4),nf*4)) if nf else (b'',b'')
            for j in range(nf):
                address=u32(stubs,j*4)
                if not any(t['flags']&1 and t['address']<=address<t['address']+t['filesz'] for t in code):
                    raise ContentError('import stub outside executable segment')
                imports.append(dict(address=address,library=lib,nid=u32(nids,j*4)))
            p+=size
    if entry is not None and not any(s['flags']&1 and s['address'] <= (entry&~1) < s['address']+s['filesz'] for s in segments):
        raise ContentError('entry is not executable')
    return elf, dict(name=name,entry=entry,segments=segments,imports=imports,variable_imports=variable_imports,tls=tls,
                     import_libraries=libraries,exports=exports,relocations=relocations,execution_blockers=sorted(set(blockers)),
                     relocation_policy='retain linked virtual addresses; relocation to another base unsupported')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=['import','inspect','prepare','run'])
    parser.add_argument('source',type=Path)
    parser.add_argument('--seconds',type=int,default=10)
    parser.add_argument('--input-replay',type=Path)
    parser.add_argument('--process-budget',choices=['unspecified','full-game','other'],default='unspecified',help='run context: current process budget descriptor class; memory reservations are not yet implemented')
    parser.add_argument('--startup-context',choices=['unspecified','direct-entry'],default='unspecified',help='fresh direct entry supplies a zero wakeup factor before module startup')
    parser.add_argument('--module',type=Path,action='append',default=[],help='original dependency prepared offline in the same console')
    parser.add_argument('--system-module',action='append',default=[],metavar='ID=PATH',help='register an audited system-module ID for demand start; PATH must also be supplied with --module')
    parser.add_argument('--registry-defaults',type=Path,help='verified offline registry-default manifest; unresolved settings still stop')
    parser.add_argument('--product-code',type=lambda value:int(value,0),default=0x104,help='retail SBL product code of the console profile; selects the RegMgr region overlay when the store is created (maintainer choice: 0x104, UC2)')
    parser.add_argument('--clock-store',type=Path,default=LOCAL/'consoles/pch-1000/clock.txt',help='persistent console RTC offset (D11), created at 0 on first run')
    parser.add_argument('--clock-start',type=int,help='pin the console RTC UTC tick (microseconds since 0001-01-01) at session start, for reproducible replays')
    parser.add_argument('--registry-store',type=Path,default=LOCAL/'consoles/pch-1000/registry.txt',help='persistent console registry (D10), created from the verified defaults on first run')
    parser.add_argument('--idstorage',type=Path,default=LOCAL/'consoles/pch-1000/idstorage',help='read-only console IdStorage (D12): leaves.txt plus imported 512-byte leaves')
    parser.add_argument('--emmc',type=Path,default=LOCAL/'consoles/pch-1000/emmc',help='read-only console internal partition map (D14): partitions.txt with partitions declared absent')
    parser.add_argument('--media',type=Path,default=LOCAL/'consoles/pch-1000/media',help='console removable-media slots (D13): slots.txt with slots declared empty')
    parser.add_argument('--sa0',type=Path,help='read-only installed sa0 directory under firmware/ (D19)')
    parser.add_argument('--vs0',type=Path,help='read-only vs0 RCO resources from the selected firmware inventory (D30)')
    parser.add_argument('--power-callback-state',type=lambda value:int(value,0),
                        help='measured ScePower startup status AND global mask before process filtering (D29)')
    parser.add_argument('--firmware-inventory',type=Path,help='bind original SELF process metadata to the exact converted root ELF')
    parser.add_argument('--entry',type=lambda value:int(value,0),action='append',default=[],help='additional exact guest PC/mode prepared offline after an AOT miss')
    parser.add_argument('--shader',type=lambda value:int(value,0),action='append',default=[],metavar='ADDRESS',help='prepare the GXP image at this relocated guest address offline')
    args=parser.parse_args()
    if args.shader and args.command not in ('prepare','run'):raise ContentError('--shader requires prepare or run')
    if args.command!='run' and args.process_budget!='unspecified':raise ContentError('process budget class is a run context option')
    if args.command!='run' and args.startup_context!='unspecified':raise ContentError('startup context is a run option')
    if args.power_callback_state is not None and (args.command!='run' or not 0<=args.power_callback_state<=0xffffffff):
        raise ContentError('--power-callback-state requires run and an unsigned 32-bit measurement')
    if not args.source.is_file():
        raise ContentError('input file missing')
    with args.source.open('rb') as f:
        magic=f.read(8)
    if magic[:4]==b'\x7fPKG' or magic[:5]==b'SCEUF':
        inspect_container(args)
        return
    if args.source.stat().st_size>256*1024*1024:
        raise ContentError('module missing or over import budget')
    original=args.source.read_bytes()
    digest=hashlib.sha256(original).hexdigest()
    elf,info=inspect(original,inventory=True)
    if magic[:4]==b'SCE\0':info['auth_id']=self_auth_id(original)
    info.update(sha256=digest,source=str(args.source.resolve()),profile='PCH-1000')
    if args.command=='inspect':
        print(json.dumps(info,indent=2));return
    catalog=LOCAL/'catalog';catalog.mkdir(parents=True,exist_ok=True)
    (catalog/(digest+'.json')).write_text(json.dumps(info,indent=2)+'\n',encoding='utf-8')
    if args.command=='import':
        print(f'Imported {info["name"]}: {digest}');return
    prepare(args,elf,info)


def inspect_container(args):
    initial=args.source.stat()
    with args.source.open('rb') as f:
        head=f.read(4096)
        package=None
        if head[:4]==b'\x7fPKG':
            import pkg_metadata
            try:
                package=pkg_metadata.inspect_package(f,head,initial.st_size)
            except (pkg_metadata.PackageError,UnicodeError) as exc:
                raise ContentError(str(exc)) from exc
        f.seek(0)
        digest=hashlib.file_digest(f,'sha256').hexdigest()
    final=args.source.stat()
    if (initial.st_size,initial.st_mtime_ns)!=(final.st_size,final.st_mtime_ns):
        raise ContentError('input changed while hashing')
    info=dict(source=str(args.source.resolve()),sha256=digest,size=initial.st_size,
              status='identified container; signature and executable payload not verified')
    if package is not None:
        info.update(package)
    else:
        count=u64(head,0x18)
        if not 0<count<=128:raise ContentError('unsupported PUP entry count')
        info.update(format='Vita PUP',entries=[])
        with args.source.open('rb') as f:
            f.seek(0x80);table=f.read(count*32)
            for i in range(count):
                ident,off,size,flags=struct.unpack('<4Q',span(table,i*32,32))
                if off>initial.st_size or size>initial.st_size-off:raise ContentError('PUP entry outside file')
                info['entries'].append(dict(id=ident,offset=off,size=size,flags=flags))
                if ident==0x100:
                    f.seek(off);info['version']=f.read(min(size,128)).rstrip(b'\0\r\n').decode('ascii','strict')
    if args.command=='import':
        catalog=LOCAL/'catalog';catalog.mkdir(parents=True,exist_ok=True)
        (catalog/(digest+'.json')).write_text(json.dumps(info,indent=2)+'\n',encoding='utf-8')
        print(f'Cataloged {info["format"]}: {digest}; payload not prepared')
    elif args.command=='inspect':print(json.dumps(info,indent=2))
    else:raise ContentError(f'{info["format"]} payload preparation is not implemented; no executable content claimed')


def self_auth_id(data):
    if data[:4]!=b'SCE\0' or u32(data,4)!=3:raise ContentError('process metadata requires SELF version 3')
    address=u64(data,0x38);span(data,address,32)
    if address<0x80 or address+32>u64(data,0x10):raise ContentError('SELF application info outside header')
    return u64(data,address)


def firmware_process(path,metadata):
    if not path.is_file() or path.stat().st_size>32*1024*1024:raise ContentError('firmware inventory outside budget')
    raw=path.read_bytes()
    try:
        record=json.loads(raw)
        matches=[entry for entry in record['modules'] if entry.get('elf_sha256')==metadata['sha256'] and (path.parent/(entry['path']+'.elf')).resolve()==Path(metadata['source']).resolve()]
        if len(matches)!=1:raise ContentError('firmware inventory does not bind one exact root ELF')
        root=Path(record['source']).resolve(strict=True);original=(root/matches[0]['path']).resolve(strict=True)
        if not root.is_relative_to((ROOT/'firmware').resolve()) or not original.is_relative_to(root) or original.stat().st_size>256*1024*1024:raise ContentError('original SELF path/size outside firmware input contract')
        data=original.read_bytes();digest=hashlib.sha256(data).hexdigest()
        if digest!=matches[0]['original_sha256']:raise ContentError('original SELF identity mismatch')
        import firmware_inventory
        permissions=firmware_inventory.process_auth_info(data,LOCAL/'tools'/'sceutils')
        return dict(auth_id=self_auth_id(data),**{key:list(value) for key,value in permissions.items()},self_sha256=digest,inventory_sha256=hashlib.sha256(raw).hexdigest())
    except (ValueError,KeyError,TypeError) as exc:raise ContentError(f'invalid firmware process metadata: {exc}') from exc


def bundle(elf,info,paths):
    variable_blocker='variable/TLS imports require provider binding support'
    bad=[b for b in info['execution_blockers'] if b!=variable_blocker]
    if bad:raise ContentError(f'{info["name"]}: '+', '.join(bad))
    try:
        elf,count,entries=relocation.relocate(elf,info,min(s['address'] for s in info['segments']))
    except relocation.RelocationError as exc:raise ContentError(f'{info["name"]}: {exc}') from exc
    elf,checked=inspect(elf,inventory=True)
    try:elf,references=relocation.bind_function_references(elf,checked)
    except relocation.RelocationError as exc:raise ContentError(f'{info["name"]}: {exc}') from exc
    entries=entries+references
    checked.update({k:info[k] for k in ('sha256','source','profile','auth_id') if k in info})
    checked.update(relocation_count=count,relocation_policy='SCE relocations validated/applied offline at prepared LOAD addresses')
    checked['relocation_entries']=entries
    info=checked
    modules=[(elf,info)]
    base=max(0x82000000,(max(relocation.reservation_end(s) for s in info['segments'])+65535)&~65535)
    for path in paths:
        if not path.is_file() or path.stat().st_size>256*1024*1024:raise ContentError('dependency missing or over module budget')
        original=path.read_bytes();data,metadata=inspect(original,inventory=True)
        bad=[b for b in metadata['execution_blockers'] if b not in ('module has no start entry; dependency loading required',variable_blocker)]
        if bad:raise ContentError(f'{metadata["name"]}: '+', '.join(bad))
        try:
            data,count,entries=relocation.relocate(data,metadata,base)
        except relocation.RelocationError as exc:raise ContentError(f'{metadata["name"]}: {exc}') from exc
        data,metadata=inspect(data,inventory=True)
        try:data,references=relocation.bind_function_references(data,metadata)
        except relocation.RelocationError as exc:raise ContentError(f'{metadata["name"]}: {exc}') from exc
        metadata.update(sha256=hashlib.sha256(original).hexdigest(),source=str(path.resolve()),
                        profile=info['profile'],relocated_sha256=hashlib.sha256(data).hexdigest(),relocation_count=count,
                        relocation_policy='SCE relocations applied offline at the recorded LOAD addresses')
        metadata['relocation_entries']=entries+references
        if any(existing['sha256']==metadata['sha256'] for _,existing in modules):raise ContentError('duplicate dependency module')
        modules.append((data,metadata))
        base=(max(relocation.reservation_end(s) for s in metadata['segments'])+65535)&~65535
        if base>0x90000000:raise ContentError('dependency mappings exceed initial module address budget')
    providers={}
    for index,(_,metadata) in enumerate(modules):
        for library in metadata['exports']:
            if not library['library']:continue
            for symbol in library['symbols']:
                if symbol['kind'] not in ('function','variable'):continue
                address=symbol['address']
                if symbol['kind']=='function' and not any(s['flags']&1 and s['address']<=(address&~1)<s['address']+s['filesz'] for s in metadata['segments']):
                    raise ContentError('function export outside executable mapping')
                if symbol['kind']=='variable' and not any(s['flags']&4 and s['address']<=address<s['address']+s['size'] for s in metadata['segments']):
                    raise ContentError('variable export outside readable module memory')
                key=library['library'],symbol['nid'],symbol['kind']
                if key in providers:raise ContentError(f'duplicate provider for {key}')
                providers[key]=index,address
    pending=set(range(1,len(modules)));ordered=[modules[0]]
    import_key=lambda i:(i['library'],i['nid'],i.get('kind','function'))
    while pending:
        ready=[]
        for index in sorted(pending):
            imports=modules[index][1]['imports']+modules[index][1]['variable_imports']
            dependencies={providers[import_key(i)][0] for i in imports if import_key(i) in providers}
            if 0 in dependencies:raise ContentError('dependency initializer requires application export before application startup')
            if not (dependencies-{index})&pending:ready.append(index)
        if not ready:raise ContentError('module initialization cycle requires explicit lifecycle support')
        for index in ready:ordered.append(modules[index]);pending.remove(index)
    bindings={}
    for image,metadata in modules:
        for im in metadata['imports']:
            key=import_key(im)
            if key in providers:
                target=providers[key][1]
                if (im['address']&~1)==(target&~1):raise ContentError('self-referential original provider')
                bindings[im['address']&~1]=target
    for index,(image,metadata) in enumerate(ordered):
        resolved=[]
        for im in metadata['variable_imports']:
            if im['kind']=='tls':raise ContentError('TLS-variable imports require static TLS provider layout; not implemented')
            key=import_key(im)
            if key not in providers:raise ContentError(f'{metadata["name"]}: unresolved variable provider library={im["library"]:#x} nid={im["nid"]:#x}')
            provider,target=providers[key]
            try:
                references=relocation.variable_records(image,metadata,im['entry'])
                image,count=relocation.bind_variable(image,metadata,im['entry'],target)
            except relocation.RelocationError as exc:raise ContentError(f'{metadata["name"]}: {exc}') from exc
            segments={s['program_header']:s for s in metadata['segments']}
            for segment,offset,code,addend in references:
                if code in (2,38,43,44,47,48):
                    source=segments[segment]['address']+offset
                    if code in (47,48):source|=1
                    metadata['relocation_entries'].append((source,(target+addend)&0xffffffff,'data' if code in (2,38) else 'code'))
            _,parsed=inspect(image,inventory=True)
            if any(parsed[k]!=metadata[k] for k in ('name','entry','imports','exports','variable_imports','tls')):
                raise ContentError('variable relocation changes loader metadata')
            metadata['segments']=parsed['segments']
            resolved.append(dict(library=im['library'],nid=im['nid'],target=target,relocations=count,provider=modules[provider][1]['sha256']))
        metadata['variable_bindings']=resolved
        metadata['execution_blockers']=[b for b in metadata['execution_blockers'] if b!=variable_blocker]
        metadata['relocated_sha256']=hashlib.sha256(image).hexdigest()
        ordered[index]=image,metadata
    return ordered,bindings


def thumb_table_address(image,code,source,target,sites):
    # A relocated MOVT followed by ADD(S) can point past a vtable header.
    # Require the two zero header words and a reached +8 adjustment. An arbitrary
    # field offset can lead into unrelated pointer runs in a mixed RX segment.
    offset=(source&~1)-code['address']
    header=target-code['address']
    if (not source&1 or source+4 not in sites or not 0<=offset<=code['filesz']-8
            or target&3 or not 0<=header<=code['filesz']-12
            or struct.unpack_from('<Q',image,code['offset']+header)[0]):
        return None
    at=code['offset']+offset
    movt,operand,add=struct.unpack_from('<3H',image,at)
    reg=(operand>>8)&15
    if (movt&0xfbf0)!=0xf2c0 or reg in (13,15):return None
    if reg<8 and add==0x3008+(reg<<8):
        store=at+6
    elif offset+10<=code['filesz'] and (add&0xffef)==0xf100+reg:
        imm=struct.unpack_from('<H',image,at+6)[0]
        if imm&0xf0ff!=8:return None
        reg=imm>>8
        store=at+8
    elif offset+16<=code['filesz'] and add&0xfff8==0x1c00:
        # Save this before reusing r0 for the adjusted address point. Require
        # initialization of a nearby member through the same live alias.
        base=add&7
        adjust,arg,publish=struct.unpack_from('<3H',image,at+6)
        # A scalar member can be cleared before publishing the vptr.
        if adjust&0xf8ff==0x2000 and offset+16<=code['filesz']:
            init=adjust>>8&7
            if not base or reg in (0,base,init) or init==base:return None
            if arg-(base<<3)-init not in (0x6040,0x6080):return None
            imm,store=struct.unpack_from('<2H',image,at+12)
            if (publish&0xffef==0xf100+reg and imm==8 and store==0x6000+(base<<3)
                    and all(source+i in sites for i in (6,8,10,14))):return target+8
            return None
        if (not base or reg in (0,base) or adjust&0xffef!=0xf100+reg
                or arg!=8 or publish!=0x6000+(base<<3)
                or source+6 not in sites or source+10 not in sites):return None
        # A copy constructor can save an argument and load a source field
        # after publishing the table. Only the object alias must survive.
        for delta in (12,14,16):
            if offset+delta+4>code['filesz'] or source+delta not in sites:return None
            word,field=struct.unpack_from('<2H',image,at+delta)
            # MOV(S).W Rd, #imm followed by STR Rd, [this, #4 or #8].
            if word&0xfbef==0xf04f and not field&0x8800:
                if offset+delta+6>code['filesz'] or source+delta+4 not in sites:return None
                init=(field>>8)&7
                store=struct.unpack_from('<H',image,at+delta+4)[0]
                if init!=base and store-publish-init in (64,128):return target+8
                return None
            if word&0xf8ff==0x2000:
                init=word>>8&7
                if init!=base and field==publish+64+init and source+delta+2 in sites:return target+8
                return None
            if (word&0xffc0!=0x1c00 and word&0xf800!=0x6800) or word&7==base:return None
        return None
    elif add&0xf800==0x6800 and reg<8 and offset+12<=code['filesz']:
        # Publish a derived vptr between copies of members from another
        # object. The intervening load may not overwrite the table register.
        adjust,member,publish=struct.unpack_from('<3H',image,at+6)
        dest=publish>>3&7
        if (add&7!=reg and adjust==0x3008+(reg<<8) and publish==0x6000+(dest<<3)+reg
                and dest!=reg and member&0xf838==0x6000+(dest<<3) and member&0x7c0
                and member&7!=reg and all(source+i in sites for i in (6,8,10))):
            return target+8
        return None
    elif (add&0xffb8==0xef80 or add&0xff30==0xed00) and reg<8:
        # SIMD constructors can initialize vector constants between MOVT,
        # ADDS and publication. Only cross vector-only immediate operations
        # and independent scalar field initialization on the reached path.
        # VSTR of a D register to another base leaves core registers intact.
        pos=at+4
        adjusted=False
        for _ in range(11):
            if pos+4>code['offset']+code['filesz'] or source+pos-at not in sites:return None
            word,arg=struct.unpack_from('<2H',image,pos)
            if word&0xffc7==0x6000+reg:
                if adjusted and (word>>3)&7!=reg:return target+8
                return None
            if word==0x3008+(reg<<8) and not adjusted:
                adjusted=True
                pos+=2
            elif word&0xf800==0x2000 and (word>>8)&7!=reg:pos+=2
            elif word&0xfff0==0xf880 and word&15<13 and arg>>12<13:pos+=4
            elif word&0xffb8==0xef80 and arg&0x0ff0==0x10:pos+=4
            elif word&0xff30==0xed00 and arg&0x0f00==0x0b00 and word&15 not in (reg,15):pos+=4
            elif (word&0xff80,arg&0x0fd0) in ((0xff80,0x90),(0xef80,0x590)):pos+=4
            else:return None
        return None
    elif add&0xfff0==0xf880:
        # Flag bytes and a cleared word member can be initialized between
        # MOVT and publication of the primary vptr. Follow one object through
        # STRB.W/STR.W immediate stores and MOV(S).W immediates only.
        pos=at+4
        base=None
        stored={}
        live=set()
        adjusted=False
        for _ in range(9):
            if pos+4>code['offset']+code['filesz'] or source+pos-at not in sites:return None
            word,arg=struct.unpack_from('<2H',image,pos)
            if word&0xffb0==0xf880:
                rn,rt,disp=word&15,arg>>12,arg&4095
                if rn>=13 or rn==reg or base not in (None,rn) or rt in (13,15):return None
                base=rn
                if rt==reg:
                    if (word&0x40 and not disp and adjusted and 1 in stored.values()
                            and 4 in stored.values()):return target+8
                    return None
                if rt==base or disp in stored:return None
                stored[disp]=4 if word&0x40 else 1
                if word&0x40 and (disp&3 or rt not in live):return None
            elif word&0xfbef==0xf04f and not arg&0x8000:
                dest=(arg>>8)&15
                if dest in (reg,base,13,15):return None
                live.add(dest)
            elif word==0x3008+(reg<<8) and reg<8 and not adjusted:
                adjusted=True
                pos+=2
                continue
            else:return None
            pos+=4
        return None
    elif add&0xfff0==0xf8c0 or add&0xf800==0x9800:
        # Nested object initialization interleaves the two field stores
        # with member address arithmetic and stack reloads. Track only a
        # straight-line sequence ending in STR.W table,[object,#offset].
        pos=at+4
        base=initializer=None
        fields=set()
        members=set()
        adjusted=False
        for _ in range(9):
            if pos+4>code['offset']+code['filesz'] or source+pos-at not in sites:return None
            word,arg=struct.unpack_from('<2H',image,pos)
            if word&0xfff0==0xf8c0:
                rn,rt,disp=word&15,arg>>12,arg&4095
                if rn>=13 or disp&3 or rn==reg or base not in (None,rn):return None
                if rt==reg:
                    if adjusted and fields=={disp+4,disp+16}:return target+8
                    if not adjusted or disp>4088 or disp in fields:return None
                    # A member address can also precede publication, with
                    # the first field initialized immediately afterwards.
                    after=pos+4
                    if after+4>code['offset']+code['filesz'] or source+after-at not in sites:return None
                    if fields=={disp+16}:
                        # After STR the table register is free for the next
                        # member address. The object and initializer stay live.
                        op,operand=struct.unpack_from('<2H',image,after)
                        if op&0xfbef!=0xf100+rn or operand&0x8f00!=reg<<8:return None
                        after+=4
                        if after+4>code['offset']+code['filesz'] or source+after-at not in sites:return None
                    elif disp not in members or not {disp+8,disp+12,disp+16}<=fields:return None
                    if struct.unpack_from('<2H',image,after)==(word,(initializer<<12)+disp+4):return target+8
                    return None
                if initializer not in (None,rt) or rt==15:return None
                base,initializer=rn,rt
                fields.add(disp)
                pos+=4
                continue
            if word&0xffef==0xf100+reg and arg&0xf0ff==8 and not adjusted:
                reg=(arg>>8)&15
                if reg in (13,15,base,initializer):return None
                adjusted=True
                pos+=4
                continue
            if word&0xf800==0x3000 or word&0xf800==0x9800:
                dest=(word>>8)&7
                if word==0x3008+(reg<<8) and not adjusted:
                    adjusted=True
                    pos+=2
                    continue
                pos+=2
            elif word&0xfe00==0x1c00:
                dest=word&7
                pos+=2
            elif word&0xfbe0==0xf100 and not arg&0x8000:
                dest=(arg>>8)&15
                if base is not None and word&0xffef==0xf100+base and not arg&0x7000:members.add(arg&255)
                pos+=4
            else:return None
            if dest in (reg,base,initializer,13,15):return None
        return None
    elif offset+16<=code['filesz'] and add&0xf800==0x6000:
        # Interleaved constructor. Follow a single initialized object
        # through reached field stores and member address computations.
        base,init=(add>>3)&7,add&7
        if reg in (base,init) or base==init:return None
        pos=at+6
        adjust,arg=struct.unpack_from('<2H',image,pos)
        if source+6 not in sites:return None
        if reg<8 and adjust==0x3008+(reg<<8):
            pos+=2
        elif (adjust&0xffef)==0xf100+reg and arg&0xf0ff==8:
            reg=arg>>8
            pos+=4
        else:return None
        if reg>=8 or reg in (base,init):return None
        # The compiler can clear a member through the same initializer
        # between MOVW and MOVT. Count only reached narrow stores and
        # immediate moves that walk back to MOVW of the table register.
        before=set()
        back=at
        for _ in range(4):
            if back-4<code['offset']:before=set();break
            first,second=struct.unpack_from('<2H',image,back-4)
            if source-(at-back+4) in sites and first&0xfbf0==0xf240 and (second>>8)&15==reg:break
            back-=2
            word=struct.unpack_from('<H',image,back)[0]
            if source-(at-back) not in sites:before=set();break
            if word&0xf838==0x6000+(base<<3) and word&7==init and word>>6&31:before.add(word>>6&31)
            elif not (word&0xf800==0x2000 and (word>>8)&7 not in (reg,base)):before=set();break
        else:before=set()
        fields={add>>6&31}
        for _ in range(20):
            if pos+2>code['offset']+code['filesz'] or source+pos-at not in sites:return None
            word=struct.unpack_from('<H',image,pos)[0]
            pos+=2
            if word&0xf838==0x6000+(base<<3):
                slot=word>>6&31
                if word&7==reg:
                    if slot==0 and (fields=={3,4} or {1,2,8,9}<=fields or (before and fields|before=={1,2})):return target+8
                    return None
                if not slot:return None
                if word&7==init:fields.add(slot)
                else:fields.discard(slot);before.discard(slot)
                continue
            if word&0xfe38==0x1c00+(base<<3):dest=word&7
            elif word&0xffc0==0x4640:dest=word&7
            elif word&0xfbef==0xf100+base and pos+2<=code['offset']+code['filesz']:
                arg=struct.unpack_from('<H',image,pos)[0]
                if arg&0x8000:return None
                dest=(arg>>8)&15
                pos+=2
            else:return None
            if dest in (reg,base,init,13,15):return None
        return None
    elif add&0xff00==0x4600 and reg<8 and offset+12<=code['filesz']:
        # A register copy for later member initialization can sit between
        # MOVT and the +8 adjustment. It may neither read nor write the
        # table register, and the vptr must go to offset 0 of an object.
        rd,rm=(add&7)|((add>>4)&8),(add>>3)&15
        adjust,word,arg=struct.unpack_from('<3H',image,at+6)
        if (rd!=reg and rm!=reg and rd not in (13,15) and adjust==0x3008+(reg<<8)
                and word&0xfff0==0xf8c0 and word&15 not in (reg,13,15) and arg==reg<<12
                and all(source+i in sites for i in (6,8))):return target+8
        return None
    else:return None
    # Require publication of the adjusted pointer via STR Rt,[Rn] or STR Rt,[SP,#imm].
    if reg<8 and source+(store-at) in sites:
        insn=struct.unpack_from('<H',image,store)[0]
        if insn&0xffc7==0x6000+reg or insn>>8==0x90+reg:return target+8
        # A derived constructor can retain this in a high register across
        # the base call. Require STR.W [this] followed by a zero-initialized
        # member on the same live object before expanding the table.
        rn=insn&15
        if (insn&0xfff0==0xf8c0 and rn<13 and rn!=reg
                and store+12<=code['offset']+code['filesz']
                and all(source+store-at+n in sites for n in (4,8))):
            value,mov,zero,write,member=struct.unpack_from('<5H',image,store+2)
            init=zero>>8
            if (value==reg<<12 and mov in (0xf04f,0xf05f) and zero&255==0
                    and init<13 and init!=rn and write==0xf880+rn
                    and member>>12==init and member&4095>=4):return target+8
    return None


def descriptor_callbacks(image,code,refs):
    """Find repeated FourCC + name records with a separate callback array."""
    base=code['address']
    data=memoryview(image)[code['offset']:code['offset']+code['filesz']]
    def single(slot):
        values=refs.get(slot)
        return next(iter(values)) if values and len(values)==1 else None
    def record(address):
        if address is None or address&3 or not base<=address<=base+len(data)-16:return None
        tag=bytes(data[address-base:address-base+4])
        if not tag.isalpha() or not tag.isupper():return None
        name=single(address+4)
        if name is None or not base<=name<base+len(data):return None
        label,zero,_=bytes(data[name-base:name-base+64]).partition(b'\0')
        if not zero or not label or not all(32<=c<127 for c in label):return None
        # Require two adjacent relocated Thumb callbacks after scalar fields.
        # Stop at the first pointer, including an unrelated object reference.
        for offset in range(8,min(64,base+len(data)-address-7),4):
            if address+offset not in refs:continue
            if offset==8:return None
            for slot in (address+offset,address+offset+4):
                pc=single(slot)
                if pc is None or not pc&1 or not base<=pc<base+len(data) or pc&~1 in refs:return None
            return offset
    offsets={}
    for slot in refs:
        if slot+4 not in refs:continue
        first,second=single(slot),single(slot+4)
        offset=record(first)
        if offset and second!=first and record(second)==offset and abs(second-first)>=offset+8:
            for address in (first,second):offsets[address]=offset
    # Optional callbacks can be null. Restrict traversal to the record:
    # stop before the next descriptor, its inline name or any non-pointer
    # payload, and never jump a missing relocation on a nonzero word.
    result={}
    ordered=sorted(offsets)
    for address,end in zip(ordered,ordered[1:]+[base+len(data)]):
        name=single(address+4)
        if name>address:end=min(end,name)
        functions=[]
        for slot in range(address+offsets[address],min(end,address+64)-3,4):
            pc=single(slot)
            if pc is None:
                if slot in refs or struct.unpack_from('<I',data,slot-base)[0]:break
                continue
            if not pc&1 or not base<=pc<base+len(data) or pc&~1 in refs:break
            functions.append(pc)
        if len(functions)>=2:result[address]=tuple(functions)
    return result


def discover_entries(modules,bindings,extra,folder,aot):
    codes=[next(s for s in m['segments'] if s['flags']&1) for _,m in modules]
    def owner(pc):
        return next((i for i,s in enumerate(codes) if s['address']<=(pc&~1)<s['address']+s['filesz'] and (pc&1 or not pc&3)),None)
    entries=[set() for _ in modules]
    for i,(image,metadata) in enumerate(modules):
        code=codes[i]
        (folder/f'code_{i}.bin').write_bytes(span(image,code['offset'],code['filesz']))
        if metadata['entry'] is not None:entries[i].add(metadata['entry'])
        entries[i].update(s['address'] for lib in metadata['exports'] if not lib['library'] for s in lib['symbols'] if s['kind']=='function')
    for pc in extra:
        index=owner(pc)
        if not 0<=pc<=0xffffffff or index is None:raise ContentError('additional AOT entry has an invalid address/mode')
        entries[index].add(pc)
    scanned=[None]*len(modules);reports=[None]*len(modules)
    data_references={}
    for _,metadata in modules:
        for source,target,kind in metadata['relocation_entries']:
            if kind=='data':data_references.setdefault(source,set()).add(target)
    # RX also contains literal pools and tables. A relocation to their storage
    # is a data edge, even if the address happens to satisfy ARM alignment.
    storage=set(data_references)
    callbacks={}
    for (image,_),code in zip(modules,codes):
        callbacks.update(descriptor_callbacks(image,code,data_references))
        start=code['offset']
        end=start+code['filesz']
        for match in re.finditer(b'GXP\0',memoryview(image)[start:end]):
            at=start+match.start()
            if match.start()%4 or at+12>end:continue
            size=struct.unpack_from('<I',image,at+8)[0]
            if size>1024*1024 or at+size>end:continue
            try:usse.validate_image(image[at:at+size])
            except usse.ShaderError:continue
            storage.add(code['address']+match.start())
        for slot in data_references:
            delta=slot-code['address']
            if 8<=delta<code['filesz'] and not struct.unpack_from('<Q',image,code['offset']+delta-8)[0]:
                storage.add(slot-8)
    storage.update(callbacks)
    expanded=set()
    for iteration in range(128):
        for i,(_,metadata) in enumerate(modules):
            if scanned[i]==entries[i]:continue
            entry_file=folder/f'entries_{i}.txt'
            entry_file.write_text(''.join(f'{pc:#x}\n' for pc in sorted(entries[i])),encoding='utf-8')
            report=folder/f'discovery_{i}.txt'
            subprocess.run([str(aot),str(folder/f'code_{i}.bin'),hex(codes[i]['address']),
                            '--scan',f'native_{i}',str(entry_file),str(report)],check=True,stdout=subprocess.PIPE,text=True)
            reached={'code':set(),'data':set(),'edge':set()}
            for line in report.read_text(encoding='utf-8').splitlines():
                kind,value=line.split();reached[kind].add(int(value))
            reports[i]=reached;scanned[i]=entries[i].copy()
        for i,(_,metadata) in enumerate(modules):
            reached=reports[i]
            direct=set(reached['edge'])
            direct.update(bindings[pc&~1] for pc in reached['code'] if pc&~1 in bindings)
            targets=direct.copy()
            tables=set()
            for source,target,kind in metadata['relocation_entries']:
                if source not in reached[kind]:continue
                targets.add(target)
                if kind=='code':
                    table=thumb_table_address(modules[i][0],codes[i],source,target,reached['code'])
                    if table in data_references:tables.add(table)
            for pc in targets:
                index=owner(pc)
                if index is not None and (pc in direct or pc not in storage):entries[index].add(pc)
            pending=list(targets|reached['data']|tables);queued=set(pending)
            while pending:
                pc=pending.pop();queued.discard(pc)
                if pc in expanded:continue
                expanded.add(pc)
                if len(expanded)>2000000:raise ContentError('offline relocation discovery exceeds address budget')
                if pc in callbacks:
                    entries[owner(pc)].update(callbacks[pc])
                    continue
                # Conservative pointer runs include initializer arrays and version-prefixed callback tables.
                for start in (pc&~1,(pc&~1)+4):
                    for offset in range(1024):
                        pointers=data_references.get(start+offset*4)
                        if not pointers:break
                        for target in pointers:
                            index=owner(target)
                            if index is not None and target not in storage:entries[index].add(target)
                            if target in expanded or target in queued:continue
                            if len(pending)>=262144:raise ContentError('offline pointer discovery exceeds queue budget')
                            queued.add(target);pending.append(target)
        if all(scanned[i]==entries[i] for i in range(len(modules))):
            for i,(_,metadata) in enumerate(modules):
                metadata['aot_discovery']=dict(entries=sorted(entries[i]),sites=len(reports[i]['code']),passes=iteration+1)
                print(f'Offline reachability {metadata["name"]}: {len(entries[i])} entries, {len(reports[i]["code"])} sites',flush=True)
            return
    raise ContentError('offline module reachability did not converge within 128 passes')


def system_modules(modules,assignments):
    used=set()
    for assignment in assignments:
        try:
            key,path=assignment.split('=',1);identifier=int(key,0);path=Path(path).resolve(strict=True)
        except (ValueError,OSError) as exc:raise ContentError('system module requires ID=existing module path') from exc
        if not 0<identifier<=0xffffffff or identifier in used:raise ContentError('invalid or duplicate system-module ID')
        matches=[metadata for _,metadata in modules[1:] if Path(metadata['source']).resolve()==path]
        if len(matches)!=1 or 'system_id' in matches[0]:raise ContentError('system module must identify one supplied dependency')
        matches[0]['system_id']=identifier;used.add(identifier)


def registry_manifest(path,product_code=None):
    if path is None:return None
    if not path.is_file() or path.stat().st_size>2*1024*1024:raise ContentError('registry manifest outside budget')
    raw=path.read_bytes()
    try:
        record=json.loads(raw);inputs=record['inputs'];tables=record['tables'];values=record['values']
        if record['schema_version']!=1 or len(inputs)!=3 or len(values)>256:raise ContentError('unsupported registry manifest schema/budget')
        content=[];seen=set()
        for entry in inputs:
            source=Path(entry['path']).resolve(strict=True)
            if not source.is_relative_to(ROOT) or source in seen or source.stat().st_size>16*1024*1024:raise ContentError('registry source path/size outside local input contract')
            seen.add(source);data=source.read_bytes()
            if hashlib.sha256(data).hexdigest()!=entry['sha256']:raise ContentError('registry source identity mismatch')
            content.append(data)
        if any(type(row['id']) is not int or type(row['value']) is not int for row in values) or any(type(tables[name]) is not int for name in ('ids','records','categories','names','count')):raise ContentError('registry manifest has invalid numeric fields')
        source,key,module=content
        if len(key)!=16 or module.count(key)!=1:raise ContentError('registry key/module provenance mismatch')
        import registry_defaults
        elf,info=inspect(module,inventory=True)
        settings=registry_defaults.defaults(source,key)
        checked,unresolved=registry_defaults.integer_parameters(elf,info,settings,**tables)
        if values!=checked or record['unresolved']!=unresolved:raise ContentError('registry manifest does not match original firmware defaults')
        keys=registry_defaults.invariant_keys(settings,product_code)
        resolved,_=registry_defaults.integer_parameters(elf,info,settings,**tables,product_code=product_code)
        return dict(sha256=hashlib.sha256(raw).hexdigest(),values=resolved,source_sha256=inputs[0]['sha256'],product_code=product_code,keys=keys,
                    attributes=registry_defaults.key_attributes(settings,keys,product_code))
    except (ValueError,KeyError,TypeError) as exc:raise ContentError(f'invalid registry manifest: {exc}') from exc


def registry_store(path,registry):
    """D10: create the console store once from verified defaults; never overwrite it."""
    path=path.resolve()
    if not path.is_relative_to(LOCAL.resolve()):raise ContentError('console registry store must remain in ignored local storage')
    header=f'psvn-registry 2 {registry["source_sha256"]} {registry["product_code"]:#x}'
    if path.exists():
        with path.open('rb') as f:first=f.readline(128).decode('ascii','replace').rstrip('\r\n')
        if first!=header:raise ContentError('console registry store was created from other firmware defaults or product code; migration is not implemented')
        return path
    path.parent.mkdir(parents=True,exist_ok=True)
    temporary=path.with_suffix('.tmp')
    temporary.write_bytes((header+'\n'+''.join(f'int {key} {value}\n' for key,value in registry['keys'])).encode('ascii'))
    temporary.replace(path)
    return path


def registry_attributes(path,registry):
    """Session copy of the firmware-derived RegMgr attributes for the store keys; regenerated on every run."""
    path.write_bytes((f'psvn-registry-attributes 1 {registry["source_sha256"]}\n'+''.join(f'{key} {access} {modes}\n' for key,access,modes in registry['attributes'])).encode('ascii'))
    return path


UNIX_EPOCH_TICK=62135596800000000


def console_idstorage(directory,output):
    """D12: leaves imported from the maintainer's console (by SHA-256) or declared absent; nothing else exists."""
    directory=directory.resolve()
    if not directory.is_relative_to(LOCAL.resolve()):raise ContentError('console IdStorage must remain in ignored local storage')
    manifest=directory/'leaves.txt'
    if not manifest.is_file():return ''
    if manifest.stat().st_size>128*1024:raise ContentError('IdStorage manifest outside budget')
    lines=manifest.read_bytes().decode('ascii').splitlines()
    if not lines or lines[0].split()!=['psvn-idstorage-leaves','1']:raise ContentError('unsupported IdStorage manifest')
    leaves={}
    for line in lines[1:]:
        fields=line.split()
        if not fields:continue
        if len(fields)!=2 or not re.fullmatch(r'0x[0-9a-fA-F]{1,4}',fields[0]):raise ContentError(f'invalid IdStorage manifest line: {line}')
        leaf=int(fields[0],16)
        # ksceIdStorageLookup 3.74 accepts leaves up to 0xffef.
        if leaf>0xffef or leaf in leaves or len(leaves)>=1024:raise ContentError(f'IdStorage leaf {leaf:#x} out of range, duplicate or over budget')
        if fields[1]=='absent':leaves[leaf]='absent';continue
        if not re.fullmatch(r'[0-9a-f]{64}',fields[1]):raise ContentError(f'IdStorage leaf {leaf:#x} needs "absent" or a SHA-256')
        data=(directory/f'{leaf:04x}.bin').read_bytes() if (directory/f'{leaf:04x}.bin').is_file() else b''
        if len(data)!=512 or hashlib.sha256(data).hexdigest()!=fields[1]:raise ContentError(f'IdStorage leaf {leaf:#x} file is missing, not 512 bytes or does not match its SHA-256')
        leaves[leaf]=data.hex()
    output.write_bytes(('psvn-idstorage 1\n'+''.join(f'{leaf:#x} {value}\n' for leaf,value in sorted(leaves.items()))).encode('ascii'))
    return str(output)


# SdStor 3.74 partition names (0x81006320..0x81006390), excluding the whole-device "entire".
EMMC_PARTITIONS={'idstor','sloader','os','vsh','vshdata','vtrm','user','userext','gamero','gamerw','updater','sysdata','mediaid','pidata'}


def console_emmc(directory,output):
    """D14: internal partitions the maintainer declares absent; no master boot record is imported yet."""
    directory=directory.resolve()
    if not directory.is_relative_to(LOCAL.resolve()):raise ContentError('console partition map must remain in ignored local storage')
    manifest=directory/'partitions.txt'
    if not manifest.is_file():return ''
    if manifest.stat().st_size>4096:raise ContentError('partition map manifest outside budget')
    lines=manifest.read_bytes().decode('ascii').splitlines()
    if not lines or lines[0].split()!=['psvn-emmc-partitions','1']:raise ContentError('unsupported partition map manifest')
    absent=set()
    for line in lines[1:]:
        fields=line.split()
        if not fields:continue
        if len(fields)!=2 or fields[0] not in EMMC_PARTITIONS or fields[1]!='absent' or fields[0] in absent:
            raise ContentError(f'invalid partition map line (only unique SdStor partitions declared absent): {line}')
        absent.add(fields[0])
    output.write_bytes(('psvn-emmc 1\n'+''.join(f'{name} absent\n' for name in sorted(absent))).encode('ascii'))
    return str(output)


def console_vs0(directory,inventory):
    if not inventory:raise ContentError('vs0 requires a matching firmware inventory')
    record=json.loads(inventory.read_bytes())
    root=directory.resolve(strict=True)
    if (root!=Path(record['source']).resolve(strict=True)/'vs0' or not root.is_dir()
            or not root.is_relative_to((ROOT/'firmware').resolve())):
        raise ContentError('vs0 does not belong to the selected firmware')
    expected={f['path']:f for f in record['files'] if f['path'].startswith('vs0/') and f['path'].lower().endswith('.rco')}
    total=0
    for path in root.rglob('*'):
        if path.suffix.lower()!='.rco':continue
        entry=expected.pop(path.relative_to(root.parent).as_posix(),None)
        if not entry or not path.resolve(strict=True).is_relative_to(root) or not path.is_file():
            raise ContentError('unexpected vs0 resource')
        size=path.stat().st_size
        total+=size
        if (size!=entry['size'] or size>128<<20 or total>256<<20
                or hashlib.sha256(path.read_bytes()).hexdigest()!=entry['sha256']):
            raise ContentError('vs0 resource identity or size mismatch')
    if expected or not total:raise ContentError('incomplete vs0 resource installation')
    return str(root)


def console_sa0(directory):
    root=directory.resolve(strict=True)
    if not root.is_relative_to((ROOT/'firmware').resolve()) or root.name!='sa0' or not root.is_dir():
        raise ContentError('sa0 must be an installed partition under firmware/')
    return str(root)


# SdStor 3.74 removable-media slots: game card, memory card and usd.
MEDIA_SLOTS={'gcd','mcd','usd'}


def console_media(directory,output):
    """D13: removable-media slots the maintainer declares empty; no medium image is attached yet."""
    directory=directory.resolve()
    if not directory.is_relative_to(LOCAL.resolve()):raise ContentError('console media slots must remain in ignored local storage')
    manifest=directory/'slots.txt'
    if not manifest.is_file():return ''
    if manifest.stat().st_size>4096:raise ContentError('media slot manifest outside budget')
    lines=manifest.read_bytes().decode('ascii').splitlines()
    if not lines or lines[0].split()!=['psvn-media-slots','1']:raise ContentError('unsupported media slot manifest')
    empty=set()
    for line in lines[1:]:
        fields=line.split()
        if not fields:continue
        if len(fields)!=2 or fields[0] not in MEDIA_SLOTS or fields[1]!='empty' or fields[0] in empty:
            raise ContentError(f'invalid media slot line (only unique SdStor slots declared empty): {line}')
        empty.add(fields[0])
    output.write_bytes(('psvn-media 1\n'+''.join(f'{name} empty\n' for name in sorted(empty))).encode('ascii'))
    return str(output)


def console_clock(path,pinned=None):
    """D11: UTC RTC tick at session start = host UTC + persistent per-console offset, unless pinned."""
    path=path.resolve()
    if not path.is_relative_to(LOCAL.resolve()):raise ContentError('console clock store must remain in ignored local storage')
    if not path.exists():
        path.parent.mkdir(parents=True,exist_ok=True)
        temporary=path.with_suffix('.tmp');temporary.write_bytes(b'psvn-clock 1 0\n');temporary.replace(path)
    fields=path.read_bytes()[:64].decode('ascii','replace').split()
    if len(fields)!=3 or fields[:2]!=['psvn-clock','1'] or not re.fullmatch(r'-?[0-9]{1,19}',fields[2]):raise ContentError('unsupported console clock store')
    tick=pinned if pinned is not None else UNIX_EPOCH_TICK+time.time_ns()//1000+int(fields[2])
    if not 0<=tick<2**63:raise ContentError('console RTC tick out of range')
    return tick


def prepare(args,elf,info):
    modules,bindings=bundle(elf,info,args.module)
    system_modules(modules,args.system_module)
    registry=registry_manifest(args.registry_defaults,args.product_code)
    elf,info=modules[0]
    process=firmware_process(args.firmware_inventory,info) if args.firmware_inventory else (dict(auth_id=info['auth_id'],self_sha256=info['sha256']) if 'auth_id' in info else None)
    extra=sorted(set(args.entry))
    shaders=[usse.module_program(modules,address) for address in sorted(set(args.shader))]
    if any(not 0<=entry<=0xffffffff or (not entry&1 and entry&3) or not any(s['flags']&1 and s['address']<=(entry&~1)<s['address']+s['filesz'] for _,m in modules for s in m['segments']) for entry in extra):
        raise ContentError('additional AOT entry is outside the prepared executable modules')
    db=LOCAL/'audit/vita-headers/db/360'
    if not db.is_dir():
        db=Path(os.environ.get('VITASDK',''))/'share/vita-headers/db/360'
    compiler=os.environ.get('CXX','clang-cl')
    version=subprocess.check_output([compiler,'--version'],text=True).splitlines()[0]
    identity={'module':info['sha256'],'profile':info['profile'],'compiler':version,
              'target':'windows-x64','flags':['/std:c++20','/Od','/MD','/EHsc','/bigobj','/fp:strict'],
              'runtime':hashlib.sha256((ROOT/'build/psvn_runtime.lib').read_bytes()).hexdigest(),
              'aot':hashlib.sha256((ROOT/'build/psvn-aot.exe').read_bytes()).hexdigest()}
    identity['compiler_sha256']=hashlib.sha256(Path(shutil.which(compiler)).read_bytes()).hexdigest()
    identity['headers_sha256']=hashlib.sha256(b''.join(p.read_bytes() for p in sorted((ROOT/'include').rglob('*.hpp')))).hexdigest()
    identity['preparer_sha256']=hashlib.sha256(Path(__file__).read_bytes()+Path(relocation.__file__).read_bytes()+Path(aot_cache.__file__).read_bytes()+(ROOT/'scripts/registry_defaults.py').read_bytes()+(ROOT/'scripts/firmware_inventory.py').read_bytes()).hexdigest()
    identity['dependencies']=[dict(sha256=m['sha256'],image=m.get('relocated_sha256'),**({'system_id':m['system_id']} if 'system_id' in m else {})) for _,m in modules[1:]]
    identity.update(discovery='offline-reachability-v1',extra_entries=extra,
                    shader_preparer_sha256=hashlib.sha256(Path(usse.__file__).read_bytes()).hexdigest())
    if shaders:
        identity['shaders']=[record for _,record in shaders]
    if registry:identity.update(registry_defaults=registry['sha256'],registry_product_code=registry['product_code'])
    if process:identity['process_metadata']=process
    identity['nid_database_sha256']=hashlib.sha256(b''.join(
        p.name.encode()+b'\0'+p.read_bytes()+b'\0' for p in sorted(db.glob('*.yml')))).hexdigest()
    folder=LOCAL/'prepared'/info['sha256']
    if len(modules)>1:folder/=hashlib.sha256(json.dumps(identity['dependencies'],sort_keys=True).encode()).hexdigest()
    if extra:folder/='entries-'+hashlib.sha256(json.dumps(extra).encode()).hexdigest()[:16]
    if shaders:folder/='shaders-'+hashlib.sha256(json.dumps(identity['shaders'],sort_keys=True).encode()).hexdigest()[:16]
    artifact=folder/'psvita-native.exe'
    receipt=folder/'receipt.json'
    if args.command=='run':
        if not receipt.is_file() or not artifact.is_file():
            raise ContentError('matching offline artifact missing; run prepare first')
        recorded=json.loads(receipt.read_text(encoding='utf-8'))
        if recorded['identity']!=identity:
            raise ContentError('artifact was prepared with different tools/runtime/settings')
        if recorded['artifact_sha256']!=hashlib.sha256(artifact.read_bytes()).hexdigest():
            raise ContentError('native artifact integrity mismatch')
        store=str(registry_store(args.registry_store,registry)) if registry else ''
        attributes=str(registry_attributes(folder/'registry-attributes.txt',registry)) if registry else ''
        command=[str(artifact),str(args.seconds),str(args.input_replay.resolve()) if args.input_replay else '',args.process_budget,args.startup_context,store,str(console_clock(args.clock_store,args.clock_start)),attributes,console_idstorage(args.idstorage,folder/'idstorage.txt'),console_emmc(args.emmc,folder/'emmc.txt'),console_media(args.media,folder/'media.txt')]
        if args.sa0 or args.power_callback_state is not None or args.vs0:command.append(console_sa0(args.sa0) if args.sa0 else '')
        if args.power_callback_state is not None or args.vs0:command.append(str(args.power_callback_state) if args.power_callback_state is not None else '')
        if args.vs0:command.append(console_vs0(args.vs0,args.firmware_inventory))
        subprocess.run(command,cwd=folder,check=True)
        return
    folder.mkdir(parents=True,exist_ok=True)
    shader_sources={}
    for data,record in shaders:
        try:symbol,source=usse.generate(data)
        except usse.ShaderError as exc:raise ContentError(f'GXP {record["sha256"]} at {record["address"]:#x} in module {record["module"]}: {exc}') from exc
        if symbol not in shader_sources:
            shader_sources[symbol]=f'gxp{len(shader_sources)}'
            (folder/(shader_sources[symbol]+'.cpp')).write_text(source,encoding='utf-8')
    discover_entries(modules,bindings,extra,folder,ROOT/'build/psvn-aot.exe')
    names={}
    if db.is_dir():
        for path in db.glob('*.yml'):
            library=0
            for line in path.read_text(encoding='utf-8').splitlines():
                match=re.fullmatch(r'        nid: (0x[0-9A-Fa-f]+)',line)
                if match: library=int(match[1],16)
                match=re.fullmatch(r'          ([A-Za-z_][A-Za-z_0-9]*): (0x[0-9A-Fa-f]+)',line)
                if match and library and match[1]!='nid':names[library,int(match[2],16)]=match[1]
    lines=['#include <psvn/runtime.hpp>','using namespace psvn;']
    lines.extend(f'void {symbol}(Gxm&);' for symbol in shader_sources)
    if registry:lines.append('namespace psvn {void initialize_registry_parameter(Machine&,uint32_t,const char*);}')
    if process:lines.append('namespace psvn {void initialize_process_auth(Machine&,uint64_t);}')
    for field in ('capability','attribute'):
        if process and field in process:lines.append('namespace psvn {void initialize_process_'+field+'(Machine&,const std::array<uint8_t,32>&);}')
    symbols=[f'native_{next(s["address"] for s in metadata["segments"] if s["flags"]&1):08x}' for _,metadata in modules]
    lines += [f'void {symbol}(Machine&,Cpu&,unsigned);' for symbol in symbols]
    lines += ['static void native_code(Machine&m,Cpu&c,unsigned budget){m.dispatch(c,budget);}', 'static void load(Machine&m){']
    lines.extend(f'{symbol}(m.gxm);' for symbol in shader_sources)
    if registry:lines.extend(f'initialize_registry_parameter(m,{row["id"]}u,"{row["category"]}/{row["name"]}");' for row in registry['values'])
    if process:lines.append(f'initialize_process_auth(m,0x{process["auth_id"]:016x}ull);')
    for field in ('capability','attribute'):
        if process and field in process:lines.append('initialize_process_'+field+'(m,{'+','.join(map(str,process[field]))+'});')
    parameters=[s['address'] for l in info['exports'] if l['library']==0 for s in l['symbols'] if s['nid']==0x70fba1e7 and s['kind']=='variable']
    if len(parameters)>1:raise ContentError('duplicate application process parameters')
    if parameters:lines.append(f'm.process_param={parameters[0]}u;')
    sources=list(shader_sources.values())
    for index,(image,metadata) in enumerate(modules):
        if metadata['tls']['size']:raise ContentError('static module TLS templates require explicit provider binding; not implemented yet')
        code=next(s for s in metadata['segments'] if s['flags']&1)
        raw=folder/f'code_{index}.bin';raw.write_bytes(span(image,code['offset'],code['filesz']))
        symbol=symbols[index]
        native=folder/f'{symbol}.cpp';sources.append(symbol)
        entry_file=folder/f'entries_{index}.txt'
        generated=[native]
        if code['filesz']>262144:
            generated.extend(folder/f'{symbol}_part{part}.cpp' for part in range((code['filesz']+262143)//262144))
            sources.extend(path.stem for path in generated[1:])
        before={path:(hashlib.sha256(path.read_bytes()).digest(),path.stat().st_mtime_ns) for path in generated if path.is_file()}
        subprocess.run([str(ROOT/'build/psvn-aot.exe'),str(raw),hex(code['address']),str(native),symbol,str(entry_file)],check=True)
        for path,(digest,stamp) in before.items():
            if hashlib.sha256(path.read_bytes()).digest()==digest:os.utime(path,ns=(stamp,stamp))
        lines.append(f'm.modules.push_back(Module{{"{metadata["sha256"]}",{metadata["entry"] or 0}u,{{}}}});')
        lines.append('m.modules.back().uid=m.next_id++;')
        if 'system_id' in metadata:lines.append(f'm.modules.back().system_id={metadata["system_id"]}u;')
        lines.append(f'm.modules.back().code_base={code["address"]}u;m.modules.back().code_size={code["filesz"]}u;m.modules.back().execute={symbol};m.modules.back().dependency={str(index!=0).lower()};')
        for i,s in enumerate(metadata['segments']):
            data=span(image,s['offset'],s['filesz']);name=f'data{index}_{i}'
            lines.append(f'static const uint8_t {name}[]={{'+(','.join(map(str,data)) or '0')+'};')
            lines.append(f'm.map({s["address"]}u,{s["size"]}u,{s["flags"]&7},{name},{len(data)}u);')
        for im in metadata['imports']:
            name=names.get((im['library'],im['nid']),'unresolved')
            lines.append(f'm.imports.emplace({im["address"]}&~1u,Import{{{im["address"]}u,{im["library"]}u,{im["nid"]}u,"{name}"}});')
    for stub,target in sorted(bindings.items()):lines.append(f'm.bindings.emplace({stub}u,{target}u);')
    lines+=['}',f'int main(int argc,char**argv){{return run_app(argc,argv,load,native_code,{info["entry"]}u);}}']
    load=folder/'load.cpp'
    text='\n'.join(lines)+'\n'
    if not load.is_file() or load.read_text(encoding='utf-8')!=text:
        load.write_text(text,encoding='utf-8')
    object_identity={k:identity[k] for k in ['compiler_sha256','headers_sha256','flags','target']}
    sources.append('load')
    cache=LOCAL/'native-objects';aot_cache.bounded(ROOT,cache)
    def compile_object(source,target):
        headers=hashlib.sha256(b''.join(p.read_bytes() for p in sorted((ROOT/'include').rglob('*.hpp')))).hexdigest()
        if headers!=identity['headers_sha256']:raise ContentError('public runtime ABI changed during preparation')
        subprocess.run([compiler,'/nologo',*identity['flags'],'/I'+str(ROOT/'include'),'/c',str(source),'/Fo'+str(target)],check=True)
        headers=hashlib.sha256(b''.join(p.read_bytes() for p in sorted((ROOT/'include').rglob('*.hpp')))).hexdigest()
        if headers!=identity['headers_sha256']:raise ContentError('public runtime ABI changed during compilation')
    def compile_source(source):
        src,obj=folder/(source+'.cpp'),folder/(source+'.obj')
        return aot_cache.compile_cached(src,obj,cache,object_identity,compile_object)
    with ThreadPoolExecutor(max_workers=3) as workers:
        objects=list(workers.map(compile_source,sources))
    headers=hashlib.sha256(b''.join(p.read_bytes() for p in sorted((ROOT/'include').rglob('*.hpp')))).hexdigest()
    if headers!=identity['headers_sha256']:raise ContentError('public runtime ABI changed during preparation')
    (folder/'objects.json').write_text(json.dumps(dict(identity=object_identity,objects=dict(zip(sources,objects))),sort_keys=True),encoding='utf-8')
    print(f'Verified native object reuse: {sum(item["cache_hit"] for item in objects)}/{len(objects)}',flush=True)
    subprocess.run([compiler,'/nologo',*[str(folder/(source+'.obj')) for source in sources],
                    str(ROOT/'build/psvn_runtime.lib'),'/Fe'+str(artifact),
                    '/link','user32.lib','gdi32.lib','winmm.lib'],check=True)
    recorded={'identity':identity,'content':info,'modules':[m for _,m in modules],
              'bindings':bindings,'objects':dict(zip(sources,objects)),'artifact_sha256':hashlib.sha256(artifact.read_bytes()).hexdigest()}
    receipt.write_text(json.dumps(recorded,indent=2)+'\n',encoding='utf-8')
    print(f'Prepared native artifact: {artifact}')


if __name__=='__main__':
    try:
        main()
    except (ContentError,usse.ShaderError,OSError,subprocess.CalledProcessError) as exc:
        print(f'PSVN_BLOCKED: {exc}',file=sys.stderr)
        sys.exit(3)
