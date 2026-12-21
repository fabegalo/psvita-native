"""Read-only Vita import and offline native preparation. No runtime compiler path."""
import argparse
import bisect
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
import tempfile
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
        # 0x8100018e adds the page reservation before 0x810001b2 selects RX or RW.
        # Both use the same rounded allocation size (0x81000244, 0x81000334).
        if kind==0xfe04 and (flags&7) in (5,6):allowed|=0x07f00000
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
    unwind = None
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
        # Segment offsets of the module info and its ARM EHABI index table.
        top,bottom=u32(mi,0x4c),u32(mi,0x50)
        if top<=bottom<=s['filesz'] and not (bottom-top)%8:
            unwind=dict(segment=index,module_info=rel,exidx=[top,bottom])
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
    return elf, dict(name=name,entry=entry,segments=segments,imports=imports,variable_imports=variable_imports,tls=tls,unwind=unwind,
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
    parser.add_argument('--firmware-closure',action='store_true',help='also prepare every firmware user module that provides an import of a prepared module (D33)')
    parser.add_argument('--registry-defaults',type=Path,help='verified offline registry-default manifest; unresolved settings still stop')
    parser.add_argument('--product-code',type=lambda value:int(value,0),default=0x104,help='retail SBL product code of the console profile; selects the RegMgr region overlay when the store is created (maintainer choice: 0x104, UC2)')
    parser.add_argument('--clock-store',type=Path,default=LOCAL/'consoles/pch-1000/clock.txt',help='persistent console RTC offset (D11), created at 0 on first run')
    parser.add_argument('--clock-start',type=int,help='pin the console RTC UTC tick (microseconds since 0001-01-01) at session start, for reproducible replays')
    parser.add_argument('--registry-store',type=Path,default=LOCAL/'consoles/pch-1000/registry.txt',help='persistent console registry (D10), created from the verified defaults on first run')
    parser.add_argument('--open-psid',type=Path,help='optional 16-byte console OpenPSID file under .local, kept private')
    parser.add_argument('--idstorage',type=Path,default=LOCAL/'consoles/pch-1000/idstorage',help='read-only console IdStorage (D12): leaves.txt plus imported 512-byte leaves')
    parser.add_argument('--emmc',type=Path,default=LOCAL/'consoles/pch-1000/emmc',help='read-only console internal partition map (D14): partitions.txt with partitions declared absent')
    parser.add_argument('--snvs',type=Path,default=LOCAL/'consoles/pch-1000/snvs',help='authentic Syscon NVS data imported from the console (D41); its absence selects the firmware PUP version')
    parser.add_argument('--tm0',type=Path,default=LOCAL/'consoles/pch-1000/tm0',help='console tm0 contents (D40): files.txt with files declared absent')
    parser.add_argument('--media',type=Path,default=LOCAL/'consoles/pch-1000/media',help='console removable-media slots (D13): slots.txt with slots declared empty')
    parser.add_argument('--ur0',type=Path,default=LOCAL/'consoles/pch-1000/ur0',help='console writable ur0 partition (D34): partition tree, with ur0.entries metadata beside it')
    parser.add_argument('--ur0-partition-offset',type=lambda value:int(value,0),help='virtual storage profile (D35) of a new ur0: partition start in 512-byte sectors')
    parser.add_argument('--ur0-partition-sectors',type=lambda value:int(value,0),help='virtual storage profile (D35) of a new ur0: partition size in 512-byte sectors')
    parser.add_argument('--vd0',type=Path,default=LOCAL/'consoles/pch-1000/vd0',help='console writable vd0 partition (D37): partition tree, with vd0.entries metadata beside it')
    parser.add_argument('--vd0-partition-offset',type=lambda value:int(value,0),help='virtual storage profile (D37) of a new vd0: partition start in 512-byte sectors')
    parser.add_argument('--vd0-partition-sectors',type=lambda value:int(value,0),help='virtual storage profile (D37) of a new vd0: partition size in 512-byte sectors')
    parser.add_argument('--sa0',type=Path,help='read-only installed sa0 directory under firmware/ (D19)')
    parser.add_argument('--pd0',type=Path,help='installed pre-install partition under firmware/ or .local/ (read-only data subtree)')
    parser.add_argument('--vs0',type=Path,help='read-only vs0 files from the selected firmware inventory (D30)')
    parser.add_argument('--firmware-inventory',type=Path,help='bind original SELF process metadata to the exact converted root ELF')
    parser.add_argument('--firmware-process',metavar='vs0:PATH.self',help='link one additional verified firmware CPU image offline, without launching it')
    parser.add_argument('--entry',type=lambda value:int(value,0),action='append',default=[],help='additional exact guest PC/mode prepared offline after an AOT miss')
    parser.add_argument('--shader',type=lambda value:int(value,0),action='append',default=[],metavar='ADDRESS',help='prepare the GXP image at this relocated guest address offline')
    args=parser.parse_args()
    if args.firmware_process and (args.command not in ('prepare','run') or not args.firmware_inventory):
        raise ContentError('--firmware-process requires prepare or run and --firmware-inventory')
    if args.shader and args.command not in ('prepare','run'):raise ContentError('--shader requires prepare or run')
    if args.command!='run' and args.process_budget!='unspecified':raise ContentError('process budget class is a run context option')
    if args.command!='run' and args.startup_context!='unspecified':raise ContentError('startup context is a run option')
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


def pup_metadata(path,head,length):
    """The PUP entry table, its version.txt (entry 0x100) and the header's system software version word (+0x10)."""
    count=u64(head,0x18)
    if not 0<count<=128:raise ContentError('unsupported PUP entry count')
    info=dict(format='Vita PUP',entries=[],system_version=u64(head,0x10)&0xffffffff)
    with path.open('rb') as f:
        f.seek(0x80);table=f.read(count*32)
        for i in range(count):
            ident,off,size,flags=struct.unpack('<4Q',span(table,i*32,32))
            if off>length or size>length-off:raise ContentError('PUP entry outside file')
            info['entries'].append(dict(id=ident,offset=off,size=size,flags=flags))
            if ident==0x100:
                f.seek(off);info['version']=f.read(min(size,128)).rstrip(b'\0\r\n').decode('ascii','strict')
    return info


def bcd_version(word):
    """Firmware 3.74 SceSblUpdateMgr / SceModulemgr encoding: major and minor as BCD bytes in the top 16 bits."""
    nibbles=[(word>>shift)&0xf for shift in (28,24,20,16)]
    if any(n>9 for n in nibbles):raise ContentError(f'system software version {word:#010x} is not BCD')
    return f'{nibbles[0]*10+nibbles[1]}.{nibbles[2]}{nibbles[3]}'


def console_system_version(snvs,inventory,output):
    """D41: the logical console's installed system software version (sysroot+0x398, SceSblUpdateMgr).
    1. Authentic SNVS data imported from the console (record 1) when present: its decoding is not audited, so it stops.
    2. Otherwise the version of the firmware PUP the console was converted from, read from the PUP header word and
       cross-checked against its version.txt, bound to the PUP SHA-256.
    3. Anything else stops: no version is assumed."""
    if snvs.exists():raise ContentError('imported SNVS data: the SceSblUpdateMgr record decoding is not audited (D41)')
    if not inventory:return ''
    if inventory.stat().st_size>32*1024*1024:raise ContentError('firmware inventory outside budget')
    try:digest=json.loads(inventory.read_bytes())['pup_sha256']
    except (ValueError,KeyError,TypeError) as exc:raise ContentError(f'invalid firmware inventory: {exc}') from exc
    if not isinstance(digest,str) or len(digest)!=64 or any(ch not in '0123456789abcdef' for ch in digest):
        raise ContentError('firmware inventory has no PUP SHA-256')
    record=LOCAL/'catalog'/(digest+'.json')
    if not record.is_file():raise ContentError('the firmware PUP is not cataloged; its system software version is unknown (D41)')
    try:source=Path(json.loads(record.read_bytes())['source'])
    except (ValueError,KeyError,TypeError) as exc:raise ContentError(f'invalid PUP catalog record: {exc}') from exc
    if not source.is_file():raise ContentError('the cataloged firmware PUP is missing; its system software version is unknown (D41)')
    return installed_version(source,digest,output,'psvn-system-version')


def console_sa0_version(directory,output):
    """Use only the separately installed system-data PUP, never the OS version."""
    if not directory:return ''
    root=Path(console_sa0(directory)).parent
    if not root.name.startswith('sa0-'):return ''
    digest=root.name[4:]
    if len(digest)!=64 or any(ch not in '0123456789abcdef' for ch in digest):return ''
    source=root/'PSP2UPDAT.PUP'
    if not source.is_file():return ''
    if source.resolve(strict=True).parent!=root:raise ContentError('system-data PUP outside sa0 installation')
    return installed_version(source,digest,output,'psvn-sa0-version')


def sa0_component_version(source,entries):
    """Read public SPKG metadata following each SCE header, not the PUP release number."""
    parts={}
    with source.open('rb') as f:
        for entry in entries:
            if not 0x300<=entry['id']<0x400:continue
            offset,size=entry['offset'],entry['size']
            if size<0x20:raise ContentError('truncated SCE package')
            f.seek(offset)
            sce=f.read(0x20)
            if sce[:4]!=b'SCE\0' or u32(sce,4)!=3 or u16(sce,10)!=3:continue
            start=u64(sce,0x10)
            if start<0x20 or start+0x80>size:raise ContentError('SPKG header outside PUP entry')
            f.seek(offset+start)
            header=f.read(0x80)
            if u32(header,4)!=0x17:continue
            version=u64(header,0x10)
            position,length,number,count=struct.unpack_from('<4Q',header,0x50)
            if (u32(header,0)!=4 or not 0<version<=0xffffffff or not 1<=number<=count<=len(entries)
                    or number in parts or not length or length!=u64(header,0x18)
                    or position+length>0xffffffffffffffff or u64(header,0x20)!=size-start-0x80):
                raise ContentError('invalid system data SPKG part')
            parts[number]=(count,version,position,length)
    if not parts:raise ContentError('no system data SPKG in PUP')
    position=0
    version=next(iter(parts.values()))[1]
    bcd_version(version)
    for number in range(1,len(parts)+1):
        part=parts.get(number)
        if not part or part[:3]!=(len(parts),version,position):
            raise ContentError('incomplete or inconsistent system data SPKG')
        position+=part[3]
    return version


def installed_version(source,digest,output,magic):
    with source.open('rb') as f:
        head=f.read(4096);f.seek(0)
        if hashlib.file_digest(f,'sha256').hexdigest()!=digest:raise ContentError('firmware PUP SHA-256 mismatch (D41)')
    if head[:6]!=b'SCEUF\0':raise ContentError('firmware source is not a Vita PUP')
    metadata=pup_metadata(source,head,source.stat().st_size)
    word=metadata['system_version']
    if metadata.get('version')!=bcd_version(word):
        raise ContentError(f'PUP header version {word:#010x} disagrees with its version.txt {metadata.get("version")!r} (D41)')
    if magic=='psvn-sa0-version':word=sa0_component_version(source,metadata['entries'])
    output.write_bytes(f'{magic} 1\nversion {word:#010x}\nsource pup\nfirmware-sha256 {digest}\n'.encode('ascii'))
    return str(output)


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
        info.update(pup_metadata(args.source,head,initial.st_size))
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
        elf,count,entries=relocation.relocate(elf,info,relocation.image_base(info))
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


def executable_text(image,metadata,code):
    """Return the executable text end and ARM EHABI function starts, if indexed.

    SCE modules record their .ARM.exidx extent in the module info. Entries are
    sorted prel31 function starts; the closing EXIDX_CANTUNWIND sentinel sits
    at the module info, where rodata begins. Bit 0 or 2-byte alignment proves
    Thumb. Some Thumb assembly functions omit bit 0, so a word-aligned even
    start admits either ISA.
    """
    unwind=metadata.get('unwind')
    if not unwind or code.get('program_header')!=unwind['segment']:return None
    top,bottom=unwind['exidx'];end=code['address']+unwind['module_info']
    if not top<bottom<=code['filesz'] or not code['address']<end<=code['address']+code['filesz']:return None
    starts=[]
    for at in range(top,bottom,8):
        word=struct.unpack_from('<I',image,code['offset']+at)[0]
        if word>>31:return None
        delta=(word&0x3fffffff)-(word&0x40000000)
        start=(code['address']+at+delta)&0xffffffff
        if not code['address']<=(start&~1)<=end:return None
        if starts and (start&~1)<(starts[-1]&~1):return None
        starts.append(start)
    return end,[s&~1 for s in starts],starts


def indexed_functions(address,words,indices,refs,layout):
    # Never infer a callback from a nonzero scalar or an interior label.
    functions=[]
    for index in indices:
        pc=words[index];slot=address+4*index
        if not pc and slot not in refs:continue
        if refs.get(slot)!={pc} or not pc&1 or pc>=layout[0] or pc&~1 in refs:return None
        at=bisect.bisect_left(layout[1],pc&~1)
        if at==len(layout[2]) or layout[2][at]!=pc:return None
        functions.append(pc)
    return tuple(functions)


def range_callbacks(image,segment,refs,layout,address):
    # The range dispatcher compares a 32-bit selector against inclusive
    # bounds, steps 20 bytes and calls through +8. Require sorted, disjoint
    # high-half ranges, two callbacks and an optional third on each row.
    start=segment['offset']-segment['address']
    end=segment['address']+segment['filesz']
    callbacks=[];previous=-1
    for row in range(address,min(end-19,address+65*20),20):
        if row in refs or row+4 in refs:return ()
        words=struct.unpack_from('<5I',image,start+row)
        low,high=words[:2]
        if not high:
            # The dispatcher can still test a pointer on the terminal row.
            if any(words) or any(row+i in refs for i in (8,12,16)):return ()
            return tuple(callbacks) if row-address>=3*20 else ()
        if low<=previous or low&0xffff or high!=low+0xffff or not all(words[2:4]):return ()
        functions=indexed_functions(row,words,range(2,5),refs,layout)
        if not functions:return ()
        callbacks.extend(functions);previous=high
    return ()


def cff_callbacks(image,segment,refs,layout,address):
    # The 32-bit CFF dictionary reader post-increments a 28-byte record
    # pointer: its relocated base points one row past the first operator.
    base=segment['address'];end=base+segment['filesz'];start=address-28
    if start<layout[0] or start+28>end:return ()
    if struct.unpack_from('<II',image,segment['offset']+start-base)!=(4,0x1000):return ()
    callbacks=[];codes=set()
    for row in range(start,min(end-27,start+129*28),28):
        words=struct.unpack_from('<7I',image,segment['offset']+row-base)
        kind,code,offset,size,method,limit,count=words
        if any(row+i in refs for i in (0,4,8,12,20,24)):return ()
        if not kind:
            if any(words) or row+16 in refs or len(callbacks)<2:return ()
            return tuple(callbacks)
        if code&~0x1ff not in (0x1000,0x2000) or code in codes:return ()
        codes.add(code)
        if kind==7:
            if offset or size or limit or count or not indexed_functions(row,words,(4,),refs,layout):return ()
            callbacks.append(method)
        elif method or row+16 in refs or kind>6 or size!=(1 if kind==5 else 4):return ()
        elif kind==6:
            if not 0<limit<=255:return ()
        elif limit or count:return ()
    return ()


def callback_rows(image,metadata,refs,layout,address):
    """Recognize a reached, initialized array of callback records."""
    if not layout or address&3:return ()
    for segment in metadata['segments']:
        base=segment['address']
        if not base<=address<base+segment['filesz']:continue
        if segment['flags']&7==5 and address>=layout[0]:
            if address+8 in refs and address+12 in refs:
                return range_callbacks(image,segment,refs,layout,address)
            return cff_callbacks(image,segment,refs,layout,address)
        if segment['flags']!=6 or not any(address+n in refs for n in (16,20,24,28)):return ()
        # The dispatch loop advances by 32 bytes and stops on the first zero
        # tag. A tag alone ends the array, even when later fields are nonzero.
        # Limit the walk to initialized file bytes and 64 records.
        end=base+segment['filesz'];start=segment['offset']-base
        callbacks=[];adjacent=False
        for row in range(address,min(end-3,address+65*32),32):
            if row in refs:return ()
            if not struct.unpack_from('<I',image,start+row)[0]:
                return tuple(callbacks) if adjacent and row-address>=3*32 else ()
            if row+32>end or any(row+i in refs for i in (4,8,12)):return ()
            words=struct.unpack_from('<8I',image,start+row)
            if words[0]>255 or words[1] or words[2]>255 or words[3]:return ()
            # 3.74 uses four optional pointer slots, including calls through
            # +0x10 and +0x18. One bad field rejects the entire candidate.
            functions=indexed_functions(row,words,range(4,8),refs,layout)
            if not functions:return ()
            adjacent|=any(words[i] and words[i+1] for i in range(4,7))
            callbacks.extend(functions)
        break
    return ()


def descriptor_callbacks(image,code,refs,layout=None,code_targets=()):
    """Find structured records with relocated callback arrays."""
    base=code['address']
    data=memoryview(image)[code['offset']:code['offset']+code['filesz']]
    def single(slot):
        values=refs.get(slot)
        return next(iter(values)) if values and len(values)==1 else None
    def named_module(address,words):
        # 32-bit FT_Module_Class header shared by drivers and renderers.
        _,size,name,version,requires,interface=words[:6]
        if not size or size&3 or not version or not requires:return False
        if single(address+8)!=name or not layout[0]<=name<base+len(data):return False
        label,zero,_=bytes(data[name-base:name-base+64]).partition(b'\0')
        if not zero or not label or not all(32<=c<127 for c in label):return False
        return not interface or single(address+20)==interface
    def driver(address):
        # FreeType 2.4.12 ftdriver.h, 32-bit FT_CONFIG_OPTION_OLD_INTERNALS.
        # The public ABI places three object sizes between two callback groups.
        # Only accept indexed read-only records and exact relocated Thumb starts.
        if not layout or address is None or address&3 or not layout[0]<=address<=base+len(data)-104:return None
        if address+8 not in refs:return None
        words=struct.unpack_from('<26I',data,address-base)
        if not words[0]&1 or not named_module(address,words):return None
        if not all(v and not v&3 for v in words[9:12]):return None
        # Require both legacy size stubs and load_glyph. The other
        # callbacks are optional, including the one preceding request_size.
        if not all(words[18:21]):return None
        return indexed_callbacks(address,words,(6,7,8,*range(12,26)))
    def renderer(address):
        # FT_Renderer_Class (ftrender.h) and its FT_Raster_Funcs (ftimage.h)
        # agree on the format. Require both records and their render callbacks.
        if address&3 or address in refs or address+4 in refs:return None
        words=struct.unpack_from('<15I',data,address-base)
        if words[0]!=2 or not named_module(address,words) or not words[10]:return None
        raster=single(address+56)
        if raster!=words[14] or raster&3 or not layout[0]<=raster<=base+len(data)-24:return None
        methods=struct.unpack_from('<6I',data,raster-base)
        if not words[9].to_bytes(4,'big').isalpha() or methods[0]!=words[9] or not methods[4]:return None
        render=indexed_callbacks(address,words,(6,7,8,10,11,12,13))
        draw=indexed_callbacks(raster,methods,range(1,6))
        if render and draw:return render+draw
    def glyph(address):
        # FreeType ftrender.h, 32-bit FT_Glyph_Class: size, format FourCC,
        # then six callbacks. Require init, done, copy and bounding box.
        if address&3 or address in refs or address+4 in refs:return None
        words=struct.unpack_from('<8I',data,address-base)
        if words[0]<20 or words[0]&3 or not words[1].to_bytes(4,'big').isalpha():return None
        if not all(words[2:5]) or not words[6]:return None
        return indexed_callbacks(address,words,range(2,8))
    def indexed_callbacks(address,words,indices):
        return indexed_functions(address,words,indices,refs,layout)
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
    offsets={};result={}
    # A statically addressed callback table may start with optional null
    # slots. The ordinary pointer walk only reaches slots 0 and 1. Require
    # read-only data after indexed text, a bounded zero prefix, at least
    # two consecutive relocated Thumb function starts and a null terminator.
    # Only a reached reference to the record makes its callbacks reachable.
    if layout and not code['flags']&2:
        for address in code_targets:
            if address&3 or not layout[0]<=address<=base+len(data)-20:continue
            count=min(16,(base+len(data)-address)//4)
            words=struct.unpack_from(f'<{count}I',data,address-base)
            first=next((i for i,v in enumerate(words) if v or address+4*i in refs),count)
            if not 2<=first<=8:continue
            end=next((i for i in range(first,count) if not words[i]),count)
            if end==count or end-first<2 or address+4*end in refs:continue
            functions=indexed_callbacks(address,words,range(first,end))
            if functions:result[address]=functions
    for slot in refs:
        if layout and layout[0]+8<=slot<=base+len(data)-24:
            if slot<=base+len(data)-52 and slot+32 in refs:
                functions=renderer(slot-8)
                if functions:result[slot-8]=functions
            if slot+4 in refs and slot+8 in refs:
                functions=glyph(slot-8)
                if functions:result[slot-8]=functions
        if slot+4 not in refs:continue
        first=single(slot)
        if first is None or first&3 or not base<=first<=base+len(data)-16:continue
        second=single(slot+4)
        if second is None or second&3 or not base<=second<=base+len(data)-16:continue
        # The same two size stubs in consecutive classes distinguish the
        # legacy layout from a shorter modern record followed by other data.
        if (layout and min(first,second)>=layout[0] and abs(first-second)>=104 and
            single(first+72)==single(second+72) and single(first+76)==single(second+76)):
            left=driver(first)
            if left:
                right=driver(second)
                if right:result[first],result[second]=left,right
        offset=record(first)
        if offset and second!=first and record(second)==offset and abs(second-first)>=offset+8:
            for address in (first,second):offsets[address]=offset
    # FreeType's default module list is a null-terminated array of
    # FT_Module_Class pointers. Recognize auxiliary classes only alongside
    # a validated driver or renderer. The normal reachability walk still
    # has to reach a class before any of its methods become AOT entries.
    def psaux(interface):
        # PSAux's legacy 32-bit ABI embeds one callback between its
        # method groups and a pointer to four Type 1 character maps.
        end=base+len(data)
        def record(slot,n):
            target=single(slot)
            if target is None or target&3 or not layout[0]<=target<=end-4*n:return None
            if struct.unpack_from('<I',data,slot-base)[0]!=target:return None
            return target,struct.unpack_from(f'<{n}I',data,target-base)
        if interface+28>end:return None
        fields=struct.unpack_from('<7I',data,interface-base)
        direct=indexed_callbacks(interface,fields,(4,))
        if not direct:return None
        callbacks=list(direct)
        for offset,n in ((0,4),(4,13),(8,8),(12,3),(24,3)):
            table=record(interface+offset,n)
            if not table:return None
            address,methods=table
            group=indexed_callbacks(address,methods,range(n))
            if not group or len(group)!=n:return None
            callbacks.extend(group)
        maps=record(interface+20,4)
        if not maps:return None
        for i in range(4):
            item=record(maps[0]+4*i,10)
            if not item:return None
            address,words=item
            if address in refs or words[0]<24 or words[0]&3 or any(words[5:]):return None
            group=indexed_callbacks(address,words,range(1,10))
            if not group or len(group)!=4:return None
            callbacks.extend(group)
        return tuple(callbacks)
    def module_list(table):
        end=base+len(data);pending={};anchor=False
        for slot in range(table,min(end-3,table+65*4),4):
            address=struct.unpack_from('<I',data,slot-base)[0]
            if not address:
                if slot not in refs and anchor and slot-table>=12:return pending
                return
            if single(slot)!=address or address&3 or not layout[0]<=address<=end-36:return
            words=struct.unpack_from('<9I',data,address-base)
            if any(address+4*i in refs for i in (0,1,3,4)) or not named_module(address,words):return
            flags,size,_,version,requires,interface=words[:6]
            if size<12 or version<0x10000 or requires>>16!=2:return
            if flags&1 or flags==2:
                if address not in result:return
                anchor=True
                continue
            if flags not in (0,4):return
            functions=indexed_callbacks(address,words,(6,7,8))
            if functions is None:return
            if not interface:
                if address+20 in refs or flags==4:return
            elif interface&3 or not layout[0]<=interface<=end-16:return
            elif flags==4:
                # FT_AutoHinter_InterfaceRec: three optional hooks then
                # load_glyph. No following word belongs to this interface.
                methods=struct.unpack_from('<4I',data,interface-base)
                extra=indexed_callbacks(interface,methods,range(4))
                if not methods[3] or not extra:return
                functions+=extra
            else:
                # A service interface may begin with a dense method vector.
                # Stop at a separately referenced object or a data pointer.
                methods=[]
                for at in range(interface,min(end-3,interface+65*4),4):
                    if methods and at in boundaries:break
                    value=struct.unpack_from('<I',data,at-base)[0]
                    if not value and at not in refs:break
                    if layout[0]<=value<end and single(at)==value:break
                    methods.append(value)
                else:return
                if methods:
                    extra=indexed_callbacks(interface,methods,range(len(methods)))
                    if not extra or len(extra)<3:return
                    functions+=extra
                elif all(interface+i in refs for i in (0,4,8,12)):
                    extra=psaux(interface)
                    if extra:functions+=extra
            if functions:pending[address]=functions
    def cmap_list(table):
        # FT_CMap_ClassRec and the TrueType extension. The consumer
        # compares +40 with a cmap format and calls validate through +44.
        # Format 14 alone supplies all five variation-selector methods.
        end=base+len(data);previous=-1;pending={}
        for slot in range(table,min(end-3,table+10*4),4):
            address=struct.unpack_from('<I',data,slot-base)[0]
            if not address:
                if slot not in refs and len(pending)>=3:return pending
                return
            if single(slot)!=address or address&3 or not layout[0]<=address<=end-52:return
            words=struct.unpack_from('<13I',data,address-base)
            size,fmt=words[0],words[10]
            if size<24 or size&3 or address in refs or address+40 in refs:return
            if fmt<=previous or fmt not in (0,2,4,6,8,10,12,13,14):return
            if not all(words[i] for i in (1,3,4,11,12)):return
            if any(bool(method)!=(fmt==14) for method in words[5:10]):return
            functions=indexed_callbacks(address,words,(*range(1,10),11,12))
            if not functions:return
            pending[address]=functions;previous=fmt
    if layout and code['flags']&7==5 and code_targets:
        boundaries=set(code_targets)
        boundaries.update(pc for values in refs.values() for pc in values if layout[0]<=pc<base+len(data))
        for table in code_targets:
            if table&3 or not layout[0]<=table<=base+len(data)-16 or table not in refs or table+4 not in refs:continue
            found=module_list(table) or cmap_list(table)
            if found:result.update(found)
    # Optional callbacks can be null. Restrict traversal to the record:
    # stop before the next descriptor, its inline name or any non-pointer
    # payload, and never jump a missing relocation on a nonzero word.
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
    layouts=[None]*len(modules)
    for i,(image,metadata) in enumerate(modules):
        code=codes[i]
        (folder/f'code_{i}.bin').write_bytes(span(image,code['offset'],code['filesz']))
        # Relocated MOVW/MOVT sites and data slots inside this RX image seed
        # the scanner's vtable publication tracking.
        inside=lambda address:code['address']<=(address&~1)<code['address']+code['filesz']
        layouts[i]=executable_text(image,metadata,code)
        lines=[f'{kind} {source} {target}\n' for source,target,kind in sorted(set(metadata['relocation_entries'])) if inside(source)]
        if layouts[i]:
            lines.append(f'text {layouts[i][0]}\n')
            lines.extend(f'function {start}\n' for start in layouts[i][2])
        (folder/f'relocations_{i}.txt').write_text(''.join(lines),encoding='utf-8')
        if metadata['entry'] is not None:entries[i].add(metadata['entry'])
        entries[i].update(s['address'] for lib in metadata['exports'] if not lib['library'] for s in lib['symbols'] if s['kind']=='function')
    for pc in extra:
        index=owner(pc)
        if not 0<=pc<=0xffffffff or index is None:raise ContentError('additional AOT entry has an invalid address/mode')
        entries[index].add(pc)
    scanned=[None]*len(modules);reports=[None]*len(modules)
    inspected_rows=[set() for _ in modules]
    data_references={}
    for _,metadata in modules:
        for source,target,kind in metadata['relocation_entries']:
            if kind=='data':data_references.setdefault(source,set()).add(target)
    # RX also contains literal pools and tables. A relocation to their storage
    # is a data edge, even if the address happens to satisfy ARM alignment.
    storage=set(data_references)
    callbacks={}
    for (image,metadata),code,layout in zip(modules,codes,layouts):
        targets={target for _,target,kind in metadata['relocation_entries'] if kind=='code'}
        callbacks.update(descriptor_callbacks(image,code,data_references,layout,targets))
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
    expanded=set();slotted=set()
    for iteration in range(128):
        for i,(_,metadata) in enumerate(modules):
            if scanned[i]==entries[i]:continue
            entry_file=folder/f'entries_{i}.txt'
            entry_file.write_text(''.join(f'{pc:#x}\n' for pc in sorted(entries[i])),encoding='utf-8')
            report=folder/f'discovery_{i}.txt'
            subprocess.run([str(aot),str(folder/f'code_{i}.bin'),hex(codes[i]['address']),
                            '--scan',f'native_{i}',str(entry_file),str(report),str(folder/f'relocations_{i}.txt')],
                           check=True,stdout=subprocess.PIPE,text=True)
            reached={'code':set(),'data':set(),'edge':set(),'table':set()}
            for line in report.read_text(encoding='utf-8').splitlines():
                kind,value=line.split();reached[kind].add(int(value))
            reports[i]=reached;scanned[i]=entries[i].copy()
        for i,(_,metadata) in enumerate(modules):
            reached=reports[i]
            direct=set(reached['edge'])
            direct.update(bindings[pc&~1] for pc in reached['code'] if pc&~1 in bindings)
            targets=direct.copy()
            for source,target,kind in metadata['relocation_entries']:
                if source not in reached[kind]:continue
                targets.add(target)
                if kind=='code' and target not in inspected_rows[i]:
                    inspected_rows[i].add(target)
                    entries[i].update(callback_rows(modules[i][0],metadata,data_references,layouts[i],target))
            # The scanner traces vtable publication (D32); keep relocated tables.
            tables={t for t in reached['table'] if t in data_references}
            # A relocation only materializes an address. It is executable with
            # direct control-flow evidence or, in an indexed module, inside the
            # text and in the ISA of its EHABI function. Without an index only
            # the Thumb interworking bit, which the linker sets for function
            # symbols, qualifies; a traced vtable slot also admits ARM code.
            def executable(pc,slot=False):
                index=owner(pc)
                if index is None or pc in storage:return False
                if layouts[index] is None:return bool(pc&1) or slot
                end,keys,starts=layouts[index]
                at=bisect.bisect_right(keys,pc&~1)-1
                return (pc&~1)<end and at>=0 and (bool(pc&1) or not starts[at]&3)
            for pc in targets:
                index=owner(pc)
                if index is not None and (pc in direct or executable(pc)):entries[index].add(pc)
            for table in tables-slotted:
                slotted.add(table)
                for slot in range(table,table+4096,4):
                    pointers=data_references.get(slot)
                    if not pointers:break
                    for target in pointers:
                        if executable(target,slot=True):entries[owner(target)].add(target)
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
                            if executable(target):entries[owner(target)].add(target)
                            if target in expanded or target in queued:continue
                            if len(pending)>=262144:raise ContentError('offline pointer discovery exceeds queue budget')
                            queued.add(target);pending.append(target)
        if all(scanned[i]==entries[i] for i in range(len(modules))):
            for i,(_,metadata) in enumerate(modules):
                metadata['aot_discovery']=dict(entries=sorted(entries[i]),sites=len(reports[i]['code']),passes=iteration+1)
                print(f'Offline reachability {metadata["name"]}: {len(entries[i])} entries, {len(reports[i]["code"])} sites',flush=True)
            return
    raise ContentError('offline module reachability did not converge within 128 passes')


# SceSysmodule 3.74 (os0/kd/sysmodule.skprx): module records at 0x81002048 (name pointer,
# u16 name size, u16 flags); entries for public IDs 1..0x55 at 0x81002488+8*id and for internal
# IDs 0x80000001..0x80000029 at 0x81002848+8*(id&0xffff): list pointer, u16 count, u16 flags.
# 0x81000230 walks a list from its last index to its first and loads a record with flag bit 0
# from vs0:sys/external/<name>. Entry flag bits 2-5, record flag bits 2, 3, 5-8 and records 6
# and 0x26 take further checks that are not audited, so those IDs are not registered.
SYSMODULE_374='ce89807ee3d7f1e546a3e33820a14d661f01c9fdb7de3219646e11f632cf8b9a'


def sysmodule_table(data):
    if data[:7]!=b'\x7fELF\x01\x01\x01':raise ContentError('SceSysmodule image is not ELF32')
    segments=[struct.unpack_from('<8I',data,u32(data,28)+32*i) for i in range(u16(data,44))]
    def read(address,size):
        for _,offset,base,_,filesz,*_ in segments:
            if base<=address and address+size<=base+filesz:return span(data,offset+address-base,size)
        raise ContentError(f'SceSysmodule table address {address:#x} outside its image')
    word=lambda address:u32(read(address,4),0)
    half=lambda address:u16(read(address,2),0)
    table={}
    for identifier,entry in [(i,0x81002488+8*i) for i in range(1,0x56)]+[(0x80000000|i,0x81002848+8*i) for i in range(1,0x2a)]:
        pointer,count,flags=word(entry),half(entry+4),half(entry+6)
        if not pointer or not count or flags&0x3c:continue
        paths=[]
        for index in reversed(read(pointer,count)):
            record=0x81002048+8*index;record_flags=half(record+6)
            if not 1<=index<=0x7c or index in (6,0x26) or record_flags&0x1ec or not record_flags&1:paths=None;break
            name=read(word(record),half(record+4)).split(b'\0')[0].decode('ascii')
            paths.append('vs0:sys/external/'+name)
        if paths:table[identifier]=dict(flags=flags,paths=paths)
    return table


# D3: SceGxm and the GPU driver are the shared software GXM of the runtime, not original code.
RUNTIME_PROVIDED={'os0/us/libgxm_es4.suprx','os0/us/libgpu_es4.suprx'}


def firmware_closure(info,paths):
    """Every firmware user module that provides an import of the root or of a supplied module,
    transitively, from the inventory beside the root."""
    found=firmware_module(info)
    if not found:raise ContentError('--firmware-closure requires the root in a firmware inventory')
    _,_,root,record=found
    supplied={Path(path).resolve() for path in paths};providers={};images={}
    for entry in record['modules']:
        path=entry['path']
        if not (path.startswith('vs0/') or path.startswith('os0/us/')) or path in RUNTIME_PROVIDED:continue
        elf=root/(path+'.elf')
        if not elf.is_file() or elf.stat().st_size>256*1024*1024:continue
        try:_,metadata=inspect(elf.read_bytes(),inventory=True)
        except ContentError:continue
        images[elf.resolve()]=metadata
        for library in metadata['exports']:
            for symbol in library['symbols']:providers.setdefault((library['library'],symbol['nid']),set()).add(elf.resolve())
    pending=[info]+[images[path] for path in supplied if path in images];seen=set(supplied)|{Path(info['source']).resolve()};added=[]
    while pending:
        metadata=pending.pop()
        for im in metadata['imports']+metadata['variable_imports']:
            for provider in sorted(providers.get((im['library'],im['nid']),())):
                if provider not in seen:seen.add(provider);added.append(provider);pending.append(images[provider])
    return list(paths)+sorted(added)


# ModuleMgr 3.74 ksceKernelLoadPreloadingModules (0x81003380) walks the table at 0x8100cf64:
# primary path, SceKernelPreloadInhibit bit, attributes and library-name gate. On a retail
# console (DIP switches 0xd2/0xd4 clear) an entry whose bit the process image's inhibit mask
# leaves clear loads from its primary path when its attributes have bit 5; bit 1 selects the
# path without the game-program check. Bits 6/7, the bit-4 debug class and the name-gated
# entries depend on conditions not audited here.
PRELOAD_374=(('os0/us/libkernel.suprx',0,0x32,None),('os0/us/driver_us.suprx',0,0x32,None),('os0/us/avcodec_us.suprx',0,0x32,None),
             ('os0/us/libgpu_es4.suprx',0,0x32,None),('os0/us/libgxm_es4.suprx',0,0x22,None),('vs0/sys/external/libgxm_dbg_es4.suprx',0,0x18,None),
             ('vs0/sys/external/libfios2.suprx',0x200000,0x20000030,'SceFios2'),('vs0/sys/external/libc.suprx',0x10000,0x10000030,'SceLibc'),
             ('vs0/sys/external/libshellsvc.suprx',0x80000,0x32,None),('vs0/sys/external/libcdlg.suprx',0x100000,0x32,None),
             ('vs0/sys/external/libdbg.suprx',0x20000,0x32,None),('vs0/sys/external/libSceFt2.suprx',0x800000,0x32,None),
             ('vs0/sys/external/libpvf.suprx',0x1000000,0x32,None),('vs0/sys/external/apputil.suprx',0x400000,0x30,None),
             ('vs0/sys/external/libperf.suprx',0x2000000,0xb8,None))


def image_word(image,metadata,address):
    for s in metadata['segments']:
        if s['address']<=address and address+4<=s['address']+s['filesz']:return u32(image,s['offset']+address-s['address'])
    raise ContentError('process parameter field outside initialized module data')


def preload_inhibit(image,metadata,parameter):
    # SceProcessParam +0x24 points to the image's sceKernelPreloadModuleInhibit word.
    if parameter is None or image_word(image,metadata,parameter)<0x28:return 0
    pointer=image_word(image,metadata,parameter+0x24)
    return image_word(image,metadata,pointer) if pointer else 0


def firmware_module(metadata):
    # The firmware inventory beside an original module records its path and revision.
    source=Path(metadata['source']).resolve()
    for root in source.parents:
        inventory=root/'inventory.json'
        if not inventory.is_file():continue
        if inventory.stat().st_size>32*1024*1024:raise ContentError('firmware inventory outside budget')
        try:
            record=json.loads(inventory.read_bytes())
            matches=[entry['path'] for entry in record['modules'] if entry.get('elf_sha256')==metadata['sha256'] and (root/(entry['path']+'.elf')).resolve()==source]
            revision=record['pup_sha256']
        except (ValueError,KeyError,TypeError) as exc:raise ContentError(f'invalid firmware inventory: {exc}') from exc
        if len(matches)!=1:break
        return matches[0],revision,root,record
    return None


def module_lifecycles(modules,parameter):
    """D33: dependencies in the process preload set start before the image entry; the others
    stay mapped until an original open names their path or a system load names their ID."""
    image,metadata=modules[0]
    mask=preload_inhibit(image,metadata,parameter)
    paths=set();firmware=None
    for _,metadata in modules[1:]:
        found=firmware_module(metadata)
        if not found:raise ContentError(f'{metadata["name"]}: dependency has no firmware inventory identity; its original load path is unknown')
        path,revision,root,record=found;device,_,rest=path.partition('/')
        if firmware and firmware[0]!=root:raise ContentError('dependencies come from different firmware inventories')
        firmware=root,record
        if device not in ('os0','vs0') or not rest or path in paths:raise ContentError(f'{path}: dependency outside the user module partitions or duplicated')
        paths.add(path)
        lifecycle='open'
        for entry,bit,attributes,library in PRELOAD_374:
            if entry!=path or bit&mask:continue
            if library or attributes&0xc0 or not attributes&0x20 or not attributes&2:
                raise ContentError(f'{path}: preload condition for attributes {attributes:#x} is not audited')
            lifecycle='preload'
        metadata.update(firmware_path=device+':'+rest,firmware_revision=revision,lifecycle=lifecycle)
    # System-module IDs are registered when every module of their list is prepared and loads on demand.
    systems={}
    entry=[e for e in firmware[1]['modules'] if e.get('path')=='bootimage/os0/kd/sysmodule.skprx'] if firmware else []
    if len(entry)==1 and entry[0].get('elf_sha256')==SYSMODULE_374:
        data=(firmware[0]/(entry[0]['path']+'.elf')).read_bytes()
        if hashlib.sha256(data).hexdigest()!=SYSMODULE_374:raise ContentError('SceSysmodule image identity mismatch')
        index={m['firmware_path']:i for i,(_,m) in enumerate(modules) if i}
        for identifier,item in sysmodule_table(data).items():
            if all(path in index and modules[index[path]][1]['lifecycle']!='preload' for path in item['paths']):
                systems[identifier]=dict(flags=item['flags'],modules=[index[path] for path in item['paths']])
                for path in item['paths']:modules[index[path]][1]['lifecycle']='system'
    return mask,systems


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
        paths=tuple(registry_defaults.parameter_paths(elf,info,**tables))
        checked,unresolved=registry_defaults.integer_defaults(paths,settings)
        if values!=checked or record['unresolved']!=unresolved:raise ContentError('registry manifest does not match original firmware defaults')
        keys=registry_defaults.invariant_keys(settings,product_code)
        resolved,_=registry_defaults.integer_defaults(paths,settings,product_code)
        string_paths=registry_defaults.string_keys(settings,product_code,include_generated=True)
        strings=[(path,value) for path,value in string_paths if value is not None]
        binaries=registry_defaults.binary_keys(settings,product_code)
        # A verified utility path need not have a resolved value. Only the console store supplies bytes.
        bindings={row['id']:row['category']+'/'+row['name'] for row in resolved}
        typed_paths={path for path,_ in binaries+string_paths}
        for identifier,category,name in paths:
            path=category+'/'+name
            if path in typed_paths:bindings[identifier]=path
        attributes=registry_defaults.key_records(settings,[path for path,_ in keys+strings+binaries],product_code)
        first_boot=registry_defaults.first_boot_layout(elf,info,settings,string_paths,attributes,product_code)
        ranged=nested=None
        if first_boot and inputs[2]['sha256']==registry_defaults.REGMGR_374:
            budget=4096-len(first_boot[1])
            ranged=registry_defaults.ranged_defaults(settings,product_code,budget)
            nested=registry_defaults.ranged_defaults(settings,product_code,budget-len(ranged[0]),nested=True)
            if dict(ranged[0]).keys() & dict(nested[0]).keys():raise ContentError('overlapping registry category ranges')
        return dict(sha256=hashlib.sha256(raw).hexdigest(),values=resolved,bindings=bindings,source_sha256=inputs[0]['sha256'],product_code=product_code,keys=keys,strings=strings,binaries=binaries,
                    attributes=attributes,first_boot=first_boot,ranged=ranged,nested=nested)
    except (ValueError,KeyError,TypeError) as exc:raise ContentError(f'invalid registry manifest: {exc}') from exc


def _replace_durable(path,data):
    temporary=path.with_suffix('.tmp')
    with temporary.open('wb') as output:
        output.write(data);output.flush();os.fsync(output.fileno())
    os.replace(temporary,path)


def registry_store(path,registry):
    """D10/D38: create the console store once from verified defaults; never overwrite it.

    Records are "int <path> <u32>", "str <path> <hex>" and "bin <path> <hex>", the hex being the exact bytes RegMgr stores
    (D38; binary keys, version 4). A version 3 store, or an integer-only version 2 store, from the same defaults is
    migrated once: every record is kept as it is (user settings and the initialisation state included), the defaults of
    the types it predates are added, and the old store stays beside it as <name>.v2 or <name>.v3. The new store replaces
    the old one in a single durable rename.
    """
    path=path.resolve()
    if not path.is_relative_to(LOCAL.resolve()):raise ContentError('console registry store must remain in ignored local storage')
    identity=f'{registry["source_sha256"]} {registry["product_code"]:#x}'
    header=f'psvn-registry 4 {identity}'
    strings=''.join(f'str {key} {value.hex()}\n' for key,value in registry['strings'])
    binaries=''.join(f'bin {key} {value.hex()}\n' for key,value in registry.get('binaries',[]))
    if path.exists():
        data=path.read_bytes()
        first=data.split(b'\n',1)[0].decode('ascii','replace').rstrip('\r')
        if first==header or (registry.get('first_boot') and first==f'psvn-registry 5 {identity}'):return path
        version=next((v for v in (2,3) if first==f'psvn-registry {v} {identity}'),None)
        if version is None:
            raise ContentError('console registry store was created from other firmware defaults or product code; migration is not implemented')
        lines=data.decode('ascii').split('\n')[1:]
        if lines and lines[-1]=='':lines.pop()
        allowed=('int ',) if version==2 else ('int ','str ')
        if any(not line.startswith(allowed) for line in lines):raise ContentError(f'version {version} registry store holds a record of a type it predates')
        stored={line.split(' ')[1] for line in lines}
        added=(registry['strings'] if version==2 else [])+registry.get('binaries',[])
        if any(key in stored for key,_ in added):raise ContentError(f'version {version} registry store already names a key it predates')
        # An interrupted migration left the same copy behind; a different one is never overwritten.
        keep=path.with_name(path.name+f'.v{version}')
        if keep.exists() and keep.read_bytes()!=data:raise ContentError(f'{keep.name} already exists with other content; it is never overwritten')
        if not keep.exists():_replace_durable(keep,data)
        _replace_durable(path,(header+'\n'+''.join(line+'\n' for line in lines)+(strings if version==2 else '')+binaries).encode('ascii'))
        return path
    # Only a new D10 store can request generation. Never backfill an existing store or a migration.
    if registry.get('first_boot'):
        header=f'psvn-registry 5 {identity}'
        strings+=f'str {registry["first_boot"][0]} @80\n'
        for group in ('ranged','nested'):
            if not registry.get(group):continue
            values,attributes=registry[group]
            for (key,value),row in zip(values,attributes,strict=True):
                kind=('int','str','bin')[row[1]]
                binaries+=f'{kind} {key} {value if kind=="int" else value.hex()}\n'
    path.parent.mkdir(parents=True,exist_ok=True)
    _replace_durable(path,(header+'\n'+''.join(f'int {key} {value}\n' for key,value in registry['keys'])+strings+binaries).encode('ascii'))
    return path


def registry_attributes(path,registry,store=None):
    """Session copy of the firmware-derived RegMgr attributes for the store keys; regenerated on every run."""
    header=f'psvn-registry-attributes 2 {registry["source_sha256"]}'
    rows=registry['attributes']
    if store and registry.get('first_boot'):
        with Path(store).open('rb') as source:first=source.readline(128)
        if first.startswith(b'psvn-registry 5 '):
            generator,rows=registry['first_boot']
            # Earlier v5 stores have either no ranges or just the terminal ones.
            # Never backfill a store or accept a partial generation.
            groups=[registry[g][1] for g in ('ranged','nested') if registry.get(g) and registry[g][1]]
            if groups:
                expected={row[0].encode('ascii') for group in groups for row in group}
                found=set()
                with Path(store).open('rb') as source:
                    maximum=4+282+1+2*0x7c0+2  # type and space, path, space, hex payload, CRLF
                    for i,line in enumerate(iter(lambda:source.readline(maximum+1),b'')):
                        if i>4096 or len(line)>maximum:raise ContentError('registry store outside record budget')
                        fields=line.split(None,2)
                        if len(fields)>1 and fields[1] in expected:found.add(fields[1])
                for group in groups:
                    if not found:break
                    keys={row[0].encode('ascii') for row in group}
                    if not keys<=found:raise ContentError('incomplete registry category range')
                    rows=rows+group
                    found-=keys
            header=f'psvn-registry-attributes 3 {registry["source_sha256"]} {generator}'
    path.write_bytes((header+'\n'+''.join(f'{key} {kind} {size} {access} {modes} {cached}\n' for key,kind,size,access,modes,cached in rows)).encode('ascii'))
    return path


UNIX_EPOCH_TICK=62135596800000000


def console_open_psid(path):
    """Pass only the private path to the host, never the identifier or a copy in the build."""
    if path is None:return ''
    file=path.resolve()
    if not file.is_relative_to(LOCAL.resolve()) or not file.is_file() or file.stat().st_size!=16:
        raise ContentError('OpenPSID requires a 16-byte file in ignored local storage')
    return str(file)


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


def declared_absent(directory):
    """D14 partition names declared absent, or None when the console has no partition map."""
    directory=directory.resolve()
    if not directory.is_relative_to(LOCAL.resolve()):raise ContentError('console partition map must remain in ignored local storage')
    manifest=directory/'partitions.txt'
    if not manifest.is_file():return None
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
    return absent


def console_emmc(directory,output):
    """D14: internal partitions the maintainer declares absent; no master boot record is imported yet."""
    absent=declared_absent(directory)
    if absent is None:return ''
    output.write_bytes(('psvn-emmc 1\n'+''.join(f'{name} absent\n' for name in sorted(absent))).encode('ascii'))
    return str(output)


def console_tm0(directory,emmc,output):
    """D40: files the maintainer declares absent from the console's tm0 (exFAT on SdStor `vtrm`). Nothing is imported."""
    directory=directory.resolve()
    if not directory.is_relative_to(LOCAL.resolve()):raise ContentError('console tm0 declarations must remain in ignored local storage')
    manifest=directory/'files.txt'
    if not manifest.is_file():return ''
    if manifest.stat().st_size>4096:raise ContentError('tm0 manifest outside budget')
    lines=manifest.read_bytes().decode('ascii').splitlines()
    if not lines or lines[0].split()!=['psvn-tm0-files','1']:raise ContentError('unsupported tm0 manifest')
    absent=[]
    for line in lines[1:]:
        fields=line.split()
        if not fields:continue
        parts=fields[0].split('/') if len(fields)==2 else []
        if (len(fields)!=2 or fields[1]!='absent' or len(fields[0])>64 or fields[0] in absent or len(absent)>=16 or
            not all(part and part not in ('.','..') and all(0x20<ord(ch)<0x7f and ch not in ':\\' for ch in part) for part in parts)):
            raise ContentError(f'invalid tm0 line (only unique relative paths declared absent): {line}')
        absent.append(fields[0])
    if absent and 'vtrm' in (declared_absent(emmc) or ()):raise ContentError('tm0 files are declared for a console whose vtrm partition is declared absent')
    output.write_bytes(('psvn-tm0 1\n'+''.join(f'{path} absent\n' for path in sorted(absent))).encode('ascii'))
    return str(output)


def console_ur0(directory,emmc,offset=None,sectors=None):
    """D34/D35: the console's writable ur0 partition (exFAT on SdStor `user`).

    A console without previous data starts with an empty, freshly laid out volume of the virtual storage profile
    (D35). An existing partition is used as it is: an incomplete one stops and is never reinitialised, and metadata
    from before D35 must be migrated explicitly (scripts/ur0_volume.py).
    """
    import ur0_volume
    directory=directory.resolve()
    if not directory.is_relative_to(LOCAL.resolve()):raise ContentError('ur0 must remain in ignored local storage')
    if 'user' in (declared_absent(emmc) or ()):raise ContentError('ur0 needs the internal user partition, which the console map declares absent')
    manifest=directory.parent/(directory.name+'.entries')
    if not directory.exists() and not manifest.exists():
        try:
            text=ur0_volume.fresh_manifest(ur0_volume.DEFAULT_OFFSET if offset is None else offset,ur0_volume.DEFAULT_SECTORS if sectors is None else sectors)
        except ur0_volume.VolumeError as error:raise ContentError(str(error)) from error
        directory.mkdir(parents=True)
        manifest.write_bytes(text)
    elif directory.is_symlink() or not directory.is_dir() or not manifest.is_file():
        raise ContentError('existing ur0 is incomplete; it is never reinitialised automatically')
    else:
        with manifest.open('rb') as f:head=f.readline()
        if head==b'psvn-exfat-entries 2\n':raise ContentError('ur0 metadata predates the D35 volume geometry; migrate it with scripts/ur0_volume.py')
        if offset is not None or sectors is not None:raise ContentError('the ur0 volume already exists; its geometry changes only through an explicit migration')
    return str(directory)


def console_vd0(directory,emmc,offset=None,sectors=None):
    """D37: the console's writable vd0 partition (FAT16 on SdStor `vshdata`).

    Only the first boot of a console without previous vd0 data starts with an empty, freshly laid out volume of the
    virtual storage profile. An existing partition is used as it is: an incomplete one stops and is never
    reinitialised, and its geometry changes only through an explicit migration.
    """
    import vd0_volume
    directory=directory.resolve()
    if not directory.is_relative_to(LOCAL.resolve()):raise ContentError('vd0 must remain in ignored local storage')
    if 'vshdata' in (declared_absent(emmc) or ()):raise ContentError('vd0 needs the internal vshdata partition, which the console map declares absent')
    manifest=directory.parent/(directory.name+'.entries')
    if not directory.exists() and not manifest.exists():
        try:
            text=vd0_volume.fresh_manifest(vd0_volume.DEFAULT_OFFSET if offset is None else offset,vd0_volume.DEFAULT_SECTORS if sectors is None else sectors)
        except vd0_volume.VolumeError as error:raise ContentError(str(error)) from error
        directory.mkdir(parents=True)
        manifest.write_bytes(text)
    elif directory.is_symlink() or not directory.is_dir() or not manifest.is_file():
        raise ContentError('existing vd0 is incomplete; it is never reinitialised automatically')
    elif offset is not None or sectors is not None:
        raise ContentError('the vd0 volume already exists; its geometry changes only through an explicit migration')
    return str(directory)


def console_vs0(directory,inventory):
    if not inventory:raise ContentError('vs0 requires a matching firmware inventory')
    record=json.loads(inventory.read_bytes())
    root=directory.resolve(strict=True)
    if (root!=Path(record['source']).resolve(strict=True)/'vs0' or not root.is_dir()
            or not root.is_relative_to((ROOT/'firmware').resolve())):
        raise ContentError('vs0 does not belong to the selected firmware')
    expected={f['path']:f for f in record['files'] if f['path'].startswith('vs0/')}
    total=0
    for path in root.rglob('*'):
        if path.is_dir() and not path.is_symlink():continue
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


def console_pd0(directory,emmc):
    if not directory:return ''
    root=directory.resolve(strict=True)
    data=root/'data'
    if (root.name!='pd0' or not data.is_dir() or data.resolve(strict=True)!=data or
            not any(root.is_relative_to(base.resolve()) for base in (ROOT/'firmware',LOCAL))):
        raise ContentError('pd0 must be an installed partition with a data directory under firmware/ or .local/')
    if 'pidata' in (declared_absent(emmc) or ()):
        raise ContentError('pd0 conflicts with absent pidata (D14)')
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


def image_symbols(modules,*,primary):
    # The standalone root keeps its existing cache keys. Linked process images
    # can have exactly the same VAs, including every AOT translation part.
    identity=modules[0][1]['sha256']
    if not re.fullmatch('[0-9a-f]{64}',identity):raise ContentError('invalid process image identity')
    prefix='native_' if primary else f'native_{identity}_'
    return f'load_image_{identity}',[f'{prefix}{next(s["address"] for s in m["segments"] if s["flags"]&1):08x}' for _,m in modules]


def translate_image(modules,folder,symbols,translator):
    sources=[]
    for index,(image,metadata) in enumerate(modules):
        if metadata['tls']['size']:raise ContentError('static module TLS templates require explicit provider binding; not implemented yet')
        code=next(s for s in metadata['segments'] if s['flags']&1)
        raw=folder/f'code_{index}.bin';raw.write_bytes(span(image,code['offset'],code['filesz']))
        symbol=symbols[index]
        # Each image has its own source directory. Keep filenames short even
        # when a linked symbol includes the entire process identity.
        stem=f'native_{code["address"]:08x}'
        native=folder/f'{stem}.cpp';sources.append(stem)
        entry_file=folder/f'entries_{index}.txt'
        generated=[native]
        if code['filesz']>262144:
            generated.extend(folder/f'{stem}_part{part}.cpp' for part in range((code['filesz']+262143)//262144))
            sources.extend(path.stem for path in generated[1:])
        before={path:(hashlib.sha256(path.read_bytes()).digest(),path.stat().st_mtime_ns) for path in generated if path.is_file()}
        # Translation repeats discovery under the same executable-text evidence.
        evidence=folder/f'relocations_{index}.txt'
        subprocess.run([str(translator),str(raw),hex(code['address']),str(native),symbol,str(entry_file)]+
                       (['-',str(evidence)] if evidence.is_file() else []),check=True)
        for path,(digest,stamp) in before.items():
            if hashlib.sha256(path.read_bytes()).digest()==digest:os.utime(path,ns=(stamp,stamp))
    return sources


def process_loader(modules,bindings,parameters,process,systems,names,loader,symbols,*,ordered_preload=False):
    # This function emits only private CPU image state. Registry and GPU
    # bootstrap belong to the shared console and must never run for a child.
    lines=[]
    if process:lines.append('namespace psvn {void initialize_process_auth(Machine&,uint64_t);}')
    if len(modules)>1:lines.append('namespace psvn {void register_module_path(Machine&,uint32_t,const char*,bool);void register_system_module(Machine&,uint32_t,uint32_t,const uint32_t*,uint32_t);}')
    for field in ('capability','attribute'):
        if process and field in process:lines.append('namespace psvn {void initialize_process_'+field+'(Machine&,const std::array<uint8_t,32>&);}')
    lines.extend(f'void {symbol}(Machine&,Cpu&,unsigned);' for symbol in symbols)
    lines.append(f'void {loader}(Machine&m){{')
    if process:lines.append(f'initialize_process_auth(m,0x{process["auth_id"]:016x}ull);')
    for field in ('capability','attribute'):
        if process and field in process:lines.append('initialize_process_'+field+'(m,{'+','.join(map(str,process[field]))+'});')
    if parameters:lines.append(f'm.process_param={parameters[0]}u;')
    preload={}
    for index,(image,metadata) in enumerate(modules):
        code=next(s for s in metadata['segments'] if s['flags']&1)
        symbol=symbols[index]
        lines.append(f'm.modules.push_back(Module{{"{metadata["sha256"]}",{metadata["entry"] or 0}u,{{}}}});')
        lines.append(f'm.modules.back().code_base={code["address"]}u;m.modules.back().code_size={code["filesz"]}u;m.modules.back().execute={symbol};m.modules.back().dependency={str(index!=0).lower()};')
        if index:
            path=metadata['firmware_path']
            demand=metadata['lifecycle']!='preload'
            registration=f'register_module_path(m,{index}u,"{path}",{str(demand).lower()});'
            if ordered_preload and not demand:
                if path in preload:raise ContentError('duplicate preload path')
                preload[path]=registration
            else:lines.append(registration)
        for i,s in enumerate(metadata['segments']):
            if not s['size']:
                # A LOAD segment without memory (audiocodec, jpegencarm data) maps nothing.
                if s['filesz']:raise ContentError(f'{metadata["name"]}: segment file bytes exceed its memory size')
                continue
            data=span(image,s['offset'],s['filesz']);name=f'data{index}_{i}'
            lines.append(f'static const uint8_t {name}[]={{'+(','.join(map(str,data)) or '0')+'};')
            lines.append(f'm.map({s["address"]}u,{s["size"]}u,{s["flags"]&7},{name},{len(data)}u);')
        for im in metadata['imports']:
            name=names.get((im['library'],im['nid']),'unresolved')
            lines.append(f'm.imports.emplace({im["address"]}&~1u,Import{{{im["address"]}u,{im["library"]}u,{im["nid"]}u,"{name}"}});')
    # 3.74 ModuleMgr 0x81003380 loads in table order. Register linked
    # preloads in that order without renumbering AOT code or dependency IDs.
    for path,*_ in PRELOAD_374:
        registration=preload.pop(path.replace('/',':',1),None)
        if registration:lines.append(registration)
    if preload:raise ContentError('unknown linked preload path')
    for identifier,item in sorted(systems.items()):
        lines.append(f'{{static const uint32_t list[]={{{",".join(f"{i}u" for i in item["modules"])}}};register_system_module(m,{identifier:#x}u,{item["flags"]:#x}u,list,{len(item["modules"])}u);}}')
    for stub,target in sorted(bindings.items()):lines.append(f'm.bindings.emplace({stub}u,{target}u);')
    lines.append('}')
    return lines


def image_lifecycle(modules):
    parameters=[s['address'] for l in modules[0][1]['exports'] if l['library']==0 for s in l['symbols'] if s['nid']==0x70fba1e7 and s['kind']=='variable']
    if len(parameters)>1:raise ContentError('duplicate application process parameters')
    inhibit,systems=module_lifecycles(modules,parameters[0] if parameters else None) if len(modules)>1 else (0,{})
    return parameters,inhibit,systems


def linked_firmware_image(inventory,path,root):
    # Require the exact guest path, not a filename search or a host path.
    if not inventory or not re.fullmatch(r'vs0:(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.self',path):
        raise ContentError('linked firmware process requires an exact vs0: SELF path and inventory')
    inventory=inventory.resolve()
    if not inventory.is_file() or inventory.stat().st_size>32*1024*1024:raise ContentError('firmware inventory outside budget')
    raw=inventory.read_bytes()
    relative=path.replace(':','/',1)
    try:
        entries=[m for m in json.loads(raw)['modules'] if m['path']==relative]
    except (ValueError,KeyError,TypeError) as exc:raise ContentError(f'invalid firmware inventory: {exc}') from exc
    if len(entries)!=1:raise ContentError('linked process path is missing or ambiguous')
    source=inventory.parent/(relative+'.elf')
    if source.resolve()!=source or not source.is_file() or source.stat().st_size>256*1024*1024:
        raise ContentError('linked process ELF missing or outside inventory')
    data=source.read_bytes()
    digest=hashlib.sha256(data).hexdigest()
    if digest!=entries[0].get('elf_sha256') or digest==root['sha256']:
        raise ContentError('linked process ELF changed or duplicates the main image')
    elf,info=inspect(data,inventory=True)
    info.update(source=str(source),sha256=digest,profile=root['profile'])
    process=firmware_process(inventory,info)
    if process['inventory_sha256']!=hashlib.sha256(raw).hexdigest():raise ContentError('firmware inventory changed during selection')
    # Closure discovery resolves inventory.json beside the converted modules.
    # Do not allow a second manifest to silently supply its paths or providers.
    selected=firmware_module(info)
    if not selected or selected[2]/'inventory.json'!=inventory or selected[0]!=relative:
        raise ContentError('linked process and closure must use the same firmware inventory')
    modules,bindings=bundle(elf,info,firmware_closure(info,[]))
    parameters,inhibit,systems=image_lifecycle(modules)
    if any(m['tls']['size'] for _,m in modules):raise ContentError('linked process requires unsupported static TLS')
    deps=[{k:m[k] for k in ('sha256','relocated_sha256','firmware_path','firmware_revision','lifecycle')} for _,m in modules[1:]]
    identity=dict(path=path,module=digest,process_metadata=process,dependencies=deps,preload_inhibit=inhibit,
                  system_modules={f'{k:#x}':v for k,v in sorted(systems.items())})
    return identity,modules,bindings,parameters,systems


def linked_application_sfo(inventory,description):
    # The same selected manifest names the companion SELF and its optional
    # PARAM.SFO. Never search the host for a matching application name.
    import pkg_metadata
    raw=inventory.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=description['process_metadata']['inventory_sha256']:
        raise ContentError('firmware inventory changed during PARAM.SFO selection')
    record=json.loads(raw)
    relative=description['path'].replace(':','/',1).rsplit('/',1)[0]+'/sce_sys/param.sfo'
    entries=[f for f in record.get('files',[]) if f['path']==relative]
    if not entries:return None
    root=Path(record['source']).resolve(strict=True)
    source=root/relative
    if (len(entries)!=1 or not root.is_relative_to((ROOT/'firmware').resolve()) or
            source.resolve()!=source or not source.is_relative_to(root/'vs0') or not source.is_file() or
            source.stat().st_size>65536):
        raise ContentError('linked PARAM.SFO outside inventory or size budget')
    data=source.read_bytes()
    if len(data)!=entries[0]['size'] or hashlib.sha256(data).hexdigest()!=entries[0]['sha256']:
        raise ContentError('linked PARAM.SFO identity mismatch')
    try:fields=pkg_metadata.sfo_fields(data)
    except (pkg_metadata.PackageError,UnicodeError) as exc:
        raise ContentError(f'invalid linked PARAM.SFO: {exc}') from exc
    title,category,attribute=(fields.get(key) for key in ('TITLE_ID','CATEGORY','ATTRIBUTE'))
    if (not isinstance(title,str) or not re.fullmatch('[A-Z0-9]{9}',title) or
            not isinstance(category,str) or not re.fullmatch('[a-z0-9]{2,3}',category) or not isinstance(attribute,int)):
        raise ContentError('unsupported linked PARAM.SFO application fields')
    if fields.get('INSTALL_DIR_SAVEDATA',title)!=title:
        raise ContentError('linked application with a separate save directory is not audited')
    # AppMgr 3.74 0x810151c2..0x8101521a initializes the second word to zero if absent.
    attribute2=fields.get('ATTRIBUTE2',0)
    if not isinstance(attribute2,int):raise ContentError('invalid linked PARAM.SFO ATTRIBUTE2')
    # 0x81015230..0x81015248 initializes the optional minor flags the same way.
    minor=fields.get('ATTRIBUTE_MINOR',0)
    if not isinstance(minor,int):raise ContentError('invalid linked PARAM.SFO ATTRIBUTE_MINOR')
    return dict(title=title,category=category,attribute=attribute,attribute2=attribute2,attribute_minor=minor),data


def verify_prepared_artifact(receipt,artifact,identity):
    # Linked images can exceed a GiB. Stream the executable and release the
    # receipt before constructing any persistent console state or launching.
    if not receipt.is_file() or not artifact.is_file():
        raise ContentError('matching offline artifact missing; run prepare first')
    recorded=json.loads(receipt.read_text(encoding='utf-8'))
    if recorded['identity']!=identity:
        raise ContentError('artifact was prepared with different tools/runtime/settings')
    if recorded['artifact_sha256']!=aot_cache.digest(artifact):
        raise ContentError('native artifact integrity mismatch')


def shader_inventory(modules,linked):
    # Linked processes share the offline program catalog, not virtual addresses.
    # Scan each module in its own mapping and deduplicate by complete GXP bytes.
    images=[*modules,*linked[1]] if linked else modules
    names={}
    for _,m in images:names.setdefault(m['sha256'],m['name'])
    for data,record in usse.discover(images):
        yield data,record,names[record['module']]


def native_object_options(identity,sources):
    # A split module has a small dispatcher and separate translation units
    # for the instruction bodies. Optimize the per-instruction dispatcher
    # without applying expensive optimization passes to the large bodies.
    common={k:identity[k] for k in ('compiler_sha256','headers_sha256','flags','target')}
    dispatch=dict(common,flags=['/O2' if flag=='/Od' else flag for flag in common['flags']])
    names=set(sources)
    return {name:dispatch if name+'_part0' in names else common for name in names}


def prepare(args,elf,info):
    modules,bindings=bundle(elf,info,firmware_closure(info,args.module) if args.firmware_closure else args.module)
    parameters,inhibit,systems=image_lifecycle(modules)
    registry=registry_manifest(args.registry_defaults,args.product_code)
    elf,info=modules[0]
    process=firmware_process(args.firmware_inventory,info) if args.firmware_inventory else (dict(auth_id=info['auth_id'],self_sha256=info['sha256']) if 'auth_id' in info else None)
    linked=None
    if args.firmware_process is not None:
        linked=linked_firmware_image(args.firmware_inventory,args.firmware_process,info)
        description=linked[0]
        if description['process_metadata']['inventory_sha256']!=process['inventory_sha256']:
            raise ContentError('linked processes must use the same firmware inventory')
        base=args.firmware_inventory.resolve().parent
        primary=firmware_module(info)
        if not primary or primary[2]!=base:raise ContentError('main process belongs to another firmware inventory')
        for _,provider in modules[1:]+linked[1][1:]:
            expected=base/(provider['firmware_path'].replace(':','/',1)+'.elf')
            if provider['firmware_revision']!=primary[1] or Path(provider['source'])!=expected:
                raise ContentError('linked provider belongs to another firmware inventory')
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
    identity['dependencies']=[dict(sha256=m['sha256'],image=m.get('relocated_sha256')) for _,m in modules[1:]]
    if len(modules)>1:
        identity['module_lifecycle']=dict(preload_inhibit=inhibit,modules=[{k:m[k] for k in ('firmware_path','firmware_revision','lifecycle')} for _,m in modules[1:]],
                                          system_modules={f'{k:#x}':v for k,v in sorted(systems.items())})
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
    if linked:
        identity['linked_process']=linked[0]
        sfo=linked_application_sfo(args.firmware_inventory,linked[0])
        if sfo:identity['linked_application']=sfo[0]
        # Keep standalone artifacts and different companion selections independent.
        selection=dict(main=folder.relative_to(LOCAL/'prepared').as_posix(),linked=linked[0])
        folder=LOCAL/'prepared'/('linked-'+hashlib.sha256(json.dumps(selection,sort_keys=True).encode()).hexdigest())
    artifact=folder/'psvita-native.exe'
    receipt=folder/'receipt.json'
    if args.command=='run':
        verify_prepared_artifact(receipt,artifact,identity)
        store=str(registry_store(args.registry_store,registry)) if registry else ''
        attributes=str(registry_attributes(folder/'registry-attributes.txt',registry,store)) if registry else ''
        command=[str(artifact),str(args.seconds),str(args.input_replay.resolve()) if args.input_replay else '',args.process_budget,args.startup_context,store,str(console_clock(args.clock_store,args.clock_start)),attributes,console_idstorage(args.idstorage,folder/'idstorage.txt'),console_emmc(args.emmc,folder/'emmc.txt'),console_media(args.media,folder/'media.txt')]
        command.append(console_sa0(args.sa0) if args.sa0 else '')
        command.append(console_vs0(args.vs0,args.firmware_inventory) if args.vs0 else '')
        command.append(console_ur0(args.ur0,args.emmc,args.ur0_partition_offset,args.ur0_partition_sectors))
        command.append(console_vd0(args.vd0,args.emmc,args.vd0_partition_offset,args.vd0_partition_sectors))
        command.append(console_tm0(args.tm0,args.emmc,folder/'tm0.txt'))
        command.append(console_system_version(args.snvs,args.firmware_inventory,folder/'system-version.txt'))
        command.append(console_sa0_version(args.sa0,folder/'sa0-version.txt'))
        command.append(console_open_psid(args.open_psid))
        command.append(console_pd0(args.pd0,args.emmc))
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
    # Every GXP image in the prepared modules is lowered now, so a draw never waits
    # for another preparation pass. Images that stop keep their reason for the run.
    blocked=[];report=[]
    for data,record,module_name in shader_inventory(modules,linked):
        where=f'{record["address"]:#010x} {module_name} {record["sha256"]}'
        try:symbol,source=usse.generate(data)
        except usse.ShaderError as exc:
            blocked.append((data,str(exc)));report.append(f'blocked {where} {exc}');continue
        report.append(f'prepared {where}')
        if symbol not in shader_sources:
            shader_sources[symbol]=f'gxp{len(shader_sources)}'
            (folder/(shader_sources[symbol]+'.cpp')).write_text(source,encoding='utf-8')
    (folder/'shaders.txt').write_text(''.join(line+'\n' for line in report),encoding='utf-8')
    (folder/'gxp_blocked.cpp').write_text(usse.blocked_source(blocked),encoding='utf-8')
    print(f'GXP images: {len(report)-len(blocked)} prepared, {len(blocked)} blocked (shaders.txt)')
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
    lines.append('void register_blocked_gxp(Gxm&);')
    lines.append('namespace psvn {void stage_process_image(Machine&,int,void(*)(Machine&));}')
    if registry:lines.append('namespace psvn {void initialize_registry_parameter(Machine&,uint32_t,const char*);}')
    loader,symbols=image_symbols(modules,primary=True)
    sources=list(shader_sources.values())+['gxp_blocked']
    sources.extend(translate_image(modules,folder,symbols,ROOT/'build/psvn-aot.exe'))
    lines.extend(process_loader(modules,bindings,parameters,process,systems,names,loader,symbols))
    if linked:
        description,images,links,params,ids=linked
        directory=folder/'linked';directory.mkdir(exist_ok=True)
        child,targets=image_symbols(images,primary=False)
        discover_entries(images,links,[],directory,ROOT/'build/psvn-aot.exe')
        sources.extend('linked/'+name for name in translate_image(images,directory,targets,ROOT/'build/psvn-aot.exe'))
        body=process_loader(images,links,params,description['process_metadata'],ids,names,child,targets,ordered_preload=True)
        if sfo:
            fields,data=sfo
            body.insert(0,'namespace psvn {void initialize_application_info(Machine&,const char*,const char*,uint32_t,uint32_t,uint32_t,const uint8_t*,uint32_t);}')
            body.insert(-1,'static const uint8_t application_sfo[]={'+','.join(map(str,data))+'};')
            body.insert(-1,f'initialize_application_info(m,"{fields["title"]}","{fields["category"]}",{fields["attribute"]}u,{fields["attribute2"]}u,{fields["attribute_minor"]}u,application_sfo,sizeof(application_sfo));')
        (directory/'load.cpp').write_text('\n'.join(['#include <psvn/runtime.hpp>','using namespace psvn;',*body])+'\n',encoding='utf-8')
        sources.append('linked/load')
        lines.append(f'void {child}(Machine&);')
        lines.append('namespace psvn {void register_process_image(Machine&,const char*,void(*)(Machine&));}')
    lines += ['static void native_code(Machine&m,Cpu&c,unsigned budget){m.dispatch(c,budget);}', 'static void load(Machine&m){']
    lines.extend(f'{symbol}(m.gxm);' for symbol in shader_sources)
    lines.append('register_blocked_gxp(m.gxm);')
    if registry:lines.extend(f'initialize_registry_parameter(m,{identifier}u,"{path}");' for identifier,path in registry['bindings'].items())
    lines.append(f'stage_process_image(m,1,{loader});')
    if linked:lines.append(f'register_process_image(m,"{description["path"]}",{child});')
    lines+=['}',f'int main(int argc,char**argv){{return run_app(argc,argv,load,native_code,{info["entry"]}u);}}']
    load=folder/'load.cpp'
    text='\n'.join(lines)+'\n'
    if not load.is_file() or load.read_text(encoding='utf-8')!=text:
        load.write_text(text,encoding='utf-8')
    sources.append('load')
    options=native_object_options(identity,sources)
    cache=LOCAL/'native-objects';aot_cache.bounded(ROOT,cache)
    def compile_object(source,target,flags):
        headers=hashlib.sha256(b''.join(p.read_bytes() for p in sorted((ROOT/'include').rglob('*.hpp')))).hexdigest()
        if headers!=identity['headers_sha256']:raise ContentError('public runtime ABI changed during preparation')
        subprocess.run([compiler,'/nologo',*flags,'/I'+str(ROOT/'include'),'/c',str(source),'/Fo'+str(target)],check=True)
        headers=hashlib.sha256(b''.join(p.read_bytes() for p in sorted((ROOT/'include').rglob('*.hpp')))).hexdigest()
        if headers!=identity['headers_sha256']:raise ContentError('public runtime ABI changed during compilation')
    def compile_source(source):
        src,obj=folder/(source+'.cpp'),folder/(source+'.obj')
        config=options[source]
        return aot_cache.compile_cached(src,obj,cache,config,
                                        lambda unit,target:compile_object(unit,target,config['flags']))
    with ThreadPoolExecutor(max_workers=3) as workers:
        objects=list(workers.map(compile_source,sources))
    headers=hashlib.sha256(b''.join(p.read_bytes() for p in sorted((ROOT/'include').rglob('*.hpp')))).hexdigest()
    if headers!=identity['headers_sha256']:raise ContentError('public runtime ABI changed during preparation')
    (folder/'objects.json').write_text(json.dumps(dict(identity=options['load'],objects=dict(zip(sources,objects))),sort_keys=True),encoding='utf-8')
    print(f'Verified native object reuse: {sum(item["cache_hit"] for item in objects)}/{len(objects)}',flush=True)
    # A linked image can exceed the Windows command-line limit even with
    # ordinary checkout paths. Keep the verified object order in the file.
    with tempfile.TemporaryDirectory(dir=folder) as scratch:
        response=Path(scratch)/'objects.rsp'
        response.write_text(''.join(f'"{(folder/(source+".obj")).as_posix()}"\n' for source in sources),encoding='utf-8')
        subprocess.run([compiler,'/nologo','@'+str(response),str(ROOT/'build/psvn_runtime.lib'),'/Fe'+str(artifact),
                        '/link','user32.lib','gdi32.lib','winmm.lib'],check=True)
    recorded={'identity':identity,'content':info,'modules':[m for _,m in modules],
              'bindings':bindings,'objects':dict(zip(sources,objects)),'artifact_sha256':aot_cache.digest(artifact)}
    if linked:recorded['linked_process']=dict(modules=[m for _,m in images],bindings=links)
    receipt.write_text(json.dumps(recorded,indent=2)+'\n',encoding='utf-8')
    print(f'Prepared native artifact: {artifact}')


if __name__=='__main__':
    try:
        main()
    except (ContentError,usse.ShaderError,OSError,subprocess.CalledProcessError) as exc:
        print(f'PSVN_BLOCKED: {exc}',file=sys.stderr)
        sys.exit(3)
