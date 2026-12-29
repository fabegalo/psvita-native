"""D35: exFAT volume geometry of a console's writable partition.

A volume comes from one of three sources, in order of preference: the metadata of a real imported volume, values
proven on hardware or by the firmware audit, or a virtual storage profile configured for the logical console. Only
the virtual profile exists today. Its partition offset and size are console configuration; the layout inside the
partition follows the 3.74 formatter that safemode, auth_reset and backup_restore run on ur0 (sdstor0:int-lp-ign-user):
exFAT with 32 KiB clusters over the whole partition, two FATs, two allocation bitmaps, the up-case table and a root
directory of one cluster, no volume label.

    python scripts/ur0_volume.py show --ur0 .local/consoles/pch-1000/ur0
    python scripts/ur0_volume.py migrate --ur0 .local/consoles/pch-1000/ur0 [--partition-offset N --partition-sectors N]
    python scripts/ur0_volume.py install --ur0 .local/consoles/pch-1000/ux0 --from .local/ux0 --title PCSB00503

Install puts a D44 application and its license on a virtual memory card (D46). The card shares the files of the
installation tree by hard link; the runtime gives the card its own copy before it changes one.

Migration turns metadata written before D35 into the geometry-carrying form, keeping every entry and object.
"""
import argparse
import os
import re
import sys
from pathlib import Path

import aot_cache

ROOT=Path(__file__).resolve().parents[1]
LOCAL=ROOT/'.local'

# Virtual profile defaults: a 2 GiB partition starting 16 MiB into the device. These are configuration choices for a
# logical console, not measurements of a PS Vita.
DEFAULT_OFFSET=0x8000
DEFAULT_SECTORS=0x400000
# D45 virtual memory card: an 8 GiB partition starting 16 MiB into the card, also a configuration choice. The safemode
# formatter gives the card's partition (code 8, entry after ur0's at 0x812cca9c) the same type and cluster size as ur0.
CARD_OFFSET=0x8000
CARD_SECTORS=0x1000000

SECTOR=512
CLUSTER_SECTORS=64  # 3.74 partition table entry for ur0: cluster 0x8000 (safemode 0x812cca9c)
SLOT_BYTES=32


class VolumeError(Exception):
    pass


def exfat_layout(offset,sectors):
    """Planner 0x811c6ecc for type exFAT, cluster 0x8000, 512-byte sectors (safemode 0x811c70ee..0x811c7368)."""
    if not (0<=offset<1<<32 and 0<sectors<1<<32):raise VolumeError('partition offset and size must be 32-bit sector counts')
    if sectors*SECTOR<0x100000:raise VolumeError('the 3.74 formatter refuses exFAT volumes under 1 MiB (0x80010016)')
    unit=CLUSTER_SECTORS
    fat_offset=-(-(offset+24)//unit)*unit-offset
    cluster=CLUSTER_SECTORS*SECTOR
    rest=(sectors-fat_offset)*SECTOR-2*cluster
    if rest//cluster<cluster//4-2:count=rest//cluster
    else:
        rest-=cluster*(cluster//4-2);cost=2*cluster+(cluster//4)*cluster
        count=cluster//4-2+rest//cost*(cluster//4);left=rest%cost
        if left>2*cluster:count+=(left-2*cluster)//cluster
    fat_length=-(-(count+2)//(cluster//4))*unit
    heap=fat_offset+2*fat_length
    # exfatfs 0x81014666 recounts the heap from VolumeLength; the bitmap covers the formatter's count.
    if (sectors-heap)//CLUSTER_SECTORS!=count:raise VolumeError('this partition size leaves a heap the kernel counts differently from the formatter; choose another size')
    bitmap=-(-count//(cluster*8))
    return dict(fat_offset=fat_offset,fat_length=fat_length,heap_offset=heap,cluster_count=count,bitmap_clusters=bitmap,
                system_clusters=2*bitmap+1,root_reserved=3)


def volume_line(offset,sectors):
    layout=exfat_layout(offset,sectors)
    return (f'volume exfat virtual {offset} {sectors} {SECTOR} {CLUSTER_SECTORS} {layout["cluster_count"]} '
            f'{layout["system_clusters"]} {layout["root_reserved"]}\nroot 1 {layout["root_reserved"]}\n')


def fresh_manifest(offset=DEFAULT_OFFSET,sectors=DEFAULT_SECTORS):
    return ('psvn-exfat-entries 3\n'+volume_line(offset,sectors)+'next 1\n').encode('utf-8')


def entry_slots(name):
    units=sum(2 if ord(ch)>0xffff else 1 for ch in name)
    return 2+(units+14)//15


def place(used,end,clusters,need):
    """Entry-set placement of exFAT 0x810110a8 (see WritableMount::place)."""
    cursor=0
    for first,last in sorted(used):
        if first>=cursor+need:return cursor,end,clusters
        cursor=max(cursor,last)
    if end>=cursor+need:return cursor,end,clusters
    marker=cursor+need
    per=CLUSTER_SECTORS*SECTOR//SLOT_BYTES
    return cursor,marker,max(clusters,-(-(marker+1)//per))


def fold(name):
    return ''.join(chr(ord(c)-32) if 'a'<=c<='z' else c for c in name)


def migrate_text(text,offset,sectors):
    """Version 2 metadata to version 3: entry sets are replayed in creation order (ties in listing order)."""
    lines=text.split('\n')
    if lines[0]!='psvn-exfat-entries 2' or not lines[1].startswith('next '):raise VolumeError('only version 2 metadata is migrated')
    records=[]
    for index,line in enumerate(lines[2:]):
        if not line:continue
        fields=line.split(' ')
        kind=fields[0]
        count=4 if kind=='d' else 7
        if kind not in 'df' or len(fields)<count+1:raise VolumeError(f'invalid record: {line}')
        path=' '.join(fields[count:])
        records.append(dict(kind=kind,fields=fields[1:count],path=path,parts=path.split('/'),index=index))
    layout=exfat_layout(offset,sectors)
    directories={'':dict(used=[(0,layout['root_reserved'])],end=layout['root_reserved'],clusters=1)}
    for record in sorted(records,key=lambda r:(len(r['parts']),int(r['fields'][1]),r['index'])):
        parent='/'.join(fold(p) for p in record['parts'][:-1])
        owner=directories.get(parent)
        if owner is None:raise VolumeError(f'parent missing for {record["path"]}')
        need=entry_slots(record['parts'][-1])
        slot,owner['end'],owner['clusters']=place(owner['used'],owner['end'],owner['clusters'],need)
        owner['used'].append((slot,slot+need))
        record['slot']=slot
        if record['kind']=='d':
            directory=dict(used=[],end=0,clusters=1)
            directories['/'.join(fold(p) for p in record['parts'])]=directory
            record['directory']=directory
    root=directories['']
    out=['psvn-exfat-entries 3',volume_line(offset,sectors).split('\n')[0],f'root {root["clusters"]} {root["end"]}',lines[1]]
    for record in sorted(records,key=lambda r:r['index']):
        attribute,created,modified=record['fields'][:3]
        if record['kind']=='d':
            d=record['directory']
            out.append(f'd {attribute} {created} {modified} {record["slot"]} {d["clusters"]} {d["end"]} {record["path"]}')
        else:
            out.append(f'f {attribute} {created} {modified} {record["slot"]} {" ".join(record["fields"][3:])} {record["path"]}')
    return '\n'.join(out)+'\n'


def manifest_of(directory):
    directory=directory.resolve()
    if not directory.is_relative_to(LOCAL.resolve()):raise VolumeError('the partition must remain in ignored local storage')
    return directory.parent/(directory.name+'.entries'),directory.parent/(directory.name+'.journal')


def read_manifest(text):
    """Version 3 metadata as (head line, volume, [root clusters, end], next object, records keyed by folded path)."""
    lines=text.split('\n')
    if lines[0]!='psvn-exfat-entries 3' or not lines[1].startswith('volume exfat '):raise VolumeError('only an exFAT volume with its geometry takes an installation')
    records={}
    for line in filter(None,lines[4:]):
        count=7 if line[0]=='d' else 8
        fields=line.split(' ',count)
        records[fold(fields[count])]=dict(kind=fields[0],fields=[fields[1],*map(int,fields[2:count])],path=fields[count])
    return lines[1],[int(v) for v in lines[2].split(' ')[1:]],int(lines[3].split(' ')[1]),records


def host_ticks(path):
    # std::filesystem on Windows counts 100 ns units from 1601.
    return path.stat().st_mtime_ns//100+116444736000000000


def install(directory,tree,title,offset=CARD_OFFSET,sectors=CARD_SECTORS):
    """D46: adds <tree>/app/<title> and its license to the card in one transaction of the runtime's own journal format."""
    manifest,journal=manifest_of(directory)
    directory=directory.resolve();tree=tree.resolve()
    if not tree.is_relative_to(LOCAL.resolve()):raise VolumeError('the installation tree must remain in ignored local storage')
    if not re.fullmatch('[A-Z0-9]{9}',title):raise VolumeError('invalid title')
    application=tree/'app'/title
    if not (application/'sce_sys/param.sfo').is_file():raise VolumeError(f'{title} is not installed in {tree.name}')
    if (tree/'patch'/title).exists() or (tree/'addcont'/title).exists():raise VolumeError(f'{title} has a patch or add-on content, which is not placed on the card yet')
    if not directory.exists() and not manifest.exists():
        text=fresh_manifest(offset,sectors).decode('utf-8');directory.mkdir(parents=True);manifest.write_bytes(text.encode('utf-8'))
    if journal.exists():raise VolumeError('an interrupted transaction is pending; it is rolled back by the runtime, never here')
    text=manifest.read_bytes().decode('utf-8')
    volume,(root_clusters,root_end),number,records=read_manifest(text)
    if fold('app/'+title) in records:raise VolumeError(f'{title} is already on the card')
    # The Shell knows a card by its id.dat (0x81361460). Without it, the next start registers the applications on the card again.
    known=records.pop(fold('id.dat'),None)
    reserved=int(volume.split(' ')[9]);cluster=CLUSTER_SECTORS*SECTOR
    owners={'':dict(end=root_end,clusters=root_clusters,used=[(0,reserved)])}
    for key,record in records.items():
        if record['kind']=='d':owners[key]=dict(end=record['fields'][5],clusters=record['fields'][4],used=[])
    for key,record in records.items():
        slot=record['fields'][3];owners[key.rpartition('/')[0]]['used'].append((slot,slot+entry_slots(record['path'].rpartition('/')[2])))
    def add(path,kind,fields):
        parent,_,name=path.rpartition('/');owner=owners[fold(parent)];need=entry_slots(name)
        slot,owner['end'],owner['clusters']=place(owner['used'],owner['end'],owner['clusters'],need)
        owner['used'].append((slot,slot+need))
        # shortcut: the original installer's modes and times are not audited; 6 is what AppMgr gives its own directories.
        records[fold(path)]=dict(kind=kind,fields=['6',fields[0],fields[0],slot,*fields[1:]],path=path)
        if kind=='d':owners[fold(path)]=dict(end=0,clusters=1,used=[])
    sources=[application]+([tree/'license/app'/title] if (tree/'license/app'/title).is_dir() else [])
    if (application/'sce_sys/retail').exists():raise VolumeError(f'{title} has retail LiveArea contents, which are not placed on the card yet')
    placed=[(source,source.relative_to(tree).as_posix(),sorted(source.rglob('*'),key=aot_cache.path_order)) for source in sources]
    # The Shell's installer leaves the icon, the optional pic0.png and the LiveArea (0x8104dbc8) and param.sfo (0x8107e838)
    # in ux0:appmeta/<title>, where the database rebuild (dbrecovery_plugin 0x8100be60) looks for applications.
    # Its ebootparam.bin (boot parameters under a MAC of a Shell key) is not written: the Shell takes the defaults for a
    # missing file (0x81033486).
    system=application/'sce_sys'
    placed.append((system,'appmeta/'+title,[p for p in (system/'param.sfo',system/'icon0.png',system/'pic0.png',system/'livearea',*sorted((system/'livearea').rglob('*'),key=aot_cache.path_order)) if p.exists()]))
    links=[]
    for source,target,paths in placed:
        parts=target.split('/')
        for count in range(1,len(parts)+1):
            if fold('/'.join(parts[:count])) not in records:add('/'.join(parts[:count]),'d',[host_ticks(source)//10+50491123200000000])
        for path in paths:
            name=target+'/'+path.relative_to(source).as_posix()
            if path.is_symlink() or fold(name) in records:raise VolumeError(f'{name} cannot be placed on the card')
            ticks=host_ticks(path);tick=ticks//10+50491123200000000 # microseconds since year 1
            if path.is_dir():add(name,'d',[tick]);continue
            add(name,'f',[tick,number,path.stat().st_size,ticks]);links.append((path,directory/f'{number:016x}'));number+=1
    out=['psvn-exfat-entries 3',volume,f'root {owners[""]["clusters"]} {owners[""]["end"]}',f'next {number}']
    used=int(volume.split(' ')[8])+owners['']['clusters']
    for key,record in sorted(records.items(),key=lambda item:item[0].encode('utf-8')):
        if record['kind']=='d':record['fields'][4:]=[owners[key]['clusters'],owners[key]['end']]
        used+=record['fields'][4] if record['kind']=='d' else -(-record['fields'][5]//cluster)
        out.append(' '.join([record['kind'],*map(str,record['fields']),record['path']]))
    if used>int(volume.split(' ')[7]):raise VolumeError(f'{title} does not fit on the card')
    def durable(target,data):
        temporary=target.with_name(target.name+'.tmp')
        with temporary.open('wb') as output:output.write(data);output.flush();os.fsync(output.fileno())
        os.replace(temporary,target)
    previous=text.encode('utf-8')
    durable(journal,b'psvn-exfat-journal 1\nmanifest %d\n'%len(previous)+previous+''.join(f'remove {int(target.name,16)}\n' for _,target in links).encode()+b'end\n')
    for source,target in links:os.link(source,target)
    durable(manifest,('\n'.join(out)+'\n').encode('utf-8'))
    journal.unlink()
    if known:(directory/f'{known["fields"][4]:016x}').unlink(missing_ok=True)
    return len(links)


def migrate(directory,offset,sectors):
    manifest,journal=manifest_of(directory)
    if journal.exists():raise VolumeError('an interrupted transaction is pending; it is rolled back by the runtime, never here')
    text=manifest.read_bytes().decode('utf-8')
    if text.startswith('psvn-exfat-entries 3\n'):raise VolumeError('the partition already carries a volume geometry; a geometry change needs its own migration')
    migrated=migrate_text(text,offset,sectors)
    keep=manifest.with_name(manifest.name+'.v2')
    if keep.exists():raise VolumeError(f'{keep.name} already exists; it is never overwritten')
    keep.write_bytes(text.encode('utf-8'))
    temporary=manifest.with_name(manifest.name+'.tmp')
    with temporary.open('wb') as output:
        output.write(migrated.encode('utf-8'));output.flush();os.fsync(output.fileno())
    os.replace(temporary,manifest)
    return migrated


def describe(directory):
    manifest,_=manifest_of(directory)
    lines=manifest.read_bytes().decode('utf-8').split('\n')
    if lines[0]!='psvn-exfat-entries 3':raise VolumeError('the partition has no volume geometry yet (migrate it)')
    _,_,origin,offset,sectors,bps,spc,count,system,reserved=lines[1].split(' ')
    cluster=int(bps)*int(spc)
    used=int(system)+int(lines[2].split(' ')[1])
    for line in lines[4:]:
        fields=line.split(' ')
        if fields[0]=='d':used+=int(fields[5])
        elif fields[0]=='f':used+=-(-int(fields[6])//cluster)
    return (f'origin {origin} (virtual: console configuration, not a hardware measurement)\n' if origin=='virtual' else f'origin {origin}\n')+(
        f'partition {int(sectors)*512} bytes at sector {offset}\nvolume {int(count)*cluster} bytes in {count} clusters of {cluster}\n'
        f'used {used} clusters, free {(int(count)-used)*cluster} bytes\n')


def main():
    parser=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command',choices=['show','migrate','install'])
    parser.add_argument('--ur0',type=Path,required=True)
    parser.add_argument('--from',dest='tree',type=Path,default=LOCAL/'ux0',help='install: installation tree written by `psvn.py import` (D44)')
    parser.add_argument('--title',help='install: title ID of the application')
    parser.add_argument('--partition-offset',type=lambda v:int(v,0),default=DEFAULT_OFFSET,help='virtual profile: partition start, 512-byte sectors')
    parser.add_argument('--partition-sectors',type=lambda v:int(v,0),default=DEFAULT_SECTORS,help='virtual profile: partition size, 512-byte sectors')
    args=parser.parse_args()
    try:
        if args.command=='migrate':migrate(args.ur0,args.partition_offset,args.partition_sectors)
        if args.command=='install':print(f'{install(args.ur0,args.tree,args.title or "")} files on the card')
        print(describe(args.ur0),end='')
    except VolumeError as error:
        sys.exit(f'ur0 volume: {error}')


if __name__=='__main__':
    main()
