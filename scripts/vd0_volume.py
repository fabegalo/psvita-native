"""D37: FAT16 volume geometry of a console's writable vd0 (sdstor0:int-lp-ign-vshdata) and ud0 (…-updater) partitions.

The partition offset and size are console configuration. The real partition's size is read from the device's MBR at
runtime and is not in any firmware binary, and the public "~31.95 MB" figure is a reference only, never an original
parameter. The layout inside the partition follows the 3.74 formatter that safemode runs on vd0 (code 5, MBR id 6) and
on updater (code 0xb, MBR id 6): FAT16, 512-byte sectors, 4 KiB or 16 KiB clusters, two FATs, 512 root entries, data
aligned to one cluster in device sectors, an empty root with no volume label.

    python scripts/vd0_volume.py show --vd0 .local/consoles/pch-1000/vd0
"""
import argparse
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
LOCAL=ROOT/'.local'

# Virtual profile defaults: a 32 MiB partition placed after the default virtual ur0 (D35). These are configuration
# choices for a logical console, not measurements of a PS Vita.
DEFAULT_OFFSET=0x408000
DEFAULT_SECTORS=0x10000
# A 256 MiB updater partition after the virtual vd0, also a configuration choice.
UD0_OFFSET=DEFAULT_OFFSET+DEFAULT_SECTORS
UD0_SECTORS=0x80000
# A 32 MiB vtrm partition after the virtual ud0, also a configuration choice.
TM0_OFFSET=UD0_OFFSET+UD0_SECTORS
TM0_SECTORS=0x10000

SECTOR=512
CLUSTER=0x1000      # vd0 partition table entry 0x812cca78 and tm0's 0x812cca60: cluster 0x1000
UD0_CLUSTER=0x4000  # updater entry 0x812cca84; 0x811c7656 keeps the cluster as alignment on sdstor0:int-
ROOT_ENTRIES=0x200  # 0x811c6cc0


class VolumeError(Exception):
    pass


def fat16_layout(offset,sectors,cluster=CLUSTER):
    """Planner 0x811c64da / 0x811c6c8c / 0x811c6db2 for FAT16 with 512-byte sectors, aligned to one cluster."""
    if not (0<=offset<1<<32 and 0<sectors<1<<32):raise VolumeError('partition offset and size must be 32-bit sector counts')
    per=cluster//SECTOR
    reserved=-(-(offset+1)//per)*per-offset
    base=reserved*SECTOR+ROOT_ENTRIES*32
    room=lambda n:base+2*(-(-2*(n+2)//cluster)*cluster)+n*cluster
    size=sectors*SECTOR
    if size>=room(65525):raise VolumeError('the 3.74 formatter refuses this size: too large for FAT16')
    if size<room(4085):raise VolumeError('the 3.74 formatter refuses this size: too small for FAT16')
    count=max(n for n in range(4085,65526) if room(n)<=size)
    fat=-(-(2*count+4)//cluster)*cluster//SECTOR
    # exfatfs 3.74 mount (0x81014244, clamp 0x810142a6) recounts the heap from the boot sector.
    start=reserved+2*fat+ROOT_ENTRIES*32//SECTOR
    if min((sectors-start)//per,fat*SECTOR//2-2)!=count:raise VolumeError('this partition size leaves a heap the kernel counts differently from the formatter; choose another size')
    return dict(reserved_sectors=reserved,fat_sectors=fat,cluster_count=count)


def fresh_manifest(offset=DEFAULT_OFFSET,sectors=DEFAULT_SECTORS,cluster=CLUSTER):
    layout=fat16_layout(offset,sectors,cluster)
    return (f'psvn-exfat-entries 3\nvolume fat16 virtual {offset} {sectors} {SECTOR} {cluster//SECTOR} {layout["cluster_count"]} '
            f'{layout["reserved_sectors"]} {layout["fat_sectors"]} {ROOT_ENTRIES}\nroot 0 0\nnext 1\n').encode('utf-8')


def describe(directory):
    directory=directory.resolve()
    if not directory.is_relative_to(LOCAL.resolve()):raise VolumeError('the partition must remain in ignored local storage')
    lines=(directory.parent/(directory.name+'.entries')).read_bytes().decode('utf-8').split('\n')
    fields=lines[1].split(' ')
    if lines[0]!='psvn-exfat-entries 3' or fields[:2]!=['volume','fat16']:raise VolumeError('the partition is not a D37 FAT16 volume')
    origin,offset,sectors,bps,spc,count=fields[2:8]
    cluster=int(bps)*int(spc)
    used=0
    for line in lines[4:]:
        record=line.split(' ')
        if record[0]=='d':used+=int(record[5])
        elif record[0]=='f':used+=-(-int(record[6])//cluster)
    return (f'origin {origin} (virtual: console configuration, not a hardware measurement)\n' if origin=='virtual' else f'origin {origin}\n')+(
        f'partition {int(sectors)*512} bytes at sector {offset}\nvolume {int(count)*cluster} bytes in {count} clusters of {cluster}\n'
        f'used {used} clusters, free {(int(count)-used)*cluster} bytes\n')


def main():
    parser=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command',choices=['show'])
    parser.add_argument('--vd0',type=Path,required=True)
    args=parser.parse_args()
    try:print(describe(args.vd0),end='')
    except VolumeError as error:sys.exit(f'vd0 volume: {error}')


if __name__=='__main__':
    main()
