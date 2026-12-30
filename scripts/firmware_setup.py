"""Turns the user's own firmware files into the local folders a session needs. Offline; nothing in them is executed.

A PUP is a table of signed packages (SPKG). The parts of one partition, decrypted by the external tools of
firmware_inventory.py, form one FAT16 image. This module reads that image itself, so no archiver or emulator
is needed. No key, firmware file or converted module is part of this project.
"""
import contextlib
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import zipfile
import zlib

import firmware_inventory
import psvn
import registry_defaults
import toolchain

WHEEL_BUDGET = 8 * 1024 * 1024
PUP_BUDGET = 512 * 1024 * 1024
IMAGE_BUDGET = 1024 * 1024 * 1024
PARTITIONS = {0x01: 'os0', 0x0a: 'vs0', 0x17: 'sa0', 0x18: 'pd0'}  # SPKG type of each partition's image
RESERVED = {'CON', 'PRN', 'AUX', 'NUL', *(f'COM{n}' for n in range(1, 10)), *(f'LPT{n}' for n in range(1, 10))}


# --- conversion tools ---------------------------------------------------------------------------

def tools_folder():
    return psvn.LOCAL / 'tools/sceutils'


def tools_present():
    """Whether the tools were installed; every use still verifies them."""
    folder = tools_folder()
    return bool(firmware_inventory.WHEELS) and (folder / 'packages/sceutils').is_dir() and all((folder / 'wheels' / name).is_file() for name in firmware_inventory.WHEELS)


def install_tool(name, data):
    """Keeps and unpacks one pinned wheel."""
    if hashlib.sha256(data).hexdigest() != firmware_inventory.WHEELS[name]:
        raise psvn.ContentError(f'{name} is not the pinned version of this tool')
    folder = tools_folder()
    for part in ('wheels', 'packages'):
        (folder / part).mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        archive.extractall(folder / 'packages')
    write(folder / 'wheels' / name, data)


def download_tools():
    for name, entry in firmware_inventory.SOURCES.items():
        path = tools_folder() / 'wheels' / name
        toolchain.fetch(entry, path, 'conversion tools')
        install_tool(name, path.read_bytes())


# --- PUP ----------------------------------------------------------------------------------------

def packages(pup):
    """(SPKG type, bytes) of each package; other entries, such as version.txt, have no type."""
    with pup.open('rb') as file:
        head = file.read(4096)
        for entry in psvn.pup_metadata(pup, head, pup.stat().st_size)['entries']:
            file.seek(entry['offset'])
            data = file.read(entry['size'])
            if data[:4] == b'SCE\0':
                yield psvn.span(data, psvn.u64(data, 0x10) + 4, 1)[0], data


def recognize(path):
    """What a chosen file is: `tool`, `system` (os0 and vs0), `data` (sa0) or `preinstalled` (pd0)."""
    size = path.stat().st_size
    with path.open('rb') as file:
        magic = file.read(6)
    if magic == b'SCEUF\0' and size <= PUP_BUDGET:
        kinds = {PARTITIONS.get(kind) for kind, _ in packages(path)}
        if {'os0', 'vs0'} <= kinds:
            return 'system'
        if 'sa0' in kinds:
            return 'data'
        if 'pd0' in kinds:
            return 'preinstalled'
        raise psvn.ContentError(f'{path.name} holds no part of the system software')
    if size <= WHEEL_BUDGET and firmware_inventory.digest(path) in firmware_inventory.WHEELS.values():
        return 'tool'
    raise psvn.ContentError(f'{path.name} is not a PS Vita firmware file')


def decrypt_package(data):
    """The payload segment of one package, through the external tools."""
    folder = str(firmware_inventory.verify_tools(tools_folder().resolve()))
    if folder not in sys.path:
        sys.path.insert(0, folder)
    from Cryptodome.Cipher import AES
    from Cryptodome.Util import Counter
    from sceutils import keys, sceutils
    from sceutils.scetypes import SceHeader
    keys.use_keys('keys_external.py')
    source = io.BytesIO(data)
    header = SceHeader.unpack(source)
    with contextlib.redirect_stdout(io.StringIO()):
        (version, kind), second = sceutils.get_key_type(source, header, True)
        # A launch list (package type 27) is signed with the other package key.
        second = second or psvn.u32(data, header.header_length + 4) == 27
        segments = sceutils.get_segments(source, header, version, kind, silent=True, use_spkg2=second)
    if 2 not in segments:
        raise psvn.ContentError('the package has no payload segment')
    segment = segments[2]
    counter = Counter.new(128, initial_value=int.from_bytes(segment.iv, 'big'))
    payload = AES.new(segment.key, AES.MODE_CTR, counter=counter).decrypt(psvn.span(data, segment.offset, segment.size))
    if not segment.compressed:
        return payload
    unpacker = zlib.decompressobj()
    payload = unpacker.decompress(payload, IMAGE_BUDGET)
    if not unpacker.eof:
        raise psvn.ContentError('the package payload is incomplete')
    return payload


def partition_images(pup, wanted):
    """The images of the wanted partitions, each joined from its parts in file order."""
    parts = {name: [] for name in wanted}
    for kind, data in packages(pup):
        if PARTITIONS.get(kind) in parts:
            parts[PARTITIONS[kind]].append(decrypt_package(data))
            if sum(map(len, parts[PARTITIONS[kind]])) > IMAGE_BUDGET:
                raise psvn.ContentError('partition image over budget')
    missing = [name for name in wanted if not parts[name]]
    if missing:
        raise psvn.ContentError(f'the PUP has no {missing[0]} partition')
    return {name: b''.join(data) for name, data in parts.items()}


# --- partition images ---------------------------------------------------------------------------

def host_name(name):
    """A partition file name that every supported host can hold."""
    if (not name or name in ('.', '..') or name[-1] in '. ' or name.split('.')[0].upper() in RESERVED
            or re.search(r'[\x00-\x1f<>:"/\\|?*]', name)):
        raise psvn.ContentError(f'partition file name is not supported on this computer: {name!r}')
    return name


def fat16_files(image):
    """(path, bytes) of every file of a FAT16 image, whose unused end may be cut off, and (path, None) of every folder."""
    if image[0x1fe:0x200] != b'\x55\xaa' or image[0x36:0x3b] != b'FAT16' or psvn.u16(image, 11) != 512:
        raise psvn.ContentError('the partition is not a FAT16 image')
    sectors, reserved, tables, roots, length = image[13], psvn.u16(image, 14), image[16], psvn.u16(image, 17), psvn.u16(image, 22)
    if not sectors or sectors & sectors - 1 or not reserved or tables not in (1, 2) or not roots or not length:
        raise psvn.ContentError('unsupported FAT16 layout')
    table = struct.unpack(f'<{length * 256}H', psvn.span(image, reserved * 512, length * 512))
    root = (reserved + tables * length) * 512
    data, cluster = root + roots * 32, sectors * 512
    owned = set()

    def content(first, size=None):
        chunks = []
        while 2 <= first < 0xfff8:
            if first in owned or first >= len(table):
                raise psvn.ContentError('FAT16 cluster chain is damaged')
            owned.add(first)
            chunks.append(image[data + (first - 2) * cluster:data + (first - 1) * cluster])
            first = table[first]
        joined = b''.join(chunks)
        if size is not None and len(joined) < size:
            raise psvn.ContentError('FAT16 file is cut off')
        return joined if size is None else joined[:size]

    def walk(directory, parent, depth):
        if depth > 32:
            raise psvn.ContentError('FAT16 directories are nested too deeply')
        long = {}
        for at in range(0, len(directory) - 31, 32):
            entry = directory[at:at + 32]
            if entry[0] == 0:
                return
            if entry[0] == 0xe5 or (entry[11] != 0x0f and entry[11] & 8):
                long = {}
                continue
            if entry[11] == 0x0f:
                long[entry[0] & 0x3f] = entry[1:11] + entry[14:26] + entry[28:32]
                continue
            if long:
                name = b''.join(long[part] for part in sorted(long)).decode('utf-16-le').split('\0')[0]
            else:
                base, extension = (entry[a:b].decode('ascii').rstrip() for a, b in ((0, 8), (8, 11)))
                base = base.lower() if entry[12] & 8 else base
                extension = extension.lower() if entry[12] & 16 else extension
                name = base + ('.' + extension if extension else '')
            long = {}
            if name in ('.', '..'):
                continue
            path = parent + host_name(name)
            if entry[11] & 0x10:
                yield path, None
                yield from walk(content(psvn.u16(entry, 26)), path + '/', depth + 1)
            else:
                yield path, content(psvn.u16(entry, 26), psvn.u32(entry, 28))
    yield from walk(image[root:data], '', 0)


def exfat_files(image):
    """The same for an exFAT image: pd0 is one, os0, vs0 and sa0 are FAT16."""
    offset, length, heap, count, root = struct.unpack_from('<5I', psvn.span(image, 80, 20))
    if image[0x1fe:0x200] != b'\x55\xaa' or image[108] != 9 or image[109] > 16 or image[110] not in (1, 2):
        raise psvn.ContentError('unsupported exFAT layout')
    cluster = 512 << image[109]
    if count + 2 > length * 128 or root < 2:
        raise psvn.ContentError('unsupported exFAT layout')
    table = psvn.span(image, offset * 512, (count + 2) * 4)
    owned = set()

    def content(first, size, contiguous):
        chunks, left = [], size
        while left is None and first < 0xfffffff8 or left:
            if first in owned or not 2 <= first < count + 2:
                raise psvn.ContentError('exFAT cluster chain is damaged')
            owned.add(first)
            start = heap * 512 + (first - 2) * cluster
            part = image[start:start + (cluster if left is None else min(left, cluster))]
            if left is not None:
                if len(part) < min(left, cluster):
                    raise psvn.ContentError('exFAT file is cut off')
                left -= len(part)
            chunks.append(part)
            first = first + 1 if contiguous else psvn.u32(table, first * 4)
        return b''.join(chunks)

    def walk(directory, parent, depth):
        if depth > 32:
            raise psvn.ContentError('exFAT directories are nested too deeply')
        at = 0
        while at + 32 <= len(directory) and directory[at]:
            entry, at = directory[at:at + 32], at + 32
            if entry[0] != 0x85:  # deleted, or the allocation bitmap, the case table and the label
                continue
            parts = [directory[at + n * 32:at + n * 32 + 32] for n in range(entry[1])]
            at += entry[1] * 32
            stream, names = parts[0] if parts else b'', [part[2:] for part in parts[1:] if part[:1] == b'\xc1']
            if len(stream) != 32 or stream[0] != 0xc0 or len(names) * 15 < stream[3]:
                raise psvn.ContentError('exFAT directory entry is damaged')
            path = parent + host_name(b''.join(names)[:stream[3] * 2].decode('utf-16-le'))
            valid, first, size = struct.unpack_from('<Q4xIQ', stream, 8)
            if valid > size or size > len(image):
                raise psvn.ContentError('exFAT directory entry is damaged')
            data = content(first, size, stream[1] & 2)
            if psvn.u16(entry, 4) & 0x10:
                yield path, None
                yield from walk(data, path + '/', depth + 1)
            else:
                yield path, data[:valid] + bytes(size - valid)
    yield from walk(content(root, None, False), '', 0)


def partition_files(image):
    return exfat_files(image) if image[3:11] == b'EXFAT   ' else fat16_files(image)


# --- local folders ------------------------------------------------------------------------------

def write(target, data):
    """Writes a file whole or not at all."""
    temporary = target.with_name(target.name + '.new')
    temporary.write_bytes(data)
    os.replace(temporary, target)


def extract(image, folder, only=''):
    """Writes the files of one partition, or of one of its folders. An interrupted run is completed; a different file is never replaced."""
    count = 0
    folder.mkdir(parents=True, exist_ok=True)
    for path, data in partition_files(image):
        if not (path + '/').startswith(only):
            continue
        target = folder / path
        if data is None:
            target.mkdir(parents=True, exist_ok=True)
            continue
        if target.is_file():
            if target.read_bytes() != data:
                raise psvn.ContentError(f'{target} already exists with other contents')
        else:
            write(target, data)
        count += 1
    return count


def keep_pup(pup, name):
    """The PUP under firmware/, where later sessions verify it again. The user's own copy stays where it is."""
    originals = (psvn.ROOT / 'firmware').resolve()
    pup = pup.resolve(strict=True)
    if pup.is_relative_to(originals):
        return pup
    digest = firmware_inventory.digest(pup)
    target = originals / name
    if target.exists() and firmware_inventory.digest(target) != digest:
        target = target.with_name(f'{target.stem}-{digest[:16]}{target.suffix}')
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + '.new')
        shutil.copyfile(pup, temporary)
        os.replace(temporary, target)
    return target


def run_tool(module, *arguments):
    """One of the project's own command-line steps, in this process."""
    program = sys.argv
    sys.argv = [module.__name__, *map(str, arguments)]
    try:
        module.main()
    finally:
        sys.argv = program


def install_system(pup, shell):
    """Extracts and converts the system software the profile was made for."""
    digest = firmware_inventory.digest(pup)
    if digest != shell['firmware']:
        with pup.open('rb') as file:
            version = psvn.pup_metadata(pup, file.read(4096), pup.stat().st_size).get('version', '')
        raise psvn.ContentError(f'{pup.name} is system software {version}; the launcher needs the full {shell["version"]} update')
    pup = keep_pup(pup, 'PSVUPDAT.PUP')
    source = psvn.ROOT / 'firmware' / shell['version']
    for name, image in partition_images(pup, ('os0', 'vs0')).items():
        extract(image, source / name)
    run_tool(psvn, 'import', pup)
    run_tool(firmware_inventory, source, '--tools', tools_folder(), '--pup', pup)
    folder, registry = psvn.LOCAL / 'firmware' / digest, shell['registry']
    module = folder / registry['module']
    raw = module.read_bytes()
    if hashlib.sha256(raw).hexdigest() != registry_defaults.REGMGR_374:
        raise psvn.ContentError('the converted registry module is not the audited one')
    elf, info = psvn.inspect(raw, inventory=True)
    key = b''.join(struct.pack('<I', psvn.image_word(elf, info, int(registry['key'], 16) + at)) for at in range(0, 16, 4))
    write(folder / 'registry-xor.key', key)
    run_tool(registry_defaults, source / registry['source'], '--key', folder / 'registry-xor.key', '--module', module,
             '--output', folder / 'registry.defaults.json',
             *(item for name in ('ids', 'records', 'categories', 'names', 'count') for item in ('--' + name, registry[name])))


def install_data(pup):
    """Extracts the fonts and dictionaries (D19), beside the PUP whose component version the runtime reports (D41)."""
    folder = psvn.ROOT / 'firmware' / ('sa0-' + firmware_inventory.digest(pup))
    image = partition_images(pup, ('sa0',))['sa0']
    keep = folder / 'PSP2UPDAT.PUP'
    if not keep.is_file():
        folder.mkdir(parents=True, exist_ok=True)
        temporary = keep.with_name(keep.name + '.new')
        shutil.copyfile(pup, temporary)
        os.replace(temporary, keep)
    pending = folder / 'sa0.new'  # the folder is only used once it is complete
    if not (folder / 'sa0').is_dir():
        extract(image, pending)
        os.replace(pending, folder / 'sa0')


def install_preinstalled(pup):
    """Extracts the system music of pd0. Its Welcome Park application is left out: it needs a tree decrypted by D43."""
    folder = psvn.ROOT / 'firmware' / ('pd0-' + firmware_inventory.digest(pup))
    if not (folder / 'pd0').is_dir():
        pending = folder / 'pd0.new'
        if not extract(partition_images(pup, ('pd0',))['pd0'], pending, 'data/'):
            raise psvn.ContentError('the PUP has no preinstalled system data')
        os.replace(pending, folder / 'pd0')


# --- console ------------------------------------------------------------------------------------

def create_console(model='pch-1000', preinstalled=False):
    """A new virtual console with an empty memory card (D51). The first session runs the original initial setup.

    Without preinstalled data the console has no `pidata` partition (D14). Only a PCH-1000 has no internal memory card,
    the `userext` partition (D53).
    """
    if model not in psvn.CONSOLE_MODELS:
        raise psvn.ContentError(f'unknown console model: {model}')
    absent = (['userext'] if model == 'pch-1000' else []) + ([] if preinstalled else ['pidata'])
    root = psvn.LOCAL / 'consoles'
    folder, number = root / model, 1
    while folder.exists():
        number += 1
        folder = root / f'{model}-{number}'
    pending = root / f'{folder.name}.new-{os.getpid()}'
    files = {
        'idstorage/leaves.txt': 'psvn-idstorage-leaves 1\n0x112 absent\n0x116 absent\n0x118 absent\n0x11b absent\n',
        'emmc/partitions.txt': 'psvn-emmc-partitions 1\n' + ''.join(f'{name} absent\n' for name in absent),
        'tm0/files.txt': 'psvn-tm0-files 1\nutoken/utoken.dat absent\n',
        'media/slots.txt': 'psvn-media-slots 1\nmcd virtual\ngcd empty\n',
    }
    for path, text in files.items():
        (pending / path).parent.mkdir(parents=True)
        (pending / path).write_bytes(text.encode('ascii'))
    (pending / 'model.txt').write_bytes(f'psvn-console-model 1\n{model}\n'.encode('ascii'))
    # Product code 0x0104 and the word VIRTUAL: it can never be taken for a real console's identity.
    (pending / 'consoleid.bin').write_bytes(bytes.fromhex('0000000101040000') + b'VIRTUAL\0')
    (pending / 'openpsid.bin').write_bytes(os.urandom(16))
    os.replace(pending, folder)
    return folder.name
