"""Install a user-supplied Vita PKG and its licence offline into an ux0 tree (D44).

Layout and algorithms follow SceNpDrm and ScePfsMgr 3.74. Their constants are read
from the user's own verified firmware for each import. No key is kept in this
repository, logged or written to a receipt, and the prepared program has none.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile

import firmware_inventory
import pkg_metadata
import psvn

SECTOR = 0x8000
PAGE = 0x400
CHUNK = 128 * SECTOR
MAX_ITEMS = 65536
FIRMWARE_374 = '6ef6dc8da6db026f28647713e473486d770087a605c52a8d751bfca7478386cf'
# Exact 3.74 images and the addresses their own code reads.
NPDRM_374 = ('bootimage/os0/kd/npdrm.skprx.elf', 'a745e5ac03278daea23645c530c4f69d51b03700d475011c53673c4f0d6f93da')
PFSMGR_374 = ('bootimage/os0/kd/pfsmgr.skprx.elf', '8c74e008d653b30de0039f7b7ee81f521646cb43c05087d095a0a4d4aa49ad5e')
AUTH_374 = ('kprx_auth_sm.self', '917be6d4c22c293346a493cd451713933ee9ec9a4e162c4f7c6e6d7bf2a140f8',
            '4eda28433a41b0f417feba090a7ac4f52067eb9935cb50ba4a10cea03686841d', 0x777c)
PACKAGE_KEYS = {2: 0x81000828, 3: 0x81000340, 4: 0x81000848}  # selected at 0x81000090
RIF_NAME_KEY = 0x81011290  # 0x8100a7c0
PFS_CONSTANTS = dict(tweak=(0x81019458, 20), secret=(0x8101946c, 20), iv=(0x81019480, 16))
# The licence format written for an offline import names this fixed account and holds a plain key.
OFFLINE_ACCOUNT = 0x0123456789abcdef
DIRECTORY, PLAIN = 0x8000, 0x4000
FILE_TYPES = {0x0000, 0x0001, 0x0006, 0x0007, 0x4006, 0x4007}
DIRECTORY_TYPES = {0x8000, 0x8006, 0x9004}
RESERVED = {'CON', 'PRN', 'AUX', 'NUL', *(f'COM{i}' for i in range(1, 10)), *(f'LPT{i}' for i in range(1, 10))}


class InstallError(psvn.ContentError):
    pass


def cipher():
    """AES from the pinned, verified tool wheels (deps.lock.json)."""
    tools = psvn.LOCAL / 'tools/sceutils'
    if not (tools / 'packages').is_dir():
        raise InstallError('package decryption needs the pinned tools in .local/tools/sceutils (docs/testing.md)')
    packages = str(firmware_inventory.verify_tools(tools))
    if packages not in sys.path:
        sys.path.insert(0, packages)
    from Cryptodome.Cipher import AES
    return AES


def sha1_hmac(key, data):
    return hmac.digest(key, data, 'sha1')


def checked_path(name):
    """A package path that keeps its exact spelling on the host, or a stop. Nothing is renamed."""
    parts = name.split('/')
    if not name or len(name) > 512 or any(
            p in ('', '.', '..') or p[-1] in '. ' or re.search(r'[\x00-\x1f\x7f<>:"\\|?*]', p) or p.split('.')[0].upper() in RESERVED
            for p in parts):
        raise InstallError(f'package path is not representable on the host: {name!r}')
    return name


def check_paths(names):
    folded = set()
    for name in names:
        key = checked_path(name).casefold()
        if key in folded:
            raise InstallError(f'package paths collide on the host: {name!r}')
        folded.add(key)


# --- constants of the user's firmware ---------------------------------------------------------

def image_bytes(data, info, address, size):
    for s in info['segments']:
        if s['address'] <= address and address + size <= s['address'] + s['filesz']:
            return psvn.span(data, s['offset'] + address - s['address'], size)
    raise InstallError('firmware constant outside the audited image')


def firmware_image(root, record):
    path, expected = record
    source = root / path
    if not source.is_file() or source.stat().st_size > 16 << 20:
        raise InstallError(f'{path} is missing from the firmware inventory')
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise InstallError(f'{path} is not the audited 3.74 image')
    return data, psvn.inspect(data, inventory=True)[1]


def boot_loader_entry(pup, name):
    """One file of the SLB2 boot partition in the PUP (SPKG type 9), still encrypted as shipped."""
    from sceutils import keys
    from sceutils.scedecrypt import scedecrypt
    keys.use_keys('keys_external.py')
    found = []
    with pup.open('rb') as f:
        for entry in psvn.pup_metadata(pup, f.read(4096), pup.stat().st_size)['entries']:
            f.seek(entry['offset'])
            head = f.read(min(4096, entry['size']))
            if head[:4] == b'SCE\0' and len(head) >= 0x20:
                start = psvn.u64(head, 0x10)
                if start + 8 <= len(head) and psvn.u32(head, start + 4) == 9:
                    found.append(entry)
        if len(found) != 1 or found[0]['size'] > 4 << 20:
            raise InstallError('the PUP has no single boot loader package')
        f.seek(found[0]['offset'])
        package = f.read(found[0]['size'])
    image = decrypted_segments(scedecrypt, package).get('seg02', b'')
    if image[:4] != b'SLB2':
        raise InstallError('the PUP boot loader package has no SLB2 image')
    for index in range(min(psvn.u32(image, 12), 10)):
        at = 32 + 48 * index
        if psvn.span(image, at + 16, 32).split(b'\0')[0] == name.encode():
            return psvn.span(image, psvn.u32(image, at) * 512, psvn.u32(image, at + 4)), scedecrypt
    raise InstallError(f'{name} is missing from the PUP boot loader image')


def decrypted_segments(scedecrypt, data):
    # The pinned tool only writes files. They stay in one owned folder, removed here.
    with tempfile.TemporaryDirectory(dir=psvn.LOCAL, prefix='psvn-segments-') as folder:
        source = Path(folder) / 'image'
        source.write_bytes(data)
        with source.open('rb') as f:
            scedecrypt(f, folder, silent=True)
        return {p.name.rsplit('.', 1)[1]: p.read_bytes() for p in Path(folder).iterdir() if p != source}


class Firmware:
    """NPDRM/PFS constants of the installed 3.74 firmware, kept in memory only."""

    def __init__(self, inventory):
        self.aes = cipher()
        pup, self.revision = psvn.firmware_pup(inventory)
        if self.revision != FIRMWARE_374:
            raise InstallError('package decryption is audited for the 3.74 firmware only')
        if firmware_inventory.digest(pup) != self.revision:
            raise InstallError('firmware PUP SHA-256 mismatch')
        root = inventory.resolve().parent
        data, info = firmware_image(root, NPDRM_374)
        self.package_keys = {kind: image_bytes(data, info, address, 16) for kind, address in PACKAGE_KEYS.items()}
        # 0x81008780: the fixed licence name encrypts {1, account 0}.
        name = self.ecb(image_bytes(data, info, RIF_NAME_KEY, 16)).encrypt(struct.pack('<QQ', 1, 0))
        self.fixed_rif_name = name.hex() + '.rif'
        data, info = firmware_image(root, PFSMGR_374)
        self.pfs = {key: image_bytes(data, info, *where) for key, where in PFS_CONSTANTS.items()}
        name, stored, plain, offset = AUTH_374
        module, scedecrypt = boot_loader_entry(pup, name)
        if hashlib.sha256(module).hexdigest() != stored:
            raise InstallError(f'{name} is not the audited 3.74 image')
        segments = [s for s in decrypted_segments(scedecrypt, module).values() if hashlib.sha256(s).hexdigest() == plain]
        if len(segments) != 1:
            raise InstallError(f'{name} did not decrypt to the audited 3.74 image')
        self.contract_key = segments[0][offset:offset + 16]

    def ecb(self, key):
        return self.aes.new(key, self.aes.MODE_ECB)


# --- licence ----------------------------------------------------------------------------------

def read_license(data, content_id):
    """The key of an offline licence. A console-bound licence needs that console's activation and stops.
    Neither form is checked for a signature or an entitlement."""
    if len(data) != 512:
        raise InstallError('a licence (work.bin) has 512 bytes')
    version, flag, kind, _, account = struct.unpack_from('>HHHHQ', data)
    if version != 1 or flag != 1 or kind != 1:
        raise InstallError(f'unsupported licence version/type: {version}/{flag}/{kind}')
    if data[0x10:0x40].split(b'\0')[0] != content_id.encode():
        raise InstallError('the licence belongs to another content ID')
    if int.from_bytes(data[8:16], 'little') != OFFLINE_ACCOUNT or any(data[0x40:0x50]) or any(data[0x90:]):
        raise InstallError('the licence is bound to an account and console activation, which is not available offline')
    if any(data[0x70:0x80]):
        raise InstallError('the licence has a validity period, which is not implemented')
    key = data[0x50:0x60]
    if not any(key):
        raise InstallError('the licence has no content key')
    return key


# --- PKG --------------------------------------------------------------------------------------

class Package:
    def __init__(self, path, firmware):
        self.path, self.aes = path, firmware.aes
        size = path.stat().st_size
        with path.open('rb') as f:
            self.head = f.read(0x10000)
            f.seek(0)
            self.info = pkg_metadata.inspect_package(f, self.head[:4096], size)
        head = self.head
        if self.info['package_type'] != 2 or head[0xc0:0xc4] != b'\x7fext':
            raise InstallError('not a Vita package')
        self.data_offset, self.data_size = struct.unpack_from('>QQ', head, 0x20)
        kind = psvn.span(head, 0xe7, 1)[0] & 7
        if kind not in firmware.package_keys:
            raise InstallError(f'unsupported PKG key type {kind}')
        counter = head[0x70:0x80]
        self.key = firmware.ecb(firmware.package_keys[kind]).encrypt(counter)
        self.counter = int.from_bytes(counter, 'big')
        records = self.records()
        self.content_type = psvn.span(records.get(2, b''), 0, 4)[3]
        offset, length = struct.unpack('>II', psvn.span(records.get(13, b''), 0, 8))
        count = self.info['declared_items']
        if offset or count > MAX_ITEMS or not count * 32 <= length <= min(self.data_size, 16 << 20):
            raise InstallError('invalid PKG item table bounds')
        with path.open('rb') as f:
            table = self.read(f, 0, length)
            if hashlib.sha256(table).digest() != records[13][8:40]:
                raise InstallError('PKG item table digest mismatch')
        self.items_size = length
        self.items = {}
        for index in range(count):
            name_at, name_size, at, size, flags = struct.unpack_from('>IIQQI', table, index * 32)
            try:
                name = psvn.span(table, name_at, name_size).rstrip(b'\0').decode('utf-8')
            except UnicodeError as exc:
                raise InstallError('PKG item name is not UTF-8') from exc
            if at % 16 or at > self.data_size or size > self.data_size - at or name in self.items:
                raise InstallError(f'invalid or duplicate PKG item: {name!r}')
            directory = flags & 0xff in (4, 18)
            if directory and size:
                raise InstallError(f'PKG directory with contents: {name!r}')
            self.items[name] = (at, size, directory)
        check_paths(self.items)

    def records(self):
        directory, count = struct.unpack_from('>II', self.head, 8)
        result, at = {}, directory
        for _ in range(count):
            tag, size = struct.unpack('>II', psvn.span(self.head, at, 8))
            result[tag] = psvn.span(self.head, at + 8, size)
            at += 8 + size
        return result

    def read(self, f, offset, size, raw=False):
        """Bytes of the encrypted area from a 16-byte boundary: AES-CTR over the header counter."""
        f.seek(self.data_offset + offset)
        data = f.read(size)
        if len(data) != size:
            raise InstallError('PKG data is truncated')
        if raw:
            return data
        value = (self.counter + offset // 16) % (1 << 128)
        return self.aes.new(self.key, self.aes.MODE_CTR, nonce=b'', initial_value=value).decrypt(data)

    def item(self, name):
        at, size, directory = self.items.get(name, (0, 0, True))
        if directory or size > 64 << 20:
            raise InstallError(f'PKG has no usable {name}')
        with self.path.open('rb') as f:
            return self.read(f, at, size)


# --- PFS --------------------------------------------------------------------------------------

class Pfs:
    """The game-data PFS image of a package: files.db names every file, unicv.db signs every sector."""

    def __init__(self, files, tables, key, firmware):
        self.aes, self.constants = firmware.aes, firmware.pfs
        self.key = firmware.ecb(firmware.contract_key).decrypt(key)  # SblAuthMgr, reached by the *NP calls
        self.block = firmware.ecb(self.key)
        self.read_files(files)
        self.read_tables(tables)
        for number, (path, kind, size) in self.entries.items():
            table = self.tables.pop(number, None)
            if table is None or len(table[1]) != (0 if kind & DIRECTORY else -(-size // SECTOR)):
                raise InstallError(f'unicv.db has no matching signature table: {path}')
            self.entries[number] = (path, kind, size, *table)
        if self.tables:
            raise InstallError('unicv.db signs files that files.db does not name')

    def secret(self, salt):
        salts = struct.pack('<II', self.files_salt, salt) if self.files_salt else struct.pack('<I', salt)
        source = sha1_hmac(self.constants['secret'], salts)
        head = self.aes.new(self.key, self.aes.MODE_CBC, self.constants['iv']).encrypt(source[:16])
        return head + bytes(a ^ b for a, b in zip(source[16:], self.block.encrypt(head)))

    def read_files(self, data):
        if len(data) < 2 * PAGE or len(data) % PAGE or data[:8] != b'SCENGPFS':
            raise InstallError('invalid files.db')
        self.version, image, key_id, page, order, root, self.files_salt = struct.unpack_from('<IHHIIII', data, 8)
        if self.version not in (3, 4, 5) or image not in (1, 4) or key_id or page != PAGE or order != 10:
            raise InstallError(f'unsupported files.db: version {self.version}, image {image}, key {key_id}')
        secret = self.secret(0)
        header = bytearray(data[:0x160])
        header[0x4c:0x160] = bytes(0x114)
        if not hmac.compare_digest(sha1_hmac(secret, header), data[0x4c:0x60]):
            raise InstallError('the licence key does not open this package (files.db header HMAC mismatch)')
        pages, seen, rows = len(data) // PAGE - 1, set(), []
        pending = [(root, data[0x38:0x4c])]
        while pending:
            number, expected = pending.pop()
            if number >= pages or number in seen:
                raise InstallError('files.db tree leaves its pages or repeats one')
            seen.add(number)
            block = data[(number + 1) * PAGE:(number + 2) * PAGE]
            _, inner, count, _ = struct.unpack_from('<4I', block)
            children = count + inner
            if inner > 1 or count > 9:
                raise InstallError('invalid files.db page')
            hashes = [block[824 + 20 * i:844 + 20 * i] for i in range(10)]
            if self.version == 5:
                value = sha1_hmac(secret, block[4:])
            else:
                value = bytes(20)
                for i in range(children):
                    value = sha1_hmac(secret, value + hashes[i])
            if not hmac.compare_digest(value, expected):
                raise InstallError('files.db hash tree mismatch')
            infos = [struct.unpack_from('<IHHII', block, 664 + 16 * i) for i in range(10)]
            if inner:  # its names only separate the child pages
                pending += [(infos[i][0], hashes[i]) for i in range(children)]
                continue
            for i in range(count):
                parent = psvn.u32(block, 16 + 72 * i)
                name = block[20 + 72 * i:88 + 72 * i].split(b'\0')[0]
                rows.append((infos[i], parent, name))
        self.name_entries(rows)

    def name_entries(self, rows):
        nodes = {}
        for (number, kind, _, size, _), parent, name in rows:
            if not kind and not size:
                continue  # no such file
            if kind not in FILE_TYPES | DIRECTORY_TYPES or kind & DIRECTORY and size or not number or number in nodes:
                raise InstallError(f'unsupported files.db entry: type {kind:#x}, index {number}')
            nodes[number] = (parent, name.decode('utf-8'), kind, size)
        self.entries = {}
        for number, (parent, path, kind, size) in nodes.items():
            for _ in range(64):
                if not parent:
                    break
                if parent not in nodes or not nodes[parent][2] & DIRECTORY:
                    raise InstallError('files.db entry has no parent directory')
                path = nodes[parent][1] + '/' + path
                parent = nodes[parent][0]
            else:
                raise InstallError('files.db directories form a cycle')
            self.entries[number] = (path, kind, size)
        check_paths(path for path, *_ in self.entries.values())

    def read_tables(self, data):
        if len(data) < PAGE or len(data) % PAGE or data[:8] != b'SCEIRODB' or psvn.u32(data, 12) != PAGE:
            raise InstallError('invalid unicv.db')
        if psvn.u32(data, 8) not in (1, 2):
            raise InstallError('unsupported unicv.db version')
        self.tables, at = {}, PAGE
        while at < len(data):
            page = data[at:at + PAGE]
            at += PAGE
            if not any(page):
                continue
            version, size, _, sectors, sector, _ = struct.unpack_from('<6I', page, 8)
            if page[:8] != b'SCEIFTBL' or version not in (1, 2) or size != PAGE or sector != SECTOR:
                raise InstallError('invalid unicv.db file table')
            number, signatures = at // PAGE - 1, []  # the first signature page names the file
            while len(signatures) < sectors:
                block = data[at:at + PAGE]
                at += PAGE
                if len(block) != PAGE:
                    raise InstallError('truncated unicv.db signatures')
                _, width, count, _ = struct.unpack_from('<4I', block)
                if width != 20 or not 0 < count <= min(50, sectors - len(signatures)):
                    raise InstallError('invalid unicv.db signature page')
                signatures += [block[16 + 20 * i:36 + 20 * i] for i in range(count)]
            if number in self.tables:
                raise InstallError('duplicate unicv.db file table')
            self.tables[number] = (version, signatures, page[0x34:0x48])

    def sectors(self, number, first, data):
        """Verify and decrypt whole sectors from index `first`, as PfsMgr 0x8100dfd0/0x8100e1fc."""
        path, kind, _, version, signatures, seed = self.entries[number]
        secret, key = self.secret(number), self.constants['tweak']
        if version > 1:
            mask = sha1_hmac(key, seed)[:16]
        else:
            mask = sha1_hmac(key, struct.pack('<II', self.files_salt, number) if self.files_salt else struct.pack('<I', number))[:16]
        mask, result = int.from_bytes(mask, 'little'), []
        for at in range(0, len(data), SECTOR):
            index, sector = first + at // SECTOR, data[at:at + SECTOR]
            signature = sha1_hmac(sha1_hmac(secret, struct.pack('<I', index)), sector)
            if not hmac.compare_digest(signature, signatures[index]):
                raise InstallError(f'{path}: sector {index} HMAC mismatch')
            if kind & PLAIN:
                result.append(sector)
                continue
            chain = (mask ^ index * SECTOR).to_bytes(16, 'little')
            whole = len(sector) & ~15
            if whole:
                result.append(self.aes.new(self.key, self.aes.MODE_CBC, chain).decrypt(sector[:whole]))
                chain = sector[whole - 16:whole]
            if whole != len(sector):
                result.append(bytes(a ^ b for a, b in zip(sector[whole:], self.block.encrypt(chain))))
        return b''.join(result)


# --- installation -----------------------------------------------------------------------------

def destination(package):
    """The ux0 folder that the console uses for this content."""
    content = package.info['content_id']
    match = re.fullmatch(r'[A-Z0-9]{6}-([A-Z]{4}[0-9]{5})_[0-9]{2}-([A-Z0-9]{16})', content)
    fields = package.info.get('param_sfo', {})
    if not match or fields.get('TITLE_ID', match[1]) != match[1]:
        raise InstallError('the package content ID and title ID do not agree')
    title, label = match.groups()
    if package.content_type == 0x15:
        category = fields.get('CATEGORY')
        if category not in ('gd', 'gp'):
            raise InstallError(f'unsupported application category {category!r}')
        return title, ('app' if category == 'gd' else 'patch', title)
    if package.content_type == 0x16:
        return title, ('addcont', title, label)
    raise InstallError(f'unsupported PKG content type {package.content_type:#x}')


def records_folder(ux0, parts):
    """Import records stay beside ux0, so no host file appears in the console tree."""
    return ux0.with_name(ux0.name + '.records').joinpath(*parts)


def write_package_files(package, root):
    """sce_sys/package as the console keeps it: PKG header, item digests as stored, and tail."""
    folder = root / 'sce_sys/package'
    folder.mkdir(parents=True, exist_ok=True)
    end = package.data_offset + package.data_size
    with package.path.open('rb') as f:
        (folder / 'head.bin').write_bytes(f.read(package.data_offset + package.items_size))
        for name, (at, size, directory) in package.items.items():
            if directory or not name.startswith('sce_sys/package/'):
                continue
            if size > 16 << 20:
                raise InstallError(f'{name} exceeds its budget')
            stored = name.endswith('/digs.bin')
            target = folder / 'body.bin' if stored else root / name
            target.write_bytes(package.read(f, at, size, raw=stored))
        f.seek(end)
        tail = f.read((1 << 20) + 1)
        if len(tail) > 1 << 20:
            raise InstallError('PKG tail exceeds its budget')
        (folder / 'tail.bin').write_bytes(tail)


def extract(package, pfs, root):
    """Decrypt every file straight from the PKG. No encrypted stage reaches the disk."""
    outside = {n for n in package.items if n in ('sce_pfs', 'sce_sys/package') or n.startswith(('sce_pfs/', 'sce_sys/package/'))}
    named = {path: (kind, size) for path, kind, size, *_ in pfs.entries.values()}
    if named.keys() != package.items.keys() - outside:
        raise InstallError('the PKG items and files.db name different files')
    jobs = []
    for number, (path, kind, size, *_) in pfs.entries.items():
        at, stored, directory = package.items[path]
        if directory != bool(kind & DIRECTORY) or stored != size:
            raise InstallError(f'the PKG item and files.db disagree: {path}')
        if directory:
            (root / path).mkdir(parents=True, exist_ok=True)
        else:
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            with (root / path).open('xb') as out:
                out.truncate(size)
            jobs += [(number, path, at, start, min(CHUNK, size - start)) for start in range(0, size, CHUNK)]

    def work(job):
        number, path, at, start, size = job
        with package.path.open('rb') as source, (root / path).open('r+b') as out:
            data = pfs.sectors(number, start // SECTOR, package.read(source, at + start, size))
            out.seek(start)
            out.write(data)

    with ThreadPoolExecutor(max_workers=min(6, os.cpu_count() or 1)) as pool:
        futures = [pool.submit(work, job) for job in jobs]
        try:
            for future in futures:
                future.result()
        except BaseException:
            pool.shutdown(cancel_futures=True)
            raise
    write_package_files(package, root)
    return sum(1 for kind, _ in named.values() if not kind & DIRECTORY), sum(size for _, size in named.values())


def convert_modules(root, folder, key):
    """Plain ELF copies of the SELF modules for preparation. The installed originals are not changed."""
    from sceutils import keys
    from sceutils.self2elf import self2elf
    keys.use_keys('keys_external.py')
    result = {}
    for path in psvn.application_modules(root):
        name = path.relative_to(root).as_posix()
        data = path.read_bytes()
        record = result[name] = dict(sha256=hashlib.sha256(data).hexdigest())
        if data[:4] != b'SCE\0':
            raise InstallError(f'{name} is not a SELF after PFS decryption')
        try:
            output = io.BytesIO()
            with open(os.devnull, 'w') as quiet:
                stdout, sys.stdout = sys.stdout, quiet
                try:
                    self2elf(io.BytesIO(data), output, klictxt=key, silent=True)
                finally:
                    sys.stdout = stdout
            image = output.getvalue()
            info = psvn.inspect(image, inventory=True)[1]
            record['auth_id'] = psvn.self_auth_id(data)
            permissions = firmware_inventory.process_auth_info(data, psvn.LOCAL / 'tools/sceutils', key)
            record.update({k: list(v) for k, v in permissions.items()})
        except (ValueError, KeyError, IndexError, EOFError, struct.error) as exc:
            record['blocker'] = str(exc)
            continue
        target = folder / (name + '.elf')
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(image)
        record.update(elf_sha256=hashlib.sha256(image).hexdigest(), name=info['name'])
    return result


def publish(moves):
    """Rename every staged tree to its final place, or none."""
    done = []
    try:
        for source, target in moves:
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                raise InstallError(f'{target} already exists')
            source.rename(target)
            done.append((source, target))
    except BaseException:
        for source, target in reversed(done):
            target.rename(source)
        raise


def install(source, license_file, inventory, ux0):
    ux0 = ux0.resolve()
    if license_file.stat().st_size != 512:
        raise InstallError('a licence (work.bin) has 512 bytes')
    before = source.stat()
    firmware = Firmware(inventory)
    try:
        package = Package(source, firmware)
    except (pkg_metadata.PackageError, UnicodeError) as exc:
        raise InstallError(str(exc)) from exc
    title, parts = destination(package)
    target, records = ux0.joinpath(*parts), records_folder(ux0, parts)
    if target.exists() or records.exists():
        raise InstallError(f'{"/".join(parts)} is already installed in {ux0}')
    if parts[0] != 'app' and not (ux0 / 'app' / title).is_dir():
        raise InstallError(f'install the application {title} first')
    content = package.info['content_id']
    rif = license_file.read_bytes()
    key = read_license(rif, content)
    files, tables = package.item('sce_pfs/files.db'), package.item('sce_pfs/unicv.db')
    try:
        pfs = Pfs(files, tables, key, firmware)
    except (UnicodeError, struct.error) as exc:
        raise InstallError(f'invalid PFS metadata: {exc}') from exc
    ux0.mkdir(parents=True, exist_ok=True)
    needed = sum(size for _, size, _ in package.items.values()) + (1 << 30)
    if shutil.disk_usage(ux0).free < needed:
        raise InstallError(f'the installation needs {needed >> 20} MiB of free disk space')
    licenses = ux0.joinpath('license', *parts)
    # Applications and patches share one licence, and add-on content has its own.
    if parts[0] == 'patch':
        licenses = ux0 / 'license/app' / title
    rif_target = licenses / firmware.fixed_rif_name
    if rif_target.exists() and rif_target.read_bytes() != rif:
        raise InstallError(f'another licence is installed for {title}')
    records.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix='.staging-', dir=records.parent))
    try:
        with ThreadPoolExecutor(max_workers=1) as hashing:
            digest = hashing.submit(firmware_inventory.digest, source)
            count, size = extract(package, pfs, stage / 'content')
            digest = digest.result()
        modules = convert_modules(stage / 'content', stage / 'records/modules', key)
        metadata = stage / 'records/sce_pfs'
        metadata.mkdir(parents=True, exist_ok=True)
        for name in package.items:
            if name.startswith('sce_pfs/'):
                (stage / 'records' / name).write_bytes(package.item(name))
        after = source.stat()
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise InstallError('the package changed during the installation')
        receipt = dict(content_id=content, title_id=title, package_sha256=digest, package_size=before.st_size,
                       license_sha256=hashlib.sha256(rif).hexdigest(), firmware_sha256=firmware.revision,
                       install_path='ux0:' + '/'.join(parts), files=count, bytes=size,
                       param_sfo=package.info.get('param_sfo'), modules=modules,
                       status='every PFS page and sector HMAC verified; licence signature and entitlement not verified')
        (stage / 'records/receipt.json').write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
        moves = [(stage / 'records', records), (stage / 'content', target)]
        if not rif_target.exists():
            (stage / 'license').write_bytes(rif)
            moves.insert(0, (stage / 'license', rif_target))
        publish(moves)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return target, receipt


def installed_modules(root):
    """Converted modules of an installed application folder, bound to its unchanged originals."""
    ux0 = root.parents[1]
    if root.parent.name != 'app':
        return {}
    folder = records_folder(ux0, ('app', root.name))
    receipt = folder / 'receipt.json'
    if not receipt.is_file():
        return {}
    if (ux0 / 'patch' / root.name).is_dir():
        raise InstallError(f'{root.name} has an installed patch; the patch overlay of app0: is not implemented')
    try:
        if receipt.stat().st_size > 16 << 20:
            raise InstallError('installation receipt outside budget')
        modules = json.loads(receipt.read_bytes())['modules']
        for name, record in modules.items():
            if firmware_inventory.digest(root / name) != record['sha256']:
                raise InstallError(f'{name} changed after its installation')
            if 'elf_sha256' in record:
                record['elf'] = folder / 'modules' / (checked_path(name) + '.elf')
                if firmware_inventory.digest(record['elf']) != record['elf_sha256']:
                    raise InstallError(f'the converted {name} changed after its installation')
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        if isinstance(exc, InstallError):
            raise
        raise InstallError(f'invalid installation receipt: {exc}') from exc
    return modules
