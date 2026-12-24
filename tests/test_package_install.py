"""Synthetic PKG and PFS images with invented keys. No firmware, licence or content is needed."""
import hashlib
import hmac
import json
from pathlib import Path
import struct
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import package_install as pi
import psvn

try:
    AES = pi.cipher()
except (OSError, ValueError, ImportError):
    AES = None

CONTENT = 'EP0000-OWND00001_00-SYNTHETICPACKAGE'
KEY = bytes(range(1, 17))
FILES_SALT = 0x1234567
CONSTANTS = dict(tweak=b'\x31' * 20, secret=b'\x32' * 20, iv=b'\x33' * 16)
CONTRACT, PACKAGE_KEY = b'\x34' * 16, b'\x35' * 16


def mac(key, data):
    return hmac.new(key, data, hashlib.sha1).digest()


def ecb(key):
    return AES.new(key, AES.MODE_ECB)


def firmware():
    return types.SimpleNamespace(aes=AES, ecb=ecb, pfs=CONSTANTS, contract_key=CONTRACT, package_keys={2: PACKAGE_KEY},
                                 revision='ab' * 32, fixed_rif_name='fixed.rif')


def sfo(**fields):
    keys, values, rows = b'', b'', []
    for name, value in sorted(fields.items()):
        value = value.encode() + b'\0'
        rows.append(struct.pack('<HHIII', len(keys), 0x204, len(value), len(value), len(values)))
        keys += name.encode() + b'\0'
        values += value
    start = 20 + 16 * len(rows)
    return struct.pack('<4s4I', b'\0PSF', 0x101, start, start + len(keys), len(rows)) + b''.join(rows) + keys + values


def license_data(content=CONTENT, key=KEY, account=pi.OFFLINE_ACCOUNT):
    data = bytearray(512)
    struct.pack_into('>4H', data, 0, 1, 1, 1, 2)
    struct.pack_into('<Q', data, 8, account)
    data[0x10:0x10 + len(content)] = content.encode()
    data[0x50:0x60] = key
    return bytes(data)


def secret(salt):
    key = ecb(CONTRACT).decrypt(KEY)
    source = mac(CONSTANTS['secret'], struct.pack('<II', FILES_SALT, salt))
    head = AES.new(key, AES.MODE_CBC, CONSTANTS['iv']).encrypt(source[:16])
    return head + bytes(a ^ b for a, b in zip(source[16:], ecb(key).encrypt(head)))


def encrypt(data, seed):
    """One file as stored: CBC per sector, and a trailing partial block XORed with the encrypted chain."""
    key, mask, result = ecb(CONTRACT).decrypt(KEY), mac(CONSTANTS['tweak'], seed)[:16], b''
    for at in range(0, len(data), pi.SECTOR):
        sector = data[at:at + pi.SECTOR]
        chain = bytes(a ^ b for a, b in zip(struct.pack('<QQ', at, 0), mask))
        whole = len(sector) & ~15
        body = AES.new(key, AES.MODE_CBC, chain).encrypt(sector[:whole]) if whole else b''
        chain = body[-16:] or chain
        result += body + bytes(a ^ b for a, b in zip(sector[whole:], ecb(key).encrypt(chain)))
    return result


def pfs_image(tree, version=5):
    """files.db, unicv.db and the stored files of (path, type, plain bytes) rows, parents first."""
    page, table, stored, rows, numbers = pi.PAGE, b'', {}, [], {'': 0}
    for index, (path, kind, data) in enumerate(tree):
        seed = bytes([index]) * 20
        raw = data if kind & 0x4000 else encrypt(data, seed)
        number = len(table) // page + 1  # the page after this table's header page
        signatures = [mac(mac(secret(number), struct.pack('<I', at // pi.SECTOR)), raw[at:at + pi.SECTOR])
                      for at in range(0, len(raw), pi.SECTOR)]
        header = struct.pack('<8s6I20s20s', b'SCEIFTBL', 2, page, 50, len(signatures), pi.SECTOR, 0, bytes(20), seed)
        table += header.ljust(page, b'\0')
        for at in range(0, len(signatures), 50):
            part = signatures[at:at + 50]
            table += (struct.pack('<4I', 0x3f8, 20, len(part), 0) + b''.join(part)).ljust(page, b'\0')
        parent, _, name = path.rpartition('/')
        rows.append((numbers[parent], name, number, kind, len(data)))
        numbers[path] = number
        stored[path] = raw
    unicv = struct.pack('<8s4IQ', b'SCEIRODB', 2, page, 0xffffffff, 0xffffffff, len(table)).ljust(page, b'\0') + table

    def block(parent, inner, names, infos, hashes):
        data = struct.pack('<4I', parent, inner, len(names), 0)
        data += b''.join(struct.pack('<I68s', p, n.encode()) for p, n in names).ljust(9 * 72, b'\0')
        data += b''.join(struct.pack('<IHHII', *i) for i in infos).ljust(160, b'\0') + b''.join(hashes).ljust(200, b'\0')
        value = mac(secret(0), data[4:])
        if version < 5:
            value = bytes(20)
            for item in hashes:
                value = mac(secret(0), value + item)
        return data, value

    leaves = [block(2, 0, [r[:2] for r in part], [(r[2], r[3], 0, r[4], 0) for r in part], [bytes([i]) * 20 for i in range(len(part))])
              for part in (rows[:4], rows[4:])]
    root = block(0xffffffff, 1, [rows[4][:2]], [(0, 0, 0, 0, 0), (1, 0, 0, 0, 0)], [value for _, value in leaves])
    header = bytearray(page)
    struct.pack_into('<8sIHHIIIIQ', header, 0, b'SCENGPFS', version, 1, 0, page, 10, 2, FILES_SALT, 0xffffffffffffffff)
    header[0x38:0x4c] = root[1]
    header[0x4c:0x60] = mac(secret(0), bytes(header[:0x160]))
    return bytes(header) + leaves[0][0] + leaves[1][0] + root[0], unicv, stored


def package(tree, version=5, content_type=0x15, category='gd', rename=None):
    files, unicv, stored = pfs_image(tree, version)
    items = [(path, 4 if kind & 0x8000 else 3, stored[path]) for path, kind, _ in tree]
    items += [('sce_pfs', 18, b''), ('sce_pfs/files.db', 17, files), ('sce_pfs/unicv.db', 17, unicv),
              ('sce_sys/package', 4, b''), ('sce_sys/package/digs.bin', 24, b'item digests')]
    if rename:
        items = [(rename.get(name, name), flags, data) for name, flags, data in items]
    pad = lambda data: data.ljust(-(-len(data) // 16) * 16, b'\0')
    names, table, body = b'', b'', b''
    names_at = len(items) * 32
    name_size = sum(len(pad(name.encode())) for name, _, _ in items)
    for name, flags, data in items:
        table += struct.pack('>IIQQII', names_at + len(names), len(name.encode()), names_at + name_size + len(body), len(data), flags, 0)
        names += pad(name.encode())
        body += pad(data)
    index = table + names
    plain = index + body
    public = sfo(TITLE_ID='OWND00001', CATEGORY=category, CONTENT_ID=CONTENT)
    records = struct.pack('>IIII', 2, 4, content_type, 13) + struct.pack('>III', 40, 0, len(index)) + hashlib.sha256(index).digest()
    records += struct.pack('>IIII', 14, 56, 0x400, len(public)) + bytes(16) + hashlib.sha256(public).digest()
    head = bytearray(0x1000)
    struct.pack_into('>4sHHIIIIQQQ', head, 0, b'\x7fPKG', 0x8000, 2, 0x280, 3, len(records), len(items), len(head) + len(plain) + 32, len(head), len(plain))
    head[0x30:0x30 + len(CONTENT)] = CONTENT.encode()
    head[0x70:0x80] = b'\xff' * 16  # the counter wraps
    head[0xc0:0xc4], head[0xe7] = b'\x7fext', 2
    head[0x280:0x280 + len(records)], head[0x400:0x400 + len(public)] = records, public
    key = ecb(PACKAGE_KEY).encrypt(bytes(head[0x70:0x80]))
    counter = AES.new(key, AES.MODE_CTR, nonce=b'', initial_value=(1 << 128) - 1)
    return bytes(head) + counter.encrypt(plain) + b'T' * 32


TREE = [('sce_sys', 0x8000, b''), ('sce_sys/param.sfo', 0x4006, b'plain system file'), ('eboot.bin', 1, b'SCE\0' + bytes(range(256)) * 200),
        ('Data', 0x8000, b''), ('Data/Tiny File.txt', 1, b'short'), ('Data/empty', 1, b''), ('Data/three', 6, bytes(2 * pi.SECTOR + 48))]


class LicenceAndPathChecks(unittest.TestCase):
    def test_only_the_offline_licence_format_is_accepted(self):
        self.assertEqual(pi.read_license(license_data(), CONTENT), KEY)
        cases = [(license_data()[:-1], '512 bytes'), (license_data(CONTENT[:-1] + 'X'), 'another content ID'),
                 (license_data(account=1), 'console activation'), (license_data(key=bytes(16)), 'no content key')]
        for offset, message in ((0x41, 'console activation'), (0x100, 'console activation'), (0x78, 'validity period'), (5, 'version/type')):
            changed = bytearray(license_data())
            changed[offset] = 9
            cases.append((bytes(changed), message))
        for data, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(pi.InstallError, message):
                pi.read_license(data, CONTENT)

    def test_paths_are_kept_or_rejected(self):
        pi.check_paths(['Data', 'Data/Tiny File.txt', 'data2'])
        for name in ('', '/a', 'a//b', '../a', 'a/..', 'a\\b', 'C:a', 'nul.txt', 'a/com1', 'a.', 'a ', 'a\x01', 'a*'):
            with self.subTest(name=name), self.assertRaisesRegex(pi.InstallError, 'not representable'):
                pi.check_paths([name])
        with self.assertRaisesRegex(pi.InstallError, 'collide'):
            pi.check_paths(['Data/a', 'data/A'])

    def test_publication_is_all_or_nothing(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for name in ('one', 'two'):
                (root / name).write_text(name)
            (root / 'taken').write_text('kept')
            with self.assertRaisesRegex(pi.InstallError, 'already exists'):
                pi.publish([(root / 'one', root / 'new/one'), (root / 'two', root / 'taken')])
            self.assertEqual([(root / n).read_text() for n in ('one', 'two', 'taken')], ['one', 'two', 'kept'])
            self.assertFalse((root / 'new/one').exists())

    def test_converted_modules_follow_the_receipt(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / 'ux0/app/OWND00001'
            records = Path(scratch) / 'ux0.records/app/OWND00001'
            root.mkdir(parents=True)
            self.assertEqual(pi.installed_modules(root), {})
            (records / 'modules').mkdir(parents=True)
            (root / 'eboot.bin').write_bytes(b'self')
            (records / 'modules/eboot.bin.elf').write_bytes(b'elf')
            digest = lambda data: hashlib.sha256(data).hexdigest()
            (records / 'receipt.json').write_text(json.dumps(dict(modules={'eboot.bin': dict(sha256=digest(b'self'), elf_sha256=digest(b'elf'))})))
            self.assertEqual(pi.installed_modules(root)['eboot.bin']['elf'].read_bytes(), b'elf')
            (records / 'modules/eboot.bin.elf').write_bytes(b'other')
            with self.assertRaisesRegex(pi.InstallError, 'converted eboot.bin changed'):
                pi.installed_modules(root)
            (root / 'eboot.bin').write_bytes(b'other')
            with self.assertRaisesRegex(pi.InstallError, 'eboot.bin changed'):
                pi.installed_modules(root)
            (Path(scratch) / 'ux0/patch/OWND00001').mkdir(parents=True)
            with self.assertRaisesRegex(pi.InstallError, 'patch overlay'):
                pi.installed_modules(root)


@unittest.skipUnless(AES, 'the pinned AES package is not installed')
class PackageInstallChecks(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.ux0 = self.root / 'ux0'

    def install(self, data, rif=None):
        source, licence = self.root / 'source.pkg', self.root / 'work.bin'
        source.write_bytes(data)
        licence.write_bytes(rif or license_data())
        with patch.object(pi, 'Firmware', return_value=firmware()), patch.object(pi, 'convert_modules', return_value={}):
            return pi.install(source, licence, Path('inventory.json'), self.ux0)

    def stopped(self, data, message, rif=None):
        with self.assertRaisesRegex(pi.InstallError, message):
            self.install(data, rif)
        left = [p for folder in ('ux0', 'ux0.records') for p in (self.root / folder).rglob('*') if p.is_file()]
        self.assertEqual(left, [])

    def test_application_keeps_its_tree(self):
        for version in (5, 4):
            with self.subTest(version=version):
                self.ux0 = self.root / f'v{version}/ux0'
                target, receipt = self.install(package(TREE, version))
                self.assertEqual(target, (self.ux0 / 'app/OWND00001').resolve())
                for path, kind, data in TREE:
                    self.assertEqual((target / path).is_dir(), bool(kind & 0x8000))
                    if not kind & 0x8000:
                        self.assertEqual((target / path).read_bytes(), data)
                names = {p.relative_to(target).as_posix() for p in target.rglob('*')}
                self.assertEqual(names - {path for path, _, _ in TREE}, {'sce_sys/package', *(f'sce_sys/package/{n}.bin' for n in ('head', 'body', 'tail'))})
                self.assertEqual((target / 'sce_sys/package/tail.bin').read_bytes(), b'T' * 32)
                self.assertNotEqual((target / 'sce_sys/package/body.bin').read_bytes(), b'item digests')
                self.assertEqual((self.ux0 / 'license/app/OWND00001/fixed.rif').read_bytes(), license_data())
                self.assertEqual((receipt['files'], receipt['install_path']), (5, 'ux0:app/OWND00001'))
                text = (self.ux0.with_name('ux0.records') / 'app/OWND00001/receipt.json').read_text(encoding='utf-8')
                self.assertNotIn(KEY.hex(), text)
        with self.assertRaisesRegex(pi.InstallError, 'already installed'):
            self.install(package(TREE))

    def test_patch_and_add_on_content_need_the_application(self):
        self.stopped(package(TREE, category='gp'), 'install the application OWND00001 first')
        self.install(package(TREE))
        self.assertEqual(self.install(package(TREE, category='gp'))[1]['install_path'], 'ux0:patch/OWND00001')
        self.assertEqual(self.install(package(TREE, content_type=0x16))[1]['install_path'], 'ux0:addcont/OWND00001/SYNTHETICPACKAGE')
        self.assertTrue((self.ux0 / 'license/addcont/OWND00001/SYNTHETICPACKAGE/fixed.rif').is_file())

    def test_damaged_or_foreign_input_leaves_nothing(self):
        data = package(TREE)
        with patch.object(pi, 'Firmware', return_value=firmware()):
            (self.root / 'probe.pkg').write_bytes(data)
            probe = pi.Package(self.root / 'probe.pkg', firmware())
        self.stopped(data, 'does not open this package', license_data(key=b'\x77' * 16))
        self.stopped(package(TREE, content_type=0x1f), 'unsupported PKG content type')
        self.stopped(package(TREE, rename={'Data/empty': 'Data/other'}), 'name different files')
        self.stopped(package(TREE, rename={'Data/empty': '../empty'}), 'not representable')
        for path, offset, message in (('eboot.bin', 0x9000, r'eboot.bin: sector 1 HMAC mismatch'), ('Data/Tiny File.txt', 1, 'sector 0 HMAC'),
                                      ('sce_pfs/files.db', 0x400 + 20, 'hash tree mismatch'), ('sce_pfs/files.db', 0x38, 'header HMAC')):
            with self.subTest(path=path, offset=offset):
                changed = bytearray(data)
                changed[probe.data_offset + probe.items[path][0] + offset] ^= 1
                self.stopped(bytes(changed), message)
        changed = bytearray(data)
        changed[probe.data_offset + 40] ^= 1
        self.stopped(bytes(changed), 'item table digest')


if __name__ == '__main__':
    unittest.main()
