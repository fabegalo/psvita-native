"""Synthetic launcher test content: an installed game, one blocked by its encrypted executable, a package without
license, a broken one, a homebrew and a save's param.sfo. None of it is PS Vita software (the module is a bare
header around invented bytes); it only exercises identification."""
import hashlib
import json
import locale
import shutil
import struct
import sys
import zlib
from pathlib import Path


def sfo(values):
    """PARAM.SFO with UTF-8 strings (0x0204) and 32-bit integers (0x0404)."""
    keys, data, index = b'', b'', b''
    for name, value in sorted(values.items()):
        raw = struct.pack('<I', value) if isinstance(value, int) else value.encode() + b'\0'
        size = (len(raw) + 3) // 4 * 4
        index += struct.pack('<HHIII', len(keys), 0x0404 if isinstance(value, int) else 0x0204, len(raw), size, len(data))
        keys += name.encode() + b'\0'
        data += raw.ljust(size, b'\0')
    keys = keys.ljust((len(keys) + 3) // 4 * 4, b'\0')
    start = 20 + len(index)
    return b'\0PSF' + struct.pack('<4I', 0x101, start, start + len(keys), len(values)) + index + keys + data


def png(width, height, rgb):
    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
    rows = b''.join(b'\0' + bytes(rgb) * width for _ in range(height))
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)) +
            chunk(b'IDAT', zlib.compress(rows)) + chunk(b'IEND', b''))


def package(content, param):
    """Package header and its public param.sfo; there is no encrypted payload to install."""
    head = bytearray(192)
    payload = 256 + len(param)
    struct.pack_into('>4sHHIIIIQQQ', head, 0, b'\x7fPKG', 0x8000, 2, 192, 1, 64, 3, payload + 16, payload, 16)
    head[48:48 + len(content)] = content.encode()
    return bytes(head) + struct.pack('>4I', 14, 56, 256, len(param)) + bytes(16) + hashlib.sha256(param).digest() + param + bytes(16)


def module():
    data = bytearray(128)
    data[:7] = b'\x7fELF\x01\x01\x01'
    struct.pack_into('<HHIIIIIHHHHHH', data, 16, 2, 40, 1, 0x1001, 52, 0, 0, 52, 32, 1, 0, 0, 0)
    struct.pack_into('<8I', data, 52, 1, 96, 0x1000, 0x1000, 16, 16, 5, 1)
    return bytes(data)


def game(title, name, **more):
    return sfo(dict(CATEGORY='gd', TITLE_ID=title, TITLE=name, APP_VER='01.00', PSP2_SYSTEM_VER=0x03010000,
                    CONTENT_ID=f'EP0000-{title}_00-SYNTHETICCONTENT', **more))


def installed(local, title, name, modules, icon):
    root = local / 'ux0/app' / title
    (root / 'sce_sys').mkdir(parents=True)
    (root / 'eboot.bin').write_bytes(module())
    (root / 'sce_sys/param.sfo').write_bytes(game(title, name))
    (root / 'sce_sys/icon0.png').write_bytes(png(128, 128, icon))
    records = local / 'ux0.records/app' / title
    records.mkdir(parents=True)
    (records / 'receipt.json').write_text(json.dumps(dict(title_id=title, files=3, bytes=4096, modules=modules)))


# A saved language other than the system's shows whether the window applies it at start.
def settings(root):
    language = 'en' if (locale.getlocale()[0] or '').lower().startswith(('pt', 'portuguese')) else 'pt-BR'
    (root / 'data').mkdir(parents=True)
    (root / 'data/settings.json').write_text(json.dumps({'schema': 1, 'language': language}), encoding='utf-8')


def make(root):
    shutil.rmtree(root, ignore_errors=True)
    settings(root)
    local, games, homebrew = root / 'local', root / 'content/games', root / 'content/homebrew'
    for folder in (games, homebrew, root / 'content/a save/sce_sys'):
        folder.mkdir(parents=True)
    installed(local, 'TEST00001', 'Launcher Test', {'eboot.bin': {}}, (26, 140, 255))
    installed(local, 'TEST00002', 'Encrypted Test', {'eboot.bin': {'blocker': 'synthetic'}}, (200, 60, 60))
    content = 'EP0000-TEST00003_00-SYNTHETICCONTENT'
    (games / 'Launcher Package.pkg').write_bytes(package(content, game('TEST00003', 'Launcher Package')))
    (games / 'Broken.pkg').write_bytes(bytes(777))
    (games / 'notes.txt').write_text('ignored by folder scans\n')
    (homebrew / 'Launcher Homebrew.self').write_bytes(module())
    (root / 'content/a save/sce_sys/param.sfo').write_bytes(sfo({'CATEGORY': 'sd', 'TITLE_ID': 'TEST00001'}))
    return local


if __name__ == '__main__':
    make(Path(sys.argv[1]))
    print('fixtures:', sys.argv[1])
