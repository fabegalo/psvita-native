"""Compile owned fixtures or four user-supplied GXPs, plus a packed move contract."""
import argparse
import hashlib
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import psvn
import usse


def fixture(flags, primary, secondary, outputs, words):
    code = 0xc0
    data = bytearray(code + 8 * len(words))
    data[:8] = b'GXP\0\1\5\0\0'
    struct.pack_into('<I', data, 8, len(data))
    struct.pack_into('<I', data, 0x14, flags)
    struct.pack_into('<IHH', data, 0x2c, 0x9c-0x2c, primary, secondary)
    struct.pack_into('<HII', data, 0x3a, 1, len(words), code-0x40)
    struct.pack_into('<I', data, 0x64, secondary)
    if flags & 1:
        data[0x9c+10:0x9c+12] = bytes([1, 4])  # F16x4
    data[0x9c + 19] = outputs
    struct.pack_into('<' + 'Q' * len(words), data, code, *words)
    return bytes(data)


def examples():
    phase, emit = 0xfa44070000000000, 0xfb275000a0200000
    xy, zw = 0x08a5118590040001, 0x0883118190568001
    rgba, z_one = 0x3880152183080080, 0x08c1118990540041
    return [fixture(0x190004, 4, 0, 4, [phase, xy, zw, emit]),
            fixture(0x190004, 8, 0, 8, [phase, rgba, xy, z_one, emit]),
            fixture(0x180001, 2, 4, 0, [phase, 0x40800d7ef0198002]),
            fixture(0x181001, 4, 0, 0, [phase, 0x40800d7ea0198002])]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--module', type=Path)
    parser.add_argument('--addresses', type=lambda v: int(v, 0), nargs=4)
    args = parser.parse_args()
    if bool(args.module) != bool(args.addresses):
        parser.error('--module and its four --addresses must be supplied together')
    if args.module:
        raw = args.module.read_bytes()
        image, metadata = psvn.inspect(raw)
        metadata['sha256'] = hashlib.sha256(raw).hexdigest()
        programs = [usse.module_program([(image, metadata)], a)[0] for a in args.addresses]
    else:
        programs = examples()
    programs.append(fixture(0x180001, 2, 4, 0, [0xfa44070000000000, 0x38800422c5000040]))
    programs.append(fixture(0x190004, 4, 4, 8, [0xfa44070000000000, 0x38801521c3080000,
                            0x08a5118590040001, 0x0883118190568001, 0xfb275000a0200000]))
    varying = bytearray(fixture(0x1001, 4, 2, 0, [0xfa44070000000000, 0x40800d7ea0198002]))
    struct.pack_into('<I', varying, 0x64, 0)
    struct.pack_into('<II', varying, 0x9c+12, 1, 4)
    struct.pack_into('<4I', varying, 0x9c+20, 0x0ed0a00f, 0, 0x30, 0)
    programs.append(bytes(varying))
    functions = [usse.generate(data) for data in programs]
    source = ''.join(source for _, source in functions)
    source += '\nvoid register_test_programs(psvn::Gxm& gxm){\n'
    source += ''.join(f'    {symbol}(gxm);\n' for symbol, _ in functions) + '}\n'
    args.output.write_text(source, encoding='utf-8')
