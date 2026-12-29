"""Compile owned fixtures or four user-supplied GXPs, plus a packed move contract."""
import argparse
import hashlib
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import psvn
import usse


def fixture(flags, primary, secondary, outputs, words, texcoords=0):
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
    else:
        # Vertex outputs: position, COLOR0 when the outputs beyond it are not TEXCOORDs.
        color = 0x800 if outputs >= 8 and not texcoords else 0
        struct.pack_into('<II', data, 0x9c + 16, outputs << 24 | 0x1000 | color, texcoords)
    struct.pack_into('<' + 'Q' * len(words), data, code, *words)
    return bytes(data)


# USSE field layouts, most significant bit first; letters name fields.
VMAD = '00011pppsg1oderaaittnwwwwcbfhzkkjjllmmmmmmqqqquuuuvvxyAAAABBBBBB'
VPCK = '01000pppsnuydercaaaaffftttmmmmbbkkllgggggggoohiijjqqqqqqvwwwwwwx'
VMAD2 = '00000dpps-ry-cbawwwineeeemmookttffgghhhhhhzzjjllllllqqqqqquuuuuu'
VNMAD = '000xxpppsrrydcbawwwwneeeemmoiittkkllffffffzzzzzzzggghhhhhhjjjjjj'
IDENTITY = 0 | 1 << 3 | 2 << 6 | 3 << 9  # twelve-bit swizzle XYZW
PHASE, EMIT, NOP = 0xfa44070000000000, 0xfb275000a0200000, 0xf800014000000000


def encode(pattern, **fields):
    word = 0
    for position, letter in enumerate(pattern):
        bit = 63 - position
        if letter in '01':
            word |= int(letter) << bit
            continue
        width = pattern.count(letter)
        last = pattern.rindex(letter)
        value = fields.get(letter, 0)
        if value >> width:
            raise ValueError(f'field {letter} does not fit {width} bits')
        word |= (value >> (last - position) & 1) << bit
    return word


def vmad(dest, src1, mask, gpi0=0, gpi1=1, swizzle0=4, swizzle1=4, swizzle2=4, **fields):
    """dest/src1 are (bank select, 6-bit pair number); banks as in usse.py."""
    fields = {'o': 1, 's': 1, **fields}
    return encode(VMAD, k=dest[0], m=dest[1], j=src1[0], B=src1[1], w=mask,
                  l=gpi0, v=gpi1, q=swizzle0, A=swizzle1, u=swizzle2, **fields)


def vmad2(dest, src0, src1, src2, mask, swizzles=(4, 4, 4), **fields):
    """dest/src1/src2 are (bank select, 6-bit pair number); src0 selects temp or PA."""
    fields = {'s': 1, **fields}
    return encode(VMAD2, t=dest[0], h=dest[1], k=src0[0], l=src0[1], f=src1[0], q=src1[1], g=src2[0], u=src2[1],
                  e=mask, j=swizzles[0] & 3, r=swizzles[0] >> 2, z=swizzles[1] & 3, i=swizzles[1] >> 2,
                  w=swizzles[2], **fields)


def vnmad(f32, dest, src1, src2, mask, op=0, swizzle1=IDENTITY, swizzle2=4, **fields):
    """V32NMAD/V16NMAD; dest/sources are (bank select, pair number), op 0 is MUL."""
    pattern = VNMAD.replace('xx', '01' if f32 else '10')
    fields = {'s': 1, **fields}
    return encode(pattern, t=dest[0], f=dest[1], k=src1[0], h=src1[1], l=src2[0], j=src2[1], e=mask, g=op,
                  z=swizzle1 & 127, i=swizzle1 >> 7 & 3, c=swizzle1 >> 9 & 1, r=swizzle1 >> 10 & 3,
                  w=swizzle2, **fields)


def dependent(f32=False, literals=()):
    """Scale iterated F32.xy by SA0/1, then overwrite the coordinates with SMP RGBA.
    The F32 form samples on DRC1 into r0-r3, moves them to i0 and rounds them to
    F16 by VMAD2 (i0 * ROM 1.0 + ROM 0) and V16ADD (i0 + ROM 0). `literals` (an even
    count of words) come first in container 19, moving the sampler state past them."""
    shift = len(literals)
    smp = (28 << 59) | (1 << 48) | (2 << 46) | (1 << 42) | (1 << 39) | (1 << 34) | (14 << 28) | (1 + shift // 2) << 7
    scale = vnmad(True, (2, 0), (2, 0), (3, 0), 3)
    words = [PHASE, scale, smp, 0xf920000000000000]
    if f32:
        internal = (0, 60)
        smp = (28 << 59) | (1 << 48) | (3 << 46) | (1 << 42) | (1 << 34) | (1 << 32) | (14 << 28) | (1 << 7)
        move = 0x3880050000000000 | (4 << 35) | (15 << 24) | (60 << 18)
        words = [PHASE, scale, smp, 0xf920000000000000 | 1 << 43 | 1 << 32, move,
                 vmad2((2, 0), internal, (1, 15), (1, 0), 0b0101, swizzles=(4, 1, 0), d=1, b=1, a=1),
                 vnmad(False, (2, 0), internal, (1, 0), 0b1111, op=1, a=1)]
    data = bytearray(fixture(0x181001, 2, 6 + shift, 0, words))
    struct.pack_into('<I', data, 0x1c, 0x20)
    struct.pack_into('<I', data, 0x64, 2)
    struct.pack_into('<II', data, 0x9c + 12, 1, 4)
    struct.pack_into('<4I', data, 0x9c + 20, 0x0e40000f, 0, 0x10, 0)
    struct.pack_into('<II', data, 0x80, 4, len(data) - 0x84)
    for i in range(4):
        data += struct.pack('<HH', 4 + i, shift + i)
    if literals:
        struct.pack_into('<II', data, 0x70, len(literals), len(data) - 0x74)
        data += b''.join(struct.pack('<II', offset, value) for offset, value in literals)
    struct.pack_into('<II', data, 0x90, 2, len(data) - 0x94)
    data += struct.pack('<8H', 14, 0, 0, 2, 19, 0, 2, 4 + shift)
    struct.pack_into('<I', data, 8, len(data))
    return bytes(data)


def tables(data, uniforms, updates=(), literals=(), units=0, containers=(), buffer=None):
    """Append the SA update program, literal, dependent sampler, uniform buffer and
    container tables. `buffer` is one (resident buffer, container 19 register, base)."""
    data = bytearray(data)
    if buffer:
        struct.pack_into("<I", data, 0x18, 0x30000000)
        struct.pack_into('<II', data, 0x78, 1, len(data) - 0x7c)
        data += struct.pack('<HHI', *buffer)
    struct.pack_into('<I', data, 0x64, uniforms)
    struct.pack_into('<I', data, 0x1c, units)
    if updates:
        struct.pack_into('<II', data, 0x44, len(updates), len(data) - 0x48)
        data += struct.pack(f'<{len(updates)}Q', *updates)
    if literals:
        struct.pack_into('<II', data, 0x70, len(literals), len(data) - 0x74)
        for offset, value in literals:
            data += struct.pack('<If', offset, value)
    if units:
        struct.pack_into('<II', data, 0x80, 4, len(data) - 0x84)
        data += b''.join(struct.pack('<HH', i, i) for i in range(4))
    struct.pack_into('<II', data, 0x90, len(containers), len(data) - 0x94)
    data += b''.join(struct.pack('<4H', *entry) for entry in containers)
    struct.pack_into('<I', data, 8, len(data))
    return bytes(data)


def vcomp(operation, dest, src1, mask, component=0):
    """VCOMP RCP (0) or RSQ (1) on F32; dest/src1 are (bank select, pair number)."""
    return (0b00110 << 59 | 1 << 55 | operation << 41 | component << 35 | dest[0] << 32 | src1[0] << 30 |
            dest[1] << 21 | src1[1] << 7 | mask)


def vbw(operation, dest, src1, immediate, rotate=0, op2=0):
    """VBW with an immediate src2; dest/src1 are (bank select, register)."""
    return (0b01 << 62 | operation << 59 | 1 << 55 | 1 << 48 | rotate << 38 | op2 << 35 | dest[0] << 32 |
            src1[0] << 30 | 2 << 28 | dest[1] << 21 | (immediate >> 7 & 127) << 14 | src1[1] << 7 |
            (immediate & 127))


def updated():
    """SA update program over default uniforms SA0-3 and literals SA4/5 = (4, 0.5):
    SA2 = RSQ(SA4), SA1 = RCP(SA5), SA3 ^= sign. Then i0 = SA0-3,
    o0 = VDP3(PA0-2, i0.xyz), o1 = SA3 | 0 and VMAD3 o2-3 = i0.zx * PA0-1 + i0.xy."""
    pa, sa, out = 2, 3, 1
    updates = [vcomp(1, (pa, 1), (pa, 2), 1), vcomp(0, (pa, 0), (pa, 2), 0b10, component=1),
               vbw(3, (pa, 3), (pa, 3), 1, rotate=31)]
    copy = 0x38800d0000000000 | (4 << 35) | (sa << 30) | (15 << 24) | (60 << 18)
    vdp = 0b00011 << 59 | 1 << 55 | 1 << 39 | out << 32 | pa << 30 | 4 << 18 | 2 << 12 | 1 << 9
    copy_sign = vbw(2, (out, 1), (sa, 3), 0, op2=1)
    vmad3 = vmad((out, 1), (pa, 0), 0b0011, gpi0=0, gpi1=0, swizzle0=10, swizzle1=4, swizzle2=4, o=0, g=1)
    data = fixture(0x190000, 4, 6, 4, [PHASE, copy, vdp, copy_sign, vmad3, EMIT])
    return tables(data, 4, updates, [(0, 4.0), (1, 0.5)], containers=[(14, 0, 0, 4), (19, 0, 4, 2)])


VLDST = '111oopppsnmycrbakkkkddeetgffihjlqquuvvvvvvvwwwwwwwxxxxxxxzzzzzzz'
VTST = '01001ppps-oydrceavttiizzmhhhnnbbkkffgggggggwlluuuujjjjjjjqqqqqqq'
VDUAL = '0010cgsskdtpuuuunaaalriiiiwwwwmmffeebbbbbbbooohhjqvvxxyyyzzzzzzz'


def controlled():
    """Default uniforms SA0-3 with buffer words 4-5 past them (base register SA4).
    r0-1 = buffer[4-5]; i0 = PA0-3 + SA0-3; if PA0 > ROM 12 (1/2): o0-1 = r0-1 * SA0-1,
    else o0-1 = r0-1 + SA0-1. Then VDUAL: o2 = RSQ(i0.x) with i1.xyz = PA0-2, and
    i2.xyz = i0 + i1 with o3 = PA0-2 . PA0-2. Vec4 VDUAL: o4-5 = PA0-1 * i1.xy + i2.xy
    with i3.xyz = i0.xyz, then o6-7 = i3.xy with i0.xyz = PA0-2 (vector stores number
    64-bit pairs)."""
    temp, pa, sa, out = 0, 2, 3, 1
    load = encode(VLDST, o=1, s=1, r=1, b=1, a=1, k=1, h=1, q=2, u=2, w=4)
    wait = 0xf920000000000000
    internal = vnmad(True, (0, 60), (pa, 0), (sa, 0), 15, op=1)
    test = encode(VTST, s=1, d=1, e=1, a=1, i=2, z=2, m=1, b=1, k=pa, f=1, u=14, q=12)
    then = vnmad(True, (out, 0), (temp, 0), (sa, 0), 3)
    other = vnmad(True, (out, 0), (temp, 0), (sa, 0), 3, op=1)
    rsq = encode(VDUAL, k=1, u=4, a=6, r=1, m=out, f=pa, e=1, b=2, o=5, h=1, y=7)
    ssq = encode(VDUAL, k=1, u=4, a=4, i=4, w=4, m=out, f=pa, e=2, b=3, o=2, h=2, v=1, y=7)
    mad = encode(VDUAL, c=1, k=1, u=4, r=1, i=4, w=4, m=out, f=pa, e=3, b=2, o=5, j=1, v=1, y=7)
    move = encode(VDUAL, c=1, k=1, u=4, a=5, r=1, i=4, m=out, f=pa, b=3, o=5, h=1, x=3, y=7)
    words = [PHASE, load, wait, internal, test, 0xfd00004000000003, then, 0xf800004000000002, other,
             rsq, ssq, mad, move, EMIT]
    return tables(fixture(0x190000, 4, 5, 8, words), 6, containers=[(14, 0, 0, 4), (19, 0, 4, 1)],
                  buffer=(14, 0, 12))


def fraction():
    """o0-1 = PA0-1 - floor(PA0-1) with V32FRC."""
    return fixture(0x190000, 4, 0, 4, [PHASE, vnmad(True, (1, 0), (2, 0), (2, 0), 3, op=2), EMIT])


def undefined_alpha():
    """Fragment F16 PA0-1 = PA * SA + i0 where only i0.xyz is defined: lane W stays undefined."""
    internal = vnmad(True, (0, 60), (2, 0), (2, 0), 0b0111, op=1)
    return fixture(0x180001, 4, 4, 0, [PHASE, internal, vmad2((2, 0), (1, 0), (3, 0), (0, 60), 0b0101, d=1)])


def vertex_texture():
    """Position as in the COLOR0 example; COLOR0 = vertex SMP of unit 0 at SA0/1 (LOD SA0)."""
    smp = 0xe000c600c0000000 | (1 << 50) | (1 << 34) | (3 << 28) | (2 << 7)
    move = 0x3880050000000000 | (4 << 35) | (1 << 32) | (3 << 24)
    words = [PHASE, 0x08a5118590040001, 0x0883118190568001, smp, 0xf920000000000000,
             move | 2 << 18, move | 3 << 18 | 1 << 6, EMIT]
    return tables(fixture(0x190004, 4, 8, 8, words), 4, units=2, containers=[(14, 0, 0, 4), (19, 0, 4, 4)])


def textured():
    """A non-dependent TEXCOORD0.xy query of unit 0 stored as F16x4 in PA0-PA1, then
    PA = SA (F16x4 color) * PA with V16NMAD."""
    data = bytearray(fixture(0x180801, 2, 2, 0, [PHASE, vnmad(False, (2, 0), (3, 0), (2, 0), 0b1111)]))
    struct.pack_into('<I', data, 0x1c, 1)
    struct.pack_into('<II', data, 0x9c + 12, 1, 4)
    struct.pack_into('<4I', data, 0x9c + 20, 0x0000f900, 0, 0x40, 0x20)
    return bytes(data)


def vpck(source, target, dest, src1, src2, mask, selectors, **fields):
    """dest is (bank select, 7-bit register); sources are (bank select, pair number).
    An F16 source has no src2: its number field carries selector 0 bit 1."""
    first = {'v': selectors[0] >> 1} if source == 6 else {}
    fields = {'s': 1, **fields}
    return encode(VPCK, f=source, t=target, b=dest[0], g=dest[1], k=src1[0], q=src1[1], l=src2[0],
                  w=selectors[0] >> 1 if source == 5 else src2[1], x=selectors[0] & 1, i=selectors[1],
                  j=selectors[2], o=selectors[3], m=mask, **first, **fields)


def transform():
    """o = M * (x, y, z, 1) with column-major M in SA0-15, position in PA0-2."""
    temp, out, pa, sa = 0, 1, 2, 3
    return [PHASE, NOP,
            vpck(6, 6, (temp, 124), (pa, 0), (pa, 1), 0b0111, (0, 1, 2, 0)),
            vpck(6, 6, (temp, 125), (sa, 6), (sa, 7), 0b1111, (0, 1, 2, 3)),
            vmad((temp, 61), (sa, 4), 0b1111, swizzle0=2),
            vmad((temp, 61), (sa, 2), 0b1111, swizzle0=1),
            vmad((out, 0), (sa, 0), 0b0011, swizzle0=0),
            vmad((out, 1), (sa, 1), 0b0011, swizzle0=0, swizzle2=11),
            EMIT]


def modifiers():
    """Operand modifiers, a constant swizzle lane, temporaries, F16 halves and merges."""
    temp, out, pa, sa = 0, 1, 2, 3
    return [PHASE,
            vpck(6, 6, (temp, 124), (pa, 0), (pa, 1), 0b1111, (0, 1, 2, 3)),
            vpck(6, 6, (temp, 125), (sa, 0), (sa, 1), 0b1111, (0, 1, 2, 3)),
            # o0.xy = -i0.xy * |sa4.xy| + |i1.xy|
            vmad((out, 0), (sa, 2), 0b0011, x=1, b=1, h=1),
            # i2 = i0.wwww * (sa4, sa5, sa6, 1.0) + i1: swizzle XYZ1 supplies the constant
            vmad((temp, 62), (sa, 2), 0b1111, swizzle0=3, swizzle1=15),
            # r0, r1 = i2.zw * sa6.xy + i1.xy
            vmad((temp, 0), (sa, 3), 0b0011, gpi0=2, swizzle0=11),
            # o2 low half <- f16(r0), then high half <- f16(r1), preserving the other half
            vpck(6, 5, (out, 2), (temp, 0), (temp, 0), 0b0001, (0, 0, 0, 0)),
            vpck(6, 5, (out, 2), (temp, 0), (temp, 0), 0b0010, (0, 1, 0, 0)),
            # o3 <- f32(o2 high half)
            vpck(5, 6, (out, 3), (out, 1), (out, 1), 0b0001, (1, 0, 0, 0)),
            EMIT]


def three_source():
    """VMAD2 with PA, SA, swizzles and modifiers."""
    out, pa, sa = 1, 1, 3
    return [PHASE,
            # o0, o1 = pa0.xy * sa2.xy + sa0.xy
            vmad2((out, 0), (pa, 0), (sa, 1), (sa, 0), 0b0011),
            # o2, o3 = |pa2| * -sa7 + |(sa0, sa2)|
            vmad2((out, 1), (pa, 1), (sa, 2), (sa, 0), 0b0011, swizzles=(0, 3, 5), c=1, m=1, o=2),
            EMIT]


# PCSG00568 finds an array element so: a number packs to U16, doubles, becomes an index register's value, which picks a
# uniform word; that word is a byte offset (with 1 above its 16 bits) for a load from another buffer.
ELEMENT = [0x40c10cc4ef800000, 0x60c100042fc03e01, 0xa08b0942a03f8081, 0x50c3000a20803000, 0xe8853084a0814200, 0xf920080000000000]


def arrays(words=ELEMENT, modes=0x89, entries=((1, 0, 0xfffffffc), (3, 1, 0xfffffffc)), containers=((0, 0, 0, 4), (19, 0, 4, 2)),
           sizes=((0, 16), (1, 20), (3, 32))):
    """A vertex program with buffer 0 in SA0-3 and buffers 1 and 3 read from memory. The color comes from buffer 3."""
    color, position = 0x3880152183080080, (0x08a5118590040001, 0x0883118190568001)
    data = bytearray(tables(fixture(0x190000, 8, 6, 8, [PHASE, *words, color, *position, EMIT]), 0, containers=containers))
    struct.pack_into('<I', data, 0x18, modes)
    struct.pack_into('<II', data, 0x78, len(entries), len(data) - 0x7c)
    data += b''.join(struct.pack('<HHI', *entry) for entry in entries)
    struct.pack_into('<II', data, 0x24, 1 + len(sizes), len(data) - 0x28)
    data += struct.pack('<IHHII', 0, 0x410, 0, 1, 0)
    data += b''.join(struct.pack('<IHHII', 0, 0x94, 0, size, index) for index, size in sizes)
    struct.pack_into('<I', data, 8, len(data))
    return bytes(data)


def declared(data):
    """A vertex program with its primary registers in the parameter table, as vertex attributes of four components."""
    if struct.unpack_from('<I', data, 0x14)[0] & 1 or struct.unpack_from('<I', data, 0x24)[0]:
        return data
    data, primary = bytearray(data), struct.unpack_from('<H', data, 0x30)[0]
    struct.pack_into('<II', data, 0x24, 1, len(data) - 0x28)
    data += struct.pack('<IHHII', 0, 0x410, 0, (primary + 3) // 4, 0)
    struct.pack_into('<I', data, 8, len(data))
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
    programs.append(fixture(0x190000, 4, 16, 4, transform()))
    programs.append(fixture(0x190000, 4, 8, 4, modifiers()))
    # TEXCOORD0 xyzw from F32 vertex outputs, iterated as F16 into PA0-PA1 and written
    # unchanged as the F16x4 color by a program with no instruction after its phase.
    programs.append(fixture(0x190004, 4, 4, 8, [0xfa44070000000000, 0x38801521c3080000,
                            0x08a5118590040001, 0x0883118190568001, 0xfb275000a0200000], texcoords=7))
    varying = bytearray(fixture(0x181001, 2, 0, 0, [0xfa44070000000000]))
    struct.pack_into('<II', varying, 0x9c+12, 1, 4)
    struct.pack_into('<4I', varying, 0x9c+20, 0x2ec0000f, 0, 0x10, 0)
    programs.append(bytes(varying))
    programs.append(fixture(0x190000, 4, 8, 4, three_source()))
    programs.append(textured())
    # VMOV.F32 PA0-3 -> i0, then broadcast PA1 in place before adding.
    save = 0x38800d0000000000 | (4 << 35) | (2 << 30) | (15 << 24) | (60 << 18)
    broadcast = 0x38800d0000000000 | (1 << 35) | (2 << 32) | (2 << 30) | (3 << 24)
    programs.append(fixture(0x190000, 4, 4, 4, [PHASE, save, broadcast,
                    vnmad(True, (1, 0), (2, 0), (3, 0), 3, op=1),
                    vnmad(True, (1, 1), (0, 60), (3, 1), 3, op=1, swizzle1=2 | 3 << 3, m=1), EMIT]))
    # The ROM source number is not doubled. Read both F32 words, then
    # broadcast the high F16 half of the low word across packed lanes.
    programs.append(fixture(0x190000, 4, 4, 4, [PHASE,
                    vmad2((1, 0), (1, 0), (1, 4), (3, 0), 3, b=1),
                    vnmad(False, (1, 1), (1, 15), (2, 1), 15, swizzle1=0x249, b=1), EMIT]))
    programs.append(fixture(0x190000, 4, 4, 4, [PHASE,
                    vnmad(True, (0, 60), (2, 0), (3, 0), 15, op=6),
                    vnmad(True, (1, 0), (0, 60), (3, 0), 3, op=5, o=1),
                    vnmad(True, (1, 1), (0, 60), (3, 1), 3, op=5, o=1, swizzle1=2 | 3 << 3), EMIT]))
    programs.append(dependent())
    programs.append(dependent(f32=True))
    programs.append(updated())
    programs.append(vertex_texture())
    programs.append(controlled())
    programs.append(fraction())
    programs.append(undefined_alpha())
    programs.append(arrays())
    functions = [usse.generate(declared(data)) for data in programs]
    source = ''.join(source for _, source in functions)
    source += '\nvoid register_test_programs(psvn::Gxm& gxm){\n'
    source += ''.join(f'    {symbol}(gxm);\n' for symbol, _ in functions) + '}\n'
    args.output.write_text(source, encoding='utf-8')
