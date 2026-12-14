"""Offline lowering of supported GXP primary instructions to C++."""
import hashlib
import struct


class ShaderError(ValueError):
    pass


def module_program(modules, address):
    """Resolve a reported GXP address in the relocated, file-backed module image."""
    for image, metadata in modules:
        for segment in metadata['segments']:
            delta = address - segment['address']
            if not 0 <= delta <= segment['filesz'] - 12:
                continue
            start = segment['offset'] + delta
            view = memoryview(image)[start:start + segment['filesz'] - delta]
            if address % 4 or view[:4] != b'GXP\0':
                raise ShaderError(f'{metadata["name"]} at {address:#x}: expected aligned GXP image')
            size = struct.unpack_from('<I', view, 8)[0]
            if not 0x98 <= size <= min(len(view), 1024 * 1024):
                raise ShaderError(f'{metadata["name"]} at {address:#x}: invalid GXP image extent')
            data = bytes(view[:size])
            return data, dict(address=address, module=metadata['sha256'], sha256=hashlib.sha256(data).hexdigest())
    raise ShaderError(f'GXP address {address:#x} outside file-backed module segments')


def vertex_move(word, primary, secondary, outputs):
    fields = (3 << 44) | (1 << 30) | (15 << 24) | (63 << 18) | (63 << 6)
    if word & ~fields != 0x3880052180000000:
        return None
    # Unconditional F32 VMOV, output <- PA or SA, identity swizzle.
    bank, limit = ('sa', secondary) if word & (1 << 30) else ('pa', primary)
    mask = (word >> 24) & 15
    if mask != 3:
        return None
    repeat = (word >> 44) & 3
    dest = 2 * ((word >> 18) & 63)
    src = 2 * ((word >> 6) & 63)
    length = 2 * (repeat + 1)
    if dest + length > outputs or src + length > limit:
        raise ShaderError('VMOV exceeds declared register file')
    return [f'    out[{dest+i}]={bank}[{src+i}];' for i in range(length)]


def vertex_mul(word, primary, outputs):
    fields = (3 << 53) | (1 << 50) | (1 << 49) | (15 << 39) | (3 << 34) | (63 << 22) | (127 << 15) | (63 << 6)
    if word & ~fields != 0x0881100190000001:
        return None
    # V32NMAD MUL to output, second operand = special register 1.Y (1.0).
    swizzle = ((word >> 15) & 127) | (((word >> 34) & 3) << 7)
    swizzle |= (((word >> 50) & 1) << 9) | (((word >> 53) & 3) << 10)
    dest = 2 * ((word >> 22) & 63)
    src = 2 * ((word >> 6) & 63)
    mask = (word >> 39) & 15
    lines = []
    for lane in range(4):
        if not mask & (1 << lane):
            continue
        selector = (swizzle >> (3 * lane)) & 7
        if dest + lane >= outputs:
            raise ShaderError('V32NMAD exceeds declared output registers')
        if selector in (4, 5):
            value = '0u' if selector == 4 else '0x3f800000u'
        elif selector < 4 and not word & (1 << 49):
            if src + selector >= primary:
                raise ShaderError('V32NMAD exceeds declared primary registers')
            value = f'psvn::usse_mul_one(pa[{src+selector}])'
        else:
            return None
        lines.append(f'    out[{dest+lane}]={value};')
    return lines


def fragment_move(word, primary, secondary):
    # Unconditional VMOV.F16, identity swizzle, SA -> PA. Mask bits 0 and 2
    # select packed XY and ZW pairs. Preserve the half encodings verbatim.
    fields = (5 << 24) | (63 << 18) | (63 << 6)
    if word & ~fields != 0x38800422c0000000:
        return None
    dest = 2 * ((word >> 18) & 63)
    src = 2 * ((word >> 6) & 63)
    lines = []
    for pair in range(2):
        if word & (1 << (24 + 2 * pair)):
            if dest + pair >= primary or src + pair >= secondary:
                raise ShaderError('VMOV.F16 exceeds declared register file')
            lines.append(f'    pa[{dest+pair}]=sa[{src+pair}];')
    return lines or None


def fragment_pack(word, primary, secondary):
    # VPCK, unconditional F32 to F16 into PA0/1, full mask, no scale or repeat.
    fields = (15 << 28) | (3 << 19) | (3 << 16) | (3 << 14) | (63 << 8) | 255
    if word & ~fields != 0x40800d7e00000000:
        return None
    banks = [(word >> 30) & 3, (word >> 28) & 3]
    selectors = [((word >> 6) & 2) | (word & 1), (word >> 16) & 3,
                 (word >> 14) & 3, (word >> 19) & 3]
    pairs = [(word >> 8) & 63, (word >> 1) & 63]
    if primary < 2:
        raise ShaderError('VPCK exceeds declared output PA registers')
    lines = ['    {']
    for i, selector in enumerate(selectors):
        pair = selector // 2
        bank = banks[pair]
        if bank not in (2, 3):
            return None
        lane = 2 * pairs[pair] + selector % 2
        if lane >= (primary if bank == 2 else secondary):
            raise ShaderError('VPCK exceeds declared source registers')
        name = 'pa' if bank == 2 else 'sa'
        lines.append(f'        const uint32_t h{i}=psvn::usse_pack_f16({name}[{lane}]);')
    # Read all four operands before overwriting PA0/1, even when they alias.
    return lines + ['        pa[0]=h0|(h1<<16);', '        pa[1]=h2|(h3<<16);', '    }']


def validate_image(data):
    if len(data) < 0x98 or data[:5] != b'GXP\0\1' or data[5] not in (4, 5):
        raise ShaderError('expected GXP 1.4/1.5 header')

    def u32(offset):
        return struct.unpack_from('<I', data, offset)[0]

    if u32(8) != len(data) or len(data) > 1024 * 1024:
        raise ShaderError('invalid GXP image size')
    header = 0x98 if data[5] == 4 else 0x9c
    # Offsets are relative to the offset field, including each parameter name.
    for field, count, stride, label in ((0x28, u32(0x24), 16, 'parameters'),
                                        (0x2c, 1, 32, 'varying descriptor'),
                                        (0x40, u32(0x3c), 8, 'primary program'),
                                        (0x48, u32(0x44), 8, 'secondary program')):
        start = field + u32(field)
        if count and not header <= start <= len(data) - count * stride:
            raise ShaderError(f'invalid GXP {label} range')
    for index in range(u32(0x24)):
        param = 0x28 + u32(0x28) + index * 16
        name = param + struct.unpack_from('<i', data, param)[0]
        if not header <= name < len(data) or data.find(b'\0', name) < 0:
            raise ShaderError('invalid GXP parameter name')


def primary_program(data):
    validate_image(data)

    def u32(offset):
        return struct.unpack_from('<I', data, offset)[0]

    fragment = bool(u32(0x14) & 1)
    if u32(0x14) not in (0x190004, 0x10000, 0x180001, 0x181001, 0x1001, 1):
        raise ShaderError('unsupported GXP stage flags')
    if u32(0x18) not in (0, 0x10000000) or any(u32(p) for p in (0x1c, 0x20, 0x50, 0x54, 0x58)):
        raise ShaderError('unsupported texture, buffer or scratch state')
    if u32(0x44) or struct.unpack_from('<H', data, 0x3a)[0] != 1:
        raise ShaderError('secondary or multiple USSE phases require offline preparation')
    primary, secondary = struct.unpack_from('<HH', data, 0x30)
    varying = 0x2c + u32(0x2c)
    outputs = 0 if fragment else data[varying + 19]
    count = u32(0x3c)
    start = 0x40 + u32(0x40)
    if not 1 <= primary <= 128 or max(secondary, outputs) > 128 or not 2 <= count <= 4096:
        raise ShaderError('unsupported register count or instruction count')
    if start % 4:
        raise ShaderError('unaligned primary USSE code')

    lines = []
    # Some fragment programs reserve SA space without a default buffer.
    # Elide that input only if every operation is a PA-only pack.
    pa_only = fragment and not u32(0x64)
    for index in range(count):
        word = struct.unpack_from('<Q', data, start + index * 8)[0]
        if index == 0 and word == 0xfa44070000000000:
            continue  # PHAS, no following phase.
        if not fragment and index == count - 1 and word == 0xfb275000a0200000:
            continue  # EMIT, one completed vertex. The caller receives its output registers.
        operations = None
        if index > 0 and (fragment or index < count - 1):
            if fragment:
                operations = fragment_pack(word, primary, secondary)
                pa_only &= operations is not None and (word >> 28) & 15 == 0xa
                if operations is None:
                    operations = fragment_move(word, primary, secondary)
            else:
                operations = vertex_mul(word, primary, outputs)
                if operations is None:
                    operations = vertex_move(word, primary, secondary, outputs)
        if operations is None:
            raise ShaderError(f'unsupported USSE word {word:#018x} at primary[{index}] (GXP+{start + 8*index:#x})')
        lines.extend(operations)
    return (primary, 0 if pa_only else secondary, outputs), lines


def generate(data):
    registers, operations = primary_program(data)
    symbol = 'register_gxp_' + hashlib.sha256(data).hexdigest()
    source = ['#include <psvn/gxm.hpp>',
              f'static void {symbol}_primary(std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){{',
              *operations, '}', f'void {symbol}(psvn::Gxm& gxm){{',
              '    static constexpr uint8_t image[]={' + ','.join(map(str, data)) + '};',
              '    gxm.shaders.push_back({image,' + ','.join(map(str, registers)) + f',{symbol}_primary}});', '}']
    return symbol, '\n'.join(source) + '\n'
