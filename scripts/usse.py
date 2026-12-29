"""Offline lowering of GXP USSE programs to compiled C++ operations.

Each 64-bit USSE word is decoded into fields (predicate, banks, register
numbers, swizzles, write masks, operand modifiers, formats, repeats) and
lowered to host operations over the program's register files. Field layouts
follow the public SGX543/USSE descriptions recorded in
docs/reference-audit.md; the implementation is psvita-native's own. Every
word, field value or configuration that is not implemented raises
ShaderError so the program is never partially prepared.
"""
import hashlib
import mmap
import re
import struct
import zlib
from pathlib import Path

import aot_cache
import spirv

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


def bits(word, high, low):
    return (word >> low) & ((1 << (high - low + 1)) - 1)


# Swizzle channels: 0-3 select X-W; the strings select the constants 0, 1, 2 and 1/2.
CONSTANTS = {'0': '0x00000000u', '1': '0x3f800000u', '2': '0x40000000u', 'h': '0x3f000000u'}
X, Y, Z, W = range(4)
VEC4_SWIZZLES = (
    ((X, X, X, X), (Y, Y, Y, Y), (Z, Z, Z, Z), (W, W, W, W), (X, Y, Z, W), (Y, Z, W, W), (X, Y, Z, Z), (X, X, Y, Z),
     (X, Y, X, Y), (X, Y, W, Z), (Z, X, Y, W), (Z, W, Z, W), (Y, Z, X, Z), (X, X, Y, Y), (X, Z, W, W), (X, Y, Z, '1')),
    ((Y, Z, X, W), (Z, W, X, Y), (X, Z, W, Y), (Y, Y, W, W), (W, Y, Z, W), (W, Z, W, Z), (X, Y, Z, X), (Z, Z, W, W),
     (X, W, Z, X), (Y, Y, Y, X), (Y, Y, Y, Z), (X, Z, Y, W), (X, X, X, Y), (Z, Y, X, W), (Y, Y, Z, Z), (Z, Z, Z, Y)))
# VMAD3/VDP3 swizzles, standard and extended; None marks undefined encodings.
VEC3_SWIZZLES = (
    ((X, X, X), (Y, Y, Y), (Z, Z, Z), (W, W, W), (X, Y, Z), (Y, Z, W), (X, X, Y), (X, Y, X),
     (Y, Y, X), (Y, Y, Z), (Z, X, Y), (X, Z, Y), (Y, Z, X), (Z, Y, X), (Z, Z, Y), (X, Y, '1')),
    ((X, Y, Y), (Y, X, Y), (X, X, Z), (Y, X, X), (X, Y, '0'), (X, '1', '0'), ('0', '0', '0'), ('1', '1', '1'),
     ('h', 'h', 'h'), ('2', '2', '2'), (X, '0', '0'), None, None, None, None, None))
# VDP per-lane source selectors.
DP_CHANNELS = (X, Y, Z, W, '0', '1', '2', 'h')
# VMAD2 three-bit source swizzles for src0, src1 and src2.
VMAD2_SWIZZLES = (
    ((X, X, X, X), (Y, Y, Y, Y), (Z, Z, Z, Z), (W, W, W, W), (X, Y, Z, W), (Y, Z, X, W), (X, Y, W, W), (Z, W, X, Y)),
    ((X, X, X, X), (Y, Y, Y, Y), (Z, Z, Z, Z), (W, W, W, W), (X, Y, Z, W), (X, Y, Y, Z), (Y, Y, W, W), (W, Y, Z, W)),
    ((X, X, X, X), (Y, Y, Y, Y), (Z, Z, Z, Z), (W, W, W, W), (X, Y, Z, W), (X, Z, W, W), (X, X, Y, Z), (X, Y, Z, Z)))
# src0 banks; the extended row (output, secondary attributes) as the reference decodes it.
SOURCE0_BANKS = (('temp', 'pa'), ('out', 'sa'))
# Twelve-bit swizzles: three bits per lane, X-W or the constants 0, 1, 2 and 1/2.
SWIZZLE_CHANNELS = (X, Y, Z, W, '0', '1', '2', 'h')
F16_CONSTANTS = {'0': '0x0000u', '1': '0x3c00u', '2': '0x4000u', 'h': '0x3800u'}
NMAD_OPERATIONS = ('MUL', 'ADD', 'FRC', 'DSX', 'DSY', 'MIN', 'MAX', 'DP')
# Register banks by [bank extension][bank select].
DEST_BANKS = (('temp', 'out', 'pa', 'indexed1'), ('sa', 'special', 'index', 'indexed2'))
SOURCE_BANKS = (('temp', 'out', 'pa', 'sa'), ('indexed1', 'special', 'immediate', 'indexed2'))
FORMATS = ('U8', 'S8', 'O8', 'U16', 'S16', 'F16', 'F32', 'C10')
U8, U16, S16, F16, F32 = 0, 3, 4, 5, 6


def operand(banks, extended, select, number, double, width=7):
    """Decode a register field. Double-register fields count 64-bit pairs. The
    top temporaries of the `width`-bit space name the four 4xF32 internal
    registers (VCOMP and SMP decode 8-bit spaces)."""
    bank = banks[extended][select]
    if double and bank not in ('special', 'immediate'):
        number = (number << 1) & 0xff
    if bank.startswith('indexed'):
        return f'{bank} {2 if double else 1}' if width == 7 else 'wide indexed', number
    limit = (1 << width) - (8 if double else 4)
    if bank == 'temp' and number >= limit:
        return 'internal', (number - limit) >> int(double)
    return bank, number


def modify(expression, absolute, negate):
    if absolute:
        expression = f'({expression}&0x7fffffffu)'
    if negate:
        expression = f'({expression}^0x80000000u)'
    return expression


def opcode_name(word):
    top = word >> 59
    if top == 0b00011:
        return 'VMAD' if word >> 53 & 1 else 'VDP'
    if top == 0b11111:
        if bits(word, 63, 52) == 0xfa4:
            return 'PHAS'
        return 'special-group instruction'
    names = {0b00000: 'VMAD2', 0b00001: 'V32NMAD', 0b00010: 'V16NMAD', 0b00100: 'VDUAL', 0b00101: 'VDUAL',
             0b00110: 'VCOMP', 0b00111: 'VMOV', 0b01000: 'VPCK', 0b01001: 'VTST', 0b01111: 'VTSTMSK',
             0b10000: 'SOP2', 0b10001: 'SOP3', 0b10010: 'SOP2M', 0b10011: 'I8MAD', 0b10100: 'I16MAD',
             0b10101: 'I32MAD', 0b11010: 'I32MAD2', 0b11100: 'SMP', 0b11101: 'load/store', 0b11110: 'load/store'}
    return names.get(top, 'VBW' if 0b01010 <= top <= 0b01110 else f'opcode {top:#07b}')


# SGX543 floating-point constant ROM, in register rather than pair units.
# Verified words only. F16 selects the corresponding half of the raw pair.
# Entry 12 (1/2, 1/4) comes from the reversed constant table whose other words
# match the verified entries 0, 1, 4 and 15; Paf compares a fold factor with it.
# Entries 22 (pi, pi/2), 24 (2 pi, 4 pi) and 29 (1/3840, 1/384: Taylor terms of sin(x/2) and cos(x/2))
# have the same source; the InitialSetup iris shader evaluates a sine with them.
# So do entries 2, 3, 16 (1/512, 1/1024, which continue entry 15) and 32: PCSF00438 counts lights past 0, 1 and 2 with entries 0, 2 and 4, gives meshes without a
# color the magenta of a repeated move from 2, and a fragment the opaque black of the four halves of 32.
ROM_WORDS = {0: (0, 0), 1: (0, 0x3f800000), 2: (0x3f800000, 0), 3: (0x3f800000, 0x3f800000), 32: (0, 0x3c000000), 16: (0x3b000000, 0x3a800000), 4: (0x40000000, 0x40800000), 12: (0x3f000000, 0x3e800000),
             15: (0x3c000000, 0x3b800000), 11: (0x47000000, 0x47800000), 19: (0x38000000, 0x37800000), 22: (0x40490fdb, 0x3fc90fdb), 24: (0x40c90fdb, 0x41490fdb),
             29: (0x39888889, 0x3b2aaaab)}


# Register steps of repeated instructions for dest, src0, src1 and src2: one unit per iteration (see Lowering.smlsi).
UNIT_STEPS = ((0, 1, 2, 3),) * 4


def unknown(error):
    """Whether a read failed because the program never gave the register a value, directly or through another lane."""
    return 'reads undefined' in str(error) or 'computed from an undefined register' in str(error)


class Lowering:
    """Straight-line lowering with static register definition tracking."""

    def __init__(self, primary, secondary, outputs):
        self.limits = {'pa': primary, 'sa': secondary, 'out': outputs}
        self.defined = set()
        self.temps = 0
        self.internal = False
        self.secondary_read = False
        self.samplers = {}
        self.sampler_components = {}
        self.used_samplers = set()
        # Loads in program order: their data-ready counter, whether they are samples, and the registers not readable
        # before a WDF.
        self.waiting = []
        self.lines = []
        # A secondary (SA update) program addresses the SA file through the PA
        # bank. Words from `sa_written` up exist only once that program wrote them.
        self.last = False
        self.updating = False
        self.sa_name = 'sa'
        self.sa_written = secondary
        self.sa_reserved = set()
        # Default uniform buffer reads: (SA register holding the base, base byte offset, words).
        self.buffer = None
        self.buffer_read = False  # whether the program computes addresses from that base
        self.known = {}  # registers that hold the immediate of a LIMM
        # SA register -> uniform buffer index and base byte offset, for buffers read through a computed address.
        self.uniform_buffers = {}
        self.index_registers = False
        self.uniform_words = 0  # SA words that hold uniforms, for operands with an index register
        self.half_product = None  # the operands of an I32MAD2 first step
        # Forward branches: target index -> definition sets of the branches reaching it.
        self.labels = {}
        self.reachable = True
        self.predicates = False
        self.steps = UNIT_STEPS
        self.discard = None  # the depth feedback's SA register, then its position
        # Unified-store halves (bank, index, half) whose F16 lane result read an undefined
        # register. That lane is not stored. Reading such a half or reaching control flow
        # stops; at the end only a fragment result may keep one (see primary_program), so
        # the skipped value can never be observed.
        self.poisoned = set()
        # Undefined byte lanes of registers written by U8 results only; their halves are poisoned.
        self.undefined_bytes = {}

    def bank(self, bank):
        return 'sa' if self.updating and bank == 'pa' else bank

    def place(self, register, offset):
        """The key of a register word in `poisoned`: internal registers count their four lanes."""
        return self.bank(register[0]), register[1] * (4 if register[0] == 'internal' else 1) + offset

    def read(self, register, offset, halves=(0, 1)):
        """Expression for the 32-bit register `offset` words into a register
        operand, or lane `offset` of an internal register. `halves` names the
        16-bit halves the caller uses."""
        bank, number = register
        if any((*self.place(register, offset), half) in self.poisoned for half in halves):
            raise ShaderError('reads {}[{}], computed from an undefined register'.format(*self.place(register, offset)))
        if bank.startswith('indexed'):
            return self.indexed(bank, number, offset)
        if bank == 'internal':
            if (bank, number, offset) not in self.defined:
                raise ShaderError(f'reads undefined internal register i{number}.{"xyzw"[offset]}')
            return f'fi[{4 * number + offset}]'
        bank, index = self.bank(bank), number + offset
        self.check_pending(bank, index)
        if bank == 'temp':
            if (bank, index) not in self.defined:
                raise ShaderError(f'reads undefined temporary register r{index}')
            return f'r[{index}]'
        if bank not in self.limits:
            raise ShaderError(f'{bank} source bank is not implemented')
        if index >= self.limits[bank]:
            raise ShaderError(f'{bank}[{index}] exceeds the declared register file')
        if bank == 'sa' and self.buffer and index == self.buffer[0]:
            self.buffer_read = True
        elif bank == 'sa' and (index in self.sa_reserved or
                             index >= self.sa_written and (bank, index) not in self.defined):
            raise ShaderError(f'reads sa[{index}] before the secondary program writes it')
        if bank == 'out' and (bank, index) not in self.defined:
            raise ShaderError(f'reads unwritten output register o{index}')
        self.secondary_read |= bank == 'sa'
        return f'{self.sa_name if bank == "sa" else bank}[{index}]'

    def indexed(self, bank, number, offset):
        """A uniform word chosen by index register 1 or 2: the operand names a bank (bits 6-5) and a first register, and
        the index counts operands, which are pairs in the double-register forms. Both follow from the matrix rows and
        pairs that the programs of PCSG00568 pick from arrays at known places. The number is checked when it runs."""
        name, scale = bank.split()
        which = int(name[-1])
        if number >> 5 != 3 or not self.uniform_words or self.updating:
            raise ShaderError('indexed register outside the uniforms is not implemented')
        if ('index', which) not in self.defined:
            raise ShaderError(f'reads undefined index register {which}')
        self.secondary_read = True
        return f'psvn::usse_indexed({self.sa_name},ix[{which}],{scale},{(number & 31) + offset},{self.uniform_words})'

    def target(self, register, offset):
        bank, number = register
        if bank == 'internal':
            self.internal = True
            self.poisoned -= {(*self.place(register, offset), half) for half in (0, 1)}
            self.defined.add((bank, number, offset))
            return f'fi[{4 * number + offset}]'
        bank, index = self.bank(bank), number + offset
        self.check_pending(bank, index)
        self.poisoned -= {(bank, index, 0), (bank, index, 1)}
        self.undefined_bytes.pop((bank, index), None)
        self.known.pop((bank, index), None)
        if bank == 'temp':
            self.defined.add((bank, index))
            self.temps = max(self.temps, index + 1)
            return f'r[{index}]'
        if bank == 'index' and index in (1, 2) and not self.updating:
            self.defined.add((bank, index))
            self.index_registers = True
            return f'ix[{index}]'
        if bank not in (('sa',) if self.updating else ('pa', 'out')):
            raise ShaderError(f'{bank} destination bank is not implemented')
        if index >= self.limits[bank] or bank == 'sa' and index in self.sa_reserved:
            raise ShaderError(f'{bank}[{index}] exceeds the declared register file')
        self.defined.add((bank, index))
        return f'{self.sa_name if bank == "sa" else bank}[{index}]'

    def block(self, values, writes):
        # Read every operand before the first write, so overlapping registers see old values.
        self.lines += ['    {', *(f'        const uint32_t v{i}={value};' for i, value in enumerate(values)),
                       *(f'        {write};' for write in writes), '    }']

    def channel(self, register, swizzle, lane, absolute=False, negate=False):
        selected = swizzle[lane]
        if isinstance(selected, str):
            return modify(CONSTANTS[selected], absolute, negate)
        if register[0] == 'special' and register[1] in ROM_WORDS and selected < 2:
            return modify(f'0x{ROM_WORDS[register[1]][selected]:08x}u', absolute, negate)
        return modify(self.read(register, selected), absolute, negate)

    def vmad(self, word):
        """VMAD3/VMAD4: dest = gpi0 * src1 + gpi1 per written F32 lane, single rounding."""
        unpredicated(bits(word, 58, 56))
        vec4 = bool(word >> 52 & 1)
        if word >> 50 & 1 and not self.last:
            raise ShaderError('VMAD end flag before the last instruction is not implemented')
        repeats, step = bits(word, 45, 44), bits(word, 48, 47)
        dest = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 27, 22), True)
        src1 = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 5, 0), True)
        gpi0, gpi1 = ('internal', bits(word, 29, 28)), ('internal', bits(word, 13, 12))
        table = VEC4_SWIZZLES if vec4 else VEC3_SWIZZLES
        swizzles = (table[word >> 34 & 1][bits(word, 21, 18)],
                    table[word >> 10 & 1][bits(word, 9, 6)],
                    table[word >> 54 & 1][bits(word, 17, 14)])
        if None in swizzles:
            raise ShaderError('undefined VMAD3 swizzle')
        mask = bits(word, 42, 39)
        if not mask:
            raise ShaderError('VMAD with an empty write mask is not implemented')
        if not vec4 and mask & 0b1000:
            raise ShaderError('VMAD3 writes to W are not implemented')
        if dest[0] != 'internal' and mask & 0b1100:
            raise ShaderError('F32 VMAD writes to Z/W of a unified-store destination are not implemented')
        lanes = [lane for lane in range(4) if mask >> lane & 1]
        # The step modes of VDP. Only mode 0 occurs repeated: the addends stay, src1 moves on by a four-register row
        # and the destination by one internal register or by four registers.
        if repeats and (step or self.steps != UNIT_STEPS or src1[0] in ('internal', 'special', 'immediate')):
            raise ShaderError(f'VMAD repeat count {repeats + 1} with this step mode or source is not implemented')
        for index in range(repeats + 1):
            row = (src1[0], src1[1] + 4 * index)
            to = (dest[0], dest[1] + index * (1 if dest[0] == 'internal' else 4))
            if dest[0] == 'internal' and to[1] > 2:
                raise ShaderError('VMAD repeat leaves the internal registers')
            values = [f'psvn::usse_fmad_f32({self.channel(gpi0, swizzles[0], lane, word >> 46 & 1, word >> 11 & 1)},'
                      f'{self.channel(row, swizzles[1], lane, word >> 37 & 1, word >> 38 & 1)},'
                      f'{self.channel(gpi1, swizzles[2], lane, word >> 35 & 1, word >> 36 & 1)})' for lane in lanes]
            self.block(values, [f'{self.target(to, lane)}=v{i}' for i, lane in enumerate(lanes)])

    def vmad2(self, word):
        """VMAD2: dest = src0 * src1 + src2 per written F32 or F16 lane, single rounding."""
        f16 = bool(word >> 58 & 1)
        unpredicated(bits(word, 57, 56))
        if word >> 52 & 1:
            raise ShaderError('VMAD2 syncstart is not implemented')
        if word >> 54 & 1 or word >> 51 & 1:
            raise ShaderError('VMAD2 reserved bits 54 and 51 must be clear')
        dest = operand(DEST_BANKS, 0, bits(word, 33, 32), bits(word, 27, 22), True)
        src0 = operand(SOURCE0_BANKS, 0, word >> 34 & 1, bits(word, 17, 12), True)
        src1 = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 11, 6), True)
        src2 = operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 5, 0), True)
        swizzles = (VMAD2_SWIZZLES[0][bits(word, 19, 18) | (word >> 53 & 1) << 2],
                    VMAD2_SWIZZLES[1][bits(word, 21, 20) | (word >> 44 & 1) << 2],
                    VMAD2_SWIZZLES[2][bits(word, 47, 45)])
        mask = bits(word, 42, 39)
        if not mask:
            raise ShaderError('VMAD2 with an empty write mask is not implemented')
        # src1 and src2 modifiers: bit 0 negates, bit 1 takes the absolute value.
        mod1, mod2 = bits(word, 38, 37), bits(word, 36, 35)
        if f16:
            return self.vmad2_f16(word, dest, (src0, src1, src2), swizzles, mask, mod1, mod2)
        if dest[0] != 'internal' and mask & 0b1100:
            raise ShaderError('F32 VMAD2 writes to Z/W of a unified-store destination are not implemented')
        lanes = [lane for lane in range(4) if mask >> lane & 1]
        values = [f'psvn::usse_fmad_f32({self.channel(src0, swizzles[0], lane, word >> 50 & 1)},'
                  f'{self.channel(src1, swizzles[1], lane, mod1 >> 1, mod1 & 1)},'
                  f'{self.channel(src2, swizzles[2], lane, mod2 >> 1, mod2 & 1)})' for lane in lanes]
        self.block(values, [f'{self.target(dest, lane)}=v{i}' for i, lane in enumerate(lanes)])

    def f16_value(self, register, swizzle, lane, absolute, negate):
        """Lane `lane` of an F16 operand as a double: an F32 lane of an internal
        register, or else a half of a unified-store pair.
        shortcut: internal lanes in F16 operations follow the Vita3K model
        (usse_utilities.cpp), not hardware verification."""
        if register[0] == 'internal':
            value = self.channel(register, swizzle, lane, absolute, negate)
            return f'double(std::bit_cast<float>(psvn::usse_move_f32({value})))'
        return f'psvn::usse_f16(uint16_t({self.half(register, swizzle, lane, absolute, negate)}))'

    def vmad2_f16(self, word, dest, sources, swizzles, mask, mod1, mod2):
        """F16 VMAD2 evaluated in double and rounded once to the destination format.
        A unified-store destination takes mask bit 0 for X/Y and bit 2 for Z/W
        (Vita3K decode_write_mask); bits 1 and 3 stop."""
        if dest[0] == 'internal':
            lanes = [lane for lane in range(4) if mask >> lane & 1]
            rounding = 'psvn::usse_round_f32'
        else:
            if mask & 0b1010:
                raise ShaderError('F16 VMAD2 write mask bits 1 and 3 are not implemented')
            lanes = [lane for lane in range(4) if mask >> (lane & 2) & 1]
            rounding = 'psvn::usse_round_f16'
        modifiers = ((word >> 50 & 1, 0), (mod1 >> 1, mod1 & 1), (mod2 >> 1, mod2 & 1))
        values, poisoned = [], []
        for lane in lanes:
            try:
                x, y, z = [self.f16_value(register, swizzle, lane, *modifier)
                           for register, swizzle, modifier in zip(sources, swizzles, modifiers)]
            except ShaderError as error:
                # A unified F16 lane that reads an undefined internal lane or a register past
                # the declared file (the XYYZ swizzle of a two-lane literal) is dead if a
                # later write covers its half before any read (Paf overwrites W with VPCK).
                if dest[0] == 'internal' or not unknown(error) and 'exceeds the declared register file' not in str(error):
                    raise
                poisoned.append(lane)
                continue
            values.append(f'{rounding}(psvn::usse_fma({x},{y},{z}))')
        if dest[0] == 'internal':
            self.block(values, [f'{self.target(dest, lane)}=v{i}' for i, lane in enumerate(lanes)])
        else:
            written = [lane for lane in lanes if lane not in poisoned]
            self.block(values, self.half_writes(dest, written, poisoned))

    def half(self, register, swizzle, lane, absolute=False, negate=False):
        """F16 lane `lane` of a unified-store register pair: lanes 0-3 are the low and
        high halves of the first and second 32-bit registers."""
        selected = swizzle[lane]
        if isinstance(selected, str):
            expression = F16_CONSTANTS[selected]
        elif register[0] == 'special' and register[1] in ROM_WORDS:
            word = ROM_WORDS[register[1]][selected >> 1]
            expression = f'0x{word >> (16 * (selected & 1)) & 0xffff:04x}u'
        else:
            value = self.read(register, selected >> 1, (selected & 1,))
            expression = f'(({value}>>16)&0xffffu)' if selected & 1 else f'({value}&0xffffu)'
        if absolute:
            expression = f'({expression}&0x7fffu)'
        if negate:
            expression = f'({expression}^0x8000u)'
        return expression

    def byte_write(self, dest, mask, value):
        """Merge the U8 lanes `mask` of the packed expression `value` into one register."""
        key = self.bank(dest[0]), dest[1]
        known = key in self.defined or key[0] in ('pa', 'sa')
        missing = self.undefined_bytes.get(key, {lane for lane in range(4) if not known or (*key, lane >> 1) in self.poisoned})
        missing = {lane for lane in missing if not mask >> lane & 1}
        register = self.target(dest, 0)
        if missing:
            self.undefined_bytes[key] = missing
            self.poisoned |= {(*key, lane >> 1) for lane in missing}
        keep = sum(0xff << 8 * lane for lane in range(4) if not mask >> lane & 1)
        return f'{register}=({register}&0x{keep:08x}u)|({value}&0x{keep ^ 0xffffffff:08x}u)' if keep else f'{register}={value}'

    def sop2(self, word, masked):
        """SOP2 and SOP2M: color and alpha sums of two U8x4 products. The field layout and
        selectors are the reference decoder's; Paf's drop-shadow programs, whose results are
        plain "over" blends, confirm the ones used."""
        unpredicated(bits(word, 58, 57))
        if bits(word, 50, 50) and not self.last:
            raise ShaderError('SOP2 end flag is not implemented')
        dest = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 27, 21), False)
        src1 = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 13, 7), False)
        src2 = operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 6, 0), False)
        # Factor: 0 zero, 1 and 2 the operand itself, 3 and 4 its alpha. Complement bits: src1, then the factors.
        if masked:
            operations, reserved = (bits(word, 53, 52), bits(word, 42, 41)), bits(word, 34, 34) | bits(word, 20, 14)
            selectors = {0: 0, 2: 1, 3: 3, 6: 2, 7: 4}
            factors = [selectors.get(bits(word, high, high - 2)) for high in (40, 37)] * 2
            first, second = word >> 56 & 1, word >> 47 & 1
            complement = first << 1 | second << 2 | first << 3 | second << 4
            mask = bits(word, 46, 44) | bits(word, 43, 43) << 3
        else:
            operations, reserved = (bits(word, 19, 18), bits(word, 17, 16)), bits(word, 15, 14) | bits(word, 46, 44)
            factors = [value if value < limit else None for value, limit in (
                (bits(word, 40, 38), 5), (bits(word, 37, 35), 5), (bits(word, 53, 52), 3), (bits(word, 42, 41), 3))]
            complement = (word >> 20 & 1) | (word >> 56 & 1) << 1 | (word >> 47 & 1) << 2 | \
                (word >> 43 & 1) << 3 | (word >> 34 & 1) << 4
            mask = 15
        if any(operations) or reserved or None in factors or not mask:
            raise ShaderError('SOP2 operations, selectors or repeats other than single sums are not implemented')
        # The products read an operand only where a factor or its multiplicand can be nonzero.
        values = []
        for slot, source in enumerate((src1, src2)):
            unused = not any(factors[k] or complement >> (k + 1) & 1 for k in (slot, slot + 2)) and \
                not any(factor in (slot + 1, slot + 3) for factor in factors)
            if source[0] == 'immediate' and not unused or source[0] == 'internal':
                raise ShaderError(f'SOP2 {source[0]} source is not implemented')
            values.append('0u' if unused else self.read(source, 0))
        result = f'psvn::usse_sop2<{",".join(map(str, factors))},{complement}>(v0,v1)'
        self.block(values, [self.byte_write(dest, mask, result)])

    def vpck_u8(self, word, source, target):
        """VPCK with a U8x4 side: U8 to U8, normalized F16 or F32 to U8, and normalized U8 to F32."""
        scale, mask = bits(word, 18, 18), bits(word, 37, 34)
        if (source, target, scale) not in ((U8, U8, 0), (F16, U8, 1), (F32, U8, 1), (U8, F32, 1)):
            raise ShaderError(f'VPCK {FORMATS[source]} to {FORMATS[target]} with scale {scale} is not implemented')
        dest = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 27, 21), False)
        selectors = [bits(word, 1, 0), bits(word, 17, 16), bits(word, 15, 14), bits(word, 20, 19)]
        lanes = [lane for lane in range(4) if mask >> lane & 1]
        if source == U8:
            src1 = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 13, 7), False)
            values = [f'(({self.read(src1, 0, (selectors[lane] >> 1,))}>>{8 * selectors[lane]})&255u)' for lane in lanes]
        else:
            src1 = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 13, 8), True)
            if source == F32:
                # The internal register holds the four lanes, as in the F32 conversions.
                if src1[0] != 'internal' or not (word >> 48 & 1 and bits(word, 29, 28) == 2) or bits(word, 1, 1):
                    raise ShaderError('VPCK F32 to U8 outside an internal register is not implemented')
                selectors[0] |= (word >> 7 & 1) << 1
                values = [f'psvn::usse_unorm8(psvn::usse_f32({self.read(src1, selectors[lane])}))' for lane in lanes]
            else:
                if src1[0] == 'internal':
                    raise ShaderError('VPCK internal-register sources are not implemented')
                values = [f'psvn::usse_unorm8(psvn::usse_f16(uint16_t({self.half(src1, selectors, lane)})))' for lane in lanes]
        if target == F32:
            if dest[0] != 'internal':
                raise ShaderError('VPCK U8 to F32 outside an internal register is not implemented')
            return self.block(values, [f'{self.target(dest, lane)}=std::bit_cast<uint32_t>(float(v{i}/255.0))'
                                       for i, lane in enumerate(lanes)])
        if dest[0] == 'internal':
            raise ShaderError('VPCK U8 internal-register destinations are not implemented')
        self.block(values, [self.byte_write(dest, mask, '(' + '|'.join(f'(v{i}<<{8 * lane})' for i, lane in enumerate(lanes)) + ')')])

    def half_writes(self, dest, lanes, poisoned=()):
        """Merge F16 lane values v<i> into their registers, keeping unwritten halves.
        `poisoned` lanes are left unwritten and marked (see `poisoned`)."""
        writes = []
        bank = self.bank(dest[0])
        for word_index in sorted({lane >> 1 for lane in (*lanes, *poisoned)}):
            dead = {(bank, dest[1] + word_index, lane & 1) for lane in poisoned if lane >> 1 == word_index}
            if not any(lane >> 1 == word_index for lane in lanes):
                self.poisoned |= dead
                continue
            low, high = (lanes.index(2 * word_index + k) if 2 * word_index + k in lanes else None for k in (0, 1))
            kept = {(bank, dest[1] + word_index, half) for half in (0, 1)
                    if 2 * word_index + half not in lanes} & self.poisoned
            register = self.target(dest, word_index)
            self.poisoned |= kept | dead
            if low is not None and high is not None:
                writes.append(f'{register}=v{low}|(v{high}<<16)')
            elif low is not None:
                writes.append(f'{register}=({register}&0xffff0000u)|v{low}')
            else:
                writes.append(f'{register}=({register}&0xffffu)|(v{high}<<16)')
        return writes

    def smp(self, word):
        """One unpredicated SMP2D with a dependent sampler: F32 or F16 coordinates,
        implicit (LOD mode 0) or replaced (2) LOD, F16.rgba (fconv 2) or F32.rgba (3)."""
        # Fixed: opcode, no predicate, syncstart, minpack, mask count, gather or info
        # modes, 2D, SA sampler. Skipinv and NOSCHED do not alter data.
        fields = ((3 << 54) | (1 << 51) | (1 << 50) | (1 << 48) | (1 << 46) | (3 << 40) | (1 << 39) | (3 << 35) |
                  (1 << 34) | (3 << 32) | (3 << 28) | (127 << 21) | (127 << 14) | (127 << 7) | 127)
        gather, cube = bits(word, 38, 37) == 3, bits(word, 43, 42) == 2
        plain = word & ~(3 << 37) if gather else word ^ 3 << 42 if cube else word
        # A secondary program names the SA file as PA.
        if plain & ~fields != 0xe000840000000000 | (2 if self.updating else 3) << 30 or bits(word, 41, 40) not in (0, 2) \
                or bits(word, 36, 35) > 1 or bits(word, 33, 32) > 1:
            raise ShaderError('unverified SMP controls or format')
        if (gather or cube) and (bits(word, 41, 40) or bits(word, 36, 35)):
            raise ShaderError('SMP gather or cube with a source LOD or F16 coordinates is not implemented')
        if self.updating and (gather or cube or bits(word, 41, 40) != 2):
            raise ShaderError('texture reads with an implicit LOD in the secondary program are not implemented')
        unit = self.samplers.get(2 * bits(word, 13, 7))
        if unit is None:
            raise ShaderError('SMP source does not name a dependent sampler')
        source = operand((('temp', 'pa'), ('out', 'sa')), word >> 50 & 1, word >> 34 & 1, bits(word, 20, 14), True, 8)
        dest = ('pa' if word >> 39 & 1 else 'temp', bits(word, 27, 21))
        words = 4 if word >> 46 & 1 else 2
        if word >> 51 & 1:
            # Minimum packing: only the components of the sampler. PCSF00438 reads depth into a register pair with it.
            if words != 4 or gather or cube or not self.sampler_components.get(unit):
                raise ShaderError('SMP minimum packing of this format is not implemented')
            words = self.sampler_components[unit]
        f32 = word >> 46 & 1
        if gather:
            # Four texels of a one-component sampler, then their bilinear weights as F16x4.
            if self.sampler_components.get(unit) != 1:
                raise ShaderError('SMP gather from a sampler with several components is not implemented')
            words += 2
        if dest[0] == 'internal' or source[0] == 'internal' and bits(word, 36, 35) or dest[1] > 128 - words:
            raise ShaderError('SMP internal-register operands or destination range are not implemented')
        level = ''
        if bits(word, 41, 40) == 2:
            if bits(word, 36, 35):
                raise ShaderError('SMP replaced LOD with F16 coordinates is not implemented')
            # The F32 level is a register word or, as in InitialSetup, lane X of an internal register.
            lod = operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 6, 0), True, 8)
            level = ',' + (f'0x{lod[1]:08x}u' if lod == ('immediate', 0) else self.read(lod, 0))
        elif not word >> 48 & 1 or bits(word, 29, 28) != 2 or bits(word, 6, 0):
            raise ShaderError('SMP implicit LOD with a source operand is not implemented')
        if bits(word, 36, 35):
            # F16 coordinates: the low and high halves of one register.
            coordinates = self.read(source, 0)
            u = f'psvn::usse_unpack_f16({coordinates}&0xffffu)'
            v = f'psvn::usse_unpack_f16({coordinates}>>16)'
        else:
            u, v = self.read(source, 0), self.read(source, 1)
        function = 'psvn::usse_sample_2d' + ('_f32' if f32 else '') + ('_replaced' if level else '')
        if gather:
            function = 'psvn::usse_gather_2d' + ('_f32' if words == 6 else '')
        elif cube:
            function, v = 'psvn::usse_sample_cube' + ('_f32' if words == 4 else ''), v + ',' + self.read(source, 2)
        if self.updating:
            # The result may cover the state words of its own sampler, which no later instruction can then name.
            own = 2 * bits(word, 13, 7)
            del self.samplers[own]
            self.sa_reserved -= set(range(own, own + 4))
        self.lines += ['    {', f'        const auto rgba={function}({unit},{u},{v}{level});',
                       *(f'        {self.target(dest, k)}=rgba[{k}];' for k in range(words)), '    }']
        if not level:
            # A run for a neighbour's coordinates ends with the program's last implicit-LOD read.
            self.lines = [line for line in self.lines if line != NEIGHBOUR_END] + [NEIGHBOUR_END]
        self.used_samplers.add(unit)
        self.pending(bits(word, 33, 32), dest, words, True)

    def smlsi(self, word):
        """SMLSI: how far each operand moves per iteration of the repeated instructions
        that follow. Bytes 3-0 serve dest, src0, src1 and src2, and bits 35-32 choose their
        meaning in the same order: 0 a signed increment, 1 a 2-bit unit per iteration.
        Bit 50 is NOSCHED; the temporary, PA and SA limits (bits 47-36) must be zero."""
        if word & ~(1 << 50 | (1 << 36) - 1) != 0xfa10000000000000:
            raise ShaderError('SMLSI register limits or reserved bits are not implemented')
        if self.labels:
            raise ShaderError('SMLSI inside a forward branch is not implemented')
        steps = []
        for operand_index in range(4):
            shift = 8 * (3 - operand_index)
            value = bits(word, shift + 7, shift)
            if word >> (35 - operand_index) & 1:
                steps.append(tuple(value >> 2 * i & 3 for i in range(4)))
            else:
                steps.append(tuple(i * (value - 256 if value & 128 else value) for i in range(4)))
        self.steps = tuple(steps)

    def move(self, word, last):
        """Unconditional, single F32 or F16 VMOV (reversed SGX field layout: move type
        bits 47-46, data type 42-40, swizzle 38-35, mask 27-24). NOSCHED does not alter
        register data, and the one instance executed here is valid, so skip-invalid
        (bit 55) does not change it. The end flag (bit 50) is accepted on the last
        instruction only. F16 copies unified-store halves verbatim; a unified F16
        destination takes mask bit 0 for X/Y and bit 2 for Z/W, like F16 VMAD2.
        A conditional F32 move (move type 1) copies src1 where its src0 lane passes the
        test against zero (bits 54/39: ==, !=, <, <=) and src2 elsewhere; src0 takes
        src1's swizzle when bit 53 is set, its own lanes otherwise, and bit 50 extends
        its bank instead of ending the program. The test reads an F32 value, so NaN,
        infinite and denormal tests stop. An unconditional F32 move repeats up to four
        times (bits 45-44); each iteration moves both operands by their SMLSI steps, counted
        in register pairs, and internal registers stop there."""
        if word & ~(1 << 43 | 3 << 30 | 3 << 28 | 1 << 49 | 1 << 48 | 1 << 34 | 3 << 32 | 1 << 51 | (1 << 24) - 1) == 0x388082a00f000000:
            # The same by the mask's first byte for one 32-bit integer, whose fields count single registers.
            dest = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 23, 18), False)
            source = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 11, 6), False)
            other = operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 5, 0), False)
            test = operand((('temp', 'pa'),), 0, word >> 34 & 1, bits(word, 17, 12), False)
            if self.steps != UNIT_STEPS or 0 in self.undefined_bytes.get(self.place(test, 0), ()):
                raise ShaderError('VMOV of an integer by this byte mask is not implemented')
            value = self.read(test, 0, ())
            self.block([f'float({value}&255u)!=0.0f?{self.read(source, 0)}:{self.read(other, 0)}'], [f'{self.target(dest, 0)}=v0'])
            return
        # No predicate or synchronization.
        fields = ((1 << 55) | (1 << 51) | (1 << 50) | (1 << 49) | (1 << 43) | (1 << 40) | (15 << 35) | (15 << 30)
                  | (15 << 24) | (63 << 18) | (63 << 6))
        conditional = bits(word, 47, 46) == 1
        # Move type 2 tests one byte of src0 per lane, as VTSTMSK writes them (see there).
        bytewise = bits(word, 47, 46) == 2 and word >> 40 & 1
        if bytewise:
            fields |= (1 << 54) | (1 << 48) | (1 << 47) | (1 << 39) | (1 << 34) | (3 << 28) | 63
        if conditional:
            fields |= (1 << 54) | (1 << 53) | (1 << 48) | (1 << 46) | (1 << 39) | (1 << 34) | (3 << 28) | (63 << 12) | 63
        elif word >> 40 & 1:
            fields |= 3 << 44
        if word & ~fields != 0x3800040000000000:
            raise ShaderError('instruction form is not implemented')
        if word >> 50 & 1 and not last and not conditional or bytewise and word >> 50 & 1:
            raise ShaderError('VMOV end flag before the last instruction is not implemented')
        f32 = bool(word >> 40 & 1)
        dest = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 23, 18), True)
        source = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 11, 6), True)
        swizzle = VEC4_SWIZZLES[0][bits(word, 38, 35)]
        mask = bits(word, 27, 24)
        if conditional and not f32:
            return self.select_f16(word, dest, source, swizzle, mask)
        if f32:
            if not mask or (dest[0] != 'internal' and mask & 12):
                raise ShaderError('invalid VMOV.F32 write mask')
            lanes = [lane for lane in range(4) if mask >> lane & 1]
            repeats = bits(word, 45, 44)
            if (conditional or bytewise) and self.steps != UNIT_STEPS:
                raise ShaderError('conditional VMOV after SMLSI is not implemented')
            if not conditional and not bytewise and (repeats or self.steps[0][0] or self.steps[2][0]):
                # The constant table moves by entries: see ROM_WORDS.
                special = source[0] == 'special'
                if any(bank not in ('temp', 'out', 'pa', 'sa') for bank in (dest[0], *(() if special else (source[0],)))):
                    raise ShaderError(f'repeated VMOV between {source[0]} and {dest[0]} registers is not implemented')
                for i in range(repeats + 1):
                    to, start = (dest[0], dest[1] + 2 * self.steps[0][i]), (source[0], source[1] + (1 if special else 2) * self.steps[2][i])
                    if to[1] < 0 or start[1] < 0:
                        raise ShaderError('SMLSI steps below register 0')
                    values = [self.channel(start, swizzle, lane) for lane in lanes]
                    self.block(values, [f'{self.target(to, lane)}=v{k}' for k, lane in enumerate(lanes)])
                return
            values = [self.channel(source, swizzle, lane) for lane in lanes]
            if bytewise:
                test = self.read(operand(SOURCE0_BANKS, 0, word >> 34 & 1, 0, True), 0)
                other = operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 5, 0), True)
                if not word >> 39 & 1 or word >> 54 & 1 or dest[0] == 'internal' or self.undefined_test(word >> 34 & 1, lanes):
                    raise ShaderError('VMOV by a byte mask with this test is not implemented')
                values = [f'float(({test}>>{8 * lane})&255u)!=0.0f?{value}:{self.channel(other, swizzle, lane)}'
                          for lane, value in zip(lanes, values)]
            if conditional:
                test = operand(SOURCE0_BANKS, word >> 50 & 1, word >> 34 & 1, bits(word, 17, 12), True)
                other = operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 5, 0), True)
                compare = ('==', '!=', '<', '<=')[(word >> 54 & 1) << 1 | (word >> 39 & 1)]
                test_swizzle = swizzle if word >> 53 & 1 else (X, Y, Z, W)
                values = [f'std::bit_cast<float>(psvn::usse_move_f32({self.channel(test, test_swizzle, lane)})){compare}0.0f'
                          f'?{value}:{self.channel(other, swizzle, lane)}' for lane, value in zip(lanes, values)]
            self.block(values, [f'{self.target(dest, lane)}=v{i}' for i, lane in enumerate(lanes)])
            return
        if 'internal' in (dest[0], source[0]):
            raise ShaderError('VMOV.F16 with internal registers is not implemented')
        if not mask or mask & 0b1010:
            raise ShaderError('VMOV.F16 write mask bits 1 and 3 are not implemented')
        lanes = [lane for lane in range(4) if mask >> (lane & 2) & 1]
        values = [self.half(source, swizzle, lane) for lane in lanes]
        self.block(values, self.half_writes(dest, lanes))

    def select_f16(self, word, dest, source, swizzle, mask):
        """Conditional VMOV.F16: per lane, src1 where the F16 src0 lane passes its test against zero, else src2. Internal
        registers hold F32 lanes (see f16_value) and take mask bits as lanes; unified halves pair them as in VMAD2."""
        if bits(word, 45, 44) or self.steps != UNIT_STEPS:
            raise ShaderError('repeated conditional VMOV.F16 is not implemented')
        internal = dest[0] == 'internal'
        if not mask or not internal and mask & 0b1010:
            raise ShaderError('VMOV.F16 write mask bits 1 and 3 are not implemented')
        lanes = [lane for lane in range(4) if mask >> (lane if internal else lane & 2) & 1]
        test = operand(SOURCE0_BANKS, word >> 50 & 1, word >> 34 & 1, bits(word, 17, 12), True)
        other = operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 5, 0), True)
        compare = ('==', '!=', '<', '<=')[(word >> 54 & 1) << 1 | (word >> 39 & 1)]
        test_swizzle = swizzle if word >> 53 & 1 else (X, Y, Z, W)
        rounding = 'psvn::usse_round_f32' if internal else 'psvn::usse_round_f16'
        values, poisoned = [], []
        for lane in lanes:
            try:
                values.append(f'{rounding}({self.f16_value(test, test_swizzle, lane, False, False)}{compare}0.0'
                              f'?{self.f16_value(source, swizzle, lane, False, False)}'
                              f':{self.f16_value(other, swizzle, lane, False, False)})')
            except ShaderError as error:
                # As in F16 VMAD2: the second half of a one-lane result, dead unless something reads it.
                if internal or not unknown(error):
                    raise
                poisoned.append(lane)
        lanes = [lane for lane in lanes if lane not in poisoned]
        if not lanes:
            raise ShaderError('conditional VMOV.F16 of undefined lanes')
        self.block(values, [f'{self.target(dest, lane)}=v{i}' for i, lane in enumerate(lanes)] if internal
                   else self.half_writes(dest, lanes, poisoned))

    def vtstmsk(self, word):
        """VTSTMSK of an F32 subtraction with a per-lane mask (type 2, bits 37-36): each of the four destination lanes
        becomes 1.0 where src1 - src2 passes the test (see TESTS) and 0.0 elsewhere. src2 can be one broadcast lane
        (bit 46). PCSB00503 compares the four depths of a shadow gather with the fragment's depth this way.
        Type 0 writes one byte per lane, all ones or zero, into one register (inferred, not hardware-verified): a glow
        program of PCSF00438 compares green and blue with their thresholds this way and keeps each one by its byte with
        a VMOV, as it does for red with a conditional VMOV. Bits 17-14 choose subtraction or addition and
        bit 50 negates src1, as in VTST. The
        destination counts register pairs: PCSG00568 tests the mask of field 5 in register 10 while 5 stays in use."""
        operation = {2: '+', 14: '-'}.get(bits(word, 17, 14))
        fields = (15 << 14) | (1 << 50) | ((3 << 54) | (1 << 51) | (3 << 48) | (1 << 46) | (31 << 39) | (3 << 36) | (3 << 32) | (15 << 28) |
                  (127 << 21) | (127 << 7) | 127)
        kind, compare = bits(word, 37, 36), TESTS.get((word >> 39 & 1, bits(word, 41, 40), bits(word, 43, 42)))
        if word & ~fields != 0x7800800000100000 or kind not in (0, 2) or compare is None or operation is None:
            raise ShaderError('unverified VTSTMSK controls')
        dest = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 27, 21), True, 8)
        if (dest[0] == 'internal') != (kind == 2):
            raise ShaderError('VTSTMSK of this mask type and destination is not implemented')
        first = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 13, 7), True, 8)
        second = operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 6, 0), True, 8)
        swizzle = (X, X, X, X) if word >> 46 & 1 else (X, Y, Z, W)
        # Only internal registers and literals hold more than two lanes for a byte mask.
        lanes = range(4 if kind == 2 or 'internal' in (first[0], second[0]) else 2)
        passed, dead = [], []
        for lane in lanes:
            try:
                left, right = (f'std::bit_cast<float>(psvn::usse_move_f32({value}))' for value in
                               (self.channel(first, (X, Y, Z, W), lane, False, bool(word >> 50 & 1)), self.channel(second, swizzle, lane)))
                # Neither sum nor difference underflows to zero, so the operands compare like their result with it.
                passed.append(f'{left}{compare}{right}' if operation == '-' else f'{left}{compare}-{right}')
            except ShaderError as error:
                # A lane without a second operand (a one-word literal) stays undefined, so nothing can read it.
                if kind == 0 and len(lanes) == 2 or lane == 0 or not unknown(error) and 'before the secondary program writes it' not in str(error):
                    raise
                dead.append(lane)
        lanes = [lane for lane in lanes if lane not in dead]
        self.defined -= {(*dest, lane) for lane in dead}
        if kind == 0:
            values = [f'{test}?0x{255 << 8 * lane:08x}u:0u' for lane, test in zip(lanes, passed)]
            written = self.byte_write(dest, sum(1 << lane for lane in lanes), f'({"|".join(f"v{k}" for k in range(len(lanes)))})')
            self.block(values, [written])
            if dead:
                key = self.bank(dest[0]), dest[1]
                self.undefined_bytes[key] = self.undefined_bytes.get(key, set()) | set(dead)
                self.poisoned |= {(*key, lane >> 1) for lane in dead}
            return
        values = [f'{test}?0x3f800000u:0u' for test in passed]
        self.block(values, [f'{self.target(dest, lane)}=v{index}' for index, lane in enumerate(lanes)])

    def undefined_test(self, bank, lanes):
        """Whether a byte mask lacks one of the bytes that `lanes` test."""
        return bool(set(lanes) & self.undefined_bytes.get((('temp', 'pa')[bank], 0), set()))

    def vnmad(self, word):
        """V32NMAD/V16NMAD: one two-source vector operation per written lane.
        MUL, ADD, FRC, MIN and MAX. F16 lanes of internal registers hold F32 values; the
        other F16 operands are halves. F16 forms evaluate in double and round once to
        the destination format. FRC is src1 - floor(src2), as the reversed SGX
        encoding describes it (inferred, not hardware-verified); floor is exact, so
        only the subtraction rounds. DP stores the four-lane dot product of the
        swizzled sources in every written lane (the reference translator reads all
        four lanes whatever the mask; inferred, not hardware-verified)."""
        f32 = bool(word >> 59 & 1)
        operation = bits(word, 14, 12)
        name = ('V32' if f32 else 'V16') + NMAD_OPERATIONS[operation]
        unpredicated(bits(word, 58, 56))
        if word >> 52 & 1:
            raise ShaderError(f'{name} syncstart is not implemented')
        if operation not in (0, 1, 2, 5, 6, 7):
            raise ShaderError(f'{name} is not implemented')
        dest = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 27, 22), True)
        src1 = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 11, 6), True)
        src2 = operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 5, 0), True)
        encoded = bits(word, 21, 15) | bits(word, 35, 34) << 7 | (word >> 50 & 1) << 9 | bits(word, 54, 53) << 10
        swizzle1 = tuple(SWIZZLE_CHANNELS[encoded >> 3 * lane & 7] for lane in range(4))
        swizzle2 = VEC4_SWIZZLES[0][bits(word, 47, 44)]
        mod1, absolute2 = bits(word, 38, 37), word >> 36 & 1
        mask = bits(word, 42, 39)
        if not mask:
            raise ShaderError(f'{name} with an empty write mask is not implemented')
        if f32:
            if dest[0] != 'internal' and mask & 0b1100:
                raise ShaderError(f'{name} writes to Z/W of a unified-store destination are not implemented')
            lanes = [lane for lane in range(4) if mask >> lane & 1]
            if operation == 7:
                terms = [f'{self.channel(src1, swizzle1, lane, mod1 >> 1, mod1 & 1)},'
                         f'{self.channel(src2, swizzle2, lane, absolute2)}' for lane in range(4)]
                self.block([f'psvn::usse_dot_f32(4,{",".join(terms)})'],
                           [f'{self.target(dest, lane)}=v0' for lane in lanes])
                return
            values = []
            for lane in lanes:
                left = self.channel(src1, swizzle1, lane, mod1 >> 1, mod1 & 1)
                right = self.channel(src2, swizzle2, lane, absolute2)
                x = f'std::bit_cast<float>(psvn::usse_move_f32({left}))'
                y = f'std::bit_cast<float>(psvn::usse_move_f32({right}))'
                if operation in (5, 6):
                    # The finite-input path keeps the left operand on ties.
                    # shortcut: SGX signed-zero tie behaviour is not hardware-verified.
                    op = 'min' if operation == 5 else 'max'
                    result = f'std::{op}({x},{y})'
                elif operation == 2:
                    result = f'{x}-std::floor({y})'
                elif operation == 0:
                    # usse_mul_f32 admits the infinite factor of the pow lowering.
                    values.append(f'psvn::usse_mul_f32({left},{right})')
                    continue
                else:
                    result = f'{x}+{y}'
                values.append(f'psvn::usse_move_f32(std::bit_cast<uint32_t>({result}))')
            self.block(values, [f'{self.target(dest, lane)}=v{i}' for i, lane in enumerate(lanes)])
            return
        # One mask bit per F16 lane, as VPCK; unwritten halves are preserved.
        value = self.f16_value
        lanes = [lane for lane in range(4) if mask >> lane & 1]
        rounding = 'psvn::usse_round_f32' if dest[0] == 'internal' else 'psvn::usse_round_f16'
        values = []
        if operation == 7:
            # Products of halves (or of F32 internal lanes) are exact in double; the sum
            # rounds there and once more to the destination format.
            dot = '+'.join(f'{value(src1, swizzle1, lane, mod1 >> 1, mod1 & 1)}*{value(src2, swizzle2, lane, absolute2, 0)}'
                           for lane in range(4))
            values = [f'{rounding}({dot})', *('v0' for _ in lanes[1:])]
        for lane in lanes if operation != 7 else ():
            x = value(src1, swizzle1, lane, mod1 >> 1, mod1 & 1)
            y = value(src2, swizzle2, lane, absolute2, 0)
            result = {0: f'{x}*{y}', 1: f'{x}+{y}', 2: f'{x}-std::floor({y})', 5: f'std::min({x},{y})',
                      6: f'std::max({x},{y})'}[operation]
            values.append(f'{rounding}({result})')
        if dest[0] == 'internal':
            self.block(values, [f'{self.target(dest, lane)}=v{i}' for i, lane in enumerate(lanes)])
        else:
            self.block(values, self.half_writes(dest, lanes))

    def vdp(self, word):
        """VDP3/VDP4: the dot product of src1 and gpi0, stored in every written F32 lane. A repeat (bits 45-44) moves on
        by one destination register, and by a four-register row of src1 (step mode 0, bits 48-47), by gpi0 (1) or by
        both (2): the 10184 shaders of PCSB00503 multiply matrix rows by a vector, one vector by a tangent basis in
        i1, i2, and two light directions by it with exactly these modes. SMLSI does not apply to them: the skinning
        programs keep a zero src2 step across their matrix rows. Mode 3 takes the SMLSI steps: PCSF00438 transforms by
        matrix rows it stored backwards, with src1 steps of -2 register pairs. Bit 54 marks
        a result that is also clip distance (bits 36-34)."""
        unpredicated(bits(word, 58, 56))
        for bit, label in ((50, 'end flag'), (46, 'GPI0 absolute value')):
            if word >> bit & 1:
                raise ShaderError(f'VDP {label} is not implemented')
        repeats, step = bits(word, 45, 44), bits(word, 48, 47)
        vec4 = bool(word >> 52 & 1)
        dest = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 27, 22), True)
        src1 = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 5, 0), True)
        gpi0 = ('internal', bits(word, 29, 28))
        swizzle0 = (VEC4_SWIZZLES if vec4 else VEC3_SWIZZLES)[0][bits(word, 21, 18)]
        swizzle1 = tuple(DP_CHANNELS[bits(word, 8 + 3 * lane, 6 + 3 * lane)] for lane in range(4))
        mask = bits(word, 42, 39)
        if not mask or (dest[0] != 'internal' and mask & 0b1100):
            raise ShaderError('VDP write mask is not implemented')
        if repeats and (step == 3 and (self.steps == UNIT_STEPS or self.steps[0] != UNIT_STEPS[0]) or mask != 1 or src1[0] in ('internal', 'special', 'immediate') and step != 1):
            raise ShaderError('VDP repeat with this step mode, mask or source is not implemented')
        if bits(word, 36, 34) and not word >> 54 & 1:
            raise ShaderError('VDP clip plane number without the clip bit is not understood')
        lanes = range(4 if vec4 else 3)
        for index in range(repeats + 1):
            row = (src1[0], src1[1] + (2 * self.steps[2][index] if step == 3 else 4 * index)) if step != 1 else src1
            if row[1] < 0:
                raise ShaderError('SMLSI steps below register 0')
            vector = ('internal', gpi0[1] + index) if step in (1, 2) else gpi0
            if vector[1] > 2 or dest[0] == 'internal' and index > 3:
                raise ShaderError('VDP repeat leaves the internal registers')
            terms = [f'{self.channel(row, swizzle1, lane, word >> 37 & 1, word >> 38 & 1)},'
                     f'{self.channel(vector, swizzle0, lane)}' for lane in lanes]
            value = f'psvn::usse_dot_f32({len(terms)},' + ','.join(terms + ['0u,0u'] * (4 - len(terms))) + ')'
            written = [lane + index for lane in range(4) if mask >> lane & 1]
            self.block([value], [f'{self.target(dest, lane)}=v0' for lane in written])

    def vcomp(self, word, last=False):
        """VCOMP RCP/RSQ/LOG/EXP (base 2): one F32 source lane, or a half of a source pair (type 1), with an optional negate
        (modifier 1) and absolute value (2), the result stored in every written lane:
        F32 (destination type 0, bits 54-53) or rounded to F16 (1), whose lanes are the
        four halves of the destination pair. The end flag (bit 50) is accepted on the
        last instruction only."""
        unpredicated(bits(word, 58, 56))
        if word >> 50 & 1 and not last:
            raise ShaderError('VCOMP end flag before the last instruction is not implemented')
        half = bits(word, 54, 53) == 1
        if bits(word, 54, 53) > 1 or word >> 52 & 1 or bits(word, 47, 44) or word >> 48 & 1:
            raise ShaderError('VCOMP C10 results, syncstart and repeats are not implemented')
        if word >> 34 & 1 or bits(word, 29, 28) or bits(word, 20, 14) or bits(word, 6, 4):
            raise ShaderError('VCOMP reserved bits must be clear')
        operation, source_type, modifier = bits(word, 42, 41), bits(word, 40, 39), bits(word, 38, 37)
        if source_type > 1:
            raise ShaderError('VCOMP C10 sources are not implemented')
        dest = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 27, 21), True, 8)
        src1 = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 13, 7), True, 8)
        mask = bits(word, 3, 0)
        if not mask or (dest[0] != 'internal' and not half and mask & 0b1100):
            raise ShaderError('VCOMP write mask is not implemented')
        function = ('psvn::usse_rcp_f32', 'psvn::usse_rsq_f32', 'psvn::usse_log_f32', 'psvn::usse_exp_f32')[operation]
        written = [lane for lane in range(4) if mask >> lane & 1]
        if source_type and src1[0] != 'internal':
            value = f'psvn::usse_unpack_f16({self.half(src1, (X, Y, Z, W), bits(word, 36, 35))})'
        else:
            value = self.read(src1, bits(word, 36, 35))
        value = modify(value, modifier >> 1, modifier & 1)
        if half:
            if dest[0] == 'internal':
                raise ShaderError('VCOMP F16 results in internal registers are not implemented')
            self.block([f'psvn::usse_pack_f16({function}({value}))', *('v0' for _ in written[1:])],
                       self.half_writes(dest, written))
            return
        self.block([f'{function}({value})'],
                   [f'{self.target(dest, lane)}=v0' for lane in written])

    def vbw(self, word, last=False):
        """VBW AND, OR and XOR on full 32-bit registers, with an optional immediate. A repeat moves each register
        operand by its SMLSI step. The end flag (bit 50) is accepted on the last instruction only."""
        operation = bits(word, 61, 59)
        unpredicated(bits(word, 58, 56))
        # Operation 4 shifts left by an immediate: PCSG00568 doubles the numbers of two-word uniforms this way before
        # it indexes with them. Bit 34 is set in all of its shifts and nowhere else.
        shift = operation == 4 and not word >> 35 & 1
        if operation not in (2, 3) and not shift or word >> 34 & 1 != shift:
            raise ShaderError('VBW rotates, right shifts and 16-bit forms are not implemented')
        if bits(word, 53, 52):
            raise ShaderError('VBW syncstart is not implemented')
        repeats = bits(word, 47, 44)
        if repeats:
            if repeats > 3:
                raise ShaderError(f'VBW repeat count {repeats + 1} is not implemented')
            immediate = word >> 48 & 1 and bits(word, 29, 28) == 2
            for index in range(repeats + 1):
                fields = [bits(word, low + 6, low) + step[index] for low, step in
                          ((21, self.steps[0]), (7, self.steps[2]), (0, (0,) * 4 if immediate else self.steps[3]))]
                if min(fields) < 0 or max(fields) > 127:
                    raise ShaderError('VBW repeat leaves the register file')
                self.vbw(word & ~(15 << 44 | 127 << 21 | 127 << 7 | 127) | fields[0] << 21 | fields[1] << 7 | fields[2], last)
            return
        if word >> 50 & 1 and not last:
            raise ShaderError('VBW end flag before the last instruction is not implemented')
        dest = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 27, 21), False)
        src1 = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 13, 7), False)
        src2 = operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 6, 0), False)
        rotate, invert = bits(word, 42, 38), word >> 43 & 1
        if shift:
            if src2[0] != 'immediate' or src2[1] > 15 or bits(word, 20, 14) or bits(word, 37, 36) or rotate or invert:
                raise ShaderError('VBW shift by a register or by more than 15 bits is not implemented')
            # The low half of the result does not depend on an undefined high one.
            half = (*self.place(src1, 0), 1) in self.poisoned
            source = self.read(src1, 0, (0,)) if half else self.read(src1, 0)
            self.block([f'({source}&0xffffu)<<{src2[1]}u' if half else f'{source}<<{src2[1]}u'], [f'{self.target(dest, 0)}=v0'])
            if half:
                self.poisoned.add((*self.place(dest, 0), 1))
            return
        if src2[0] == 'immediate':
            value = bits(word, 6, 0) | bits(word, 20, 14) << 7 | bits(word, 37, 36) << 14
            value = (value << rotate | value >> (32 - rotate)) & 0xffffffff if rotate else value
            right = f'0x{(~value if invert else value) & 0xffffffff:08x}u'
        else:
            if bits(word, 20, 14) or bits(word, 37, 36) or rotate:
                raise ShaderError('VBW register source rotation is not implemented')
            right = self.read(src2, 0)
            right = f'~{right}' if invert else right
        # An undefined high half stays one; the low halves do not depend on it.
        half = (*self.place(src1, 0), 1) in self.poisoned
        symbol = {2: '|' if word >> 35 & 1 else '&', 3: '^'}[operation]
        if operation == 3 and word >> 35 & 1:
            raise ShaderError('VBW operation 3 with op2 set is not implemented')
        left = f'({self.read(src1, 0, (0,))}&0xffffu)' if half else self.read(src1, 0)
        self.block([f'{left}{symbol}({right})'], [f'{self.target(dest, 0)}=v0'])
        if half:
            self.poisoned.add((*self.place(dest, 0), 1))

    def mad_i16(self, word):
        """I16MAD: the low half of src0 times an immediate plus an immediate, in 16 bits, whose high half counts as
        undefined. PCSG00568 computes the numbers of its index registers this way."""
        variable = (3 << 54) | (1 << 51) | (1 << 34) | (3 << 32) | (1 << 28) - 1
        if word & ~variable != 0xa0030940a0000000:
            raise ShaderError('unverified I16MAD controls')
        dest = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 27, 21), False)
        src0 = operand((('temp', 'pa'),), 0, word >> 34 & 1, bits(word, 20, 14), False)
        self.block([f'(({self.read(src0, 0, (0,))}&0xffffu)*{bits(word, 13, 7)}u+{bits(word, 6, 0)}u)&0xffffu'],
                   [f'{self.target(dest, 0)}=v0'])
        self.poisoned.add((*self.place(dest, 0), 1))

    def mad_i32(self, word):
        """I32MAD: a signed half of src0 (bit 56: the high one) times the low half of src1, plus the 32-bit src2. The
        skinning programs of PCSB00503 multiply a bone's row by 16 this way and add the address of the bone buffer; those of
        PCSF00438 take two bone numbers from one register and their stride from a literal."""
        variable = (1 << 56) | (1 << 55) | (1 << 54) | (1 << 51) | (1 << 49) | (1 << 48) | (1 << 34) | (15 << 30) | (3 << 28) | (1 << 28) - 1
        if word & ~variable != 0xa800088000000000:
            raise ShaderError('unverified I32MAD controls')
        dest = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 27, 21), False)
        src0 = operand((('temp', 'pa'),), 0, word >> 34 & 1, bits(word, 20, 14), False)
        src1 = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 13, 7), False)
        src2 = operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 6, 0), False)
        high = word >> 56 & 1
        factor = self.read(src0, 0, (high,)) + ('>>16' if high else '')
        stride = src1[1] if src1[0] == 'immediate' else f'int32_t(int16_t({self.read(src1, 0, (0,))}))'
        self.block([f'uint32_t(int32_t(int16_t({factor}))*{stride})+{self.read(src2, 0)}'],
                   [f'{self.target(dest, 0)}=v0'])

    def mad2_i32(self, word):
        """I32MAD2: src0 * src1 + src2 on 32-bit integers, issued as two steps (bits 53-52). The first leaves an
        intermediate in an internal register, which the second takes as src2 beside the same factors. As in the
        reference translator, the first step computes the result and the second only moves it (inferred, not
        hardware-verified); a second step without its first one stops. With bit 41 clear one instruction does it all:
        PCSG00568 adds four times an element's number to the address of a buffer and loads that element."""
        variable = (1 << 55) | (1 << 54) | (1 << 52) | (1 << 51) | (15 << 47) | (1 << 34) | (15 << 30) | (3 << 28) | (1 << 28) - 1
        single = word & ~variable == 0xd000000000000000 and not word >> 52 & 1
        if word & ~variable != 0xd000020000000000 and not single:
            raise ShaderError('unverified I32MAD2 controls')
        dest = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 27, 21), False)
        src0 = operand((('temp', 'pa'), ('out', 'sa')), word >> 47 & 1, word >> 34 & 1, bits(word, 20, 14), False)
        src1 = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 13, 7), False)
        src2 = operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 6, 0), False)
        if src1[0] != 'immediate':
            raise ShaderError('I32MAD2 by a register is not implemented')
        if single:
            self.block([f'{self.read(src0, 0)}*{src1[1]}u+{self.read(src2, 0)}'], [f'{self.target(dest, 0)}=v0'])
            return
        if word >> 52 & 1:
            if self.half_product != (src0, src1, src2, len(self.lines)):
                raise ShaderError('I32MAD2 second step does not follow its first one')
            self.half_product = None
            self.block([self.read(src2, 0)], [f'{self.target(dest, 0)}=v0'])
            return
        if dest[0] != 'internal' or src2 != ('immediate', 0):
            raise ShaderError('I32MAD2 first step outside an internal register or with an addend is not implemented')
        self.block([f'{self.read(src0, 0)}*{src1[1]}u'], [f'{self.target(dest, 0)}=v0'])
        self.half_product = src0, src1, dest, len(self.lines)

    def ldr(self, word):
        """VLDST LDR of F32 words from the default uniform buffer, for the words past
        the SA copy, or through a computed address into it or another uniform buffer. Fixed: no predicate, no sync start
        or cache controls, address mode 0, no range check, F32, offsets with src2 zero. Skipinv and NOSCHED do
        not alter data. An offset is an immediate word count, or a register that holds 1 above a 16-bit byte offset, as
        the literals of PCSF00438 do."""
        variable = ((7 << 53) | (1 << 50) | (1 << 49) | (15 << 44) | (1 << 39) | (1 << 34) | (1 << 32) | (3 << 30) |
                    (127 << 21) | (127 << 14) | (127 << 7))
        if word & ~variable != 0xe801000020000000:
            raise ShaderError('unverified VLDST controls')
        at, computed = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 13, 7), False), ''
        if at[0] == 'immediate':
            distance = 4 * at[1]
        else:
            place = self.bank(at[0]), at[1]
            distance = self.known.get(place)
            if distance is None and self.uniform_buffers:
                # PCSG00568 adds 0x10000 to a computed byte offset: the same form, checked when it runs.
                computed = f'+psvn::usse_offset({self.read(at, 0)})'
                distance = 1 << 16
            elif distance is None or distance >> 16 != 1:
                raise ShaderError('VLDST offset in a register that is not a literal is not implemented')
            distance &= 0xffff
        distance += 0 if word >> 53 & 1 else 4
        source = operand((('temp', 'pa'), ('out', 'sa')), word >> 50 & 1, word >> 34 & 1, bits(word, 20, 14), False)
        if self.uniform_buffers:
            # The runtime checks each address against the bound buffers.
            words = bits(word, 47, 44) + 1
            dest = operand((('temp', 'pa'),), 0, word >> 39 & 1, bits(word, 27, 21), False)
            if self.updating and dest[0] == 'temp' or dest[0] == 'internal' or dest[1] + words > (124 if dest[0] == 'temp' else 128):
                raise ShaderError('VLDST destination range is not implemented')
            address = f'{self.read(source, 0)}+{distance}u{computed}'
            first = [self.target(dest, k) for k in range(words)][0]
            self.lines.append(f'    psvn::usse_load({address},&{first},{words});')
            self.pending(word >> 32 & 1, dest, words)
            return
        if self.buffer is None:
            raise ShaderError('VLDST without a default uniform buffer base')
        register, base, size = self.buffer
        words = bits(word, 47, 44) + 1
        if (self.bank(source[0]), source[1]) != ('sa', register):
            # A computed address counts from the buffer's first byte here; the runtime checks its range.
            if not self.buffer_read:
                raise ShaderError('VLDST base is not the default uniform buffer register')
            dest = operand((('temp', 'pa'),), 0, word >> 39 & 1, bits(word, 27, 21), False)
            if self.updating or dest[0] == 'internal' or dest[1] + words > (124 if dest[0] == 'temp' else 128):
                raise ShaderError('VLDST destination range is not implemented')
            address = f'{self.read(source, 0)}+{distance}u'
            first = [self.target(dest, k) for k in range(words)][0]
            self.lines.append(f'    psvn::usse_load_uniform(sa,{address},&{first},{words});')
            self.pending(word >> 32 & 1, dest, words)
            return
        # Every firmware base value is 4*(SA words - 1); without MOE expansion
        # (bit 53) the address advances one word first, reaching the first word
        # missing from the SA copy (inferred from the GXP tables, not hardware-verified).
        offset = base + distance
        if offset % 4 or offset // 4 + words > size:
            raise ShaderError('VLDST outside the default uniform buffer')
        if self.updating and not word >> 39 & 1:
            raise ShaderError('VLDST to temporaries in the secondary program is not implemented')
        dest = operand((('temp', 'pa'),), 0, word >> 39 & 1, bits(word, 27, 21), False)
        if dest[0] == 'internal' or dest[1] + words > 128:
            raise ShaderError('VLDST destination range is not implemented')
        self.lines += [f'    {self.target(dest, k)}=sa[{offset // 4 + k}];' for k in range(words)]
        self.pending(word >> 32 & 1, dest, words)

    def vdual(self, word):
        """VDUAL: two F32 operations issued together, one writing the unified-store
        destination and one an internal register; both read before either writes.
        Decoding (operation tables, source layouts, write masks) follows the reversed
        SGX encoding, checked against Paf's data flow (FRSQ into i2.x feeding RCP).
        Swizzles follow DUAL_SWIZZLES; undefined vec3 extended rows stop.
        F16 (bit 53) types every operand F16, as the reference translator decodes it
        (inferred, not hardware-verified): unified operands are halves, internal lanes
        hold F32 values (see f16_value), a unified destination takes four halves for a
        vector store and two otherwise. F16 operations evaluate in double and round
        once to the destination format; complex-unit functions take the exact F32 value."""
        if bits(word, 57, 56):
            raise ShaderError('VDUAL predicates are not implemented')
        half = bool(word >> 53 & 1)
        # Bit 59 selects the vec4 form, whose dot products always take four lanes; bit 54
        # adds the W lane to the fixed internal write mask (it extends the first operation
        # in the vec3 form). Paf computes a W lane that only such a VSSQ consumes, and
        # InitialSetup normalizes a quaternion with one, both with bit 54 clear.
        # A unified destination naming an internal register
        # takes all four lanes in the vec4 form, as the reference translator decodes it:
        # InitialSetup's F16 VMUL into i0 is followed by a read of i0.w. Without bit 54
        # that W lane is dead where its inputs are undefined (Paf's VADD into i0), so
        # it is left undefined (inferred, not hardware-verified).
        vec4 = bool(word >> 59 & 1)
        wide = vec4 and bool(word >> 54 & 1)
        first = DUAL_OPERATIONS[(int(not vec4 and word >> 54 & 1) << 3) | bits(word, 46, 44)]
        second = DUAL_OPERATIONS[(word >> 43 & 1) << 3 | bits(word, 20, 18)]
        if first not in DUAL_INFO or second not in DUAL_INFO:
            raise ShaderError(f'VDUAL {first}/{second} is not implemented')
        config, unified_first = bits(word, 17, 16), bool(word >> 42 & 1)
        count1, count2 = DUAL_INFO[first][0], DUAL_INFO[second][0]
        layout1 = DUAL_FIRST_LAYOUTS.get((count1, config))
        layout2 = DUAL_SECOND_LAYOUTS.get((count1, count2, config))
        if layout1 is None or layout2 is None:
            raise ShaderError('VDUAL source layout is undefined')

        def swizzle(index, extended):
            table = DUAL_SWIZZLES[vec4, bool(extended)]
            if index >= len(table):
                raise ShaderError('VDUAL vec3 extended swizzle is undefined')
            return table[index]

        def source(slot, operation):
            vector = DUAL_INFO[operation][1]
            if slot == 'U':
                register = operand(SOURCE_BANKS, 0, bits(word, 31, 30), bits(word, 6, 0), vector, 8 if vector else 7)
                small = count1 < 2
                return (register, swizzle(bits(word, 51, 48), small and word >> 15 & 1), bool(word >> 47 & 1),
                        bool(small and word >> 14 & 1))
            if slot == 0:
                return ('internal', bits(word, 11, 10)), swizzle(bits(word, 41, 38), 0), False, False
            if slot == 1:
                return ('internal', bits(word, 13, 12)), swizzle(bits(word, 37, 34), word >> 52 & 1), bool(word >> 58 & 1), False
            return ('internal', bits(word, 15, 14) if count1 >= 2 else 2), (X, Y, Z, W), False, False

        fixed = bits(word, 9, 7) | int(wide) << 3
        internal = ('internal', bits(word, 29, 28))
        values, writes, dead = [], [], []
        operations = ((first, layout1, unified_first), (second, layout2, not unified_first))
        if half:
            # The unified operation's values come first: half_writes names them v0 onwards.
            operations = sorted(operations, key=lambda entry: not entry[2])
        for operation, layout, unified in operations:
            count, vector_load, vector_store = DUAL_INFO[operation]
            if unified:
                dest = operand(DEST_BANKS, 0, bits(word, 33, 32), bits(word, 27, 21), vector_store,
                               8 if vector_store else 7)
                # A unified destination naming an internal register writes its vector lanes.
                mask = ((0b1111 if vec4 else 0b0111) if dest[0] == 'internal' else
                        (0b1111 if vector_store else 0b0011) if half else 0b0011 if vector_store else 0b0001)
            else:
                dest, mask = internal, fixed
            if not mask:
                raise ShaderError('VDUAL with an empty write mask')
            sources = [source(slot, operation) for slot in layout]
            lanes = [lane for lane in range(4) if mask >> lane & 1]
            # The F16 vector store covers four halves also in the vec3 form, whose swizzles name no W lane: that half
            # holds no value of the program and is poisoned (its content is not known).
            absent = [3] if half and unified and dest[0] != 'internal' and vector_load and not vec4 and 3 in lanes else []
            lanes = [lane for lane in lanes if lane not in absent]

            def lane_value(k, lane):
                register, swizzled, negate, absolute = sources[k]
                if swizzled[lane] is None:
                    raise ShaderError('VDUAL vec3 swizzle has no W lane')
                if half:
                    return self.f16_value(register, swizzled, lane, absolute, negate)
                return self.channel(register, swizzled, lane, absolute, negate)

            if half and unified and dest[0] != 'internal' and vector_load and vector_store:
                # As in F16 VMAD2: a stored half without a defined source is dead unless something reads it.
                for lane in list(lanes):
                    try:
                        for k in range(len(sources)):
                            lane_value(k, lane)
                    except ShaderError as error:
                        if not unknown(error):
                            raise
                        lanes.remove(lane)
                        absent.append(lane)

            if unified and dest[0] == 'internal' and vec4 and not wide and vector_load:
                try:
                    for k in range(len(sources)):
                        lane_value(k, 3)
                except ShaderError as error:
                    if not unknown(error):
                        raise
                    lanes.remove(3)
                    dead.append((dest[0], dest[1], 3))

            if half:
                rounding = 'psvn::usse_round_f32' if dest[0] == 'internal' else 'psvn::usse_round_f16'
                if operation in ('VDP', 'VSSQ'):
                    other = 0 if operation == 'VSSQ' else 1
                    dot = '+'.join(f'{lane_value(0, lane)}*{lane_value(other, lane)}' for lane in range(4 if vec4 else 3))
                    computed = {lane: dot for lane in lanes}
                else:
                    computed = {}
                    for lane in lanes if vector_load else [0]:
                        a = lane_value(0, lane)
                        if operation in ('FRSQ', 'FRCP', 'FEXP', 'FLOG'):
                            function = f'psvn::usse_{operation[1:].lower()}_f32'
                            computed[lane] = f'double(std::bit_cast<float>({function}(std::bit_cast<uint32_t>(float({a})))))'
                        elif operation == 'VMOV':
                            computed[lane] = a
                        elif operation in ('VADD', 'FADD'):
                            computed[lane] = f'{a}+{lane_value(1, lane)}'
                        elif operation in ('VMUL', 'FMUL'):
                            computed[lane] = f'{a}*{lane_value(1, lane)}'
                        else:
                            computed[lane] = f'{a}*{lane_value(1, lane)}+{lane_value(2, lane)}'
                    if not vector_load:
                        computed = {lane: computed[0] for lane in lanes}
                first_value = len(values)
                values += [f'{rounding}({computed[lane]})' for lane in lanes]
                if dest[0] == 'internal':
                    writes += [f'{self.target(dest, lane)}=v{first_value + i}' for i, lane in enumerate(lanes)]
                else:
                    writes += self.half_writes(dest, lanes, absent)
                continue

            def f32(expression):
                return f'std::bit_cast<float>(psvn::usse_move_f32({expression}))'

            def result(expression):
                return f'psvn::usse_move_f32(std::bit_cast<uint32_t>({expression}))'

            if operation in ('VDP', 'VSSQ'):
                width = 4 if vec4 else 3
                other = 0 if operation == 'VSSQ' else 1
                terms = [f'{lane_value(0, lane)},{lane_value(other, lane)}' for lane in range(width)]
                scalar = f'psvn::usse_dot_f32({width},' + ','.join(terms + ['0u,0u'] * (4 - width)) + ')'
                computed = {lane: scalar for lane in lanes}
            else:
                sample = lanes if vector_load else [0]
                computed = {}
                for lane in sample:
                    a = lane_value(0, lane)
                    if operation == 'VMOV':
                        computed[lane] = a
                    elif operation == 'FRSQ':
                        computed[lane] = f'psvn::usse_rsq_f32({a})'
                    elif operation == 'FRCP':
                        computed[lane] = f'psvn::usse_rcp_f32({a})'
                    elif operation in ('FEXP', 'FLOG'):
                        # The complex unit's base-2 functions, as in VCOMP EXP/LOG.
                        computed[lane] = f'psvn::usse_{operation[1:].lower()}_f32({a})'
                    elif operation in ('VADD', 'FADD'):
                        computed[lane] = result(f'{f32(a)}+{f32(lane_value(1, lane))}')
                    elif operation in ('VMUL', 'FMUL'):
                        computed[lane] = f'psvn::usse_mul_f32({a},{lane_value(1, lane)})'
                    elif operation in ('VMAD', 'FMAD'):
                        # Fused like the standalone VMAD/FMAD lowering (usse_fmad_f32).
                        computed[lane] = f'psvn::usse_fmad_f32({a},{lane_value(1, lane)},{lane_value(2, lane)})'
                if not vector_load:
                    computed = {lane: computed[0] for lane in lanes}
            for lane in lanes:
                values.append(computed[lane])
                writes.append(f'{self.target(dest, lane)}=v{len(values) - 1}')
        self.block(values, writes)
        self.defined -= set(dead)

    def vtst(self, word):
        """VTST of an F32 subtraction into a predicate register, without a register
        write. Under a predicate the register keeps its value where that one is false, which is how PCSG00568 joins the
        tests of a rectangle. Fixed: no repeat, once-only or sync start; ALU select 0
        with operation 14 (SUB) or 2 (ADD: PCSF00438 adds a negated alpha reference), F32 (bit 47) or F16, whose exact
        result is tested. The tests name that result (TESTS):
        zero test 2 (non-zero) ANDed (bit 39) with sign test 1/2 (negative/positive) or none,
        or zero test 1 (zero) ORed with it. That reading matches the firmware's
        strict and inclusive compares; NaN and denormal differences stop. Bit 54 is
        NOSCHED, as in VPCK and VBW: firmware sets it where internal registers stay live."""
        variable = ((7 << 56) | (3 << 54) | (1 << 50) | (1 << 49) | (1 << 48) | (1 << 46) | (31 << 39) | (7 << 36) |
                    (3 << 34) | (3 << 30) | (3 << 28) | (127 << 7) | 127 | (1 << 47) | (15 << 14))
        operation = {2: '+', 14: '-'}.get(bits(word, 17, 14))
        if word & ~(3 << 54 | 3 << 30 | 3 << 28 | 1 << 49 | 1 << 48 | 3 << 34 | (1 << 14) - 1) == 0x4808068100078000:
            # ALU select 1, operation 14: a 32-bit integer subtraction of single registers, here only tested for a negative
            # result. PCSG00568 asks this way whether a number that it converted by hand is below 16.
            left = self.read(operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 13, 7), False), 0)
            right = self.read(operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 6, 0), False), 0)
            target = bits(word, 35, 34)
            self.predicates = True
            self.defined.add(('pred', target))
            self.lines.append(f'    p[{target}]=float(({left}+~({right})+1u)>>31)!=0.0f;')
            return
        if word & ~variable != 0x4808000100000000 or operation is None:
            raise ShaderError('unverified VTST controls')
        compare = TESTS.get((word >> 39 & 1, bits(word, 41, 40), bits(word, 43, 42)))
        lane = bits(word, 38, 36)
        if compare is None or lane > 3:
            raise ShaderError('VTST test or channel is not implemented')
        first = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 13, 7), True, 8)
        second = operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 6, 0), True, 8)
        read = self.channel if word >> 47 & 1 else self.f16_value
        left = read(first, (X, Y, Z, W), lane, False, bool(word >> 50 & 1))
        right = read(second, (X, X, X, X) if word >> 46 & 1 else (X, Y, Z, W), lane, False, False)
        target = bits(word, 35, 34)
        condition = self.condition(bits(word, 58, 56))
        if condition:
            if ('pred', target) not in self.defined:
                raise ShaderError('VTST under a predicate leaves its undefined register unwritten')
            condition = f'if({condition})'
        self.predicates = True
        self.defined.add(('pred', target))
        if not word >> 47 & 1:
            self.lines.append(f'    {condition}p[{target}]={left}{operation}{right}{compare}0.0;')
            return
        self.lines.append(f'    {condition}p[{target}]=std::bit_cast<float>(psvn::usse_move_f32(std::bit_cast<uint32_t>('
                          f'std::bit_cast<float>(psvn::usse_move_f32({left})){operation}'
                          f'std::bit_cast<float>(psvn::usse_move_f32({right})))))'f'{compare}0.0f;')

    def condition(self, predicate):
        """The test of an instruction's predicate field; empty for none."""
        if not predicate:
            return ''
        if predicate == 7:
            raise ShaderError('predicate PN is not implemented')
        number = (predicate - 1) % 4 if predicate <= 4 else predicate - 5
        if ('pred', number) not in self.defined:
            raise ShaderError(f'undefined predicate p{number} is read')
        return f'{"!" if predicate >= 5 else ""}p[{number}]'

    def branch(self, word, index, count):
        """Relative forward BR (bit 38): the target is the branch index plus the offset.
        Firmware if/else pairs (BR P0 +9 with BR +8 eight instructions later) fix the
        base. Fixed: no sync end, exception, pwait, monitor, link or any/all-instance
        controls; NOSCHED is a scheduling hint."""
        if word & ~(7 << 56 | 1 << 43 | 0xfffff) != 0xf800004000000000:
            raise ShaderError('unverified BR controls')
        offset, predicate = bits(word, 19, 0), bits(word, 58, 56)
        if self.updating or not 1 < offset < count - index:
            raise ShaderError('backward, secondary-program or out-of-program branches are not implemented')
        if self.waiting:
            raise ShaderError('branch with a pending data-ready counter')
        condition = self.condition(predicate)
        self.labels.setdefault(index + offset, []).append((set(self.defined), set(self.poisoned), dict(self.undefined_bytes)))
        self.lines.append(f'    if({condition})goto L{index + offset};' if condition else f'    goto L{index + offset};')
        if not condition:
            self.reachable = False

    def merge(self, index):
        """At a branch target, only registers defined on every incoming path stay defined, and halves and bytes that are
        undefined on one of them count as undefined."""
        if index in self.labels:
            if self.waiting:
                raise ShaderError('branch target with a pending data-ready counter')
            paths = self.labels.pop(index) + ([(self.defined, self.poisoned, self.undefined_bytes)] if self.reachable else [])
            self.defined = set.intersection(*(path[0] for path in paths))
            self.poisoned = set.union(*(path[1] for path in paths))
            self.undefined_bytes = {key: set().union(*(path[2].get(key, ()) for path in paths)) for path in paths for key in path[2]}
            self.reachable = True
            self.lines.append(f'  L{index}:;')
        elif not self.reachable:
            raise ShaderError('unreachable USSE instruction')

    def discarded(self, word, index):
        """The two-phase form of a program with discard, as all 3811 of PCSB00503 have it: a leading PHAS that names a
        following phase, the depth feedback instruction, a NOP with the end flag and the second PHAS. The feedback's
        two sources name the first SA register after the uniforms, where SceGxm puts the depth state for it. Its
        predicate p1 holds the test the compiler wrote for the fragments to keep (alpha >= reference).
        shortcut (inferred from that data flow, not hardware-verified): the fragment is discarded where p1 is false."""
        if index == 0:
            if word != 0xfa44010000000000:
                raise ShaderError('PHAS of a program with discard is not the two-phase form')
            return True
        if word >> 52 == 0xf93:
            feedback = self.discard[0]
            if len(self.discard) != 1 or word != 0xf9300406f0000000 | feedback << 7 | feedback:
                raise ShaderError('unverified depth feedback controls')
            if ('pred', 1) not in self.defined or self.waiting:
                raise ShaderError('depth feedback without its predicate or with a pending sample')
            self.lines.append('    if(!p[1]&&psvn::usse_kill())return;')
            self.discard.append(index)
            return True
        if len(self.discard) == 2 and index in (self.discard[1] + 1, self.discard[1] + 2):
            if word != (0xf804014000000000 if index == self.discard[1] + 1 else 0xfa44070000000000):
                raise ShaderError('unverified end of the discard phase')
            # Internal registers and predicates do not survive into the next phase. Temporaries do: PCSF00438 uses the
            # color that its first phase multiplied for the alpha test again in the second one.
            self.defined = {entry for entry in self.defined if entry[0] in ('sa', 'pa', 'out', 'temp')}
            return True
        return False

    def pending(self, drc, dest, words, sample=False):
        """The host fetch completes at the SMP. Its destination stays unusable until
        a WDF on the same data-ready counter, which waits for every sample counted there, or on the other one with a
        later sample: PCSF00438 blurs by samples on both counters and waits once, for the last one."""
        bank = self.bank(dest[0])
        self.waiting.append((drc, sample, {(bank, dest[1] + k) for k in range(words)}))

    def limm(self, word):
        """LIMM: a 32-bit immediate into a register. Only values of the low 21 bits occur: PCSF00438 loads a byte offset
        for the next VLDST with it, so the place of the others is not known."""
        if word >> 28 != 0xfca000020:
            raise ShaderError('LIMM with this destination or value is not implemented')
        dest, value = ('pa', bits(word, 27, 21)), bits(word, 20, 0)
        self.block([f'0x{value:08x}u'], [f'{self.target(dest, 0)}=v0'])
        self.known[self.bank('pa'), dest[1]] = value

    def wait(self, drc):
        ends = [index for index, entry in enumerate(self.waiting) if entry[0] == drc]
        if not ends:
            raise ShaderError('WDF without a pending sample on its data-ready counter')
        last = max((index for index in ends if self.waiting[index][1]), default=-1)
        self.waiting = [entry for index, entry in enumerate(self.waiting) if entry[0] != drc and not (entry[1] and index < last)]

    def check_pending(self, bank, index):
        if any((bank, index) in entry[2] for entry in self.waiting):
            raise ShaderError(f'{bank}[{index}] is used before the WDF of its sample')

    def vpck(self, word):
        """VPCK between U8, F16 and F32: dest lane i <- converted source selector i."""
        unpredicated(bits(word, 58, 56))
        normalized = U8 in (bits(word, 43, 41), bits(word, 40, 38))
        # Scaled U16 is normalized: PCSG00568 multiplies by 4/65535 before such a pack and indexes with the result.
        scaled = word >> 18 & 1 and (bits(word, 43, 41), bits(word, 40, 38)) == (F32, U16) and not bits(word, 47, 44)
        for bit, label in ((53, 'unknown bit 53'), (52, 'syncstart'), (50, 'end flag'), *(() if normalized or scaled else ((18, 'scale'),))):
            # The end flag on a program's last instruction ends it where it ends anyway.
            if word >> bit & 1 and not (bit == 50 and self.last):
                raise ShaderError(f'VPCK {label} is not implemented')
        source, target = bits(word, 43, 41), bits(word, 40, 38)
        repeats = bits(word, 47, 44)
        if repeats:
            # SMLSI gives the steps, counted as the fields are: sources in register pairs, the destination in single
            # registers. PCSB00503 sets them before each repeated float pack, usually two pairs forwards and two
            # registers backwards, so that packing vec4 uniforms in place never reads a packed one. Other forms stop.
            to_bank = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 27, 21), False)[0]
            if source == U16 and target == U16 and bits(word, 37, 34) == 1:
                # Integer sources are single registers, selector bit 1 their lowest number bit; every operand moves by one
                # register for each unit of its step.
                single = word & ~(15 << 44 | 127 << 21 | 63 << 8 | 2)
                for index in range(min(repeats, 3) + 1):
                    to = bits(word, 27, 21) + self.steps[0][index]
                    at = (bits(word, 13, 8) << 1 | word >> 1 & 1) + self.steps[2][index]
                    if repeats > 3 or not 0 <= to < 128 or not 0 <= at < 128:
                        raise ShaderError('VPCK repeat leaves the register file')
                    self.vpck(single | to << 21 | at >> 1 << 8 | (at & 1) << 1)
                return
            banks = {operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 13, 8), True)[0],
                     operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 6, 1), True)[0]}
            if (source != F32 or target not in (S16, U16, F16, F32) or to_bank == 'internal' and target != F32 or
                    repeats > 3 and any(step[3] != 3 * step[1] for step in self.steps) or
                    not banks <= {'temp', 'pa', 'sa', 'out'} | ({'immediate'} if target in (S16, U16) else set()) or
                    target not in (S16, U16) and self.steps == UNIT_STEPS):
                raise ShaderError(f'VPCK repeat count {repeats + 1} is not implemented')
            single = word & ~(15 << 44)
            for index in range(repeats + 1):
                fields = [bits(word, 27, 21), bits(word, 13, 8), bits(word, 6, 1)]
                for k, operand_index in enumerate((0, 2, 3)):
                    # The table holds four iterations; signed increments continue it.
                    fields[k] += self.steps[operand_index][1] * index if index > 3 else self.steps[operand_index][index]
                to = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), fields[0] & 127, False)
                if (not 0 <= fields[0] < 128 or min(fields[1:]) < 0 or max(fields[1:]) > 63 or to[0] != to_bank or
                        to_bank == 'internal' and to[1] > 2):
                    raise ShaderError('VPCK repeat leaves the register file')
                self.vpck(single & ~(127 << 21 | 63 << 8 | 63 << 1) | fields[0] << 21 | fields[1] << 8 | fields[2] << 1)
            return
        if normalized and bits(word, 37, 34):
            return self.vpck_u8(word, source, target)
        if (source, target) not in ((F16, F16), (F16, F32), (F32, F16), (F32, F32), (F32, S16), (F32, U16), (U16, U16)):
            raise ShaderError(f'VPCK {FORMATS[source]} to {FORMATS[target]} is not implemented')
        dest = operand(DEST_BANKS, word >> 51 & 1, bits(word, 33, 32), bits(word, 27, 21), False)
        src1 = operand(SOURCE_BANKS, word >> 49 & 1, bits(word, 31, 30), bits(word, 13, 8), True)
        src2 = operand(SOURCE_BANKS, word >> 48 & 1, bits(word, 29, 28), bits(word, 6, 1), True)
        high = (word >> 7 & 1) if source == F32 else (word >> 1 & 1)
        selectors = [(high << 1) | (word & 1), bits(word, 17, 16), bits(word, 15, 14), bits(word, 20, 19)]
        mask = bits(word, 37, 34)
        if not mask:
            raise ShaderError('VPCK with an empty write mask is not implemented')
        lanes = [lane for lane in range(4) if mask >> lane & 1]
        if source == F32 and target in (S16, U16):
            # Integer packs name their sources in the order of the written lanes: PCSG00568 joins the low and high half of
            # a 32-bit number by two of them, and the second (mask 2) has its source, the high half, in the first selector.
            selectors = [selectors[lanes.index(lane)] if lane in lanes else 0 for lane in range(4)]
        # An F32 internal-register src1 holds four lanes; with an immediate src2 bank
        # the selectors index those lanes and src2 is unused (inferred from the
        # reference translator's operand rule, not hardware-verified).
        four_lanes = source == F32 and src1[0] == 'internal' and src2[0] == 'immediate'
        if 'internal' in (src1[0], src2[0] if source == F32 else None) and not four_lanes:
            raise ShaderError('VPCK internal-register sources are not implemented')
        # Selectors 2-3 read the src2 pair even when both sources name one register:
        # the InitialSetup iris shader copies vin.uv.xy with selectors 0 and 3.
        convert = {(F32, F32): 'psvn::usse_move_f32({})', (F32, F16): 'psvn::usse_pack_f16({})',
                   (F16, F32): 'psvn::usse_unpack_f16({})', (F16, F16): '{}', (U16, U16): '{}',
                   (F32, S16): 'psvn::usse_pack_s16({})', (F32, U16): 'psvn::usse_pack_u16({})'}[source, target]
        if scaled:
            convert = 'psvn::usse_unorm16(psvn::usse_f32({}))'
        values, poisoned = [], []
        for lane in lanes:
            selected = selectors[lane]
            try:
                if four_lanes:
                    value = self.read(src1, selected)
                elif source == F32:
                    value = self.read(src1 if selected < 2 else src2, selected & 1)
                else:
                    value = self.half(src1, (selected,), 0)
            except ShaderError as error:
                # As in F16 VMAD2: an unstored lane whose half must never be observed.
                if target != F16 or dest[0] == 'internal' or not unknown(error):
                    raise
                poisoned.append(lane)
                continue
            values.append(convert.format(value))
        if target == F32:
            if dest[0] != 'internal' and mask & 0b1100:
                raise ShaderError('F32 VPCK writes to Z/W of a unified-store destination are not implemented')
            writes = [f'{self.target(dest, lane)}=v{i}' for i, lane in enumerate(lanes)]
        else:
            if dest[0] == 'internal':
                # An integer in the first register word, which the index and address arithmetic of PCSG00568 reads back as
                # this half. The other half counts as undefined.
                if target != U16 or len(lanes) != 1 or lanes[0] > 1 or poisoned:
                    raise ShaderError(f'VPCK {FORMATS[target]} internal-register destinations are not implemented')
                self.block(values, [f'{self.target(dest, 0)}=v0{"<<16" if lanes[0] else ""}'])
                self.poisoned.add((*self.place(dest, 0), 1 - lanes[0]))
                return
            writes = self.half_writes(dest, [lane for lane in lanes if lane not in poisoned], poisoned)
        self.block(values, writes)


# VTST and VTSTMSK results by [AND][zero test][sign test].
TESTS = {(1, 2, 0): '!=', (1, 2, 1): '<', (1, 2, 2): '>', (0, 1, 1): '<=', (0, 1, 2): '>='}
# VDUAL operations by [vec3 extension or dual_op2 extension][3-bit operation]; the first
# operation's index 0 is VMAD, the second's is undefined. Info: (sources, vector load, vector store).
DUAL_OPERATIONS = ('VMAD', 'VDP', 'VSSQ', 'VMUL', 'VADD', 'VMOV', 'FRSQ', 'FRCP',
                   'FMAD', 'FADD', 'FMUL', 'FSUBFLR', 'FEXP', 'FLOG', None, None)
DUAL_INFO = {'VMAD': (3, True, True), 'FMAD': (3, False, False), 'VDP': (2, True, False), 'VSSQ': (1, True, False), 'VMUL': (2, True, True), 'VADD': (2, True, True),
             'VMOV': (1, True, True), 'FRSQ': (1, False, False), 'FRCP': (1, False, False),
             'FADD': (2, False, False), 'FMUL': (2, False, False), 'FEXP': (1, False, False), 'FLOG': (1, False, False)}
# VDUAL source swizzles by (vec4 form, extension bit). The vec4 standard table shares its
# first twelve rows with VMAD's and ends in constant broadcasts; the vec3 rows name three
# lanes (None: lane W is never read there). Decoded from the reversed SGX encoding;
# inferred, not hardware-verified beyond Paf's data flow.
_C = {c: (c, c, c, c) for c in '0h12'}
DUAL_SWIZZLES = {
    (True, False): VEC4_SWIZZLES[0][:12] + (_C['0'], _C['h'], _C['1'], _C['2']),
    (True, True): VEC4_SWIZZLES[1][:11] + ((Z, W, Z, W), (Y, Z, X, Z), (X, X, Y, Y), (X, Z, W, W), (X, Y, Z, '1')),
    (False, False): tuple(s + (None,) for s in (
        (X, X, X), (Y, Y, Y), (Z, Z, Z), (W, W, W), (X, Y, Z), (Y, Z, W), (X, X, Y), (X, Y, X), (Y, Y, X), (Y, Y, Z),
        (Z, X, Y), (X, Z, Y), ('0',) * 3, ('h',) * 3, ('1',) * 3, ('2',) * 3)),
    (False, True): tuple(s + (None,) for s in (
        (X, Y, Y), (Y, X, Y), (X, X, Z), (Y, X, X), (X, Y, '0'), (X, '1', '0'), (X, Z, Y), (Y, Z, X), (Z, Y, X),
        (Z, Z, Y), (X, Y, '1'))),
}
# Source slots: 'U' unified store, 0-2 internal-register operands GPI0-GPI2.
DUAL_FIRST_LAYOUTS = {(1, 0): ('U',), (1, 1): (0,), (1, 2): (1,), (1, 3): (2,),
                      (2, 0): ('U', 1), (2, 1): (0, 'U'), (2, 2): (0, 1),
                      (3, 0): ('U', 1, 2), (3, 1): (0, 'U', 2), (3, 2): (0, 1, 'U'), (3, 3): (0, 1, 2)}
DUAL_SECOND_LAYOUTS = {(1, 1, 0): (0,), (1, 1, 1): ('U',), (1, 1, 2): ('U',), (1, 1, 3): ('U',),
                       (1, 2, 0): (0, 1), (1, 2, 1): ('U', 1), (1, 2, 2): (0, 'U'), (1, 2, 3): (1, 'U'),
                       (2, 1, 0): (0,), (2, 1, 1): (1,), (2, 1, 2): ('U',),
                       (1, 3, 0): (0, 1, 2), (1, 3, 1): ('U', 1, 2), (1, 3, 2): (0, 'U', 2), (1, 3, 3): (0, 'U', 1),
                       (2, 2, 0): (0, 2), (2, 2, 1): (1, 2), (2, 2, 2): (2, 'U'),
                       (3, 1, 0): (0,), (3, 1, 1): (1,), (3, 1, 2): (2,), (3, 1, 3): ('U',)}


NEIGHBOUR_END = '    if(psvn::usse_neighbour_done)return;'


def unpredicated(predicate):
    if predicate:
        raise ShaderError(f'predicate {predicate} requires predicate registers, which are not implemented')


def phase(word):
    """The single-phase PHAS form: immediate, no following phase. Wait condition
    and temporary count are scheduling and allocation hints."""
    return (bits(word, 63, 52) == 0xfa4 and bits(word, 51, 48) == 0b0100 and not word >> 55 & 1
            and not bits(word, 47, 43) and not bits(word, 31, 0))


def nop(word):
    return word >> 59 == 0b11111 and not bits(word, 54, 52) and bits(word, 40, 38) == 0b101



def without_identity(data):
    """A GXP image without its two GUIDs (header words 3 and 4): compiling the same program again changes only those."""
    return data[:12] + bytes(8) + data[20:]


STREAM_LIMIT = 64 << 20


def inflate(data, bits):
    """The deflate stream at the start of `data`, or nothing if it is not a whole one within the size limit."""
    stream = zlib.decompressobj(bits)
    try:
        text = stream.decompress(data, STREAM_LIMIT)
    except zlib.error:
        return b''
    return text if stream.eof else b''


def psarc_files(view):
    """The files of a PlayStation archive, the package format that libfios2 dearchives."""
    major, _, method, table, stride, count, block, flags = struct.unpack_from('>HH4sIIIII', view, 4)
    # A flag 4 table is encrypted, and only the lzma form of the format is another method.
    if major != 1 or method != b'zlib' or flags & 4 or stride != 30 or not block or not 32 + stride * count <= table <= len(view):
        return
    width = next(size for size in range(1, 5) if 256 ** size >= block)
    sizes = view[32 + stride * count:table]
    for index in range(count):
        entry = view[32 + stride * index:32 + stride * (index + 1)]
        part, left, at = (int.from_bytes(entry[a:b], 'big') for a, b in ((16, 20), (20, 25), (25, 30)))
        if left > STREAM_LIMIT:
            continue
        parts = []
        while left:
            stored = int.from_bytes(sizes[part * width:(part + 1) * width], 'big') or block
            data, size = view[at:at + stored], min(block, left)
            parts.append(data if stored == size else inflate(data, 15))
            if len(parts[-1]) != size:
                break
            at, part, left = at + stored, part + 1, left - size
        if not left:
            yield b''.join(parts)


def packed_streams(view, depth=3):
    """`view` and everything inside it that a PSARC, ZIP or GZIP container packs, down to `depth` containers."""
    yield view
    if not depth:
        return
    if view[:4] == b'PSAR' and len(view) >= 32:
        inner = psarc_files(view)
    else:
        inner = (inflate(view[match.start():match.start() + STREAM_LIMIT], 31) if match[0][0] == 0x1f else zip_member(view, match.start())
                 for match in re.finditer(rb'\x1f\x8b\x08[\0-\x1f]|PK\x03\x04', view))
    for data in inner:
        if data:
            yield from packed_streams(data, depth - 1)


def zip_member(view, at):
    """The file of a local ZIP header, if deflated; a stored one is found where it is."""
    if at + 30 > len(view):
        return b''
    method, name, extra = (struct.unpack_from('<H', view, at + offset)[0] for offset in (8, 26, 28))
    start = at + 30 + name + extra
    return inflate(view[start:start + STREAM_LIMIT], -15) if method == 8 else b''


def discover_files(directories, modules=()):
    """Every distinct valid GXP image in the files below `directories`, packed or not, and packed in `modules`, in a stable order."""
    found = {}

    def scan(view):
        for match in re.finditer(b'GXP\0', view):
            at = match.start()
            if at + 12 > len(view):
                continue
            size = struct.unpack_from('<I', view, at + 8)[0]
            if size > 1024 * 1024 or at + size > len(view):
                continue
            data = bytes(view[at:at + size])
            try:
                validate_image(data)
            except ShaderError:
                continue
            data = without_identity(data)
            found.setdefault(hashlib.sha256(data).hexdigest(), data)

    for image in modules:
        for index, stream in enumerate(packed_streams(image)):
            if index:
                scan(stream)
    for path in sorted((path for directory in directories for path in Path(directory).rglob('*') if path.is_file()), key=aot_cache.path_order):
        if not path.stat().st_size:
            continue
        with path.open('rb') as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as view:
            for stream in packed_streams(view):
                scan(stream)
    return [found[key] for key in sorted(found)]


def discover(modules):
    """Every distinct valid GXP image in file-backed module segments, at its first address."""
    found = {}
    for image, metadata in modules:
        for segment in metadata['segments']:
            view = memoryview(image)[segment['offset']:segment['offset'] + segment['filesz']]
            for match in re.finditer(b'GXP\0', view):
                if match.start() % 4:
                    continue
                try:
                    data, record = module_program([(image, metadata)], segment['address'] + match.start())
                    validate_image(data)
                except ShaderError:
                    continue
                found.setdefault(record['sha256'], (data, record))
    return list(found.values())

# Exact encodings of earlier audited fixtures, kept until VMOV and V32NMAD
# are decoded generically.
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


# Bit 11 marks fragment programs with non-dependent texture reads: across the 130
# firmware GXP images it is set exactly when a texture unit nibble has its
# non-dependent bit and a fragment input descriptor queries a texture.
ALLOWED_FLAGS = 0x1 | 0x4 | 0x8 | 0x800 | 0x1000 | 0x10000 | 0x80000 | 0x100000
FLAG_NAMES = {1: 'per-instance mode', 3: 'discard', 4: 'depth replace', 5: 'sprite coordinates', 6: 'native color',
              7: 'fragment color input', 8: '2x MSAA native color', 9: '4x MSAA native color', 14: 'buffer store',
              17: 'index input', 18: 'instance input'}


def containers(data):
    """GXP SA containers: (index, unknown, base SA word, size in words)."""
    start, count = 0x94 + struct.unpack_from('<I', data, 0x94)[0], struct.unpack_from('<I', data, 0x90)[0]
    if start < (0x98 if data[5] == 4 else 0x9c) or start % 4 or start + 8 * count > len(data):
        raise ShaderError('invalid GXP container table range')
    return [struct.unpack_from('<4H', data, start + 8 * i) for i in range(count)]


def uniform_buffer_modes(data):
    """Where a program finds its uniform buffers, two bits each at +0x18, by index (14 is the default buffer): 1 the driver
    copies it into its SA container, 2 the program reads it from memory, 3 the default buffer when only its start is in SA."""
    word = struct.unpack_from('<I', data, 0x18)[0]
    return {index: word >> 2 * index & 3 for index in range(16) if word >> 2 * index & 3}


def resident_words(data, modes):
    """The SA words the driver fills with buffers: their containers follow each other from the first word."""
    total = 0
    for index, _, base, size in sorted((entry for entry in containers(data) if entry[0] < 15), key=lambda entry: entry[2]):
        if not modes.get(index, 0) & 1 or base != total or not size:
            raise ShaderError('unsupported uniform buffer containers')
        total += size
        modes = {other: mode for other, mode in modes.items() if other != index}
    # Programs without other buffers may leave out the container of the default one.
    if any(mode & 1 and index != 14 for index, mode in modes.items()):
        raise ShaderError('a uniform buffer in SA has no container')
    return total if 14 not in modes else total or struct.unpack_from('<I', data, 0x64)[0]


def literal_words(data, secondary):
    """Constant SA words: each literal names an offset into container 16, or else
    container 19 (data), and the raw 32-bit value the driver loads there."""
    count = struct.unpack_from('<I', data, 0x70)[0]
    if not count:
        return {}
    start = 0x74 + struct.unpack_from('<I', data, 0x74)[0]
    if start < 0x98 or start % 4 or start + 8 * count > len(data):
        raise ShaderError('invalid GXP literal table range')
    table = containers(data)
    base = [entry for entry in table if entry[0] == 16] or [entry for entry in table if entry[0] == 19]
    if len(base) != 1:
        raise ShaderError('GXP literals without a unique literal container')
    _, _, origin, size = base[0]
    words = {}
    for i in range(count):
        offset, value = struct.unpack_from('<II', data, start + 8 * i)
        if offset >= size or origin + offset >= secondary or origin + offset in words:
            raise ShaderError('GXP literal outside its container')
        words[origin + offset] = value
    return words


def sampler_components(data):
    """The component count of each sampler parameter, by texture unit."""
    start, result = 0x28 + struct.unpack_from('<I', data, 0x28)[0], {}
    for index in range(struct.unpack_from('<I', data, 0x24)[0]):
        kind, _, _, unit = struct.unpack_from('<HHII', data, start + 16 * index + 4)
        if kind & 15 == 2:
            result[unit] = kind >> 8 & 15
    return result


def dependent_samplers(data, units, secondary, literals=()):
    """Resolve SA addresses statically. Container 19 follows the default uniforms in SA
    (or their SA part when a uniform buffer holds the rest); each dependent sampler's four
    driver-written state words sit at the container offsets the sampler table gives,
    apart from literals (SA indices `literals`) and other samplers."""
    def u32(field):
        return struct.unpack_from('<I', data, field)[0]

    def table(field, fmt):
        start, count, stride = field + u32(field), u32(field - 4), struct.calcsize(fmt)
        if start < (0x98 if data[5] == 4 else 0x9c) or start % 4 or start + count * stride > len(data):
            raise ShaderError('invalid dependent sampler table range')
        return [struct.unpack_from(fmt, data, start + i * stride) for i in range(count)]

    expected = {i for i in range(16) if units >> (4 * i) & 2}
    if u32(0x88) or u32(0x80) != 4 * len(expected):
        raise ShaderError('unsupported SA layout for dependent texture reads')
    table_ = containers(data)
    buffers = [entry for entry in table_ if entry[0] < 15]
    resources = [entry for entry in table_ if entry[0] == 19]
    visible = sum(entry[3] for entry in buffers)
    if (len(resources) != 1 or len(buffers) + len(resources) != len(table_) or
            any(entry[1] for entry in buffers) or resources[0][1:3] != (0, visible)
            or visible + resources[0][3] > secondary):
        raise ShaderError('unsupported dependent sampler container layout')
    size = resources[0][3]
    mapping = table(0x84, '<HH')
    result, taken = {}, set(literals)
    for index in range(0, len(mapping), 4):
        resource, offset = mapping[index]
        words = set(range(visible + offset, visible + offset + 4))
        if (resource % 4 or resource // 4 not in expected or offset + 4 > size or words & taken or
                mapping[index:index + 4] != [(resource + j, offset + j) for j in range(4)]):
            raise ShaderError('invalid dependent sampler mapping')
        taken |= words
        result[visible + offset] = resource // 4
        expected.remove(resource // 4)
    return result


def primary_program(data):
    validate_image(data)

    def u32(offset):
        return struct.unpack_from('<I', data, offset)[0]

    flags = u32(0x14)
    fragment = bool(flags & 1)
    # Flags 2, 12, 16, 19 and 20 appear in audited programs without an effect
    # on primary execution. Per-instance mode (bit 1): SceGxm 3.74
    # 0x81013e98 reads it with a vertex program's secondary program end (+0x4c), so it places
    # the SA update program per instance; a fragment program has it with such a program too. A non-instanced draw has one instance
    # (instanced streams stop), and the update program already runs before each
    # primary on its own SA copy. Every other flag stops.
    # Native color programs (bit 6, SceGxm 3.74 0x81013270) with the fragment color input
    # (bit 7, 0x8101327c) find the pixel's stored U8x4 color in O0 and leave their result
    # there; the patcher appends no conversion or blending. Bit 13 only selects the pass
    # type and whether the MSAA mode keys the variant (0x81016d94, 0x81017170).
    native = fragment and flags & 0x20c0 == 0x20c0
    allowed = ALLOWED_FLAGS | 0x2 | (0x20c0 if native else 0)
    if flags & ~allowed:
        raise ShaderError('unsupported GXP program flags: ' + ', '.join(
            FLAG_NAMES.get(bit, f'bit {bit}') for bit in range(32) if (flags & ~allowed) >> bit & 1))
    # A default buffer longer than its SA container comes with exactly one uniform buffer table entry in
    # all 130 firmware images: the program loads the rest through a base address in container 19.
    # The buffers read from memory only have an entry each: up to four in the vertex programs of PCSG00568.
    modes = uniform_buffer_modes(data)
    indexed = [index for index, mode in modes.items() if mode == 2]
    partial = modes.get(14) == 3
    if (any(u32(p) for p in (0x50, 0x54, 0x58)) or 15 in modes or 14 in indexed or indexed and fragment or
            any(mode == 3 and index != 14 for index, mode in modes.items()) or partial and len(modes) > 1 or
            u32(0x78) != len(indexed) + partial):
        raise ShaderError('unsupported buffer or scratch state')
    # Texture units, four bits each: 1 non-dependent (fetched by the input iterator), 2 dependent.
    units = u32(0x1c) | u32(0x20) << 32
    if units & 0xcccccccccccccccc:
        raise ShaderError('unknown GXP texture unit flags')
    dependent = units & 0x2222222222222222
    if bool(dependent) != bool(u32(0x80)):
        raise ShaderError('dependent texture reads disagree with sampler table')
    if bool(units & 0x1111111111111111) != bool(flags & 0x800) or (units & 0x1111111111111111 and not fragment):
        raise ShaderError('non-dependent texture units disagree with program flag bit 11')
    # A program that discards has two phases: the first computes the alpha test and ends with the depth feedback.
    if struct.unpack_from('<H', data, 0x3a)[0] != (2 if flags & 8 else 1) or flags & 8 and (not fragment or native):
        raise ShaderError('USSE phases other than one, or two with discard, are not implemented')
    updates = u32(0x44)
    update_start = 0x48 + u32(0x48)
    if updates and (not 1 <= updates <= 4096 or update_start % 4 or
                    not 0x98 <= update_start <= len(data) - 8 * updates):
        raise ShaderError('invalid secondary USSE program range')
    primary, secondary = struct.unpack_from('<HH', data, 0x30)
    varying = 0x2c + u32(0x2c)
    if native and (data[varying + 10], data[varying + 11]) != (7, 4):
        raise ShaderError('native color output other than U8x4 is not implemented')
    outputs = int(native) if fragment else data[varying + 19]
    count = u32(0x3c)
    start = 0x40 + u32(0x40)
    # A program for draws without a color has no registers and only ends (PCSG00568).
    empty = fragment and not primary and count == 1 and not updates and not u32(0x70)
    if not 1 - empty <= primary <= 128 or max(secondary, outputs) > 128 or not 1 <= count <= 4096:
        raise ShaderError('unsupported register count or instruction count')
    if start % 4:
        raise ShaderError('unaligned primary USSE code')

    uniforms = block = u32(0x64)
    buffer, bases = None, {}
    if any(index != 14 for index in modes):
        # The draw supplies every resident buffer in the order of its container, the default one among them.
        uniforms = block = resident_words(data, modes)
    if indexed:
        # A table entry gives the word of container 19 that the driver fills with the buffer's address plus a base,
        # four bytes less than the buffer: a load without MOE expansion adds them back (see Lowering.ldr).
        entry = 0x7c + u32(0x7c)
        resources = [entry for entry in containers(data) if entry[0] == 19]
        if len(resources) != 1 or entry % 4 or entry + 8 * len(indexed) > len(data):
            raise ShaderError('unsupported uniform buffer table')
        for index, register, base in (struct.unpack_from('<HHI', data, entry + 8 * i) for i in range(len(indexed))):
            place = resources[0][2] + register
            if index not in indexed or register >= resources[0][3] or place >= secondary or place in bases or dependent:
                raise ShaderError('unsupported uniform buffer layout')
            bases[place] = (index, base)
        if sorted(index for index, _ in bases.values()) != indexed or any(index not in spirv.buffer_offsets(data)[0] for index in indexed):
            raise ShaderError('unsupported uniform buffer layout')
    elif partial:
        entry = 0x7c + u32(0x7c)
        if entry % 4 or entry + 8 > len(data):
            raise ShaderError('invalid GXP uniform buffer table range')
        resident, register, base = struct.unpack_from('<HHI', data, entry)
        table = containers(data)
        default = [entry for entry in table if entry[0] == 14]
        resources = [entry for entry in table if entry[0] == 19]
        if (resident != 14 or len(default) != 1 or len(resources) != 1 or default[0][1:3] != (0, 0)
                or not 0 < default[0][3] < uniforms or register >= resources[0][3]):
            raise ShaderError('unsupported default uniform buffer layout')
        block = default[0][3]
        buffer = (resources[0][2] + register, base, uniforms)
    literals = literal_words(data, secondary)
    if any(index < block for index in literals):
        raise ShaderError('GXP literal overlaps the default uniforms')
    samplers = dependent_samplers(data, units, secondary, literals) if dependent else {}
    if buffer and any(start <= buffer[0] < start + 4 for start in samplers):
        raise ShaderError('the uniform buffer base register overlaps sampler state')
    private = bool(updates or literals or buffer or bases)
    if samplers and not private:
        secondary = uniforms  # arithmetic sees uniforms only, never texture control words
    lowering = Lowering(primary, secondary, outputs)
    lowering.samplers = dict(samplers)
    lowering.uniform_words = block
    lowering.known = {('sa', index): value for index, value in literals.items()}
    lowering.sampler_components = sampler_components(data) if samplers else {}
    if native:
        lowering.defined.add(('out', 0))
    if flags & 8:
        lowering.discard = [uniforms]
    if samplers:
        lowering.sa_reserved = {start + k for start in samplers for k in range(4)}
    lowering.uniform_buffers = bases
    if any(register < block or register in literals for register in bases):
        raise ShaderError('the uniform buffer address overlaps uniforms or literals')
    if buffer:
        lowering.buffer = buffer
        lowering.sa_reserved.add(buffer[0])
    update_lines = []
    if private:
        # The draw supplies the default uniforms. Literals and the SA update program,
        # which runs before the primary program and reads only SA words, complete a
        # private SA copy. Recomputing that pure function per invocation is equivalent.
        if block > secondary:
            raise ShaderError('default uniforms exceed the SA file')
        lowering.sa_name, lowering.sa_written = 'sx', block
        lowering.defined |= {('sa', index) for index in (*literals, *bases)}
        update_lines = [f'    sx[{index}]=0x{value:08x}u;' for index, value in sorted(literals.items())]
        update_lines += [f'    sx[{register}]=psvn::usse_uniform_buffer({index})+0x{base:08x}u;' for register, (index, base) in bases.items()]
    if updates:
        lowering.updating = True
        for index in range(updates):
            word = struct.unpack_from('<Q', data, update_start + index * 8)[0]
            try:
                lower(lowering, word, index, updates, True, primary, secondary, 0)
            except ShaderError as exc:
                raise ShaderError(f'{opcode_name(word)} {word:#018x} at secondary[{index}] '
                                  f'(GXP+{update_start + 8 * index:#x}): {exc}') from None
        lowering.updating, lowering.steps = False, UNIT_STEPS
        # Temporaries and internal registers do not survive into the primary program.
        lowering.defined = {entry for entry in lowering.defined if entry[0] in ('sa', 'out')}
        update_lines, lowering.lines = update_lines + lowering.lines, []
    for index in range(count):
        word = struct.unpack_from('<Q', data, start + index * 8)[0]
        try:
            lower(lowering, word, index, count, fragment, primary, secondary, outputs)
        except ShaderError as exc:
            raise ShaderError(f'{opcode_name(word)} {word:#018x} at primary[{index}] '
                              f'(GXP+{start + 8 * index:#x}): {exc}') from None
    if lowering.discard and (len(lowering.discard) != 2 or lowering.discard[1] + 2 >= count):
        raise ShaderError('a program with discard lacks its two phases')
    if lowering.waiting or lowering.used_samplers != set(samplers.values()):
        raise ShaderError('incomplete dependent texture reads')
    # A fragment program may leave lanes of its F16x4 result (two PA registers from the varyings' output
    # start, lane = 2 * register + half) undefined; the draw stops unless its color mask discards them.
    undefined = 0
    if fragment and not native:
        color = data[44 + u32(44) + 8] if u32(44) else 0
        for bank, index, half in list(lowering.poisoned):
            if bank == 'pa' and color <= index < color + 2:
                undefined |= 1 << (2 * (index - color) + half)
                lowering.poisoned.discard((bank, index, half))
    # No other register outlives the program: SA is a private copy, and only a vertex program's outputs are results.
    if any(bank == 'out' for bank, _, _ in lowering.poisoned):
        raise ShaderError('the program ends with a half computed from an undefined register')
    lines = (['    bool p[4]{};'] if lowering.predicates else []) + \
        (['    uint32_t fi[16]{};'] if lowering.internal else []) + \
        (['    uint32_t ix[3]{};'] if lowering.index_registers else []) + \
        ([f'    uint32_t r[{lowering.temps}]{{}};'] if lowering.temps else [])
    if lowering.buffer_read:
        update_lines.insert(0, f'    sx[{buffer[0]}]=0x{buffer[1]:08x}u;')
    if private:
        lines += [f'    uint32_t sx[{secondary}]{{}};',
                  f'    for(unsigned i=0;i<{block};i++)sx[i]=sa[i];' if block else '    (void)sa;',
                  *update_lines]
        # The draw supplies the default uniform buffer only.
        return (primary, uniforms, outputs, undefined), lines + lowering.lines
    lines += lowering.lines
    # Some programs reserve SA space without a default buffer and never read it.
    used_secondary = secondary if lowering.secondary_read or uniforms else 0
    return (primary, used_secondary, outputs, undefined), lines


def lower(lowering, word, index, count, fragment, primary, secondary, outputs):
    lowering.last = index == count - 1
    if not lowering.updating:
        lowering.merge(index)
    if bits(word, 63, 56) == 0xfa and bits(word, 53, 52) == 1:
        return lowering.smlsi(word)
    # SMLSI steps move operands of repeated instructions only: VMOV applies them, a repeated VDP stops there, and the
    # other instructions either have no repeat field or stop when it is set.
    if word >> 59 == 0b11111 and not bits(word, 54, 52) and not bits(word, 40, 39):
        return lowering.branch(word, index, count)
    if word >> 59 == 0b01001:
        return lowering.vtst(word)
    if word >> 60 == 0b0010:
        return lowering.vdual(word)
    if word >> 59 == 0b01111:
        return lowering.vtstmsk(word)
    # WDF on DRC0 or DRC1 (bits 33-32). Bit 43 is NOSCHED, a scheduling hint at the
    # same position as in the DEPTHF special form.
    if word & ~(1 << 43 | 3 << 32) == 0xf920000000000000:
        return lowering.wait(bits(word, 33, 32))
    if word >> 59 == 0b11100 and lowering.samplers:
        return lowering.smp(word)
    if word >> 59 == 0b11101:
        return lowering.ldr(word)
    if bits(word, 63, 53) == 0xfca >> 1:
        return lowering.limm(word)
    if word >> 59 == 0b10101:
        return lowering.mad_i32(word)
    if word >> 59 == 0b10100:
        return lowering.mad_i16(word)
    if word >> 59 == 0b11010:
        return lowering.mad2_i32(word)
    if lowering.discard is not None and not lowering.updating and lowering.discarded(word, index):
        return
    if index == 0 and phase(word):
        return
    if phase(word) or word >> 52 == 0xfa4:
        raise ShaderError('PHAS forms other than a leading single phase are not implemented')
    if nop(word):
        return
    if not fragment and index == count - 1 and word == 0xfb275000a0200000:
        return  # EMIT, one completed vertex. The caller receives its output registers.
    top = word >> 59
    if top == 0b00000:
        return lowering.vmad2(word)
    if top == 0b00011:
        return lowering.vmad(word) if word >> 53 & 1 else lowering.vdp(word)
    if top == 0b00110:
        return lowering.vcomp(word, index == count - 1)
    if top == 0b01000:
        return lowering.vpck(word)
    if top in (0b10000, 0b10010):
        return lowering.sop2(word, top == 0b10010)
    if 0b01010 <= top <= 0b01110:
        return lowering.vbw(word, index == count - 1)
    # The exact-encoding fixtures name the SA file directly and bypass definition tracking.
    fixtures = not lowering.updating and lowering.steps == UNIT_STEPS and lowering.sa_name == 'sa' and not lowering.waiting and not lowering.poisoned
    operations = None
    if top == 0b00111:
        if fixtures:
            operations = fragment_move(word, primary, secondary) if fragment else vertex_move(word, primary, secondary, outputs)
        if operations is None:
            return lowering.move(word, index == count - 1)
    elif top == 0b00001 and not fragment and fixtures:
        operations = vertex_mul(word, primary, outputs)
    if operations is None and top in (0b00001, 0b00010):
        return lowering.vnmad(word)
    if operations is None:
        raise ShaderError('instruction form is not implemented')
    lowering.secondary_read |= any('sa[' in line for line in operations)
    for line in operations:
        for bank in ('out', 'pa'):
            if line.startswith(f'    {bank}['):
                lowering.defined.add((bank, int(line[len(bank) + 5:line.index(']')])))
    lowering.lines += operations


def blocked_source(entries, name='register_blocked_gxp'):
    """Register discovered GXP images that stop preparation, with their reason."""
    source = ['#include <psvn/gxm.hpp>', f'void {name}(psvn::Gxm& gxm){{']
    for index, (data, reason) in enumerate(entries):
        data = without_identity(data)
        text = reason.replace('\\', '\\\\').replace('"', '\\"')
        source += [f'    static constexpr uint8_t image{index}[]={{' + ','.join(map(str, data)) + '};',
                   f'    gxm.blocked.push_back({{image{index},"{text}"}});']
    return '\n'.join(source + ['}']) + '\n'


def batch_source(name, images):
    """One translation unit that registers `images`, lowered or blocked with their reason, and the blocked reasons."""
    source, calls, blocked = [], [], []
    for data in images:
        try:
            symbol, text = generate(data)
        except ShaderError as exc:
            blocked.append((data, str(exc)))
            continue
        source.append(text)
        calls.append(f'    {symbol}(gxm);')
    source.append(blocked_source(blocked, f'{name}_blocked'))
    source.append('\n'.join([f'void {name}(psvn::Gxm& gxm){{', *calls, f'    {name}_blocked(gxm);', '}']) + '\n')
    return ''.join(source), [reason for _, reason in blocked]


def generate(data):
    data = without_identity(data)
    registers, operations = primary_program(data)
    symbol = 'register_gxp_' + hashlib.sha256(data).hexdigest()
    # The same program for the GPU renderer (D49); one without a SPIR-V form stays on the software renderer.
    try:
        vulkan = ['    static constexpr uint8_t vulkan[]={' + ','.join(map(str, spirv.program(data, registers, operations))) + '};']
    except spirv.Unsupported:
        vulkan = []
    source = ['#include <psvn/gxm.hpp>', '#include <bit>',
              f'static void {symbol}_primary(std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){{',
              *operations, '}', f'void {symbol}(psvn::Gxm& gxm){{',
              '    static constexpr uint8_t image[]={' + ','.join(map(str, data)) + '};',
              *vulkan,
              '    gxm.shaders.push_back({image,' + ','.join(map(str, registers[:3])) +
              f',{symbol}_primary,{registers[3]}' + (',vulkan' if vulkan else '') + '});', '}']
    if any('psvn::usse_sample_2d(' in line for line in operations):
        source.insert(2, 'namespace psvn {std::array<uint32_t,2> usse_sample_2d(unsigned,uint32_t,uint32_t);}')
    # Host operations added after the shared GXM header keep their declarations here.
    for name, declaration in (
            ('usse_sample_2d_replaced', 'std::array<uint32_t,2> usse_sample_2d_replaced(unsigned,uint32_t,uint32_t,uint32_t);'),
            ('usse_sample_2d_f32', 'std::array<uint32_t,4> usse_sample_2d_f32(unsigned,uint32_t,uint32_t);'),
            ('usse_sample_2d_f32_replaced', 'std::array<uint32_t,4> usse_sample_2d_f32_replaced(unsigned,uint32_t,uint32_t,uint32_t);'),
            ('usse_gather_2d', 'std::array<uint32_t,4> usse_gather_2d(unsigned,uint32_t,uint32_t);'),
            ('usse_gather_2d_f32', 'std::array<uint32_t,6> usse_gather_2d_f32(unsigned,uint32_t,uint32_t);'),
            ('usse_sample_cube', 'std::array<uint32_t,2> usse_sample_cube(unsigned,uint32_t,uint32_t,uint32_t);'),
            ('usse_sample_cube_f32', 'std::array<uint32_t,4> usse_sample_cube_f32(unsigned,uint32_t,uint32_t,uint32_t);'),
            ('usse_uniform_buffer', 'uint32_t usse_uniform_buffer(unsigned);'),
            ('usse_load', 'void usse_load(uint32_t,uint32_t*,unsigned);'),
            ('usse_load_uniform', 'void usse_load_uniform(std::span<const uint32_t>,uint32_t,uint32_t*,unsigned);'),
            ('usse_pack_u16', 'uint32_t usse_pack_u16(uint32_t);'),
            ('usse_indexed', 'uint32_t usse_indexed(std::span<const uint32_t>,uint32_t,unsigned,unsigned,unsigned);'),
            ('usse_offset', 'uint32_t usse_offset(uint32_t);'),
            ('usse_pack_s16', 'uint32_t usse_pack_s16(uint32_t);'),
            ('usse_kill', 'bool usse_kill();'),
            ('usse_dot_f32', 'uint32_t usse_dot_f32(unsigned,uint32_t,uint32_t,uint32_t,uint32_t,'
                             'uint32_t,uint32_t,uint32_t,uint32_t);'),
            ('usse_rcp_f32', 'uint32_t usse_rcp_f32(uint32_t);'), ('usse_rsq_f32', 'uint32_t usse_rsq_f32(uint32_t);'),
            ('usse_mul_f32', 'uint32_t usse_mul_f32(uint32_t,uint32_t);'),
            ('usse_log_f32', 'uint32_t usse_log_f32(uint32_t);'), ('usse_exp_f32', 'uint32_t usse_exp_f32(uint32_t);'),
            ('usse_round_f16', 'uint16_t usse_round_f16(double);'), ('usse_round_f32', 'uint32_t usse_round_f32(double);')):
        if any(f'psvn::{name}(' in line for line in operations):
            source.insert(2, f'namespace psvn {{{declaration}}}')
    if any('std::min(' in line or 'std::max(' in line for line in operations):
        source.insert(1, '#include <algorithm>')
    if any('std::floor(' in line for line in operations):
        source.insert(1, '#include <cmath>')
    return symbol, '\n'.join(source) + '\n'
