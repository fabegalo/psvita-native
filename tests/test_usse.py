"""Offline USSE lowering contracts that stop before any C++ is generated."""
from pathlib import Path
import re
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import make_shader_fixture as fx
import spirv
import usse

PHASE = fx.PHASE
WDF = 0xf920000000000000


def sample(dest, drc=0, f16_coordinates=False):
    """SMP2D of unit 0 (SA2-5) at PA0/1, implicit LOD, F16.rgba into temporaries."""
    return ((28 << 59) | (1 << 48) | (2 << 46) | (1 << 42) | (int(f16_coordinates) << 35) | (1 << 34) |
            (drc << 32) | (14 << 28) | (dest << 21) | (1 << 7))


def fragment(words):
    data = fx.fixture(0x181001, 2, 6, 0, words)
    return fx.tables(data, 2, units=2, containers=[(14, 0, 0, 2), (19, 0, 2, 4)])


class VulkanForm(unittest.TestCase):
    """The SPIR-V form of the same lowered program (D49)."""

    def program(self, words):
        data = fragment(words)
        return spirv.program(data, *usse.primary_program(data))

    def test_program_expands_to_a_spirv_module(self):
        use = fx.vnmad(False, (2, 0), (0, 0), (0, 0), 0b1111)
        packed = self.program([PHASE, sample(0), WDF, use])
        words = struct.unpack(f'<{len(spirv.expand(packed)) // 4}I', spirv.expand(packed))
        self.assertEqual(words[0], 0x07230203)
        opcodes, at = [], 5
        while at < len(words):
            self.assertGreater(words[at] >> 16, 0)
            opcodes.append(words[at] & 0xffff)
            at += words[at] >> 16
        self.assertEqual(at, len(words))
        self.assertEqual((opcodes.count(15), opcodes.count(54), opcodes.count(56)), (1, 1, 1))  # entry point, one function
        self.assertIn(87, opcodes)  # OpImageSampleImplicitLod
        self.assertEqual(packed, self.program([PHASE, sample(0), WDF, use]))

    def test_unknown_operations_have_no_vulkan_form(self):
        data = fragment([PHASE, sample(0), WDF])
        registers, lines = usse.primary_program(data)
        with self.assertRaises(spirv.Unsupported):
            spirv.program(data, registers, [*lines, 'pa[0]=psvn::usse_not_an_operation(pa[1]);'])


class SampleWaits(unittest.TestCase):
    def test_samples_share_a_counter_and_independent_work_may_interleave(self):
        scale = fx.vnmad(True, (2, 0), (2, 0), (3, 0), 3)
        product = fx.vnmad(False, (2, 0), (0, 0), (0, 1), 0b1111)
        _, source = usse.generate(fragment([PHASE, scale, sample(0), sample(2), scale, WDF, product]))
        self.assertEqual(source.count('psvn::usse_sample_2d(0,'), 2)

    def test_sample_destination_is_unusable_before_its_wait(self):
        early = fx.vnmad(False, (2, 0), (0, 0), (0, 0), 0b1111)
        with self.assertRaisesRegex(usse.ShaderError, r'temp\[0\] is used before the WDF'):
            usse.generate(fragment([PHASE, sample(0), early, WDF]))
        with self.assertRaisesRegex(usse.ShaderError, 'WDF without a pending sample'):
            usse.generate(fragment([PHASE, sample(0, drc=1), WDF]))
        with self.assertRaisesRegex(usse.ShaderError, 'incomplete dependent texture reads'):
            usse.generate(fragment([PHASE, sample(0)]))

    def test_replaced_lod_may_be_an_internal_lane(self):
        # InitialSetup: LOD mode 2 with the LOD in i0.x (temporary 124 of the doubled space).
        replaced = sample(0) & ~(1 << 48 | 3 << 28) | 2 << 40 | 124
        internal = fx.vnmad(True, (0, 60), (2, 0), (2, 0), 1, op=1)
        _, source = usse.generate(fragment([PHASE, internal, replaced, WDF]))
        self.assertIn('psvn::usse_sample_2d_replaced(0,pa[0],pa[1],fi[0])', source)
        self.assertIn('usse_sample_2d_replaced(unsigned,uint32_t,uint32_t,uint32_t);}', source)
        with self.assertRaisesRegex(usse.ShaderError, 'replaced LOD with F16 coordinates'):
            usse.generate(fragment([PHASE, internal, replaced | 1 << 35, WDF]))
        with self.assertRaisesRegex(usse.ShaderError, 'reads undefined internal register i0.x'):
            usse.generate(fragment([PHASE, replaced, WDF]))

    def test_f16_coordinates_are_the_halves_of_one_register(self):
        _, source = usse.generate(fragment([PHASE, sample(0, f16_coordinates=True), WDF]))
        self.assertIn('psvn::usse_sample_2d(0,psvn::usse_unpack_f16(pa[0]&0xffffu),'
                      'psvn::usse_unpack_f16(pa[0]>>16))', source)


    def test_a_later_sample_completes_the_earlier_ones_of_the_other_counter(self):
        use = fx.vnmad(False, (2, 0), (0, 0), (0, 1), 0b1111)
        usse.generate(fragment([PHASE, sample(0, drc=1), sample(2), WDF, use]))
        with self.assertRaisesRegex(usse.ShaderError, r'temp\[2\] is used before the WDF'):
            usse.generate(fragment([PHASE, sample(0), sample(2, drc=1), WDF, use]))


class StoredPrograms(unittest.TestCase):
    """Programs that an application keeps in containers."""

    @staticmethod
    def archive(files, block=64):
        """A PSARC of zlib blocks; a block that does not shrink is stored."""
        sizes, body, entries = [], b'', []
        for data in files:
            entries.append((len(sizes), len(data), len(body)))
            for at in range(0, len(data), block):
                part = data[at:at + block]
                packed = min(zlib.compress(part), part, key=len)
                sizes.append(len(packed) % block)
                body += packed
        table = 32 + 30 * len(files) + len(sizes)
        head = b'PSAR' + struct.pack('>HH4sIIIII', 1, 4, b'zlib', table, 30, len(files), block, 0)
        rows = b''.join(bytes(16) + part.to_bytes(4, 'big') + size.to_bytes(5, 'big') + (table + at).to_bytes(5, 'big')
                        for part, size, at in entries)
        return head + rows + bytes(sizes) + body

    def test_discovery_opens_nested_containers_and_ignores_the_compilation_guid(self):
        plain = bytearray(fragment([PHASE, sample(0), WDF]))
        again = bytearray(plain)
        again[12:20] = b'another1'
        other = bytes(fragment([PHASE, sample(2), WDF]))
        gzip = zlib.compressobj(9, zlib.DEFLATED, 31)
        module = bytes(100) + gzip.compress(bytes(8) + other) + gzip.flush() + bytes(100)
        with tempfile.TemporaryDirectory() as directory:
            inner = Path(directory, 'inner.zip')
            with zipfile.ZipFile(inner, 'w', zipfile.ZIP_DEFLATED) as file:
                file.writestr('a.fpo', bytes(plain))
            packed = self.archive([b'text' * 40, inner.read_bytes()])
            inner.unlink()
            Path(directory, 'System.psarc').write_bytes(packed)
            Path(directory, 'loose.bin').write_bytes(bytes(3) + again)
            found = usse.discover_files([directory], [module])
            Path(directory, 'System.psarc').write_bytes(packed[:60])  # a damaged archive holds nothing
            self.assertEqual(usse.discover_files([directory], [module]), [usse.without_identity(data) for data in (other, bytes(plain))])
        self.assertEqual(found, [usse.without_identity(data) for data in (other, bytes(plain))])
        self.assertEqual(usse.generate(bytes(plain)), usse.generate(bytes(again)))


class UpdatePrograms(unittest.TestCase):
    def program(self, updates, primary):
        data = fx.fixture(0x190000, 4, 8, 4, [PHASE, *primary, fx.EMIT])
        return fx.tables(data, 4, updates, [(0, 4.0), (1, 0.5)], containers=[(14, 0, 0, 4), (19, 0, 4, 2)])

    def test_words_past_the_containers_exist_once_written(self):
        pa, sa, out = 2, 3, 1
        copy = fx.vbw(2, (out, 1), (sa, 6), 0, op2=1)
        with self.assertRaisesRegex(usse.ShaderError, r'reads sa\[6\] before the secondary program writes it'):
            usse.generate(self.program([fx.vbw(3, (pa, 3), (pa, 3), 1, rotate=31)], [copy]))
        _, source = usse.generate(self.program([fx.vbw(3, (pa, 6), (pa, 3), 1, rotate=31)], [copy]))
        self.assertIn('sx[6]=v0;', source)
        self.assertIn('out[1]=v0;', source)


class EndFlag(unittest.TestCase):
    def test_end_flag_only_on_the_last_instruction(self):
        move = 0x40840d7ef0198002  # VPCK F16 move with the end flag
        usse.generate(fx.fixture(0x180001, 2, 4, 0, [PHASE, move]))
        with self.assertRaisesRegex(usse.ShaderError, 'VPCK end flag'):
            usse.generate(fx.fixture(0x180001, 2, 4, 0, [PHASE, move, move]))

    def test_dead_f16_lanes_from_undefined_internal_lanes(self):
        # i0.xyz only; F16 PA0-1 = PA * SA + i0 leaves lane W unstored and poisoned.
        internal = fx.vnmad(True, (0, 60), (2, 0), (2, 0), 0b0111, op=1)
        mad = fx.vmad2((2, 0), (1, 0), (3, 0), (0, 60), 0b0101, d=1)
        cover = 0x3800040000000000 | 1 << 55 | 4 << 35 | 2 << 32 | 3 << 30 | 4 << 24
        read = fx.vmad2((2, 0), (1, 0), (2, 0), (3, 0), 0b0101, d=1)

        def program(words):
            return usse.generate(fx.fixture(0x180001, 4, 4, 0, [PHASE, *words]))[1]

        source = program([internal, mad, cover])
        self.assertIn('pa[1]=(pa[1]&0xffff0000u)|v2', source)
        self.assertIn(',0,vulkan});', source)
        # The XYYZ swizzle of a pair at the end of the register file: only W reads past it.
        past = fx.vmad2((2, 0), (1, 0), (3, 1), (2, 1), 0b0101, (4, 5, 4), d=1)
        def generate(secondary, words):
            return usse.generate(fx.fixture(0x180001, 4, secondary, 0, [PHASE, *words]))[1]
        self.assertIn('pa[1]=(pa[1]&0xffff0000u)|v2', generate(3, [past, cover]))
        # Color lanes that read past the file stay undefined, which the draw refuses.
        self.assertRegex(generate(2, [past, cover]), r',3,vulkan\}\);')
        # A fragment result may keep the lane undefined: the draw checks the color mask.
        self.assertIn(',8,vulkan});', program([internal, mad]))
        # A lane computed from an undefined one is undefined too; an F32 result of it stops.
        self.assertIn(',8,vulkan});', program([internal, mad, read]))
        with self.assertRaisesRegex(usse.ShaderError, r'reads pa\[1\], computed from an undefined'):
            program([internal, mad, fx.vnmad(True, (0, 60), (2, 0), (2, 0), 0b0010, op=1)])
        # Other registers do not outlive a fragment program.
        temp = fx.vmad2((0, 0), (1, 0), (3, 0), (0, 60), 0b0101, d=1)
        self.assertIn(',0,vulkan});', program([internal, temp]))

    def test_vbw_end_flag_only_on_the_last_instruction(self):
        move = fx.vbw(2, (1, 0), (2, 0), 0, op2=1) | 1 << 50
        usse.generate(fx.fixture(0x190000, 4, 0, 4, [PHASE, move]))
        with self.assertRaisesRegex(usse.ShaderError, 'VBW end flag before the last'):
            usse.generate(fx.fixture(0x190000, 4, 0, 4, [PHASE, move, move]))

    def test_f16_vmov_copies_halves_and_ends_last(self):
        # VMOV.F16 PA0 <- SA0.xxxx, mask bit 0 (X/Y), with the end flag.
        move = 0x3800040000000000 | 1 << 55 | 1 << 50 | 2 << 32 | 3 << 30 | 1 << 24
        _, source = usse.generate(fx.fixture(0x180001, 2, 4, 0, [PHASE, move]))
        self.assertRegex(source, r'v0=\(s[ax]\[0\]&0xffffu\);')
        self.assertRegex(source, r'v1=\(s[ax]\[0\]&0xffffu\);')
        self.assertIn('pa[0]=v0|(v1<<16)', source)
        with self.assertRaisesRegex(usse.ShaderError, 'VMOV end flag before the last'):
            usse.generate(fx.fixture(0x180001, 2, 4, 0, [PHASE, move, move]))
        with self.assertRaisesRegex(usse.ShaderError, 'VMOV.F16 write mask bits 1 and 3'):
            usse.generate(fx.fixture(0x180001, 2, 4, 0, [PHASE, move ^ 3 << 24]))


if __name__ == '__main__':
    unittest.main()


class ProgramFlags(unittest.TestCase):
    def test_per_instance_mode_is_accepted_and_depth_replace_is_not(self):
        phase, emit = 0xfa44070000000000, 0xfb275000a0200000
        xy, zw = 0x08a5118590040001, 0x0883118190568001
        usse.generate(fx.fixture(0x190006, 4, 0, 4, [phase, xy, zw, emit]))
        usse.generate(fx.fixture(0x181003, 4, 0, 0, [phase, 0x40800d7ea0198002]))
        with self.assertRaisesRegex(usse.ShaderError, 'depth replace'):
            usse.generate(fx.fixture(0x181011, 4, 0, 0, [phase, 0x40800d7ea0198002]))


class NativeColor(unittest.TestCase):
    # Paf's drop shadow: the constant color with a computed alpha, over the stored pixel.
    COLOR = 0x91817000e0200180   # SOP2M R1.xyz = SA3
    ALPHA = 0x40810a20a0240000   # VPCK R1.w = U8(PA0.x)
    OVER = 0x80808add10000080    # SOP2 O0 = R1 over O0

    def program(self, words, flags=0x1820c1):
        data = bytearray(fx.fixture(flags, 2, 4, 0, [PHASE, *words]))
        varying = 0x2c + int.from_bytes(data[0x2c:0x30], 'little')
        data[varying + 10:varying + 12] = 7, 4
        return bytes(data)

    def test_programs_read_and_replace_the_stored_color(self):
        registers, _ = usse.primary_program(self.program([self.COLOR, self.ALPHA, self.OVER]))
        self.assertEqual(registers[2:], (1, 0))
        _, source = usse.generate(self.program([self.COLOR, self.ALPHA, self.OVER]))
        self.assertIn('r[1]=(r[1]&0xff000000u)|(psvn::usse_sop2<0,0,0,0,10>(v0,v1)&0x00ffffffu);', source)
        self.assertIn('v0=psvn::usse_unorm8(psvn::usse_f16(uint16_t((pa[0]&0xffffu))));', source)
        self.assertIn('const uint32_t v1=out[0];', source)
        self.assertIn('out[0]=psvn::usse_sop2<3,3,0,1,28>(v0,v1);', source)

    def test_byte_lanes_are_unreadable_until_written(self):
        for words in ([self.COLOR, self.OVER], [self.ALPHA, self.OVER]):
            with self.assertRaisesRegex(usse.ShaderError, 'undefined register'):
                usse.generate(self.program(words))
        with self.assertRaisesRegex(usse.ShaderError, 'other than single sums'):
            usse.generate(self.program([self.COLOR, self.ALPHA, self.OVER | 1 << 18]))

    def test_native_color_needs_its_color_input_and_a_u8x4_result(self):
        for flags in (0x182041, 0x1800c1, 0x1822c1):
            with self.assertRaisesRegex(usse.ShaderError, 'native color'):
                usse.generate(self.program([self.COLOR, self.ALPHA, self.OVER], flags))
        with self.assertRaisesRegex(usse.ShaderError, 'other than U8x4'):
            usse.generate(fx.fixture(0x1820c1, 2, 4, 0, [PHASE, self.COLOR, self.ALPHA, self.OVER]))


class ControlFlow(unittest.TestCase):
    def program(self, words, buffer_words=6):
        data = fx.fixture(0x190000, 4, 5, 4, [PHASE, *words, fx.EMIT])
        return fx.tables(data, buffer_words, containers=[(14, 0, 0, 4), (19, 0, 4, 1)], buffer=(14, 0, 12))

    def test_uniform_buffer_loads_stay_inside_the_buffer(self):
        load = fx.encode(fx.VLDST, o=1, s=1, r=1, b=1, a=1, k=1, h=1, q=2, u=2, w=4)
        usse.generate(self.program([load, WDF, fx.vnmad(True, (1, 0), (0, 0), (0, 0), 3)]))
        with self.assertRaisesRegex(usse.ShaderError, 'outside the default uniform buffer'):
            usse.generate(self.program([load, WDF], buffer_words=5))
        with self.assertRaisesRegex(usse.ShaderError, 'not the default uniform buffer register'):
            usse.generate(self.program([load ^ 1 << 14, WDF]))
        # The base itself reads as a byte offset into the buffer and cannot be written.
        self.assertIn('sx[4]=0x0000000cu;', usse.generate(self.program([fx.vnmad(True, (1, 0), (3, 2), (3, 0), 1)]))[1])

    def test_bone_rows_load_through_a_computed_address(self):
        # PCSB00503: the first two of four bone rows, from float indices at pa8 to the loads of three vec4 each.
        words = [0x40811d0ea1010400, 0xfa10000002010100, 0x50811031a01fc47f, 0xfa10000001010101, 0xd0838200af800180,
                 0xd0928202810001fc, 0xa8820886b1020804, 0xe8c3b004a4820000, 0xf920080000000000]

        def image(words, resources=1):
            data = bytearray(fx.tables(fx.fixture(0x190000, 12, 5, 4, [PHASE, *words, fx.EMIT]), 4,
                                       containers=[(14, 0, 0, 4), (19, 0, 4, resources)], buffer=(0, 0, 0xfffffffc)))
            struct.pack_into('<I', data, 0x18, 0x10000002)
            struct.pack_into('<II', data, 0x24, 1, len(data) - 0x28)
            data += struct.pack('<IHHII', 0, 0x94, 0, 64, 0)
            struct.pack_into('<I', data, 8, len(data))
            return bytes(data)

        source = usse.generate(image(words))[1]
        for expected in ('sx[4]=psvn::usse_uniform_buffer(0)+0xfffffffcu;', 'const uint32_t v0=psvn::usse_pack_s16(pa[10]);',
                         'const uint32_t v0=pa[9]&(0x0000ffffu); out[2]=v0;', 'const uint32_t v0=out[0]*3u; fi[0]=v0;',
                         'const uint32_t v0=uint32_t(int32_t(int16_t(pa[8]))*16)+sx[4]; pa[8]=v0;',
                         'psvn::usse_load(pa[8]+4u,&r[36],12);'):
            self.assertIn(expected, ' '.join(source.split()))
        with self.assertRaisesRegex(usse.ShaderError, 'second step does not follow'):
            usse.generate(image(words[:4] + words[5:]))
        with self.assertRaisesRegex(usse.ShaderError, 'uniform buffer layout'):
            usse.generate(image(words, 0))

    def test_uniform_buffers_have_their_own_places(self):
        # PCSG00568: a program with one buffer in SA and two in memory, and an element's number on its way to a load.
        registers, lines = usse.primary_program(fx.arrays())
        source = ' '.join(line.strip() for line in lines)
        self.assertEqual(registers[1], 4)
        for expected in ('sx[4]=psvn::usse_uniform_buffer(1)+0xfffffffcu;', 'sx[5]=psvn::usse_uniform_buffer(3)+0xfffffffcu;',
                         'fi[8]=v0;', 'ix[1]=v0;', 'psvn::usse_indexed(sx,ix[1],1,0,4)',
                         'psvn::usse_load(sx[5]+4u+psvn::usse_offset(pa[4]),&pa[4],4);'):
            self.assertIn(expected, source)
        self.assertEqual(spirv.buffer_offsets(fx.arrays()), ({1: 0, 3: 32}, 64))
        spirv.program(fx.arrays(), registers, lines)
        for changed, reason in (({'modes': 0x8d}, 'buffer or scratch state'), ({'modes': 0x88}, 'uniform buffer containers'),
                                ({'entries': ((1, 0, 0), (2, 1, 0))}, 'uniform buffer layout'), ({'entries': ((1, 0, 0),)}, 'scratch state'),
                                ({'sizes': ((0, 16), (1, 20))}, 'uniform buffer layout'),
                                ({'containers': ((0, 0, 1, 3), (19, 0, 4, 2))}, 'uniform buffer containers')):
            with self.assertRaisesRegex(usse.ShaderError, reason):
                usse.generate(fx.arrays(**changed))
        # The multiply-add leaves the high half of its result undefined: a whole read of it stops.
        with self.assertRaisesRegex(usse.ShaderError, 'undefined register'):
            usse.generate(fx.arrays([0xa0830946a080c102, 0xa8820886b0c0c804]))

    def test_the_default_buffer_loads_through_a_computed_address_too(self):
        # PCSF00438: two bone numbers in the halves of pa4, their stride in the literal sa17, base in sa16.
        words = [0x40810ccea0810200, 0xa8800886f0a10890, 0xe883f004a2014000, 0xa9800886f0810890, 0xe883f004a0010000, WDF]

        def image(words):
            data = fx.fixture(0x190000, 8, 18, 4, [PHASE, *words, fx.EMIT])
            return fx.tables(data, 272, literals=[(1, 0x40)], containers=[(14, 0, 0, 16), (19, 0, 16, 2)], buffer=(14, 0, 60))
        registers, lines = usse.primary_program(image(words))
        source = ' '.join(line.strip() for line in lines)
        for expected in ('sx[16]=0x0000003cu;', 'v0=psvn::usse_pack_u16(pa[4]);',
                         'v0=uint32_t(int32_t(int16_t(pa[4]))*int32_t(int16_t(sx[17])))+sx[16]; pa[5]=v0;',
                         'v0=uint32_t(int32_t(int16_t(pa[4]>>16))*int32_t(int16_t(sx[17])))+sx[16]; pa[4]=v0;',
                         'psvn::usse_load_uniform(sa,pa[5]+4u,&r[16],16);'):
            self.assertIn(expected, source)
        spirv.program(image(words), registers, [re.sub(r'pa\[\d+\]', 'sx[17]', line) for line in lines])
        with self.assertRaisesRegex(usse.ShaderError, 'not the default uniform buffer register'):
            usse.generate(image(words[:1] + words[2:3] + [WDF]))
        # An immediate loaded just before holds 1 above a byte offset: word (60 + 0x20 + 4) / 4.
        load = [0xfca0000200810020, 0xe8850084a0840200, WDF]
        self.assertIn('pa[4]=sa[24];', ' '.join(usse.primary_program(image(load))[1]))
        with self.assertRaisesRegex(usse.ShaderError, 'not a literal'):
            usse.generate(image(load[1:]))

    def test_branches_merge_definitions_and_go_forward_only(self):
        test = fx.encode(fx.VTST, s=1, d=1, e=1, a=1, i=2, z=2, m=1, b=1, k=2, f=1, u=14, q=12)
        skipped = fx.vnmad(True, (0, 0), (2, 0), (2, 0), 3)
        read = fx.vnmad(True, (1, 0), (0, 0), (2, 0), 3)
        with self.assertRaisesRegex(usse.ShaderError, r'undefined temporary register r0'):
            usse.generate(self.program([test, 0xfd00004000000002, skipped, read]))
        with self.assertRaisesRegex(usse.ShaderError, 'backward'):
            usse.generate(self.program([test, 0xfd000040000ffffe]))
        with self.assertRaisesRegex(usse.ShaderError, 'undefined predicate p1'):
            usse.generate(self.program([0xfe00004000000002, skipped, read]))

    def test_vdual_swizzles_follow_the_decoded_tables(self):
        rsq = fx.encode(fx.VDUAL, k=1, u=4, a=6, r=1, m=1, f=2, e=1, b=2, o=5, h=1, y=7)
        internal = fx.vnmad(True, (0, 60), (2, 0), (2, 0), 15, op=1)
        usse.generate(self.program([internal, rsq]))
        # Vec3 row 14 broadcasts the constant one into the unified-source VMOV (i1.xyz);
        # extended rows past 10 are undefined.
        _, source = usse.generate(self.program([internal, rsq & ~(15 << 48) | 14 << 48]))
        self.assertIn('const uint32_t v1=0x3f800000u;', source)
        with self.assertRaisesRegex(usse.ShaderError, 'extended swizzle is undefined'):
            usse.generate(self.program([internal, rsq & ~(15 << 48) | 11 << 48 | 1 << 15]))

    def test_vec4_dot_products_take_the_w_lane_without_bit_54(self):
        # InitialSetup: VSSQ i1 into out5.x with VMOV sa76.xyz into i2. The program scales all four
        # lanes of the quaternion in i1 by the reciprocal root of this sum.
        word = 0x28845101e0a807a6
        load = fx.vnmad(True, (0, 61), (2, 0), (2, 0), 15, op=1)
        source = usse.generate(fx.fixture(0x190000, 4, 96, 8, [PHASE, load, word, fx.EMIT]))[1]
        self.assertIn('psvn::usse_dot_f32(4,fi[4],fi[4],fi[5],fi[5],fi[6],fi[6],fi[7],fi[7])', source)
        self.assertIn('out[5]=', source)
        self.assertNotIn('fi[11]=', source)

    def test_vdual_flog_and_fexp_use_the_base_2_complex_unit(self):
        rsq = fx.encode(fx.VDUAL, k=1, u=4, a=6, r=1, m=1, f=2, e=1, b=2, o=5, h=1, y=7)
        internal = fx.vnmad(True, (0, 60), (2, 0), (2, 0), 15, op=1)
        for operation, function in ((12, 'usse_exp_f32'), (13, 'usse_log_f32')):
            # The vec3 form's bit 54 extends the first operation's field to entries 8-15.
            word = fx.encode(fx.VDUAL, k=1, d=1, u=4, a=operation & 7, r=1, m=1, f=2, e=1, b=2, o=5, h=1, y=7)
            _, source = usse.generate(self.program([internal, word]))
            self.assertIn(f'psvn::{function}(', source)
            self.assertNotIn('psvn::usse_rsq_f32(', source)
        self.assertIn('psvn::usse_rsq_f32(', usse.generate(self.program([internal, rsq]))[1])


class HalfComplexResults(unittest.TestCase):
    def test_vcomp_rounds_f16_results_into_destination_halves(self):
        # RSQ of pa0 into F16 lanes 0 and 3 of the r2/r3 pair.
        rsq = fx.vcomp(1, (0, 1), (2, 0), 0b1001) | 1 << 53
        _, source = usse.generate(fx.fixture(0x190000, 4, 0, 4, [PHASE, rsq, fx.EMIT]))
        self.assertIn('const uint32_t v0=psvn::usse_pack_f16(psvn::usse_rsq_f32(pa[0]));', source)
        self.assertIn('const uint32_t v1=v0;', source)
        self.assertIn('r[2]=(r[2]&0xffff0000u)|v0;', source)
        self.assertIn('r[3]=(r[3]&0xffffu)|(v1<<16);', source)
        with self.assertRaisesRegex(usse.ShaderError, 'C10 results'):
            usse.generate(fx.fixture(0x190000, 4, 0, 4, [PHASE, rsq ^ 3 << 53, fx.EMIT]))
        with self.assertRaisesRegex(usse.ShaderError, 'end flag before the last'):
            usse.generate(fx.fixture(0x190000, 4, 0, 4, [PHASE, rsq | 1 << 50, fx.EMIT]))


class HalfDual(unittest.TestCase):
    LOAD = [fx.vnmad(True, (0, 0), (2, 0), (2, 0), 3),
            fx.vnmad(True, (0, 60), (2, 0), (2, 0), 1, op=1), fx.vnmad(True, (0, 62), (2, 0), (2, 0), 1, op=1)]
    # InitialSetup: VMUL r0.xyzw * i0.xxxx into i0 (unified, vec4 without bit 54) with
    # FRSQ i2.x into i2.x.
    WORD = 0x28a434002f980880

    def generate(self, *words):
        return usse.generate(fx.fixture(0x190000, 4, 0, 4, [PHASE, *self.LOAD, *words, fx.EMIT]))[1]

    def test_f16_vdual_reads_halves_and_writes_four_internal_lanes(self):
        source = self.generate(self.WORD)
        self.assertIn('v3=psvn::usse_round_f32(psvn::usse_f16(uint16_t(((r[1]>>16)&0xffffu)))*'
                      'double(std::bit_cast<float>(psvn::usse_move_f32(fi[0]))));', source)
        self.assertIn('v4=psvn::usse_round_f32(double(std::bit_cast<float>(psvn::usse_rsq_f32(', source)
        self.assertIn('fi[3]=v3;', source)
        with self.assertRaisesRegex(usse.ShaderError, 'VDUAL predicates'):
            self.generate(self.WORD | 1 << 56)

    def test_vec4_w_lane_is_dead_when_its_inputs_are_undefined(self):
        f32 = self.WORD & ~(1 << 53)
        r2 = fx.vnmad(True, (0, 1), (2, 0), (2, 0), 1)
        source = self.generate(r2, f32)
        self.assertIn('fi[2]=v2;', source)
        self.assertNotIn('fi[3]=', source)
        read_w = fx.vnmad(True, (1, 0), (0, 60), (0, 60), 1, swizzle1=0o3333)
        with self.assertRaisesRegex(usse.ShaderError, 'reads undefined internal register i0.w'):
            self.generate(r2, f32, read_w)
        # Lanes other than W still stop on an undefined input.
        with self.assertRaisesRegex(usse.ShaderError, r'undefined temporary register r2'):
            self.generate(f32)


class RepeatedMove(unittest.TestCase):
    # Paf's launch animation: attributes pa4-5 (uv) and pa8-11 (color) become outputs in color, uv order.
    SELECT, MOVE, UNIT = 0xfa10000201010e01, 0x3880252183080080, 0xfa14000001010101

    def generate(self, *words):
        return usse.generate(fx.fixture(0x190000, 12, 0, 10, [PHASE, *words, fx.EMIT]))[1]

    def copies(self, *words):
        return [int(n) for n in re.findall(r'v[01]=pa\[(\d+)\];', self.generate(*words))]

    def test_smlsi_steps_move_the_operands_of_each_iteration(self):
        source = self.generate(self.SELECT, self.MOVE, self.UNIT)
        self.assertEqual([int(n) for n in re.findall(r'out\[(\d+)\]=v', source)], [4, 5, 6, 7, 8, 9])
        self.assertEqual(self.copies(self.SELECT, self.MOVE, self.UNIT), [8, 9, 10, 11, 4, 5])
        # src1 increment -1 from pa8.
        self.assertEqual(self.copies(0xfa1000000101ff01, self.MOVE & ~(63 << 6) | 4 << 6, self.UNIT),
                         [8, 9, 6, 7, 4, 5])

    def test_unit_steps_restore_the_plain_repeat(self):
        def moves(*words):
            return re.findall(r'out\[\d+\]=pa\[\d+\]', self.generate(*words))
        self.assertEqual(moves(self.MOVE), [f'out[{i}]=pa[{i}]' for i in range(4, 10)])
        self.assertEqual(moves(self.SELECT, self.UNIT, self.MOVE), moves(self.MOVE))

    def test_a_repeated_constant_moves_by_table_entries(self):
        # PCSF00438: the magenta (1, 0, 1, 1) of a mesh without colors.
        source = self.generate(0x38821521430c0080)
        self.assertEqual(re.findall(r'v[01]=(0x\w+)u;', source), ['0x3f800000', '0x00000000', '0x3f800000', '0x3f800000'])

    def test_unsupported_uses_stop(self):
        # Steps left behind concern no unrepeated instruction.
        self.generate(self.SELECT)
        for words, reason in (((self.SELECT, 0x18b18181c0011100 | 1 << 44), 'VMAD repeat count 2'),
                              ((self.SELECT | 1 << 40, self.MOVE), 'register limits'),
                              ((0xfa1000000101ff01, self.MOVE & ~(63 << 6)), 'below register 0'),
                              ((self.SELECT, self.MOVE | 1 << 18, self.UNIT), 'exceeds the declared')):
            with self.subTest(reason), self.assertRaisesRegex(usse.ShaderError, reason):
                self.generate(*words)


class Discard(unittest.TestCase):
    TEST = 0x48888905b0038080  # p1 = i.w - sa1.x >= 0 in PCSB00503's alpha test
    KEEP, NOP, SECOND = 0xf9300406f0000000, 0xf804014000000000, 0xfa44070000000000

    def generate(self, *words, flags=0x181009, phases=2):
        load = fx.vnmad(True, (0, 60), (2, 0), (2, 0), 15, op=1)
        color = fx.vnmad(False, (2, 0), (2, 0), (2, 0), 0b1111)
        data = bytearray(fx.fixture(flags, 4, 4, 0, [0xfa44010000000000, load, *words, color]))
        data[0x3a:0x3c] = phases.to_bytes(2, 'little')
        return usse.generate(bytes(data))[1]

    def test_the_first_phase_ends_with_the_depth_feedback(self):
        words = int.from_bytes(fx.fixture(0x181009, 4, 4, 0, [PHASE])[0x64:0x68], 'little')
        keep = self.KEEP | words << 7 | words
        source = self.generate(self.TEST, keep, self.NOP, self.SECOND)
        self.assertIn('    if(!p[1]&&psvn::usse_kill())return;', source)
        self.assertIn('namespace psvn {bool usse_kill();}', source)
        for sequence, reason in (((keep, self.NOP, self.SECOND), 'without its predicate'),
                                 ((self.TEST, keep + 1, self.NOP, self.SECOND), 'unverified depth feedback'),
                                 ((self.TEST, keep, self.SECOND, self.SECOND), 'unverified end'),
                                 ((self.TEST,), 'lacks its two phases')):
            with self.subTest(reason), self.assertRaisesRegex(usse.ShaderError, reason):
                self.generate(*sequence)
        # PCSF00438: F16 alpha plus the negated reference, and a temporary that the second phase reads again.
        multiply, half = fx.vnmad(False, (0, 0), (2, 0), (2, 0), 0b1111), 0x488c491580008080
        source = self.generate(multiply, half, keep, self.NOP, self.SECOND, fx.vnmad(False, (2, 0), (0, 0), (0, 0), 0b1111))
        self.assertIn('p[1]=psvn::usse_f16(uint16_t((((pa[2]>>16)&0xffffu)^0x8000u)))+psvn::usse_f16(uint16_t((r[0]&0xffffu)))>=0.0;', source)
        with self.assertRaisesRegex(usse.ShaderError, 'USSE phases other'):
            self.generate(self.TEST, keep, self.NOP, self.SECOND, phases=1)


class RepeatedDot(unittest.TestCase):
    def test_matrix_rows_and_clip_plane(self):
        # PCSB00503: VDP4 of an internal vector with four consecutive SA rows into four consecutive outputs.
        load = fx.vnmad(True, (0, 60), (2, 0), (2, 0), 15, op=1)
        base = 0x18903881c011a200 & ~(63 << 22 | 63)

        def generate(word):
            return usse.generate(fx.fixture(0x190000, 4, 16, 8, [PHASE, load, word, fx.EMIT]))[1]
        rows = re.findall(r'usse_dot_f32\(4,sa\[(\d+)\].*?;\n\s*out\[(\d+)\]=', generate(base), re.S)
        self.assertEqual([(int(row), int(lane)) for row, lane in rows], [(0, 0), (4, 1), (8, 2), (12, 3)])
        with self.assertRaisesRegex(usse.ShaderError, 'step mode'):
            generate(base | 3 << 47)
        # PCSF00438: three rows, each two register pairs below the last one.
        source = usse.generate(fx.fixture(0x190000, 4, 16, 8, [PHASE, load, 0xfa1400000101fefe, base ^ 1 << 44 | 3 << 47 | 4, fx.EMIT]))[1]
        self.assertEqual(re.findall(r'usse_dot_f32\(4,sa\[(\d+)\]', source), ['8', '4', '0'])
        with self.assertRaisesRegex(usse.ShaderError, 'clip plane number'):
            generate(base | 1 << 34)
        # The clip bit stores the same distance.
        self.assertEqual(re.findall('usse_dot_f32.*', generate(base)), re.findall('usse_dot_f32.*', generate(base | 1 << 54)))


class ConditionalMove(unittest.TestCase):
    def test_f32_vmovc_selects_by_the_src0_test(self):
        load = [fx.vnmad(True, (0, 0), (2, 0), (2, 0), 3), fx.vnmad(True, (1, 0), (2, 0), (2, 0), 3),
                fx.vnmad(True, (1, 3), (2, 0), (2, 0), 3)]
        # InitialSetup: out0.x = r0.x < 0 ? out0.x : out6.x.
        word = 0x38c04d0151000003

        def generate(move):
            return usse.generate(fx.fixture(0x190000, 4, 0, 8, [PHASE, *load, move, fx.EMIT]))[1]
        self.assertIn('v0=std::bit_cast<float>(psvn::usse_move_f32(r[0]))<0.0f?out[0]:out[6];', generate(word))
        for bits, compare in ((0, '=='), (1 << 39, '!='), (1 << 54 | 1 << 39, '<=')):
            self.assertIn(f'(r[0])){compare}0.0f?', generate(word & ~(1 << 54) | bits))
        # The F16 form selects halves, a mask bit for each pair of lanes.
        half = generate(word & ~(1 << 40) & ~(15 << 24) | 4 << 35 | 1 << 24)
        self.assertIn('v1=psvn::usse_round_f16(psvn::usse_f16(uint16_t(((r[0]>>16)&0xffffu)))<0.0?'
                      'psvn::usse_f16(uint16_t(((out[0]>>16)&0xffffu))):psvn::usse_f16(uint16_t(((out[6]>>16)&0xffffu))));', half)
        with self.assertRaisesRegex(usse.ShaderError, 'mask bits 1 and 3'):
            generate(word & ~(1 << 40) | 2 << 24)
        with self.assertRaisesRegex(usse.ShaderError, 'instruction form'):
            generate(word | 1 << 52)


class DotProducts(unittest.TestCase):
    def test_vnmad_dp_sums_four_lanes_once(self):
        load = fx.vnmad(True, (0, 0), (2, 0), (2, 0), 3)
        # InitialSetup's V16DP r0.xyzw . r0.xyzw into i0.x: halves exact in double.
        _, source = usse.generate(fx.fixture(0x190000, 4, 0, 4, [PHASE, load, 0x10a448840f047000, fx.EMIT]))
        halves = ['(r[0]&0xffffu)', '((r[0]>>16)&0xffffu)', '(r[1]&0xffffu)', '((r[1]>>16)&0xffffu)']
        terms = '+'.join(f'psvn::usse_f16(uint16_t({h}))*psvn::usse_f16(uint16_t({h}))' for h in halves)
        self.assertIn(f'v0=psvn::usse_round_f32({terms});', source)
        dp32 = fx.vnmad(True, (0, 60), (2, 0), (2, 0), 1, op=7)
        _, source = usse.generate(fx.fixture(0x190000, 4, 0, 4, [PHASE, dp32, fx.EMIT]))
        self.assertIn('v0=psvn::usse_dot_f32(4,pa[0],pa[0],pa[1],pa[1],pa[2],pa[2],pa[3],pa[3]);', source)


class InternalPack(unittest.TestCase):
    def test_f32_vpck_reads_four_internal_lanes_when_src2_is_immediate(self):
        internal = fx.vnmad(True, (0, 60), (2, 0), (2, 0), 15, op=1)
        # Paf's VPCK F32->F16 i0.xyzw into r0/r1 (src2 bank: immediate 0).
        vpck = 0x40810d7e2019bc00 & ~(3 << 32)
        _, source = usse.generate(fx.fixture(0x190000, 4, 0, 4, [PHASE, internal, vpck, fx.EMIT]))
        for lane in range(4):
            self.assertIn(f'v{lane}=psvn::usse_pack_f16(fi[{lane}]);', source)
        self.assertIn('r[1]=v2|(v3<<16);', source)
        with self.assertRaisesRegex(usse.ShaderError, 'internal-register sources'):
            usse.generate(fx.fixture(0x190000, 4, 0, 4, [PHASE, internal, vpck & ~(1 << 48), fx.EMIT]))

    def test_repeated_packs_follow_the_smlsi_steps(self):
        # PCSB00503 packs three vec4 uniforms in place: sources forwards by two pairs, the destination back by two.
        steps, pack, move = 0xfa100000fe010202, 0x40802d7ea0818206, fx.vnmad(True, (1, 0), (2, 0), (2, 0), 1)

        def generate(*words):
            return usse.generate(fx.fixture(0x190000, 16, 0, 4, [PHASE, *words, move, fx.EMIT]))[1]
        source = generate(steps, pack)
        for source_register, target in ((4, 4), (8, 2), (12, 0)):
            self.assertRegex(source, rf'v0=psvn::usse_pack_f16\(pa\[{source_register}\]\);(?:.*\n){{4}}\s*pa\[{target}\]=v0')
        # PCSF00438 moves matrix columns to F32 registers the same way, and packs bone numbers without steps.
        source = generate(steps, 0x40802d8ea0818206)
        self.assertEqual(re.findall(r'v0=psvn::usse_move_f32\(pa\[(\d+)\]\)', source), ['4', '8', '12'])
        self.assertEqual(re.findall(r'pa\[(\d)\]=v0\|', generate(0x40811ccea0a10200)), ['5', '6'])
        for words in ((pack,), (0xfa100000fc010202, pack)):  # without steps, and below register 0
            with self.assertRaisesRegex(usse.ShaderError, 'VPCK repeat'):
                generate(*words)


class DependentSamplers(unittest.TestCase):
    def test_sampler_state_follows_the_table_offsets(self):
        # Two literal words at container 19 offsets 0-1 move the sampler state to SA4-7.
        _, source = usse.generate(fx.dependent(literals=[(0, 0x3f800000), (1, 0x40000000)]))
        self.assertIn('sx[2]=0x3f800000u;', source)
        self.assertIn('psvn::usse_sample_2d(1,pa[0],pa[1])', source)
        with self.assertRaisesRegex(usse.ShaderError, 'invalid dependent sampler mapping'):
            usse.generate(fx.dependent(literals=[(0, 0), (2, 0)]))


class ComplexUnit(unittest.TestCase):
    def test_log_and_exp_take_source_modifiers(self):
        log = fx.vcomp(2, (1, 0), (2, 0), 1) | 2 << 37
        exp = fx.vcomp(3, (1, 0), (2, 1), 2) | 3 << 37
        _, source = usse.generate(fx.fixture(0x190000, 4, 0, 4, [PHASE, log, exp, fx.EMIT]))
        self.assertIn('psvn::usse_log_f32((pa[0]&0x7fffffffu))', source)
        self.assertIn('psvn::usse_exp_f32(((pa[2]&0x7fffffffu)^0x80000000u))', source)
        # Source type 1 takes one half of the pair: lane Y is the high half of its first register.
        _, source = usse.generate(fx.fixture(0x190000, 4, 0, 4, [PHASE, log | 1 << 39 | 1 << 35, fx.EMIT]))
        self.assertIn('psvn::usse_log_f32((psvn::usse_unpack_f16(((pa[0]>>16)&0xffffu))&0x7fffffffu))', source)
        with self.assertRaisesRegex(usse.ShaderError, 'C10 sources'):
            usse.generate(fx.fixture(0x190000, 4, 0, 4, [PHASE, log | 1 << 40, fx.EMIT]))
