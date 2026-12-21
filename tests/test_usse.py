"""Offline USSE lowering contracts that stop before any C++ is generated."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import make_shader_fixture as fx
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
        self.assertIn('psvn::usse_sample_2d(0,pa[0],pa[1])', source)
        with self.assertRaisesRegex(usse.ShaderError, 'reads undefined internal register i0.x'):
            usse.generate(fragment([PHASE, replaced, WDF]))

    def test_f16_coordinates_are_the_halves_of_one_register(self):
        _, source = usse.generate(fragment([PHASE, sample(0, f16_coordinates=True), WDF]))
        self.assertIn('psvn::usse_sample_2d(0,psvn::usse_unpack_f16(pa[0]&0xffffu),'
                      'psvn::usse_unpack_f16(pa[0]>>16))', source)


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
        self.assertIn(',0});', source)
        # A fragment result may keep the lane undefined: the draw checks the color mask.
        self.assertIn(',8});', program([internal, mad]))
        with self.assertRaisesRegex(usse.ShaderError, r'reads pa\[1\], computed from an undefined'):
            program([internal, mad, read])
        # Any other register left undefined at the end stops.
        temp = fx.vmad2((0, 0), (1, 0), (3, 0), (0, 60), 0b0101, d=1)
        with self.assertRaisesRegex(usse.ShaderError, 'ends with a half computed from an undefined'):
            program([internal, temp])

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
    def test_per_instance_mode_is_accepted_for_vertex_programs_only(self):
        phase, emit = 0xfa44070000000000, 0xfb275000a0200000
        xy, zw = 0x08a5118590040001, 0x0883118190568001
        usse.generate(fx.fixture(0x190006, 4, 0, 4, [phase, xy, zw, emit]))
        with self.assertRaisesRegex(usse.ShaderError, 'per-instance mode'):
            usse.generate(fx.fixture(0x181003, 4, 0, 0, [phase, 0x40800d7ea0198002]))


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
        with self.assertRaisesRegex(usse.ShaderError, r'reads sa\[4\]'):
            usse.generate(self.program([fx.vnmad(True, (1, 0), (3, 2), (3, 0), 3)]))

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
        with self.assertRaisesRegex(usse.ShaderError, 'conditional VMOV.F16'):
            generate(word & ~(1 << 40))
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
        with self.assertRaisesRegex(usse.ShaderError, 'non-F32 sources'):
            usse.generate(fx.fixture(0x190000, 4, 0, 4, [PHASE, log | 1 << 39, fx.EMIT]))
