.syntax unified
.thumb
.fpu neon
.global contract
.type contract,%function
contract:
    movw r4, #0x5678
    movt r4, #0x1234
    movw r5, #0xcdef
    movt r5, #0x89ab
    strd r4, r5, [sp, #-8]!
    movs r4, #0
    movs r5, #0
    ldrd r4, r5, [sp], #8
    movs r0, #0
    movs r1, #1
    cmp r0, r1
    ite lt
    movlt r2, #7
    movge r2, #9
    movs r3, #3
    mul r6, r2, r3
    vmov.i32 d16, #0
    vst1.32 {d16}, [r7]!
    movw r0, #0x00ff
    movt r0, #0xffff
    movw r1, #0xff01
    movt r1, #0x0000
    uadd8 r8, r0, r1
    sel r9, r4, r5
    smulbb r10, r2, r3
    movs r0, #1
    movs r1, #1
    teq r0, r1
    ite eq
    moveq r11, #11
    movne r11, #0
    movs r0, #0xa5
    vdup.8 q0, r0
    vdup.16 q8, r4
    vdup.32 d3, r5
    vmov r0, r1, d3
    vmov d31, r4, r5
    vmov r12, r3, d31
    mrc p15, 0, r12, c13, c0, 3
    nop.w
    push {r0-r3, lr}
    mov r0, r7
    ldrex r1, [r0]
    adds r1, #1
    strex r2, r1, [r0]
    str r2, [r7, #8]
    ldrexd r1, r2, [r0]
    strexd r3, r1, r2, [r0]
    str r3, [r7, #12]
    add r0, r7, #24
    ldrexb r1, [r0]
    movs r1, #0xaa
    strexb r2, r1, [r0]
    str r2, [r7, #32]
    ldrexh r1, [r0]
    movw r1, #0x55aa
    strexh r2, r1, [r0]
    str r2, [r7, #36]
    ldrex r1, [r0]
    clrex
    strex r2, r1, [r0]
    str r2, [r7, #40]
    dmb ish
    dsb sy
    isb sy
    pop {r0-r3, lr}
done:
    b done
unsupported_wait:
    wfi
.balign 4
.arm
arm_transfer:
    mrc p15, 0, r12, c13, c0, 3
    ldrex r0, [r7]
    strex r1, r0, [r7]
    clrex
    dmb sy
.thumb
.thumb_func
table_transfer:
    movs r0, #1
table_jump:
    tbh [pc, r0, lsl #1]
    .hword (table_zero-(table_jump+4))/2
    .hword (table_one-(table_jump+4))/2
table_zero:
    movs r1, #17
    b table_done
table_one:
    movs r1, #29
table_done:
    b table_done
.balign 4
wide_condition:
    movs r0, #1
    cmp r0, #0
    ble.w wide_condition
    movs r2, #37
wide_done:
    b wide_done
.balign 4
.arm
uqsub_arm:
    uqsub8 r2, r0, r1
.thumb
.thumb_func
uqsub_thumb:
    uqsub8 r2, r0, r1
uqsub_done:
    b uqsub_done
.balign 4
.arm
vshl_arm:
    vshl.i8 d3, d1, #0
    vshl.i16 q2, q1, #15
    vshl.i32 d7, d31, #31
    vshl.i64 q8, q8, #63
    bx lr
.thumb
.thumb_func
vshl_thumb:
    vshl.i64 d19, d16, #32
    vshl.i8 q1, q2, #7
    vshl.i16 d31, d3, #0
    vshl.i32 q8, q8, #31
    bx lr
.balign 4
.arm
vshl_invalid:
    .word 0xf29f5552
.arm
vfp_lists_arm:
    vstmia r1, {d20-d21}
    vldmia r2, {d30-d31}
    vstmia r3, {s1-s3}
    vldmia r4, {s29-s31}
.thumb
.thumb_func
vfp_lists_thumb:
    vstmia r1, {d20-d21}
    vldmia r2, {d30-d31}
    vstmia r3, {s1-s3}
    vldmia r4, {s29-s31}
    vstmia r1!, {d16-d17}
    vldmdb r2!, {d18-d19}
    vstr d20, [r1, #4]
    vmov d31, r0, r1
    .hword 0xecc1, 0x4b05 // Unsupported legacy odd-count list.
    .hword 0xec9f, 0x0b04 // Invalid Thumb PC list base.
    .hword 0xecc1, 0xfa02 // Single list exceeds S31.
.arm
vfp_list_conditional:
    vstmiaeq r1, {d20-d21}
.thumb
    .hword 0xeda1, 0x0b04 // Undefined P == U with writeback.
.arm
vshr_arm:
    vshr.s8 d3, d1, #8
    vshr.u16 q2, q1, #1
    vshr.s32 d7, d31, #31
    vshr.u64 q8, q8, #64
    bx lr
.thumb
.thumb_func
vshr_thumb:
    vshr.u64 d16, d17, #32
    vshr.s8 q1, q2, #1
    vshr.u16 d31, d3, #16
    vshr.s32 q8, q8, #32
    bx lr
.balign 4
.arm
vshr_invalid:
    .word 0xf39f5052
.arm
logical_arm:
    vand d3, d1, d2
    vbic q2, q1, q3
    vorr d19, d25, d25
    vorn q8, q8, q9
    veor q15, q14, q15
    vbsl d31, d3, d30
    vbit q2, q3, q2
    vbif q2, q2, q3
    bx lr
.thumb
.thumb_func
logical_thumb:
    vand q8, q9, q10
    vbic d31, d30, d29
    vorr q1, q2, q2
    vorn d20, d21, d22
    veor d3, d3, d3
    vbsl q15, q14, q13
    vbit d31, d31, d30
    vbif q8, q9, q10
    bx lr
.balign 4
    .hword 0xef42, 0x11f4 // Odd destination in a logical quad group.
.arm
rbit_arm:
    rbit r4, r1
    rbit r2, r2
    rbiteq r3, r5
    rbit sp, r12
    bx lr
.thumb
.thumb_func
rbit_thumb:
    rbit r4, r1
    rbit r2, r2
    .hword 0xfa91, 0xf4a2 // Inconsistent duplicate source fields.
    .hword 0xfa9d, 0xf4ad // Thumb SP source.
    .hword 0xfa91, 0xfda1 // Thumb SP destination.
    .hword 0xfa91, 0xffa1 // PC destination.
    .hword 0xfa9f, 0xf4af // PC source.
.arm
    .word 0xe6ff4f3f // ARM PC source.
    .word 0xe6ffff31 // ARM PC destination.
.arm
neon_multiply_arm:
    vmul.f32 d3, d1, d2
    vmul.f32 q8, q8, q9
    bx lr
.thumb
.thumb_func
neon_multiply_thumb:
    vmul.f32 d31, d30, d29
    vmul.f32 q15, q14, q15
    bx lr
.balign 4
    .hword 0xff00, 0x1d52 // Odd quad destination.
    .hword 0xff10, 0x0d12 // Unsupported size.
.arm
    .word 0xf3001d52 // Odd quad destination.
    .word 0xf3100d12 // Unsupported size.
.arm
reciprocal_arm:
    vrecpe.f32 d3, d2
    vrecpe.f32 q8, q8
    vrecps.f32 d5, d3, d2
    vrecps.f32 q15, q14, q15
    bx lr
.thumb
.thumb_func
reciprocal_thumb:
    vrecpe.f32 d31, d30
    vrecpe.f32 q15, q15
    vrecps.f32 d31, d31, d30
    vrecps.f32 q8, q9, q10
    bx lr
.balign 4
    .hword 0xffbb, 0x1540 // Odd reciprocal quad destination.
    .hword 0xef01, 0x0f52 // Odd reciprocal-step quad source.
.arm
    .word 0xf3bb1540
    .word 0xf2010f52
.arm
halfword_arm:
    ldrh r3, [r0, #0xa8]
    strh r4, [r0, -r2]!
    ldrheq r5, [r0], #2
    bx lr
    .word 0xe1f000b2 // Unpredictable writeback aliases destination.
    .word 0xe0f010b2 // Unprivileged LDRHT is a separate contract.
.arm
smmul_arm:
    smmul r4, r1, r2
    smmulr r5, r1, r2
    smmla r6, r1, r2, r3
    bx lr
    .word 0xe75ff211 // ARM PC destination.
.thumb
.thumb_func
smmul_thumb:
    smmul r4, r1, r2
    smmlar r6, r1, r2, r3
    bx lr
.balign 4
    .hword 0xfb5d, 0xf402 // Thumb SP operand.
.thumb
.thumb_func
mov_pc_thumb:
    adr r3, 1f
    mov pc, r3
.balign 4
1:  movs r0, #7
    bx lr
add_pc_thumb:
    add pc, r1
    movs r0, #1
    movs r0, #9
    bx lr
.balign 4
neon_pairs_thumb:
    vld2.8 {d20-d23}, [r0]!
    vshll.i8 q12, d20, #8
    vmovl.u8 q11, d22
    vorr q9, q11, q12
    bx lr
.balign 4
.arm
neon_pairs_arm:
    vld2.8 {d0-d3}, [r0], r1
    vshll.i8 q0, d1, #8
    vmovl.u8 q1, d3
    bx lr
.thumb
neon_range_thumb:
    vmvn.i32 q12, #31
    vmov.i32 q11, #95
    vmov.i32 q10, #63
    vmovl.u16 q1, d4
    vmovl.u16 q2, d5
    vadd.i32 q14, q1, q12
    vadd.i32 q13, q2, q12
    vcgt.u32 q14, q14, q11
    vcgt.u32 q13, q13, q11
    vbsl q14, q10, q1
    vbsl q13, q10, q2
    vmovn.i32 d28, q14
    vmovn.i32 d29, q13
    vmovn.i16 d28, q14
    bx lr
.balign 4
fpscr_thumb:
    vmsr fpscr, r1
    vmrs r2, fpscr
    bx lr
.balign 4
.arm
fpscr_arm:
    vmsreq fpscr, r1
    vmrs r2, fpscr
    bx lr
.thumb
signed_widen_thumb:
    vmovl.s16 q8, d16
    bx lr
.balign 4
duplicate_thumb:
    vdup.32 q9, d0[0]
    vdup.16 d17, d17[3]
    bx lr
.balign 4
.arm
duplicate_arm:
    vdup.8 q15, d31[6]
    vdup.32 d1, d1[1]
    bx lr
extract_arm:
    ubfxeq r0, r0, #12, #2
    ubfxne r0, r0, #10, #2
    sbfx r1, r2, #28, #4
    ubfx r3, r2, #0, #32
    bx lr
    vsub.f32 d31, d31, d0
    bx lr
.thumb
    vadd.f32 q12, q1, q8
    vmin.f32 q12, q12, q8
    vmax.f32 q12, q12, q10
    bx lr
.balign 4
pair_thumb:
    vpadd.f32 d18, d18, d19
    vpadd.f32 d20, d18, d20
    vshr.u64 d25, d22, #32
    vtrn.32 d18, d20
    vmul.f32 d0, d0, d0[0]
    vcgt.f32 d22, d0, d1
    vmov.32 r0, d22[1]
    vcle.f32 d16, d1, #0
    vneg.f32 d19, d1
    bx lr
.balign 4
.arm
root_arm:
    vrsqrte.f32 d22, d17
    vrsqrts.f32 d23, d23, d17
    vceq.i32 d24, d17, d24
    vclt.f32 d25, d17, #0
    vshr.u64 q13, q13, #64
    bx lr
    .word 0xf3000d40
.thumb
    vceq.f32 d25, d26, d25
    bx lr
.balign 4
matrix_thumb:
    vsli.64 d26, d18, #32
    vsri.64 d18, d16, #32
    vshl.i64 d25, d22, #32
    vmla.f32 q9, q8, d1[0]
    vmla.f32 q10, q12, q13
    bx lr
.balign 4
.arm
insert_arm:
    vsli.64 d2, d1, #0
    vsri.64 d1, d0, #64
    vrev64.32 q1, q1
    vmls.f32 d4, d5, d4[1]
    vmls.f32 d6, d7, d8
    bx lr
vext_arm:
    vext.8 q9, q8, q9, #15
    bx lr
.thumb
vext_thumb:
    vext.32 d2, d2, d2, #1
    bx lr
.balign 4
    vceq.i32 d17, d17, #0
    bx lr
.balign 4
.arm
    vceq.i32 q0, q1, #0
    bx lr
.thumb
    vabs.f32 d16, d16
    vcgt.f32 d17, d16, #0
    bx lr
.balign 4
    vnmls.f32 s10,s9,s1
    vnmla.f32 s10,s9,s1
    vnmul.f32 s10,s9,s1
    bx lr
.balign 4
.arm
    vnmls.f64 d17,d17,d18
    bx lr
.thumb
    vceq.f32 q9, q9, #0
    bx lr
.balign 4
.arm
    vceq.f32 d0, d2, #0
    bx lr
.thumb
    pld [r2, r6]
    pld [r2, r6, lsl #3]
    bx lr
.balign 4
    .inst.w 0xf812f00d // invalid PLD offset SP
    .inst.w 0xf812f00f // invalid PLD offset PC
    vmov.32 d17[0], r10
    vmov.32 d17[1], r9
    vst1.32 {d17}, [r4]
    bx lr
.balign 4
.arm
    vmov.32 d2[0], r0
    vmov.32 d2[1], r1
    bx lr
.thumb
    smlabb r11, r9, r4, r11
    smlabt r11, r9, r4, r11
    smlatb r11, r9, r4, r11
    smlatt r11, r9, r4, r11
    bx lr
.balign 4
    .inst.w 0xfb19db04 // invalid SMLABB accumulator SP
    blx lr
    bx lr
.arm
    blx lr
    bx lr
.thumb
    sxtah r1, r1, r2
    uxtab r0, r3, r4, ror #8
    sxtab16 r5, r6, r7, ror #16
    sxtb.w r0, r1, ror #24
    bx lr
.balign 4
.arm
    uxtah r0, r1, r2, ror #8
    bx lr
.thumb
    vcvt.u32.f32 q8, q8
    vcvt.f32.s32 d0, d1
    bx lr
.balign 4
.arm
    vcvt.s32.f32 q1, q2
    bx lr
.thumb
    vqmovn.u32 d16, q8
    vqmovn.u16 d16, q8
    bx lr
.balign 4
.arm
    vqmovn.s64 d0, q1
    vqmovun.s16 d1, q2
    bx lr
.thumb
    vacgt.f32 d22, d21, d16
    vacge.f32 q1, q2, q3
    bx lr
.balign 4
    vsub.i32 q1, q2, q3
    vcge.f32 d22, d21, d16
    bx lr
.balign 4
.arm
    vsub.i32 d0, d1, d2
    bx lr
.thumb
    nop
    addw r0, pc, #77
    subw r1, pc, #3
    bx lr
    vshl.u64 d17, d16, d18
    vshl.s32 d1, d2, d3
    bx lr
.balign 4
    vneg.s32 d22, d27
    vneg.s16 q1, q1
    bx lr
.balign 4
.arm
    vneg.s8 d0, d1
    vneg.s32 q8, q9
    bx lr
.thumb
    .inst.w 0xfff963eb // invalid: odd Dm for quad VNEG.S32
    .inst.w 0xfffd63ab // invalid: reserved size
    vcgt.s32 d19, d17, d26
    vclt.s32 d23, d22, #0
    bx lr
.balign 4
.arm
    vcgt.s32 q1, q1, q3
    vclt.s32 q8, q8, #0
    bx lr
.thumb
    .inst.w 0xef6133ea // invalid: unaligned VCGT quad group
.fpu neon-fp16
    vcvt.f16.f32 d22, q11
    bx lr
.balign 4
.arm
    vcvt.f16.f32 d3, q1
    bx lr
.thumb
    .inst.w 0xfff66627 // invalid: odd source D register
.macro vector_lanes
    vrev16.8 d26, d27
    vrev32.16 q12, q13
    vmull.p8 q0, d0, d1
    vuzp.16 d4, d5
    vshll.u16 q3, d6, #8
    vshll.u32 q4, d8, #17
    vadd.i64 q5, q5, q5
    vorr.i32 d31, #0xc0
    bx lr
.endm
    vector_lanes
.balign 4
.arm
    vector_lanes
.thumb
    .inst.w 0xefc13e29 // invalid: odd destination for VMULL.P8
.macro vector_sums
    vcge.s8 d16, d16, d31
    vmull.u8 q0, d0, d1
    vpadal.u16 q3, q0
    vpaddl.u8 d17, d17
    vpaddl.u16 d18, d17
    vmvn.i16 d19, #0xe
    vbic.i32 d20, #0xe0
    vaddw.u8 q11, q11, d21
    vmlal.u16 q12, d24, d25
    vshrn.i32 d27, q13, #16
    vmlsl.u16 q14, d28, d29
    vpadd.i32 d30, d30, d31
    bx lr
.endm
    vector_sums
.balign 4
.arm
    vector_sums
.thumb
    .inst.w 0xff801caf // invalid: odd destination for VMULL.U8
.thumb
.macro signed_bounds
    vmin.s32 q10, q8, q9
    vmax.s32 q9, q8, q9
    vmax.s32 d22, d16, d17
    vmin.s32 d17, d16, d17
    vpmin.s32 d29, d20, d21
    vpmax.s32 d30, d18, d19
    vpmin.s32 d31, d18, d19
    vpmin.s32 d31, d29, d31
    vld2.16 {d24-d27}, [r2]
    bx lr
.endm
    vld2.32 {d16-d19}, [r4]!
    signed_bounds
.balign 4
.arm
    vld2.32 {d16-d19}, [r4], r3
    signed_bounds
.thumb
    .inst.w 0xef6816f0 // invalid: odd Q destination for VMIN.S32
.macro inverted_fields
    vmvn.i32 q11, #0x7fff
    vmvn.i32 d31, #0xa5ffff
    bx lr
.endm
    inverted_fields
.balign 4
.arm
    inverted_fields
.thumb
    // Unsigned division with 0 < r5 <= r7. The quotient goes in r4.
    clz r6, r7
    clz r4, r5
    sub.w r6, r4, r6
    rsb.w r6, r6, #31
    adr r4, steps
    add.w r6, r4, r6, lsl #4
    mov.w r4, #0
    mov pc, r6
    nop
    nop
steps:
    .set shift, 31
    .rept 32
    cmp.w r7, r5, lsl #shift
    nop
    adc.w r4, r4, r4
    it hs
    subhs.w r7, r7, r5, lsl #shift
    .set shift, shift - 1
    .endr
    bx lr
.balign 4
    vcge.f32 d22, d18, #0
    vbic d22, d19, d22
    bx lr
.balign 4
.arm
    vcge.f32 q11, q11, #0
    bx lr
.thumb
    .inst.w 0xfff914e2 // invalid odd Q destination
.balign 4
    // Shifter operands: a zero ASR/LSR field is 32, a zero ROR field is RRX, and
    // logical forms set C from the shifter or from a rotated immediate.
    bics.w r1, r0, r0, asr #32
    movs.w r2, r0, lsr #32
    movs.w r3, r0, rrx
    ands.w r4, r0, r0, lsl #4
    tst.w r0, #0x80000000
    orns r5, r0, r0, rrx
    orn r6, r0, #15
    eors r7, r0, #255
    teq.w r0, r0, ror #8
    mvns r9, #0x100
    sub.w r8, r0, r0, asr #32
    adc.w r10, r0, r0, rrx
    bx lr
.balign 4
.arm
    movs r11, r0, rrx
    bx lr
.thumb
.balign 4
.macro byte_moves
    vswp d0, d1
    vtrn.16 q1, q2
    vzip.8 d6, d7
    vzip.32 q4, q5
    vuzp.32 q6, q7
    vrev64.8 d16, d17
    vrev32.8 q9, q9
    vtbl.8 d20, {d21, d22}, d23
    vtbx.8 d24, {d21, d22}, d23
.endm
.macro lane_arithmetic
    vsub.i8 q0, q1, q2
    vadd.i16 d0, d2, d4
    vmul.i16 d1, d2, d4
    vmin.s16 d6, d2, d4
    vmax.u8 d7, d2, d4
    vceq.i16 d8, d2, d4
    vtst.8 d9, d2, d4
    vcgt.s8 d10, d2, d4
    vcge.u16 d11, d2, d4
    vmla.i32 d12, d2, d4
    vmls.i8 d13, d2, d4
    vabs.s16 d14, d2
    vsubl.u8 q8, d2, d4
    vaddw.s16 q9, q10, d2
    vsub.i64 d15, d2, d4
    vmov.f32 q15, #0.5
.endm
.macro interleaved
    vld4.32 {d0, d2, d4, d6}, [r0]!
    vld2.32 {d16, d17}, [r0:128]
    vld3.8 {d20, d21, d22}, [r0], r1
    vst4.16 {d0, d1, d2, d3}, [r2]!
.endm
.macro fixed_point
    vcvt.f32.s32 s14, s14, #2
    vcvt.f32.u32 s15, s15, #10
    vcvt.s32.f32 s16, s16, #16
    vmov.f32 s18, #0.125
.endm
    byte_moves
    lane_arithmetic
    interleaved
    fixed_point
    rev.w r3, r4
    rev16.w r5, r4
    rev16 r6, r4
    pld [r4, #-12]
    bx lr
.balign 4
.arm
    byte_moves
    lane_arithmetic
    interleaved
    fixed_point
    clz r3, r4
    umull r5, r6, r4, r4
    smlal r7, r8, r4, r9
    umlals r7, r8, r4, r4
    vpush {d8, d9}
    vldmdb r2!, {s25}
    vldmia r2!, {s26}
    vstr s0, [r13, #4]
    vldr s28, [pc, #-4]
    vldr d15, [r13]
    bx lr
.thumb
.balign 4
.macro element_transfers
    vld1.32 {d24[], d25[]}, [r0]
    vld1.8 {d0[]}, [r0]!
    vld2.16 {d3[], d4[]}, [r0], r1
    vld3.8 {d1[], d3[], d5[]}, [r0]
    vld4.16 {d19[], d21[], d23[], d25[]}, [r0:64]
    vld4.32 {d26[], d27[], d28[], d29[]}, [r0:128]!
    vld1.8 {d0[4]}, [r0], r1
    vld1.32 {d7[1]}, [r0:32]!
    vld2.32 {d8[1], d10[1]}, [r0]
    vld3.16 {d11[3], d13[3], d15[3]}, [r0]!
    vld4.16 {d4[2], d5[2], d6[2], d7[2]}, [r0]
    vld1.32 {d30, d31}, [r0]
    vst1.16 {d2[3]}, [r2]!
    vst2.8 {d16[5], d17[5]}, [r2]
    vst3.8 {d4[7], d5[7], d6[7]}, [r2], r1
    vst4.32 {d18[0], d20[0], d22[0], d24[0]}, [r2:64]
.endm
    element_transfers
    .inst.w 0xf9a00cc0 // VLD1 to all lanes has no 64-bit elements
.balign 4
.arm
    element_transfers
    .inst 0xf4a00cc0
.thumb
.balign 4
.macro fixed_lanes
    vcvt.s32.f32 q0, q0, #1
    vcvt.u32.f32 d2, d3, #32
    vcvt.f32.s32 q2, q3, #4
    vld4.32 {d16, d18, d20, d22}, [r0:256]
.endm
    fixed_lanes
    bx lr
.balign 4
.arm
    fixed_lanes
    vcmp.f32 s15, #0
    vmrs APSR_nzcv, fpscr
    vmovgt s13, r3
    vmovle r3, s13
    vmov.f32 s12, s14
    vmul.f32 s14, s12, s13
    vadd.f64 d8, d9, d10
    vneg.f32 s16, s17
    ldrsh r4, [r0, r1]
    ldrsh r5, [r0, #46]
    ldrsh r6, [r0, #2]!
    ldrsb r7, [r0], #-1
    strd r4, r5, [r2, #8]!
    ldrd r8, r9, [r2], r1
    bx lr
.thumb
.balign 4
.macro narrow_lanes
    vqrshrn.s32 d0, q0, #1
    vqrshrun.s16 d4, q1, #8
    vqshrn.u64 d5, q3, #32
    vqshrn.s16 d6, q4, #1
.endm
    narrow_lanes
    bx lr
.balign 4
.arm
    narrow_lanes
    bx lr
.thumb
.balign 4
.macro lane_families
    vqadd.s16 d16, d17, d21
    vqadd.u64 q9, q10, q11
    vqadd.s64 d18, d20, d22
    vqsub.u8 q12, q13, q14
    vqsub.s32 d24, d25, d26
    vqsub.s64 d24, d25, d26
    vhadd.s8 d0, d1, d2
    vhsub.u16 q0, q1, q2
    vrhadd.u8 d16, d16, d17
    vrhadd.u16 d14, d14, d31
    vabd.s16 d3, d4, d5
    vaba.u32 q3, q4, q5
    vmul.p8 d0, d0, d4
    vqrdmulh.s16 d18, d18, d20
    vqdmulh.s32 q2, q3, q4
    vqrdmulh.s16 d3, d16, d0[2]
    vqdmulh.s32 q8, q9, d3[1]
    vaddhn.i32 d26, q13, q11
    vrsubhn.i16 d1, q1, q2
    vmlal.s16 q6, d17, d16
    vmlal.u8 q15, d20, d25
    vmlsl.s32 q5, d10, d3
    vmull.u16 q13, d30, d16
    vabal.u8 q0, d1, d2
    vabdl.s16 q1, d2, d7
    vrshr.u16 d18, d18, #2
    vrshr.s64 d18, d19, #64
    vrsra.s8 q2, q3, #8
    vsra.s32 d5, d6, #3
    vsra.u64 d5, d6, #64
    vsri.32 d28, d7, #17
    vsri.16 q4, q5, #16
    vsli.16 d9, d8, #5
    vsli.8 d9, d8, #0
    vcnt.8 d18, d16
    vclz.i16 q9, q8
    vmvn d23, d22
    vmov.16 d8[1], r7
    vmov.8 d8[5], r7
    vmov.s16 r3, d8[3]
    vmov.u8 r4, d8[6]
    vmov.s8 r5, d8[1]
    vpmax.f32 d15, d1, d0
    vpmin.f32 d2, d2, d3
.endm
    lane_families
    bx lr
.balign 4
.arm
    lane_families
    bx lr
.thumb
.balign 4
.macro saturation
    usat r3, #10, r3
    ssat r4, #5, r5, asr #3
    ssat r6, #32, r5, lsl #4
    usat r2, #31, r5, asr #31
    vcvtb.f32.f16 s0, s20
    vcvtt.f32.f16 s3, s20
.endm
    saturation
    bx lr
.balign 4
.arm
    saturation
    usat r1, #7, r5, asr #32
    bx lr
.thumb
.balign 4
.macro lane_widths
    vshll.u8 q1, d0, #4
    vshll.s8 q2, d5, #7
    vshll.s16 q8, d16, #15
    vshll.s32 q9, d3, #31
    vmovl.s8 q10, d4
    vmovl.u32 q11, d23
    vshll.i8 q12, d2, #8
    vshll.i16 q1, d3, #16
    vshll.i32 q2, d0, #32
    vpaddl.s16 d0, d0
    vpaddl.s8 q8, q9
    vpaddl.u32 q9, q8
    vpadal.s32 d5, d6
    vpadal.u8 q10, q11
    vmls.i16 q12, q11, d4[0]
    vmla.i16 d7, d6, d7[3]
    vmul.i32 q13, q12, d14[1]
    vmla.i32 d30, d31, d15[0]
    vmlal.s16 q4, d9, d3[2]
    vmlsl.u32 q5, d10, d11[1]
    vmull.u16 q6, d1, d1[1]
    vmull.s32 q7, d15, d14[0]
.endm
    lane_widths
    bx lr
.balign 4
.arm
    lane_widths
    bx lr
.thumb
