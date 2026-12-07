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
