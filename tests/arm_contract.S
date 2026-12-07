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
done:
    b done
unsupported_wait:
    wfi
