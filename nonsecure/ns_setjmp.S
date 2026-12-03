/* Minimal setjmp/longjmp for Armv8-M Mainline (no FP state: soft-float). */
    .syntax unified
    .thumb
    .text

    .global ns_setjmp
    .type   ns_setjmp, %function
ns_setjmp:
    mov     r2, sp
    stmia   r0!, {r4-r11}
    str     r2, [r0], #4
    str     lr, [r0]
    movs    r0, #0
    bx      lr
    .size   ns_setjmp, . - ns_setjmp

    .global ns_longjmp
    .type   ns_longjmp, %function
ns_longjmp:
    ldmia   r0!, {r4-r11}
    ldr     r2, [r0], #4
    mov     sp, r2
    ldr     lr, [r0]
    movs    r0, r1
    it      eq
    moveq   r0, #1
    bx      lr
    .size   ns_longjmp, . - ns_longjmp
