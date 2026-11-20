.syntax unified
.arm
.text
.globl _memcpy
_memcpy:
    mov r3, r0
1:  cmp r2, #0
    beq 2f
    ldrb r12, [r1], #1
    strb r12, [r0], #1
    subs r2, r2, #1
    b 1b
2:  mov r0, r3
    bx lr

.globl _memset
_memset:
    mov r3, r0
1:  cmp r2, #0
    beq 2f
    strb r1, [r0], #1
    subs r2, r2, #1
    b 1b
2:  mov r0, r3
    bx lr

.globl _memcmp
_memcmp:
1:  cmp r2, #0
    beq 3f
    ldrb r3, [r0], #1
    ldrb r12, [r1], #1
    cmp r3, r12
    bne 2f
    subs r2, r2, #1
    b 1b
2:  sub r0, r3, r12
    bx lr
3:  mov r0, #0
    bx lr

.globl _strcmp
_strcmp:
1:  ldrb r2, [r0], #1
    ldrb r3, [r1], #1
    cmp r2, r3
    bne 2f
    cmp r2, #0
    beq 3f
    b 1b
2:  sub r0, r2, r3
    bx lr
3:  mov r0, #0
    bx lr
