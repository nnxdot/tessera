.syntax unified
.arm
.text
.globl _tessera_loader
_tessera_loader:
    @ mmap(NULL, len, RW, MAP_PRIVATE|MAP_ANON, -1, 0)
    ldr     r4, L_mmap
    mov     r0, #0
    ldr     r1, L_len
    mov     r2, #3
    ldr     r3, L_flags
    mvn     r5, #0
    mov     r6, #0
    push    {r5, r6}
    blx     r4
    add     sp, sp, #8
    mov     r7, r0
    cmp     r7, #0
    blt     8f

    @ copy the image
    ldr     r8, L_src
    ldr     r9, L_len
    mov     r10, r7
1:  ldrb    r11, [r8], #1
    strb    r11, [r10], #1
    subs    r9, r9, #1
    bne     1b

    @ rebases: table at src + 0x10000
    ldr     r8, L_src
    add     r8, r8, #0x10000
    ldr     r9, L_nreb
2:  ldr     r10, [r8], #4
    ldr     r11, [r7, r10]
    add     r11, r11, r7
    str     r11, [r7, r10]
    subs    r9, r9, #1
    bne     2b

    @ __TEXT RX, __DATA RW
    ldr     r4, L_mprot
    mov     r0, r7
    mov     r1, #0xc000
    mov     r2, #5
    blx     r4
    mov     r8, r0
    ldr     r4, L_mprot
    add     r0, r7, #0xc000
    mov     r1, #0x4000
    mov     r2, #3
    blx     r4
    add     r8, r8, r0

    @ syslog(3, "T%x %x", base, mprotect_rc)
    mov     r0, #3
    adr     r1, L_fmt
    mov     r2, r7
    mov     r3, r8
    ldr     r4, L_syslog
    blx     r4

    @ sys_cache_control(2, base, len)
    ldr     r4, L_sysc
    mov     r0, #2
    mov     r1, r7
    ldr     r2, L_len
    blx     r4

    @ fresh stack: mmap(NULL, stksz, RW, flags, -1, 0)
    ldr     r4, L_mmap
    mov     r0, #0
    ldr     r1, L_stksz
    mov     r2, #3
    ldr     r3, L_flags
    mvn     r5, #0
    mov     r6, #0
    push    {r5, r6}
    blx     r4
    add     sp, sp, #8
    cmp     r0, #0
    blt     6f
    mov     r8, r0
    mov     r0, #3
    adr     r1, L_fmt
    mov     r2, r7
    mov     r3, r8
    ldr     r4, L_syslog
    blx     r4
    mov     r0, r8
    mov     sp, r0
    ldr     r1, L_stksz
    add     sp, sp, r1
    mov     r11, #0

6:  ldr     r4, L_entry
    add     r4, r4, r7
    ldr     r0, L_payload
    ldr     r1, L_plen
    blx     r4

7:  b       7b

8:  ldr     r4, L_err
    blx     r4
    ldr     r3, [r0]
    mov     r0, #3
    adr     r1, L_fmt2
    mov     r2, r7
    ldr     r4, L_syslog
    blx     r4
    b       7b

    .align 2
L_mmap:    .word 0x11111101
L_mprot:   .word 0x11111102
L_sysc:    .word 0x11111103
L_syslog:  .word 0x11111104
L_src:     .word 0x11111105
L_len:     .word 0x11111106
L_flags:   .word 0x11111107
L_entry:   .word 0x11111108
L_payload: .word 0x11111109
L_plen:    .word 0x1111110a
L_nreb:    .word 0x1111110b
L_err:     .word 0x1111110c
L_stksz:   .word 0x1111110d

L_fmt:     .asciz "T%x %x"
L_fmt2:    .asciz "F%x %x"
