.syntax unified
.arm
.text
    sub sp, sp, #8
    adr r0, path
    mov r1, #2
    ldr r3, =0x11111111
    blx r3
    mov r4, r0
    cmp r4, #0
    beq fail
    mov r0, r4
    adr r1, sym
    ldr r3, =0x22222222
    blx r3
    mov r5, r0
    cmp r5, #0
    beq fail
    ldr r0, =0x33333333
    ldr r1, =0x44444444
    blx r5
fail:
    b fail
path: .asciz "/private/var/mobile/Containers/Data/Application/9E483CC1-CD1F-41D5-98CD-819B113B265B/tmp/v0rtex.dylib"
sym:  .asciz "run_v0rtex_payload"
.balign 4
