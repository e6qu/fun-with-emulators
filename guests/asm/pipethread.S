// A thread blocked in read on a pipe does not stall the thread that writes to
// it: the child waits until the parent sleeps in its read (/proc/self/stat
// shows state S, 10 s at most), then writes a byte; the parent receives it.
// Exit 0 on success, 1 otherwise (a hang is a failure).
    .text
    .globl _start
_start:
    adr     x0, fds
    mov     x1, #0
    mov     x8, #59                 // pipe2
    svc     #0
    tbnz    x0, #63, fail

    movz    x0, #0x0f00             // clone flags (low half)
    movk    x0, #0x25, lsl #16      // | high half -> 0x250f00
    adr     x1, cstack_top          // child stack
    mov     x2, #0                  // parent_tid
    mov     x3, #0                  // tls
    adr     x4, ctid                // child_tid
    mov     x8, #220                // clone
    svc     #0
    tbnz    x0, #63, fail
    cbz     x0, child

    adr     x9, fds
    ldr     w0, [x9]                // read end
    adr     x1, buf
    mov     x2, #1
    mov     x8, #63                 // read: blocks until the child writes
    svc     #0
    cmp     x0, #1
    b.ne    fail
    adr     x9, buf
    ldrb    w10, [x9]
    cmp     w10, #0x5a
    b.ne    fail
    mov     x0, #0
    b       exit

child:
    mov     x19, #2000              // looks at the parent's state, 5 ms apart
look:
    mov     x0, #-100               // AT_FDCWD
    adr     x1, statpath
    mov     x2, #0
    mov     x3, #0
    mov     x8, #56                 // openat
    svc     #0
    tbnz    x0, #63, again
    mov     x20, x0
    adr     x1, statbuf
    mov     x2, #511
    mov     x8, #63                 // read
    svc     #0
    mov     x21, x0
    mov     x0, x20
    mov     x8, #57                 // close
    svc     #0
    cmp     x21, #0
    b.le    again
    adr     x9, statbuf             // the state follows the name's last ')'
    mov     x10, #0
    mov     x11, #-1
paren:
    ldrb    w12, [x9, x10]
    cmp     w12, #0x29              // ')'
    csel    x11, x10, x11, eq
    add     x10, x10, #1
    cmp     x10, x21
    b.lt    paren
    tbnz    x11, #63, again
    add     x11, x11, #2
    cmp     x11, x21
    b.ge    again
    ldrb    w12, [x9, x11]
    cmp     w12, #0x53              // 'S': asleep in its read
    b.eq    write
again:
    adr     x0, ts
    mov     x1, #0
    mov     x8, #101                // nanosleep
    svc     #0
    subs    x19, x19, #1
    b.ne    look
    b       fail
write:
    adr     x9, fds
    ldr     w0, [x9, #4]            // write end
    adr     x1, byte
    mov     x2, #1
    mov     x8, #64                 // write
    svc     #0
    mov     x0, #0
    mov     x8, #93                 // exit (this thread)
    svc     #0

fail:
    mov     x0, #1
exit:
    mov     x8, #94                 // exit_group
    svc     #0

    .data
    .balign 8
ts:
    .quad   0, 5000000
statpath:
    .asciz  "/proc/self/stat"
byte:
    .byte   0x5a
    .balign 4
fds:
    .word   0, 0
buf:
    .byte   0
    .balign 4
ctid:
    .word   1

    .bss
    .balign 16
statbuf:
    .skip   512
cstack:
    .skip   16384
cstack_top:
