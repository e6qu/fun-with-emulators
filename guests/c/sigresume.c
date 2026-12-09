/* A handler's return to where the fault was, again and again: each round
 * sets x16, x17, the flags and two vector registers, then loads through a
 * null pointer; the SIGSEGV handler steps past the load and sets x15 in
 * the frame from the x16 it finds there. After the return every register
 * is as the frame says: x16, x17 and the vectors as they were, the flags
 * as the comparison left them, x15 as the handler set it. fwe goes on
 * after such a return by translation (a branch there would need a
 * register the program uses), so the code after the load runs translated
 * until the function returns. Every line printed is what Linux prints.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests: with glibc the
 * handler returns through fwe's trampoline (glibc gives no restorer),
 * with musl through musl's own. */
#include <stdint.h>

int printf(const char *fmt, ...);
struct sigaction {
    void (*sa_sigaction)(int, void *, void *);
    unsigned long sa_mask[16];
    int sa_flags;
    void (*sa_restorer)(void);
};
int sigaction(int sig, const struct sigaction *act, struct sigaction *old);
#define SIGSEGV 11
#define SA_SIGINFO 4
/* Where a Linux arm64 ucontext keeps x0 (its mcontext's `regs`) and the
 * pc. */
#define REGS_OFF 184
#define PC_OFF 440

#define ROUNDS 1000

static volatile int faults;

static void step_past(int sig, void *info, void *ctx) {
    (void)sig;
    (void)info;
    uint64_t *regs = (uint64_t *)((uint8_t *)ctx + REGS_OFF);
    regs[15] = regs[16] + 1;
    *(uint64_t *)((uint8_t *)ctx + PC_OFF) += 4;
    faults++;
}

/* One round with x16 = a: whether every register came back as it should. */
static __attribute__((noinline)) int round_kept(uint64_t a) {
    uint64_t o15, o16, o17, d0, d31, ne;
    __asm__ volatile(
        "mov x16, %[a]\n"
        "eor x17, x16, #0xff\n"
        "fmov d0, x16\n"
        "fmov d31, x17\n"
        "mov x10, #0\n"
        "cmp x16, #0\n"
        "ldr x11, [x10]\n"
        "cset %[ne], ne\n"
        "mov %[o15], x15\n"
        "mov %[o16], x16\n"
        "mov %[o17], x17\n"
        "fmov %[d0], d0\n"
        "fmov %[d31], d31\n"
        : [o15] "=&r"(o15), [o16] "=&r"(o16), [o17] "=&r"(o17), [d0] "=&r"(d0),
          [d31] "=&r"(d31), [ne] "=&r"(ne)
        : [a] "r"(a)
        : "x10", "x11", "x15", "x16", "x17", "v0", "v31", "cc", "memory");
    return o15 == a + 1 && o16 == a && o17 == (a ^ 0xff) && d0 == a && d31 == (a ^ 0xff) &&
           ne == 1;
}

int main(void) {
    struct sigaction sa = {0};
    sa.sa_sigaction = step_past;
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGSEGV, &sa, 0) != 0) {
        printf("sigaction failed\n");
        return 1;
    }
    int kept = 0;
    for (int i = 0; i < ROUNDS; i++) kept += round_kept(0x1000 + 7 * (uint64_t)i);
    printf("faults: %d, rounds with every register kept: %d\n", faults, kept);
    return 0;
}
