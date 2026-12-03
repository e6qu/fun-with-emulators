/* A program that copies a piece of its own code, a system call among it,
 * into memory it maps and runs the copy, as gVisor's Sentry runs its stub
 * code in its stub processes: the copy runs the instructions the program
 * was built with, wherever fwe rewrote them in place. A second piece, alone
 * in its pages, is copied and made executable, and its pages are unmapped
 * before the copy first runs, as a stub process unmaps all but its stub
 * code. */
void *mmap(void *addr, unsigned long len, int prot, int flags, int fd, long off);
int mprotect(void *addr, unsigned long len, int prot);
int munmap(void *addr, unsigned long len);
int printf(const char *fmt, ...);
int fflush(void *f);

#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_PRIVATE 2
#define MAP_ANONYMOUS 0x20

extern const unsigned copied_begin[], copied_end[];
/* write(1, its message, 16) by a system call of its own, then 42. */
__asm__(".text\n"
        ".p2align 4\n"
        "copied_begin:\n"
        "  nop\n nop\n nop\n nop\n"
        "  mov x8, #64\n"
        "  mov x0, #1\n"
        "  adr x1, 1f\n"
        "  mov x2, #16\n"
        "  svc #0\n"
        "  mov x0, #42\n"
        "  ret\n"
        "1: .ascii \"the copy called\\n\"\n"
        "copied_end:\n");

extern const unsigned alone_begin[], alone_end[];
/* The same, alone in its 16 KiB pages, then 43. */
__asm__(".section .text.alone,\"ax\",@progbits\n"
        ".p2align 14\n"
        "alone_begin:\n"
        "  mov x8, #64\n"
        "  mov x0, #1\n"
        "  adr x1, 1f\n"
        "  mov x2, #33\n"
        "  svc #0\n"
        "  mov x0, #43\n"
        "  ret\n"
        "1: .ascii \"the copy called, its source gone\\n\"\n"
        ".p2align 2\n"
        "alone_end:\n"
        ".p2align 14\n"
        ".text\n");

/* `len` bytes of code at `from` copied into fresh memory made executable. */
static unsigned *copied(const unsigned *from, unsigned long len) {
    unsigned *copy = mmap(0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (unsigned long i = 0; i < len / 4; i++) copy[i] = from[i];
    for (unsigned long a = (unsigned long)copy; a < (unsigned long)copy + len; a += 4)
        __asm__ volatile("dc cvau, %0" ::"r"(a) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (unsigned long a = (unsigned long)copy; a < (unsigned long)copy + len; a += 4)
        __asm__ volatile("ic ivau, %0" ::"r"(a) : "memory");
    __asm__ volatile("dsb ish\nisb" ::: "memory");
    mprotect(copy, 65536, PROT_READ | PROT_EXEC);
    return copy;
}

int main(void) {
    unsigned *copy = copied(copied_begin, (unsigned long)((const char *)copied_end - (const char *)copied_begin));
    fflush(0);
    long r = ((long (*)(void))copy)();
    printf("it returned %ld\n", r);
    unsigned *alone = copied(alone_begin, (unsigned long)((const char *)alone_end - (const char *)alone_begin));
    printf("source unmapped: %d\n", munmap((void *)alone_begin, 16384));
    fflush(0);
    r = ((long (*)(void))alone)();
    printf("it returned %ld\n", r);
    return 0;
}
