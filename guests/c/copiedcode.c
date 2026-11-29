/* A program that copies a piece of its own code, a system call among it,
 * into memory it maps and runs the copy, as gVisor's Sentry runs its stub
 * code in its stub processes: the copy runs the instructions the program
 * was built with, wherever fwe rewrote them in place. */
void *mmap(void *addr, unsigned long len, int prot, int flags, int fd, long off);
int mprotect(void *addr, unsigned long len, int prot);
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

int main(void) {
    unsigned long len = (unsigned long)((const char *)copied_end - (const char *)copied_begin);
    unsigned *copy = mmap(0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (unsigned long i = 0; i < len / 4; i++) copy[i] = copied_begin[i];
    for (unsigned long a = (unsigned long)copy; a < (unsigned long)copy + len; a += 4)
        __asm__ volatile("dc cvau, %0" ::"r"(a) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (unsigned long a = (unsigned long)copy; a < (unsigned long)copy + len; a += 4)
        __asm__ volatile("ic ivau, %0" ::"r"(a) : "memory");
    __asm__ volatile("dsb ish\nisb" ::: "memory");
    mprotect(copy, 65536, PROT_READ | PROT_EXEC);
    fflush(0);
    long r = ((long (*)(void))copy)();
    printf("it returned %ld\n", r);
    return 0;
}
