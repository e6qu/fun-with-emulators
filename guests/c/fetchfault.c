/* A jump with a return address of 0, as a gVisor stub thread makes: to an
 * address nothing is mapped at, the program dies of SIGSEGV, and fwe's
 * trace reports the fetch fault, reading no code where the return
 * address's would wrap below 0; with `translated`, into code the program
 * made executable at run time, which runs (fwe looks for no call site
 * before a return address of 0) and exits 7. */
void *mmap(void *addr, unsigned long len, int prot, int flags, int fd, long off);
int mprotect(void *addr, unsigned long len, int prot);
int strcmp(const char *a, const char *b);

#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_PRIVATE 2
#define MAP_ANONYMOUS 0x20

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "translated") == 0) {
        /* mov x0, #7; mov x8, #93 (exit); svc #0 */
        static const unsigned code[] = {0xd28000e0, 0xd2800ba8, 0xd4000001};
        unsigned *at = mmap(0, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        for (int i = 0; i < 3; i++) at[i] = code[i];
        __asm__ volatile("dc cvau, %0\n dsb ish\n ic ivau, %0\n dsb ish\n isb" ::"r"(at) : "memory");
        mprotect(at, 16384, PROT_READ | PROT_EXEC);
        __asm__ volatile("mov x30, xzr\n"
                         "br %0\n" ::"r"(at) : "x30");
    }
    __asm__ volatile("mov x30, xzr\n"
                     "mov x9, #0x10\n"
                     "br x9\n" ::: "x9", "x30");
    return 0;
}
