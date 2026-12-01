/* A MAP_GROWSDOWN mapping grows as a program writes below it, page by
 * page, in space it found free (mapped, then unmapped), as LTP's mmap18
 * grows one: as a stack grows on Linux. A write past the stack's limit,
 * where another mapping sits within Linux's guard gap (256 pages), is a
 * SIGSEGV, not growth.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef void (*handler)(int);
struct sigaction {
    handler sa_handler;
    unsigned long sa_mask[16];
    int sa_flags;
    void (*sa_restorer)(void);
};

void *mmap(void *addr, unsigned long len, int prot, int flags, int fd, long off);
int munmap(void *addr, unsigned long len);
int getpagesize(void);
int sigaction(int sig, const struct sigaction *act, struct sigaction *old);
int fork(void);
int waitpid(int pid, int *status, int options);
void _exit(int status);
int printf(const char *format, ...);
int fflush(void *stream);

#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 0x02
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define MAP_GROWSDOWN 0x0100
#define MAP_FAILED ((void *)-1)
#define SIGSEGV 11

/* In a child: write each page from just below the mapping at `top -
 * mapped` down to `bottom`. Its exit status: 0 if every write landed, the
 * signal that ended it otherwise. */
static int grow(char *bottom, char *top, unsigned long mapped, unsigned long page) {
    int pid = fork();
    if (pid == 0) {
        for (char *p = top - mapped - page; p >= bottom; p -= page) *p = 1;
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return status & 0x7f ? status & 0x7f : status >> 8 & 0xff;
}

int main(void) {
    unsigned long page = (unsigned long)getpagesize();
    unsigned long stack = 8 * page, gap = 256 * page;
    unsigned long total = gap + 2 * stack;
    char *start = mmap(0, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (start == MAP_FAILED) return 1;
    munmap(start, total);
    char *top = start + total, *bottom = top - stack;

    char *s = mmap(top - page, page, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_GROWSDOWN, -1, 0);
    printf("grew to its limit: %s\n", s != MAP_FAILED && grow(bottom, top, page, page) == 0 ? "yes" : "no");
    munmap(bottom, stack);

    /* A mapping within the guard gap below where the stack would start:
     * the write is a fault. */
    s = mmap(top - page, page, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_GROWSDOWN, -1, 0);
    char *near = mmap(bottom - gap, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    int sig = s != MAP_FAILED && near != MAP_FAILED ? grow(bottom, top, page, page) : -1;
    printf("with a mapping in its guard gap: %s\n", sig == SIGSEGV ? "SIGSEGV" : "no fault");
    fflush(0);
    return 0;
}
