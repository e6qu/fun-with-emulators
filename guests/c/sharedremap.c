/* Two processes sharing one address space (clone with CLONE_VM, without
 * CLONE_THREAD): while the parent replaces a page with MAP_FIXED, and
 * tries MAP_FIXED_NOREPLACE over it (which fails, changing nothing), the
 * child reads the page and hands it to write(2) over and over. As on
 * Linux, the child sees the page before a change or after it, never
 * nothing: no fault, no EFAULT.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef struct {
    int signo, errno_, code, pad;
    void *addr;
} siginfo_t;
struct sigaction {
    void (*handler)(int, siginfo_t *, void *);
    unsigned long mask[16];
    int flags;
    void (*restorer)(void);
};

int clone(int (*fn)(void *), void *stack, int flags, void *arg, ...);
int sigaction(int sig, const struct sigaction *act, struct sigaction *old);
void *mmap(void *addr, unsigned long len, int prot, int flags, int fd, long off);
int open(const char *path, int flags, ...);
long write(int fd, const void *buf, unsigned long n);
int waitpid(int pid, int *status, int options);
int sched_yield(void);
int printf(const char *format, ...);
int fflush(void *stream);
void _exit(int status) __attribute__((noreturn));
int *__errno_location(void);

#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 2
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define MAP_FIXED_NOREPLACE 0x100000
#define CLONE_VM 0x100
#define SIGCHLD 17
#define SIGSEGV 11
#define SIGBUS 7
#define SA_SIGINFO 4
#define O_WRONLY 1
#define EFAULT 14
#define ROUNDS 3000
#define PAGE 65536

static volatile char *page;
static volatile int stop, started;
static volatile unsigned long faults, efaults, reads;
static int devnull;

static void on_fault(int sig, siginfo_t *info, void *ctx) {
    (void)sig;
    (void)info;
    (void)ctx;
    /* Returning runs the access again. */
    faults++;
}

static int child(void *arg) {
    (void)arg;
    struct sigaction sa = {0};
    sa.handler = on_fault;
    sa.flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, 0);
    sigaction(SIGBUS, &sa, 0);
    started = 1;
    while (!stop) {
        (void)page[0];
        (void)page[PAGE - 1];
        if (write(devnull, (const void *)page, 64) < 0 && *__errno_location() == EFAULT)
            efaults++;
        reads++;
    }
    _exit(0);
}

int main(void) {
    devnull = open("/dev/null", O_WRONLY);
    page = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *stack = mmap(0, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (devnull < 0 || page == (void *)-1 || stack == (void *)-1) return 1;
    int pid = clone(child, stack + (1 << 20), CLONE_VM | SIGCHLD, 0);
    if (pid <= 0) return 2;
    while (!started) sched_yield();
    unsigned long replaced = 0, refused = 0;
    for (int i = 0; i < ROUNDS; i++) {
        if (mmap((void *)page, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                 -1, 0) == (void *)page)
            replaced++;
        if (mmap((void *)page, PAGE, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) == (void *)-1)
            refused++;
    }
    stop = 1;
    int status = 0;
    waitpid(pid, &status, 0);
    printf("replaced: %lu, refused: %lu\nchild read: %s, ended: %d\nfaults: %lu, EFAULT: %lu\n",
           replaced, refused, reads > 0 ? "yes" : "no", status, faults, efaults);
    fflush(0);
    return 0;
}
