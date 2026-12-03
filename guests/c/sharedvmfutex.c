/* A futex in a MAP_SHARED mapping is keyed by the memory it is in, in
 * every process that maps it: here a process made with CLONE_VM waits on a
 * word of a memfd its partner mapped after the clone, and a third process,
 * not in their address space, wakes it through its own mapping of the
 * file, as gVisor's Sentry wakes a stub's syscall thread. */
int printf(const char *fmt, ...);
long syscall(long n, ...);
int memfd_create(const char *name, unsigned flags);
int ftruncate(int fd, long len);
void *mmap(void *a, unsigned long n, int prot, int flags, int fd, long off);
int fork(void);
int clone(int (*fn)(void *), void *stack, int flags, void *arg, ...);
int waitpid(int pid, int *st, int o);
void _exit(int c);
unsigned alarm(unsigned s);

#define SYS_futex 98
#define SYS_nanosleep 101
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define CLONE_VM 0x100
#define SIGCHLD 17
#define MAP_SHARED 1
#define ETIMEDOUT 110

static char stack[1 << 16] __attribute__((aligned(16)));
/* The pointer itself is volatile: the waiter reads it until its partner
 * sets it, which a compiler would otherwise read once. */
static volatile unsigned *volatile word;

/* The CLONE_VM process: woken (0) or not (1) within five seconds. */
static int waiter(void *arg) {
    (void)arg;
    while (!word)
        ;
    long ts[2] = {5, 0};
    long r = syscall(SYS_futex, word, FUTEX_WAIT, 0, ts, 0, 0);
    _exit(r == 0 ? 0 : 1);
}

int main(void) {
    alarm(20);
    int fd = memfd_create("message", 0);
    ftruncate(fd, 1 << 16);
    volatile unsigned *mine = mmap(0, 1 << 16, 3, MAP_SHARED, fd, 0);
    int t = fork();
    if (t == 0) {
        int c = clone(waiter, stack + sizeof stack, CLONE_VM | SIGCHLD, 0);
        /* Mapped after the clone, read-only, as a stub maps its message. */
        word = mmap(0, 1 << 16, 1, MAP_SHARED, fd, 0);
        int st = 0;
        waitpid(c, &st, 0);
        _exit((st >> 8) & 0xff);
    }
    /* Woken once the waiter waits: tried for up to three seconds. */
    long woken = 0;
    for (int i = 0; i < 30 && woken == 0; i++) {
        long ts[2] = {0, 100 * 1000 * 1000};
        syscall(SYS_nanosleep, ts, 0);
        woken = syscall(SYS_futex, mine, FUTEX_WAKE, 1, 0, 0, 0);
    }
    int st = 0;
    waitpid(t, &st, 0);
    printf("woken through another mapping: %ld, the waiter woken: %d\n", woken, ((st >> 8) & 0xff) == 0);
    return 0;
}
