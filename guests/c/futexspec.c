/* The shared futex table's steps (verify/tla/FutexTable.tla), each as
 * processes take them on futexes in a shared mapping: four waiters on one
 * word, one woken there, the other three moved to a second word
 * (FUTEX_CMP_REQUEUE) and woken there; a wait that times out; and a
 * priority-inheritance lock handed by its holder to the process waiting
 * for it. Each count is reached by trying again until it is, so what it
 * prints does not hang on when each waiter came. */
int printf(const char *fmt, ...);
long syscall(long n, ...);
int memfd_create(const char *name, unsigned flags);
int ftruncate(int fd, long len);
void *mmap(void *a, unsigned long n, int prot, int flags, int fd, long off);
int fork(void);
int waitpid(int pid, int *st, int o);
void _exit(int c);
unsigned alarm(unsigned s);
int *__errno_location(void);

#define SYS_futex 98
#define SYS_nanosleep 101
#define SYS_gettid 178
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define FUTEX_CMP_REQUEUE 4
#define FUTEX_LOCK_PI 6
#define FUTEX_UNLOCK_PI 7
#define FUTEX_WAITERS 0x80000000u
#define MAP_SHARED 1
#define ETIMEDOUT 110

static void nap(void) {
    long ts[2] = {0, 20 * 1000 * 1000};
    syscall(SYS_nanosleep, ts, 0);
}

int main(void) {
    alarm(30);
    int fd = memfd_create("futexes", 0);
    ftruncate(fd, 4096);
    volatile unsigned *w = mmap(0, 4096, 3, MAP_SHARED, fd, 0);
    volatile unsigned *a = &w[0], *b = &w[1], *c = &w[2], *pi = &w[3];

    int kids[4];
    for (int i = 0; i < 4; i++) {
        kids[i] = fork();
        if (kids[i] == 0) {
            long ts[2] = {10, 0};
            _exit(syscall(SYS_futex, a, FUTEX_WAIT, 0, ts, 0, 0) == 0 ? 0 : 1);
        }
    }
    long woken = 0, moved = 0, then = 0;
    for (int i = 0; i < 500 && woken < 1; i++) {
        nap();
        woken += syscall(SYS_futex, a, FUTEX_WAKE, 1, 0, 0, 0);
    }
    for (int i = 0; i < 500 && moved < 3; i++) {
        nap();
        moved += syscall(SYS_futex, a, FUTEX_CMP_REQUEUE, 0, (void *)3L, b, 0);
    }
    for (int i = 0; i < 500 && then < 3; i++) {
        nap();
        then += syscall(SYS_futex, b, FUTEX_WAKE, 0x7fffffff, 0, 0, 0);
    }
    int ends = 0;
    for (int i = 0; i < 4; i++) {
        int st = 0;
        waitpid(kids[i], &st, 0);
        ends += ((st >> 8) & 0xff) == 0;
    }

    long ts[2] = {0, 20 * 1000 * 1000};
    long r = syscall(SYS_futex, c, FUTEX_WAIT, 0, ts, 0, 0);
    int timed_out = r == -1 && *__errno_location() == ETIMEDOUT;

    /* The lock held here; the child waits for it, and is handed it. */
    *pi = (unsigned)syscall(SYS_gettid);
    int child = fork();
    if (child == 0) {
        if (syscall(SYS_futex, pi, FUTEX_LOCK_PI, 0, 0, 0, 0) != 0)
            _exit(1);
        unsigned me = (unsigned)syscall(SYS_gettid);
        int mine = (*pi & ~FUTEX_WAITERS) == me;
        syscall(SYS_futex, pi, FUTEX_UNLOCK_PI, 0, 0, 0, 0);
        _exit(mine ? 0 : 2);
    }
    for (int i = 0; i < 500 && !(*pi & FUTEX_WAITERS); i++)
        nap();
    syscall(SYS_futex, pi, FUTEX_UNLOCK_PI, 0, 0, 0, 0);
    int st = 0;
    waitpid(child, &st, 0);
    printf("woken %ld, moved %ld, then woken %ld, waiters woken %d; timed out %d; "
           "the PI lock handed over %d\n",
           woken, moved, then, ends, timed_out, ((st >> 8) & 0xff) == 0);
    return 0;
}
