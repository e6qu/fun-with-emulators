/* What a process's address space holds as it comes to share it with
 * another (clone with CLONE_VM, without CLONE_THREAD), as gVisor's Sentry
 * shares its own with a stub process:
 *
 * - a thread's wait on a futex in its private memory (without
 *   FUTEX_PRIVATE_FLAG), begun before the clone, is woken by the partner
 *   after it;
 * - a private mapping of a memfd, which shows the file until it is
 *   written, holds what the partner reads into it (a read(2): the kernel
 *   writes it), seen by both and the file unchanged, whether it was mapped
 *   before the clone or after.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

int printf(const char *fmt, ...);
int fflush(void *stream);
long syscall(long n, ...);
int memfd_create(const char *name, unsigned flags);
int ftruncate(int fd, long len);
long pread(int fd, void *buf, unsigned long n, long off);
long write(int fd, const void *buf, unsigned long n);
long read(int fd, void *buf, unsigned long n);
int pipe(int fds[2]);
void *mmap(void *a, unsigned long n, int prot, int flags, int fd, long off);
int clone(int (*fn)(void *), void *stack, int flags, void *arg, ...);
int waitpid(int pid, int *st, int o);
int pthread_create(unsigned long *t, const void *attr, void *(*fn)(void *), void *arg);
int pthread_join(unsigned long t, void **ret);
int memcmp(const void *a, const void *b, unsigned long n);
int usleep(unsigned us);
int snprintf(char *s, unsigned long n, const char *fmt, ...);
int open(const char *path, int flags, ...);
int close(int fd);
void _exit(int c) __attribute__((noreturn));

#define SYS_futex 98
#define SYS_gettid 178
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define CLONE_VM 0x100
#define SIGCHLD 17
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 2
#define PAGE 65536

static char stack1[1 << 16] __attribute__((aligned(16)));
static char stack2[1 << 16] __attribute__((aligned(16)));
static volatile unsigned word;
/* The waiter's thread id, set as it goes to wait. */
static volatile int waiting;
static int pipe_fds[2];
static char *volatile into;

/* Woken (1) or not (0) within fifteen seconds (past the partner's ten
 * seconds of tries). */
static void *waiter(void *arg) {
    (void)arg;
    waiting = (int)syscall(SYS_gettid);
    long ts[2] = {15, 0};
    long r = syscall(SYS_futex, &word, FUTEX_WAIT, 0, ts, 0, 0);
    return (void *)(long)(r == 0);
}

/* Whether thread `tid` of this process sleeps, as its stat shows (state
 * 'S'), within ten seconds. */
static int asleep(int tid) {
    char path[64], buf[512];
    snprintf(path, sizeof path, "/proc/self/task/%d/stat", tid);
    for (int i = 0; i < 10000; i++) {
        int fd = open(path, 0);
        long n = fd < 0 ? -1 : read(fd, buf, sizeof buf - 1);
        if (fd >= 0)
            close(fd);
        if (n > 0) {
            buf[n] = 0;
            char *paren = 0;
            for (char *c = buf; *c; c++)
                if (*c == ')')
                    paren = c;
            if (paren && paren[1] == ' ' && paren[2] == 'S')
                return 1;
        }
        usleep(1000);
    }
    return 0;
}

/* Whether a wake of the word wakes one within ten seconds, tried until
 * it does (the waiter might not be asleep yet). */
static int woke_one(void) {
    for (int i = 0; i < 10000; i++) {
        if (syscall(SYS_futex, &word, FUTEX_WAKE, 1, 0, 0, 0) == 1)
            return 1;
        usleep(1000);
    }
    return 0;
}

/* The partner: wakes the waiter (with `wake`), then reads the pipe into
 * `into`; ends with 0 if both did what they should. */
static int partner(void *wake) {
    int ok = 1;
    if (wake && !woke_one())
        ok = 0;
    if (read(pipe_fds[0], into, 9) != 9)
        ok = 0;
    _exit(ok ? 0 : 1);
}

/* A memfd holding "the file!", mapped privately and read once. */
static char *mapped(int *fd) {
    *fd = memfd_create("groupformed", 0);
    if (*fd < 0 || ftruncate(*fd, PAGE) != 0 || write(*fd, "the file!", 9) != 9)
        return 0;
    char *p = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, *fd, 0);
    if (p == (char *)-1 || ((volatile char *)p)[0] != 't')
        return 0;
    return p;
}

/* Run the partner on `stack`; its exit status. */
static int run_partner(char *stack, void *wake) {
    if (write(pipe_fds[1], "pipe data", 9) != 9)
        return -1;
    int pid = clone(partner, stack + (1 << 16), CLONE_VM | SIGCHLD, wake);
    int st = -1;
    if (pid <= 0 || waitpid(pid, &st, 0) != pid)
        return -1;
    return st;
}

static void report(const char *when, char *p, int fd, int st) {
    char file[9] = {0};
    pread(fd, file, 9, 0);
    printf("read into a memfd's private mapping %s: partner %s, seen: %s, the file unchanged: %s\n",
           when, st == 0 ? "ok" : "failed", memcmp(p, "pipe data", 9) == 0 ? "yes" : "no",
           memcmp(file, "the file!", 9) == 0 ? "yes" : "no");
}

int main(void) {
    if (pipe(pipe_fds) != 0)
        return 1;
    int before_fd, after_fd;
    char *before = mapped(&before_fd);
    if (!before)
        return 2;
    unsigned long t;
    if (pthread_create(&t, 0, waiter, 0) != 0)
        return 3;
    while (!waiting)
        ;
    /* The clone comes once the waiter sleeps in its wait, as its stat
     * shows it. Were it not seen asleep, the partner's wake is still
     * tried until it wakes one, so a wait that begins later ends too. */
    if (!asleep(waiting))
        printf("the waiter not seen asleep in 10 s\n");
    into = before;
    int st = run_partner(stack1, (void *)1);
    void *woken = 0;
    pthread_join(t, &woken);
    printf("a waiter from before the clone, woken by the partner: %s\n", woken ? "yes" : "no");
    report("before the clone", before, before_fd, st);
    char *after = mapped(&after_fd);
    if (!after)
        return 4;
    into = after;
    report("after the clone", after, after_fd, run_partner(stack2, 0));
    fflush(0);
    return 0;
}
