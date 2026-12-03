/* Which pending signal a thread takes first, as Linux's dequeue_signal
 * takes it: the thread's own before the process's, and of those a
 * synchronous one (a fault's or seccomp's SIGSYS) before any other, the
 * lowest numbered of them. A handler for SIGSYS then sees the registers
 * of the system call that raised it, not ones a SIGCHLD handler run first
 * took as they stood (as gVisor's systrap stub does, which would hand the
 * call back without its result). The same order holds for handlers, for
 * sigtimedwait() and for a signalfd's reads.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

struct sigaction {
    void (*sa_handler)(int);
    unsigned long sa_mask[16];
    int sa_flags;
    void (*sa_restorer)(void);
};
struct timespec {
    long tv_sec, tv_nsec;
};

int sigaction(int sig, const struct sigaction *act, struct sigaction *old);
int sigprocmask(int how, const unsigned long *set, unsigned long *old);
int sigtimedwait(const unsigned long *set, void *info, const struct timespec *timeout);
int signalfd(int fd, const unsigned long *mask, int flags);
long syscall(long nr, ...);
int getpid(void);
int kill(int pid, int sig);
long read(int fd, void *buf, unsigned long n);
int close(int fd);
int printf(const char *format, ...);
int fflush(void *stream);

#define SIG_BLOCK 0
#define SIG_SETMASK 2
#define SIGUSR1 10
#define SIGUSR2 12
#define SIGCHLD 17
#define SIGSYS 31
#define NR_GETTID 178
#define NR_TGKILL 131

static int seen[4], nseen;

static void note(int sig) {
    if (nseen < 4) seen[nseen++] = sig;
}

static const char *name(int sig) {
    switch (sig) {
    case SIGUSR1: return "SIGUSR1";
    case SIGUSR2: return "SIGUSR2";
    case SIGCHLD: return "SIGCHLD";
    case SIGSYS: return "SIGSYS";
    default: return "another";
    }
}

static unsigned long bit(int sig) {
    return 1ul << (sig - 1);
}

static void own(int sig) {
    syscall(NR_TGKILL, getpid(), syscall(NR_GETTID), sig);
}

static void block_all(void) {
    unsigned long all[16];
    for (int i = 0; i < 16; i++) all[i] = ~0ul;
    sigprocmask(SIG_BLOCK, all, 0);
}

static void unblock_all(void) {
    unsigned long none[16] = {0};
    sigprocmask(SIG_SETMASK, none, 0);
}

/* The two signals the handlers ran for, in order. */
static void report(const char *what) {
    printf("%s: %s then %s\n", what, nseen > 0 ? name(seen[0]) : "none",
           nseen > 1 ? name(seen[1]) : "none");
    nseen = 0;
}

int main(void) {
    struct sigaction sa = {0};
    sa.sa_handler = note;
    /* Each handler blocks every other signal, so the handlers run one
     * after another, in the order the signals were taken. */
    for (int i = 0; i < 16; i++) sa.sa_mask[i] = ~0ul;
    int sigs[] = {SIGUSR1, SIGUSR2, SIGCHLD, SIGSYS};
    for (int i = 0; i < 4; i++) sigaction(sigs[i], &sa, 0);

    block_all();
    own(SIGCHLD);
    own(SIGSYS);
    unblock_all();
    report("handlers");

    block_all();
    kill(getpid(), SIGUSR1);
    own(SIGUSR2);
    unblock_all();
    report("own before the process's");

    unsigned long both[16] = {bit(SIGCHLD) | bit(SIGSYS)};
    struct timespec now = {0, 0};
    block_all();
    own(SIGCHLD);
    own(SIGSYS);
    for (int i = 0; i < 2; i++) note(sigtimedwait(both, 0, &now));
    report("sigtimedwait");

    own(SIGCHLD);
    own(SIGSYS);
    int fd = signalfd(-1, both, 0);
    for (int i = 0; i < 2; i++) {
        unsigned int info[32];
        note(read(fd, info, sizeof info) == sizeof info ? (int)info[0] : -1);
    }
    close(fd);
    report("signalfd");
    unblock_all();
    fflush(0);
    return 0;
}
