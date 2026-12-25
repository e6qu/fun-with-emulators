/* Two POSIX timers of one standard signal (SIGALRM), each periodic: Linux
 * queues each timer's signal entry of its own, so both are taken, each
 * with its own value, however often one fires while the other's is
 * pending. A wait for them is bounded: one that ends with neither taken,
 * or takes one only as the bound ends, tells, before the counts, what
 * each timer had left and what the process's `status` says of its
 * signals.
 *
 * Prototypes and the kernel's structures are declared locally so the guest
 * builds with a bare `clang --target=aarch64-linux-gnu` and no Linux/libc
 * headers on the host, as the other C guests do. */

typedef unsigned long size_t;

struct timespec {
    long tv_sec;
    long tv_nsec;
};
struct itimerspec {
    struct timespec it_interval;
    struct timespec it_value;
};
/* `struct sigevent`: the value, the signal, how it notifies, then room. */
struct sigevent {
    long sigev_value;
    int sigev_signo;
    int sigev_notify;
    char rest[48];
};

int timer_create(int clock, struct sigevent *ev, void **timer);
int timer_settime(void *timer, int flags, const struct itimerspec *new, struct itimerspec *old);
int timer_delete(void *timer);
int timer_gettime(void *timer, struct itimerspec *curr);
int timer_getoverrun(void *timer);
int sigtimedwait(const void *set, void *info, const struct timespec *timeout);
int open(const char *path, int flags, ...);
long read(int fd, void *buf, size_t n);
int close(int fd);
int sigemptyset(void *set);
int sigaddset(void *set, int sig);
int sigprocmask(int how, const void *set, void *old);
int clock_gettime(int clock, struct timespec *ts);
int printf(const char *format, ...);

#define CLOCK_MONOTONIC 1
#define SIGALRM 14
#define SIGEV_SIGNAL 0
#define SIG_BLOCK 0

/* A wait that took neither timer's signal, or took one late (`got`, what
 * it returned): each timer's time left and overrun, then the `status`
 * lines of the process's signals. */
static void stalled(void **timers, int got, long at, const int *count) {
    printf("stalled at %ld ms, after %d and %d, got %d:", at, count[1], count[2], got);
    for (int i = 0; i < 2; i++) {
        struct itimerspec its;
        timer_gettime(timers[i], &its);
        printf(" timer %d left %ld ns overrun %d;", i + 1, its.it_value.tv_nsec,
               timer_getoverrun(timers[i]));
    }
    printf("\n");
    static char buf[4096];
    int fd = open("/proc/self/status", 0);
    long n = fd < 0 ? 0 : read(fd, buf, sizeof buf - 1);
    if (fd >= 0) close(fd);
    buf[n < 0 ? 0 : n] = 0;
    for (char *line = buf; *line;) {
        char *end = line;
        while (*end && *end != '\n') end++;
        if (line[0] == 'S' && (line[1] == 'i' || line[1] == 'h'))
            printf("%.*s\n", (int)(end - line), line);
        line = *end ? end + 1 : end;
    }
}

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

int main(void) {
    /* `sigset_t` and `siginfo_t` are 128 bytes each. */
    unsigned long set[16], info[16];
    sigemptyset(set);
    sigaddset(set, SIGALRM);
    sigprocmask(SIG_BLOCK, set, 0);
    void *timers[2];
    for (int i = 0; i < 2; i++) {
        struct sigevent ev = {0};
        ev.sigev_value = i + 1;
        ev.sigev_signo = SIGALRM;
        ev.sigev_notify = SIGEV_SIGNAL;
        if (timer_create(CLOCK_MONOTONIC, &ev, &timers[i]) != 0) {
            printf("timer_create failed\n");
            return 1;
        }
    }
    /* Both every 2 ms, the second a millisecond after the first. */
    for (int i = 0; i < 2; i++) {
        struct itimerspec its = {{0, 2000000}, {0, 1000000 * (i + 1)}};
        timer_settime(timers[i], 0, &its, 0);
    }
    int count[3] = {0, 0, 0};
    long start = now_ms(), end = start + 200;
    struct timespec bound = {1, 0};
    while (now_ms() < end) {
        long asked = now_ms();
        int got = sigtimedwait(set, info, &bound);
        if (got != SIGALRM || now_ms() - asked > 900) {
            stalled(timers, got, now_ms() - start, count);
        }
        if (got != SIGALRM) {
            continue;
        }
        /* `si_value`, after the signal, error, code, timer id and overrun. */
        long value = *(long *)((char *)info + 24);
        if (value == 1 || value == 2) {
            count[value]++;
        }
    }
    for (int i = 0; i < 2; i++) {
        timer_delete(timers[i]);
    }
    printf("first timer: %s\nsecond timer: %s\n", count[1] > 5 ? "taken" : "starved",
           count[2] > 5 ? "taken" : "starved");
    return 0;
}
