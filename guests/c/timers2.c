/* Two POSIX timers of one standard signal (SIGALRM), each periodic: Linux
 * queues each timer's signal entry of its own, so both are taken, each
 * with its own value, however often one fires while the other's is
 * pending. The program waits for them for at least 200 ms, and on until
 * each is taken more than 5 times (at most 10 s): a host that runs the
 * process seldom delays the count, and only a timer never taken is
 * starved.
 *
 * A wait for them is bounded: one that ends with neither taken, or takes
 * one only as the bound ends, while the process ran (a thread of its own
 * that sleeps 1 ms at a time never went half as long unrun), is a wake
 * lost, and tells, before the counts, what each timer had left and what
 * the process's `status` says of its signals. One the host held the whole
 * process through is told on stderr only.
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
int nanosleep(const struct timespec *req, struct timespec *rem);
int printf(const char *format, ...);
int dprintf(int fd, const char *format, ...);
typedef unsigned long pthread_t;
int pthread_create(pthread_t *t, const void *attr, void *(*f)(void *), void *arg);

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

/* The longest the watcher went unrun since the main thread last cleared
 * it, in milliseconds. */
static volatile long unrun;

/* The watcher: sleeps 1 ms at a time and notes the longest gap between
 * its wakes, which is as long as the host ran none of the process. Its
 * mask, the main thread's, blocks SIGALRM. */
static void *watcher(void *arg) {
    (void)arg;
    struct timespec ms = {0, 1000000};
    long last = now_ms();
    for (;;) {
        nanosleep(&ms, 0);
        long now = now_ms();
        if (now - last > unrun) {
            unrun = now - last;
        }
        last = now;
    }
    return 0;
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
    pthread_t w;
    if (pthread_create(&w, 0, watcher, 0) != 0) {
        printf("pthread_create failed\n");
        return 1;
    }
    int count[3] = {0, 0, 0};
    long start = now_ms();
    struct timespec bound = {1, 0};
    for (;;) {
        long at = now_ms() - start;
        if (at >= 10000 || (at >= 200 && count[1] > 5 && count[2] > 5)) {
            break;
        }
        long asked = now_ms();
        unrun = 0;
        int got = sigtimedwait(set, info, &bound);
        long waited = now_ms() - asked;
        if (got != SIGALRM || waited > 900) {
            if (unrun * 2 < waited) {
                stalled(timers, got, now_ms() - start, count);
            } else {
                dprintf(2, "a wait of %ld ms, the process unrun for %ld ms of it\n", waited,
                        unrun);
            }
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
