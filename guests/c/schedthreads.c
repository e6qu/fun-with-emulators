/* Scheduling policies are each thread's, as on Linux: one a thread sets is
 * its own, not the main thread's; another thread sets it by its tid; and
 * the threads and processes it makes take it (a fork child an ordinary
 * one once it asked to reset on fork). Raw system calls: musl's wrappers
 * refuse them. */
long syscall(long n, ...);
typedef unsigned long pthread_t;
int pthread_create(pthread_t *t, const void *attr, void *(*f)(void *), void *arg);
int pthread_join(pthread_t t, void **ret);
int fork(void);
int waitpid(int pid, int *status, int options);
int printf(const char *fmt, ...);
int fflush(void *f);
int pipe(int fds[2]);
long read(int fd, void *buf, unsigned long n);
long write(int fd, const void *buf, unsigned long n);
void _exit(int status);

#define SYS_sched_setscheduler 119
#define SYS_sched_getscheduler 120
#define SYS_sched_getparam 121
#define SYS_gettid 178
#define SCHED_OTHER 0
#define SCHED_FIFO 1
#define SCHED_RR 2
#define SCHED_RESET_ON_FORK 0x40000000

/* Each way between the main thread and the other. */
static int to_main[2], to_thread[2];

static long setsched(long tid, int policy, int priority) {
    return syscall(SYS_sched_setscheduler, tid, policy, &priority);
}
static long getsched(long tid) { return syscall(SYS_sched_getscheduler, tid); }
static int getpriority_of(long tid) {
    int p = -1;
    syscall(SYS_sched_getparam, tid, &p);
    return p;
}
static void say(int fd, long v) { write(fd, &v, sizeof v); }
static long hear(int fd) {
    long v = -1;
    read(fd, &v, sizeof v);
    return v;
}

/* The policy a fork child of the calling thread starts with. */
static long forked_policy(void) {
    fflush(0);
    int pid = fork();
    if (pid == 0) _exit((int)getsched(0) & 0xff);
    int status = 0;
    waitpid(pid, &status, 0);
    return (status >> 8) & 0xff;
}

static void *new_thread(void *arg) {
    (void)arg;
    return (void *)getsched(0);
}

static void *thread(void *arg) {
    (void)arg;
    say(to_main[1], syscall(SYS_gettid));
    long set = setsched(0, SCHED_FIFO, 10);
    printf("the thread set FIFO 10: %ld, its policy %ld, priority %d\n", set, getsched(0),
           getpriority_of(0));
    fflush(0);
    say(to_main[1], 0);
    hear(to_thread[0]);
    printf("set by the main thread: policy %ld, priority %d\n", getsched(0), getpriority_of(0));
    pthread_t t;
    void *made = 0;
    pthread_create(&t, 0, new_thread, 0);
    pthread_join(t, &made);
    printf("its new thread's policy: %ld\n", (long)made);
    printf("its fork child's policy: %ld\n", forked_policy());
    setsched(0, SCHED_RR | SCHED_RESET_ON_FORK, 5);
    printf("reset on fork: its fork child's policy %ld\n", forked_policy());
    set = setsched(0, SCHED_OTHER, 0);
    printf("back to an ordinary one: %ld, policy %ld\n", set, getsched(0));
    return 0;
}

int main(void) {
    pipe(to_main);
    pipe(to_thread);
    pthread_t t;
    pthread_create(&t, 0, thread, 0);
    long tid = hear(to_main[0]);
    hear(to_main[0]);
    printf("the main thread's policy: %ld; the thread's, by its tid: %ld\n", getsched(0),
           getsched(tid));
    printf("the main thread sets the thread's RR 5: %ld\n", setsched(tid, SCHED_RR, 5));
    fflush(0);
    say(to_thread[1], 0);
    pthread_join(t, 0);
    printf("the main thread's policy at the end: %ld\n", getsched(0));
    return 0;
}
