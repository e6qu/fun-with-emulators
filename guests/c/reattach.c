/* A tracer that sends its stopped tracee a SIGSTOP and detaches, so that
 * it stops for it as an untraced process, then attaches to it again, as
 * gVisor's Sentry readies each new stub thread: the second attach's stop
 * is reported at once, as Linux wakes a stopped task to stop again for its
 * new tracer. With `followed`, the tracee is no child of the tracer's but
 * one a traced process made with CLONE_PTRACE and CLONE_VM, as a stub
 * thread is, and the tracer attaches again as soon as it detached, twenty
 * times, as the Sentry does. With `detachstop`, the tracer detaches with
 * SIGSTOP as the signal to deliver and at once sends a SIGCONT, as the
 * Sentry readies a stub's system-call thread: the SIGCONT is the later, so
 * the thread goes on, fifty times, however late it takes the SIGSTOP.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef long ssize_t;
typedef unsigned long size_t;

long ptrace(int request, ...);
int fork(void);
int kill(int pid, int sig);
int pipe(int fds[2]);
ssize_t read(int fd, void *buf, size_t n);
ssize_t write(int fd, const void *buf, size_t n);
int usleep(unsigned us);
int waitpid(int pid, int *status, int options);
int printf(const char *format, ...);
int clone(int (*fn)(void *), void *stack, int flags, void *arg, ...);
void *mmap(void *addr, size_t len, int prot, int flags, int fd, long off);
int raise(int sig);
int strcmp(const char *a, const char *b);
int getpid(void);
long syscall(long nr, ...);

#define PTRACE_TRACEME 0
#define PTRACE_CONT 7
#define PTRACE_ATTACH 16
#define PTRACE_DETACH 17
#define SIGKILL 9
#define SIGSTOP 19
#define SIGCONT 18
#define WNOHANG 1
#define WUNTRACED 2
#define WALL 0x40000000
#define CLONE_VM 0x100
#define CLONE_FS 0x200
#define CLONE_FILES 0x400
#define CLONE_PTRACE 0x2000
#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_ANONYMOUS 0x20

/* The signal `status` says its process stopped for, or -1. */
static int stop_signal(int status) {
    return (status & 0xff) == 0x7f ? (status >> 8) & 0xff : -1;
}

/* Wait for `pid` to stop, for up to five seconds: its stop signal, or -1. */
static int stopped_within(int pid) {
    for (int i = 0; i < 500; i++) {
        int status = 0;
        if (waitpid(pid, &status, WALL | WUNTRACED | WNOHANG) == pid) return stop_signal(status);
        usleep(10000);
    }
    return -1;
}

/* A stub thread's loop: no stack, no thread pointer (it shares its
 * maker's), only system calls. */
static int spin(void *arg) {
    (void)arg;
    for (;;) __asm__ volatile("mov x8, #124\n svc #0" ::: "x0", "x8", "memory");
}

/* A thread counting in `count`, for as long as it runs. */
static volatile unsigned long *count;
static int counting(void *arg) {
    (void)arg;
    for (;;) (*count)++;
}

/* Whether the thread counting in `count` goes on within five seconds. */
static int goes_on(void) {
    unsigned long before = *count;
    for (int i = 0; i < 500; i++) {
        if (*count != before) return 1;
        usleep(10000);
    }
    return 0;
}

/* A traced process's clone (CLONE_PTRACE, CLONE_VM), attached to and
 * detached from with SIGSTOP, then sent SIGCONT, fifty times. */
static int detachstop(void) {
    count = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    volatile int *made = (volatile int *)(count + 8);
    char *stack = mmap(0, 65536, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int maker = fork();
    if (maker == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        *made = clone(counting, stack + 65536, CLONE_FILES | CLONE_FS | CLONE_PTRACE | CLONE_VM | SIGKILL, 0);
        spin(0);
    }
    int status;
    waitpid(maker, &status, WALL);
    ptrace(PTRACE_CONT, maker, 0, 0);
    while (*made == 0) usleep(1000);
    int target = *made;
    printf("made traced: stopped by %d\n", stopped_within(target));
    ptrace(PTRACE_DETACH, target, 0, 0);
    int on = 0;
    for (int i = 0; i < 50; i++) {
        if (ptrace(PTRACE_ATTACH, target, 0, 0) != 0 || stopped_within(target) != SIGSTOP) break;
        ptrace(PTRACE_DETACH, target, 0, SIGSTOP);
        syscall(131, target, target, SIGCONT); /* tgkill */
        on += goes_on();
    }
    printf("detached with SIGSTOP, then sent SIGCONT, went on: %d of 50\n", on);
    kill(target, SIGKILL);
    kill(maker, SIGKILL);
    while (waitpid(maker, &status, WALL) == maker && (status & 0xff) == 0x7f) {
    }
    return 0;
}

/* The tracee made by a traced process's clone, left stopped and attached
 * to again at once, twenty times. */
static int followed(void) {
    volatile int *made = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    char *stack = mmap(0, 65536, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int maker = fork();
    if (maker == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        *made = clone(spin, stack + 65536, CLONE_FILES | CLONE_FS | CLONE_PTRACE | CLONE_VM | SIGKILL, 0);
        spin(0);
    }
    int status;
    waitpid(maker, &status, WALL);
    ptrace(PTRACE_CONT, maker, 0, 0);
    while (*made == 0) usleep(1000);
    int target = *made;
    printf("made traced: stopped by %d\n", stopped_within(target));
    int again = 0;
    for (int i = 0; i < 20; i++) {
        kill(target, SIGSTOP);
        ptrace(PTRACE_DETACH, target, 0, 0);
        again += ptrace(PTRACE_ATTACH, target, 0, 0) == 0 && stopped_within(target) == SIGSTOP;
    }
    printf("detached with a SIGSTOP pending and attached again, stopped for it at once: %d of 20\n",
           again);
    kill(target, SIGKILL);
    kill(maker, SIGKILL);
    while (waitpid(maker, &status, WALL) == maker && (status & 0xff) == 0x7f) {
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "followed") == 0) return followed();
    if (argc > 1 && strcmp(argv[1], "detachstop") == 0) return detachstop();
    int ready[2];
    pipe(ready);
    int target = fork();
    if (target == 0) {
        write(ready[1], "r", 1);
        for (;;) usleep(1000);
    }
    char c;
    read(ready[0], &c, 1);
    ptrace(PTRACE_ATTACH, target, 0, 0);
    printf("attached: stopped by %d\n", stopped_within(target));
    kill(target, SIGSTOP);
    ptrace(PTRACE_DETACH, target, 0, 0);
    printf("detached with a SIGSTOP pending: stopped by %d\n", stopped_within(target));
    printf("attached again: %ld\n", ptrace(PTRACE_ATTACH, target, 0, 0));
    printf("its stop within five seconds: stopped by %d\n", stopped_within(target));
    kill(target, SIGKILL);
    int status;
    waitpid(target, &status, WALL);
    printf("killed: %d\n", status & 0x7f);
    return 0;
}
