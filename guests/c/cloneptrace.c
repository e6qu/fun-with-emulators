/* A traced process's clone with CLONE_PTRACE makes a child its tracer
 * traces from the clone on, as Linux's ptrace_init_task links it inside
 * the call: the tracer's wait for it, the moment the clone has returned,
 * finds it stopped with the SIGSTOP it starts with, and after it is
 * continued, its end (as gVisor's Sentry waits for each stub thread it
 * makes). */
int printf(const char *fmt, ...);
long syscall(long n, ...);
long ptrace(int req, ...);
int fork(void);
int waitpid(int pid, int *st, int o);
int raise(int sig);
int sched_yield(void);
void *mmap(void *a, unsigned long n, int prot, int flags, int fd, long off);
void _exit(int c);
unsigned alarm(unsigned s);

#define SYS_clone 220
#define CLONE_PTRACE 0x2000
#define SIGCHLD 17
#define SIGSTOP 19
#define PTRACE_TRACEME 0
#define PTRACE_CONT 7
#define __WALL 0x40000000
#define MAP_SHARED 1
#define MAP_ANONYMOUS 0x20

#define STOPPED_BY(st, sig) (((st) & 0xff) == 0x7f && (((st) >> 8) & 0xff) == (sig))
#define EXITED_WITH(st, c) (((st) & 0x7f) == 0 && (((st) >> 8) & 0xff) == (c))

int main(void) {
    alarm(20);
    volatile int *child = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int p = fork();
    if (p == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        long c = syscall(SYS_clone, CLONE_PTRACE | SIGCHLD, 0, 0, 0, 0);
        if (c == 0)
            _exit(5);
        *child = (int)c;
        int st = 0;
        waitpid((int)c, &st, 0);
        _exit(EXITED_WITH(st, 5) ? 0 : 1);
    }
    int st = 0;
    waitpid(p, &st, 0);
    ptrace(PTRACE_CONT, p, 0, 0);
    while (*child == 0)
        sched_yield();
    int c = *child;
    int r = waitpid(c, &st, __WALL);
    int at_once = r == c && STOPPED_BY(st, SIGSTOP);
    ptrace(PTRACE_CONT, c, 0, 0);
    r = waitpid(c, &st, __WALL);
    int end = r == c && EXITED_WITH(st, 5);
    /* The parent: continued through its stops (its SIGCHLD) until it ends. */
    for (;;) {
        if (waitpid(p, &st, __WALL) != p || !STOPPED_BY(st, st >> 8 & 0xff) || (st & 0xff) != 0x7f)
            break;
        ptrace(PTRACE_CONT, p, 0, 0);
    }
    printf("the clone's child the tracer's at once: %d, its end seen by the tracer: %d, "
           "by its parent: %d\n",
           at_once, end, EXITED_WITH(st, 0));
    return 0;
}
