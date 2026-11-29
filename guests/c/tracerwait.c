/* A tracer waits for its children as any parent does: one it does not
 * trace that ends (waitid), and one its tracee made with CLONE_PARENT,
 * which is the tracer's, as gVisor's Sentry waits for each stub process a
 * traced stub makes: wait4 with WUNTRACED sees it stop itself, after
 * the tracer is waiting. */
int printf(const char *fmt, ...);
int fflush(void *f);
int fork(void);
int getpid(void);
int kill(int pid, int sig);
int pipe(int fds[2]);
long read(int fd, void *b, unsigned long n);
long write(int fd, const void *b, unsigned long n);
long ptrace(long req, long pid, void *addr, void *data);
int wait4(int pid, int *status, int options, void *ru);
int waitid(int idtype, int id, void *info, int options);
void _exit(int code);
unsigned alarm(unsigned s);
int nanosleep(const void *req, void *rem);

#define SIGKILL 9
#define SIGSTOP 19
#define SIGCHLD 17
#define CLONE_PARENT 0x8000
#define WUNTRACED 2
#define WEXITED 4
#define WALL 0x40000000
#define P_PID 1
#define PTRACE_TRACEME 0
#define PTRACE_CONT 7

static long raw_clone(long flags) {
    register long x8 __asm__("x8") = 220;
    register long x0 __asm__("x0") = flags;
    register long x1 __asm__("x1") = 0;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = 0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
    return x0;
}

int main(void) {
    alarm(20);
    int p[2], idle[2];
    pipe(p);
    pipe(idle);
    int t = fork();
    if (t == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        kill(getpid(), SIGSTOP);
        long f = raw_clone(CLONE_PARENT | SIGCHLD);
        if (f == 0) {
            /* Stopped once the tracer follows it and waits. */
            long ts[2] = {0, 300 * 1000 * 1000};
            nanosleep(ts, 0);
            kill(getpid(), SIGSTOP);
            _exit(0);
        }
        int pid = (int)f;
        write(p[1], &pid, sizeof pid);
        for (;;) read(idle[0], &pid, sizeof pid);
    }
    int st = 0;
    wait4(t, &st, WALL, 0);
    printf("tracee stopped: %d\n", (st & 0xff) == 0x7f && (st >> 8) == SIGSTOP);
    ptrace(PTRACE_CONT, t, 0, 0);
    int f = 0;
    read(p[0], &f, sizeof f);
    int r = wait4(f, &st, WALL | WUNTRACED, 0);
    printf("its CLONE_PARENT child, the tracer's, stopped: %d\n", r == f && (st & 0xff) == 0x7f && (st >> 8) == SIGSTOP);
    kill(f, SIGKILL);
    r = wait4(f, &st, WALL, 0);
    printf("and killed: %d\n", r == f && (st & 0x7f) == SIGKILL);
    int c = fork();
    if (c == 0) _exit(3);
    int info[32] = {0};
    r = waitid(P_PID, c, info, WEXITED);
    printf("an untraced child's end: %d %d %d\n", r, info[4] == c, info[6]);
    kill(t, SIGKILL);
    wait4(t, &st, WALL, 0);
    fflush(0);
    return 0;
}
