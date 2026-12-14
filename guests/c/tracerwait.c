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
int getppid(void);
int open(const char *path, int flags, ...);
int close(int fd);
int usleep(unsigned us);
int snprintf(char *s, unsigned long n, const char *fmt, ...);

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

/* Wait, 10 s at most, until process `pid` sleeps in a blocking call:
 * state S in its stat file, after its name's ')'. */
static int await_sleeping(int pid) {
    char path[64], buf[512];
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    for (int i = 0; i < 2000; i++) {
        int fd = open(path, 0);
        long n = fd >= 0 ? read(fd, buf, sizeof buf - 1) : -1;
        if (fd >= 0)
            close(fd);
        char *end = 0;
        for (long j = 0; j < n; j++)
            if (buf[j] == ')')
                end = buf + j;
        if (end && end + 2 < buf + n && end[2] == 'S')
            return 1;
        usleep(5000);
    }
    return 0;
}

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
    int p[2], idle[2], go[2];
    pipe(p);
    pipe(idle);
    pipe(go);
    int t = fork();
    if (t == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        kill(getpid(), SIGSTOP);
        long f = raw_clone(CLONE_PARENT | SIGCHLD);
        if (f == 0) {
            /* Stopped once the tracer, its parent, has read its pid (it
             * says so on `go`) and sleeps in its wait for it. */
            int any;
            read(go[0], &any, sizeof any);
            if (!await_sleeping(getppid()))
                printf("the tracer never waited\n");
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
    write(go[1], &f, sizeof f);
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
