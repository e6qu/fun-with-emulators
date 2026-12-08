/* A tracer that detaches from its child with SIGSTOP (the child stops, a
 * group stop) and attaches again, as gVisor's Sentry does with each stub
 * process's syscall thread, many times over: each wait after the attach
 * reports the attach's SIGSTOP, and the child is then in its trace stop
 * (PTRACE_SETOPTIONS takes), the group stop not reported apart to its
 * parent, which traces it (Linux's wait hides it); each attach follows
 * the detach at once, which leaves the child untraced. */
int printf(const char *fmt, ...);
int fflush(void *f);
int fork(void);
int pause(void);
int kill(int pid, int sig);
long ptrace(long req, long pid, void *addr, void *data);
int wait4(int pid, int *status, int options, void *ru);
void _exit(int code);
unsigned alarm(unsigned s);
int *__errno_location(void);

#define SIGKILL 9
#define SIGSTOP 19
#define WUNTRACED 2
#define WNOHANG 1
#define WALL 0x40000000
#define PTRACE_ATTACH 16
#define PTRACE_DETACH 17
#define PTRACE_SETOPTIONS 0x4200
#define PTRACE_O_TRACESYSGOOD 1
#define ROUNDS 200

int main(void) {
    alarm(60);
    int c = fork();
    if (c == 0)
        for (;;) pause();
    int st = 0, stopped = 0, options = 0, extra = 0;
    for (int i = 0; i < ROUNDS; i++) {
        if (ptrace(PTRACE_ATTACH, c, 0, 0) != 0) {
            /* Linux unlinks the tracer in the detach: nothing to wait for. */
            printf("attach %d failed: errno %d\n", i, *__errno_location());
            break;
        }
        int r = wait4(c, &st, WALL | WUNTRACED, 0);
        if (r == c && (st & 0xff) == 0x7f && (st >> 8) == SIGSTOP) stopped++;
        if (ptrace(PTRACE_SETOPTIONS, c, 0, (void *)PTRACE_O_TRACESYSGOOD) == 0) options++;
        /* Nothing more to report: the group stop is not reported apart. */
        if (wait4(c, &st, WALL | WUNTRACED | WNOHANG, 0) != 0) extra++;
        if (ptrace(PTRACE_DETACH, c, 0, (void *)SIGSTOP) != 0) {
            printf("detach %d failed: errno %d\n", i, *__errno_location());
            break;
        }
    }
    printf("attaches that stopped: %d of %d\n", stopped, ROUNDS);
    printf("options set: %d of %d\n", options, ROUNDS);
    printf("stops reported twice: %d\n", extra);
    kill(c, SIGKILL);
    wait4(c, &st, WALL, 0);
    fflush(0);
    return 0;
}
