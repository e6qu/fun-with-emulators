/* A process that shares its address space with another (CLONE_VM) forks a
 * child of its own, which stops itself: its parent sees the stop, continues
 * it, and sees it exit, as gVisor's Sentry waits for each stub its first
 * stub forks once that stub's syscall thread shares its memory. */
int printf(const char *fmt, ...);
int fork(void);
int clone(int (*fn)(void *), void *stack, int flags, void *arg, ...);
int waitpid(int pid, int *st, int o);
int kill(int pid, int sig);
int getpid(void);
int pause(void);
void _exit(int c);
unsigned alarm(unsigned s);

#define CLONE_VM 0x100
#define SIGCHLD 17
#define SIGKILL 9
#define SIGSTOP 19
#define SIGCONT 18
#define WUNTRACED 2

static char stack[1 << 16] __attribute__((aligned(16)));

/* The partner, which shares the address space until it is killed. */
static int partner(void *arg) {
    (void)arg;
    for (;;)
        pause();
}

int main(void) {
    alarm(20);
    int p = clone(partner, stack + sizeof stack, CLONE_VM | SIGCHLD, 0);
    int c = fork();
    if (c == 0) {
        kill(getpid(), SIGSTOP);
        _exit(7);
    }
    int st = 0;
    waitpid(c, &st, WUNTRACED);
    int stopped = (st & 0xff) == 0x7f && ((st >> 8) & 0xff) == SIGSTOP;
    kill(c, SIGCONT);
    waitpid(c, &st, 0);
    int exited = (st & 0x7f) == 0 && ((st >> 8) & 0xff) == 7;
    kill(p, SIGKILL);
    waitpid(p, &st, 0);
    printf("the child stopped: %d, exited after it was continued: %d\n", stopped, exited);
    return 0;
}
