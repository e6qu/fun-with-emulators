/* The fault signals another process sends (SIGSEGV, SIGBUS, SIGILL,
 * SIGFPE, SIGTRAP), which macOS gives a fault's siginfo: each reaches the
 * handler of the child they are sent to, from its sender, and the child
 * runs on until it is killed.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef struct {
    int signo, errno_, code, pad, pid;
} siginfo_t;
struct sigaction {
    void (*handler)(int, siginfo_t *, void *);
    unsigned long mask[16];
    int flags;
    void (*restorer)(void);
};
struct pollfd {
    int fd;
    short events, revents;
};

int sigaction(int sig, const struct sigaction *act, struct sigaction *old);
int fork(void);
int pipe(int fds[2]);
int poll(struct pollfd *fds, unsigned long n, int timeout);
long read(int fd, void *buf, unsigned long n);
long write(int fd, const void *buf, unsigned long n);
int kill(int pid, int sig);
int pause(void);
int getppid(void);
int waitpid(int pid, int *status, int options);
int printf(const char *format, ...);
int fflush(void *stream);

#define SA_SIGINFO 4
#define SIGKILL 9
#define POLLIN 1

static int ack;

static void caught(int sig, siginfo_t *info, void *ctx) {
    (void)ctx;
    char b[2] = {(char)sig, info->pid == getppid()};
    write(ack, b, 2);
}

int main(void) {
    static const int sigs[] = {11, 7, 4, 8, 5};
    int p[2];
    if (pipe(p) != 0) return 1;
    ack = p[1];
    int pid = fork();
    if (pid == 0) {
        struct sigaction sa = {0};
        sa.handler = caught;
        sa.flags = SA_SIGINFO;
        for (int i = 0; i < 5; i++) sigaction(sigs[i], &sa, 0);
        write(p[1], "rr", 2);
        for (;;) pause();
    }
    char b[2];
    read(p[0], b, 2);
    for (int i = 0; i < 5; i++) {
        kill(pid, sigs[i]);
        struct pollfd fd = {p[0], POLLIN, 0};
        if (poll(&fd, 1, 30000) == 1 && read(p[0], b, 2) == 2)
            printf("signal %d: handled %d, from its sender: %s\n", sigs[i], b[0], b[1] ? "yes" : "no");
        else
            printf("signal %d: not handled\n", sigs[i]);
    }
    kill(pid, SIGKILL);
    int status = 0;
    waitpid(pid, &status, 0);
    printf("the child: killed by %d\n", status & 0x7f);
    fflush(0);
    return 0;
}
