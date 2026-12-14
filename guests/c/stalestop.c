/* A stop signal sent before a SIGCONT is not taken, as Linux's
 * do_signal_stop ignores one a SIGCONT came after (JOBCTL_STOP_DEQUEUED
 * cleared): a traced child's own SIGSTOP, its tracer then sending it
 * SIGCONT and resuming it with that SIGSTOP, by detaching or (`traced`) by
 * PTRACE_CONT, goes on and exits. Its parent was itself stopped and
 * continued twice before it forked, so a record of its own stops a child
 * took with it would make the child's stop stand. Traced, the child then
 * stops for the SIGCONT, which a tracer sees as any signal (Linux ignores
 * no signal of a traced task), and goes on when continued. */
typedef long ssize_t;
typedef unsigned long size_t;

long ptrace(int request, ...);
int fork(void);
int kill(int pid, int sig);
int raise(int sig);
int getpid(void);
int usleep(unsigned us);
int waitpid(int pid, int *status, int options);
int printf(const char *format, ...);
int fflush(void *f);
int strcmp(const char *a, const char *b);
void _exit(int status);
int open(const char *path, int flags, ...);
ssize_t read(int fd, void *buf, size_t n);
int close(int fd);
int snprintf(char *s, size_t n, const char *fmt, ...);

#define PTRACE_TRACEME 0
#define PTRACE_CONT 7
#define PTRACE_DETACH 17
#define SIGKILL 9
#define SIGCONT 18
#define SIGSTOP 19
#define WNOHANG 1
#define WUNTRACED 2
#define WCONTINUED 8

/* Wait up to five seconds for `pid` to report with `options`: its status,
 * or -1. */
static int reported(int pid, int options) {
    for (int i = 0; i < 500; i++) {
        int status = 0;
        if (waitpid(pid, &status, options | WNOHANG) == pid) return status;
        usleep(10000);
    }
    return -1;
}

/* Wait, 10 s at most, until process `pid`'s state (its stat file's
 * letter after its name's ')') is `state` (`is`) or is not (`!is`). */
static int await_state(int pid, char state, int is) {
    char path[64], buf[512];
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    for (int i = 0; i < 2000; i++) {
        int fd = open(path, 0);
        ssize_t n = fd >= 0 ? read(fd, buf, sizeof buf - 1) : -1;
        if (fd >= 0)
            close(fd);
        char *end = 0;
        for (ssize_t j = 0; j < n; j++)
            if (buf[j] == ')')
                end = buf + j;
        if (end && end + 2 < buf + n && (end[2] == state) == is)
            return 1;
        usleep(5000);
    }
    return 0;
}

int main(int argc, char **argv) {
    int traced = argc > 1 && strcmp(argv[1], "traced") == 0;
    /* This process stopped and continued twice, by a helper. */
    int me = getpid();
    int helper = fork();
    if (helper == 0) {
        for (int i = 0; i < 2; i++) {
            kill(me, SIGSTOP);
            if (!await_state(me, 'T', 1))
                printf("the parent never stopped\n");
            kill(me, SIGCONT);
            if (!await_state(me, 'T', 0))
                printf("the parent never went on\n");
        }
        _exit(0);
    }
    int status;
    waitpid(helper, &status, 0);
    fflush(0);
    int child = fork();
    if (child == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        _exit(7);
    }
    status = reported(child, 0);
    printf("child stopped for its SIGSTOP: %d\n", (status & 0xff) == 0x7f && (status >> 8) == SIGSTOP);
    kill(child, SIGCONT);
    ptrace(traced ? PTRACE_CONT : PTRACE_DETACH, child, 0, SIGSTOP);
    status = reported(child, WUNTRACED);
    if (traced) {
        printf("then stopped for: %d\n", (status & 0xff) == 0x7f ? (status >> 8) & 0xff : -1);
        ptrace(PTRACE_CONT, child, 0, 0);
        status = reported(child, WUNTRACED);
    }
    printf("resumed with it after a SIGCONT, went on and exited: %d\n",
           status != -1 && (status & 0x7f) == 0 && (status >> 8) == 7);
    if (status == -1 || (status & 0xff) == 0x7f) {
        kill(child, SIGKILL);
        waitpid(child, &status, 0);
    }
    return 0;
}
