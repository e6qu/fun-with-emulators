/* Ctrl-C on a terminal, as an interactive shell and its foreground job
 * meet it on Linux (bash's way). The test drives a pty and types the
 * Ctrl-C.
 *
 * `shell`: the shell takes its own process group and the terminal, catches
 * SIGINT and ignores SIGTTOU and SIGTSTP. For each job (a child that waits,
 * and one that waits after `execve` of this program) it gives the child a
 * group of its own and the terminal, says "ready JOB", and reports how the
 * child ended. Then, as at its prompt, it reads a line: a Ctrl-C there
 * interrupts the read, which the shell reports, and it goes on running.
 *
 * `shell blocks`: the same, but with SIGTTOU at its default, blocked
 * around each `tcsetpgrp` instead of ignored (as `sudo` does).
 *
 * `wait`: waits with SIGINT at its default, so a Ctrl-C ends it.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef long ssize_t;
typedef unsigned long size_t;

/* The C library's (glibc's and musl's alike on arm64). */
struct sigaction {
    void (*handler)(int);
    unsigned long mask[16];
    int flags;
    void (*restorer)(void);
};

int sigaction(int sig, const struct sigaction *act, struct sigaction *old);
int sigprocmask(int how, const unsigned long *set, unsigned long *old);
int fork(void);
int getpid(void);
int getpgrp(void);
int setpgid(int pid, int pgid);
int tcsetpgrp(int fd, int pgrp);
int tcgetpgrp(int fd);
int waitpid(int pid, int *status, int options);
int execv(const char *path, char *const argv[]);
int pause(void);
ssize_t read(int fd, void *buf, size_t n);
int printf(const char *format, ...);
int fflush(void *stream);
int strcmp(const char *a, const char *b);
int *__errno_location(void);
void _exit(int status);

#define SIGINT 2
#define SIGTSTP 20
#define SIGTTOU 22
#define SIG_DFL ((void (*)(int))0)
#define SIG_IGN ((void (*)(int))1)
#define EINTR 4

#define SIG_BLOCK 0
#define SIG_SETMASK 2

static volatile int interrupted;

/* Whether SIGTTOU is blocked around `tcsetpgrp` rather than ignored. */
static int blocks;

static int take_terminal(int pgrp) {
    unsigned long set[16] = {1UL << (SIGTTOU - 1)}, old[16];
    if (blocks)
        sigprocmask(SIG_BLOCK, set, old);
    int r = tcsetpgrp(0, pgrp);
    if (blocks)
        sigprocmask(SIG_SETMASK, old, 0);
    return r;
}

static void on_int(int sig) {
    (void)sig;
    interrupted++;
}

static void set(int sig, void (*handler)(int)) {
    struct sigaction sa = {0};
    sa.handler = handler;
    sigaction(sig, &sa, 0);
}

static void say(const char *what) {
    printf("%s\n", what);
    fflush(0);
}

static int job(const char *self, int exec) {
    int pid = fork();
    if (pid == 0) {
        setpgid(0, 0);
        set(SIGINT, SIG_DFL);
        set(SIGTTOU, SIG_DFL);
        set(SIGTSTP, SIG_DFL);
        if (exec) {
            char *const argv[] = {(char *)self, "wait", 0};
            execv(self, argv);
            _exit(127);
        }
        for (;;)
            pause();
    }
    /* Both sides set the group, as a shell does: whichever runs first. */
    setpgid(pid, pid);
    take_terminal(pid);
    say(exec ? "ready exec" : "ready fork");
    int status = 0;
    waitpid(pid, &status, 0);
    if (take_terminal(getpgrp()) != 0)
        say("taking the terminal back failed");
    if ((status & 0x7f) != 0)
        printf("%s: signal %d\n", exec ? "exec" : "fork", status & 0x7f);
    else
        printf("%s: exit %d\n", exec ? "exec" : "fork", (status >> 8) & 0xff);
    fflush(0);
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "wait") == 0) {
        for (;;)
            pause();
    }
    blocks = argc > 2 && strcmp(argv[2], "blocks") == 0;
    set(SIGINT, on_int);
    set(SIGTTOU, blocks ? SIG_DFL : SIG_IGN);
    set(SIGTSTP, SIG_IGN);
    setpgid(0, 0);
    take_terminal(getpgrp());
    job(argv[0], 0);
    job(argv[0], 1);
    say("prompt");
    char line[64];
    ssize_t n = read(0, line, sizeof line);
    printf("prompt: read %s, SIGINT caught %d, foreground ours %d\n",
           n < 0 && *__errno_location() == EINTR ? "interrupted" : "returned", interrupted,
           tcgetpgrp(0) == getpgrp());
    fflush(0);
    return 0;
}
