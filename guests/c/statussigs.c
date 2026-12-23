/* A process's signal sets in /proc/self/status and a thread's in
 * /proc/self/task/<tid>/status, as Linux lists them: a signal pending
 * against the main thread (raise(), which directs it at the caller) and
 * one against the process (kill()), each thread's mask, and the signals
 * the process ignores and catches. Then the same of a child that set its
 * own up so, read by its parent from /proc/<pid>/status and
 * /proc/<pid>/task/<tid>/status.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef unsigned long size_t;
typedef long ssize_t;
typedef unsigned long pthread_t;
typedef struct {
    unsigned long bits[16];
} sigset_t;
struct sigaction {
    void (*handler)(int);
    sigset_t mask;
    int flags;
    void (*restorer)(void);
};

int sigaction(int sig, const struct sigaction *act, struct sigaction *old);
int sigprocmask(int how, const sigset_t *set, sigset_t *old);
int pthread_sigmask(int how, const sigset_t *set, sigset_t *old);
int sigemptyset(sigset_t *set);
int sigaddset(sigset_t *set, int sig);
int raise(int sig);
int kill(int pid, int sig);
int getpid(void);
long syscall(long n, ...);
int pthread_create(pthread_t *t, const void *attr, void *(*f)(void *), void *arg);
int pipe(int fds[2]);
int open(const char *path, int flags, ...);
ssize_t read(int fd, void *buf, size_t n);
ssize_t write(int fd, const void *buf, size_t n);
int close(int fd);
int printf(const char *format, ...);
int fork(void);
int waitpid(int pid, int *status, int options);
void _exit(int code);
int snprintf(char *s, size_t n, const char *format, ...);
int strncmp(const char *a, const char *b, size_t n);
size_t strlen(const char *s);
int fflush(void *stream);

#define SIGHUP 1
#define SIGUSR1 10
#define SIGUSR2 12
#define SIGPIPE 13
#define SIGTERM 15
#define SIG_BLOCK 0
#define SIG_IGN ((void (*)(int))1)
#define SYS_gettid 178

static int ready[2], done[2];
static volatile int thread_tid;

static void caught(int sig) { (void)sig; }

static void *waits(void *arg) {
    (void)arg;
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &s, 0);
    thread_tid = syscall(SYS_gettid);
    write(ready[1], "r", 1);
    char c;
    read(done[0], &c, 1);
    return 0;
}

/* The signal lines of status file `path`, under name `who`. */
static void show(const char *who, const char *path) {
    static char buf[8192];
    int fd = open(path, 0);
    ssize_t n = fd < 0 ? 0 : read(fd, buf, sizeof buf - 1);
    if (fd >= 0) close(fd);
    buf[n < 0 ? 0 : n] = 0;
    printf("%s:", who);
    static const char *keys[] = {"SigQ:", "SigPnd:", "ShdPnd:", "SigBlk:", "SigIgn:", "SigCgt:"};
    for (unsigned k = 0; k < 6; k++) {
        size_t len = strlen(keys[k]);
        char *line = buf;
        int found = 0;
        while (*line && !found) {
            if (strncmp(line, keys[k], len) == 0) {
                char *v = line + len;
                while (*v == '\t' || *v == ' ') v++;
                int n = 0;
                while (v[n] && v[n] != '\n') n++;
                printf(" %s %.*s", keys[k], n, v);
                found = 1;
            }
            while (*line && *line != '\n') line++;
            if (*line) line++;
        }
        if (!found) printf(" %s none", keys[k]);
    }
    printf("\n");
}

/* The sets as the process shows them: a thread started and waiting,
 * SIGUSR2 caught, SIGPIPE ignored, SIGUSR1 raised and SIGTERM sent, both
 * blocked. */
static void set_up(void) {
    struct sigaction a = {0};
    a.handler = caught;
    sigaction(SIGUSR2, &a, 0);
    a.handler = SIG_IGN;
    sigaction(SIGPIPE, &a, 0);
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR1);
    sigaddset(&s, SIGTERM);
    sigprocmask(SIG_BLOCK, &s, 0);
    pipe(ready);
    pipe(done);
    pthread_t t;
    pthread_create(&t, 0, waits, 0);
    char c;
    read(ready[0], &c, 1);
    raise(SIGUSR1);
    kill(getpid(), SIGTERM);
}

int main(void) {
    int told[2], go[2];
    pipe(told);
    pipe(go);
    int child = fork();
    if (child == 0) {
        set_up();
        write(told[1], (const void *)&thread_tid, sizeof thread_tid);
        char c;
        read(go[0], &c, 1);
        write(done[1], "d", 1);
        _exit(0);
    }
    int tid = 0;
    read(told[0], &tid, sizeof tid);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/status", child);
    show("another process", path);
    snprintf(path, sizeof path, "/proc/%d/task/%d/status", child, tid);
    show("its thread", path);
    fflush(0);
    write(go[1], "g", 1);
    waitpid(child, 0, 0);

    set_up();
    show("process", "/proc/self/status");
    snprintf(path, sizeof path, "/proc/self/task/%d/status", thread_tid);
    show("thread", path);
    fflush(0);
    /* Both still blocked as the process ends: neither is delivered. */
    write(done[1], "d", 1);
    return 0;
}
