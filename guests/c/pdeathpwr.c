/* A parent-death signal reaches the handler of a process blocked in
 * epoll_wait as its parent ends: the wait fails with EINTR and the
 * process goes on, as on Linux. The signal is the argument's number:
 * SIGPWR by default, which macOS has no signal for (as PostgreSQL's
 * processes ask for: their POSTMASTER_DEATH_SIGNAL), or a fault signal,
 * whose host form macOS gives a fault's siginfo.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

struct sigaction {
    void (*sa_handler)(int);
    unsigned long sa_mask[16];
    int sa_flags;
    void (*sa_restorer)(void);
};
struct epoll_event {
    unsigned int events;
    unsigned long data;
};
struct pollfd {
    int fd;
    short events, revents;
};

int sigaction(int sig, const struct sigaction *act, struct sigaction *old);
int prctl(int option, unsigned long arg, ...);
int epoll_create1(int flags);
int epoll_wait(int fd, struct epoll_event *events, int max, int timeout);
int fork(void);
int pipe(int fds[2]);
int poll(struct pollfd *fds, unsigned long n, int timeout);
long read(int fd, void *buf, unsigned long n);
long write(int fd, const void *buf, unsigned long n);
int close(int fd);
int waitpid(int pid, int *status, int options);
void _exit(int status);
int *__errno_location(void);
int printf(const char *format, ...);
int atoi(const char *s);
int fflush(void *stream);

#define PR_SET_PDEATHSIG 1
#define SIGPWR 30
#define EINTR 4
#define POLLIN 1

static volatile int handled;

static void on_signal(int sig) {
    handled = sig;
}

int main(int argc, char **argv) {
    int sig = argc > 1 ? atoi(argv[1]) : SIGPWR;
    int ready[2], result[2];
    if (pipe(ready) != 0 || pipe(result) != 0) return 1;
    int parent = fork();
    if (parent == 0) {
        if (fork() == 0) {
            /* The grandchild: waits in epoll_wait until its parent ends
             * (for 10 seconds at most: it ends either way). */
            struct sigaction sa = {0};
            sa.sa_handler = on_signal;
            sigaction(sig, &sa, 0);
            prctl(PR_SET_PDEATHSIG, sig);
            int ep = epoll_create1(0);
            write(ready[1], "r", 1);
            struct epoll_event ev;
            int n = epoll_wait(ep, &ev, 1, 10000);
            char out[2] = {handled == sig ? 'h' : 'n', n < 0 && *__errno_location() == EINTR ? 'i' : 'r'};
            write(result[1], out, 2);
            _exit(0);
        }
        /* Its parent: ends once the grandchild waits. */
        char b;
        read(ready[0], &b, 1);
        _exit(0);
    }
    close(ready[1]);
    close(result[1]);
    int status;
    waitpid(parent, &status, 0);
    struct pollfd p = {result[0], POLLIN, 0};
    char out[2] = {0, 0};
    int came = poll(&p, 1, 15000) == 1 && read(result[0], out, 2) == 2;
    printf("the handler ran: %s\n", came && out[0] == 'h' ? "yes" : "no");
    printf("epoll_wait: %s\n", !came ? "no answer" : out[1] == 'i' ? "EINTR" : "returned");
    fflush(0);
    return 0;
}
