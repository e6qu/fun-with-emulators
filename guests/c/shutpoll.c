/* A thread waiting in ppoll() for a hang-up (POLLHUP | POLLRDHUP) on a
 * Unix stream socket is woken with both when the socket is shut down for
 * reading and writing (shutdown(SHUT_RDWR)): as gVisor's file client waits
 * for its gofer socket to be shut down as its sandbox ends. Linux shuts a
 * Unix socket down whatever its peer, so the same holds once the peer has
 * closed its end, and once data has come meanwhile, and a wait that
 * begins after the shutdown returns at once. The blocked case runs many
 * times, a lost wake-up ending the run (alarm()) rather than hanging it.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef unsigned long pthread_t;
struct pollfd {
    int fd;
    short events, revents;
};

int socketpair(int domain, int type, int protocol, int sv[2]);
int fork(void);
int pause(void);
int kill(int pid, int sig);
int waitpid(int pid, int *status, int options);
int shutdown(int fd, int how);
int close(int fd);
long write(int fd, const void *buf, unsigned long n);
int ppoll(struct pollfd *fds, unsigned long n, const void *timeout, const void *sigmask);
int pthread_create(pthread_t *t, const void *attr, void *(*f)(void *), void *arg);
int pthread_join(pthread_t t, void **ret);
int usleep(unsigned usec);
unsigned alarm(unsigned seconds);
int atoi(const char *s);
int printf(const char *format, ...);
int fflush(void *stream);

#define AF_UNIX 1
#define SOCK_STREAM 1
#define SOCK_SEQPACKET 5
#define SIGKILL 9
#define SHUT_RDWR 2
#define POLLHUP 0x10
#define POLLRDHUP 0x2000

static int waiting_on;
static volatile int entering;

static void *waits(void *arg) {
    (void)arg;
    struct pollfd p = {waiting_on, POLLHUP | POLLRDHUP, 0};
    entering = 1;
    int n = ppoll(&p, 1, 0, 0);
    return (void *)(long)(n == 1 ? p.revents : -1);
}

/* One wait in another thread, woken by shutting `fd` down after `delay_us`
 * (0: the shutdown can come before the wait begins). What the wait saw. */
static long woken(int fd, unsigned delay_us) {
    pthread_t t;
    waiting_on = fd;
    entering = 0;
    pthread_create(&t, 0, waits, 0);
    while (!entering) usleep(10);
    if (delay_us) usleep(delay_us);
    int r = shutdown(fd, SHUT_RDWR);
    void *seen;
    pthread_join(t, &seen);
    return r == 0 ? (long)seen : -2;
}

/* As woken(), with a byte from the peer `peer` come while it waits, and
 * left unread, before the shutdown. */
static long woken_after_data(int fd, int peer) {
    pthread_t t;
    waiting_on = fd;
    entering = 0;
    pthread_create(&t, 0, waits, 0);
    while (!entering) usleep(10);
    usleep(1000);
    write(peer, "x", 1);
    usleep(1000);
    int r = shutdown(fd, SHUT_RDWR);
    void *seen;
    pthread_join(t, &seen);
    return r == 0 ? (long)seen : -2;
}

static const char *says(long seen) {
    if (seen == -2) return "shutdown failed";
    if (seen < 0) return "ppoll failed";
    return (seen & (POLLHUP | POLLRDHUP)) == (POLLHUP | POLLRDHUP) ? "POLLHUP|POLLRDHUP"
                                                                    : "something else";
}

int main(int argc, char **argv) {
    int rounds = argc > 1 ? atoi(argv[1]) : 200;
    alarm(30);
    int sv[2];
    long first = 0;
    int all = 1;
    for (int i = 0; i < rounds; i++) {
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        long seen = woken(sv[0], i % 2 ? 1000 : 0);
        if (i == 0) first = seen;
        all &= (seen & (POLLHUP | POLLRDHUP)) == (POLLHUP | POLLRDHUP) && seen > 0;
        close(sv[0]);
        close(sv[1]);
    }
    printf("a waiting thread woken by the shutdown: %s\n", says(first));
    printf("every round: %s\n", all ? "yes" : "no");
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    close(sv[1]);
    printf("with its peer closed: %s\n", says(woken(sv[0], 1000)));
    close(sv[0]);
    /* Data come first, which macOS's poll() takes as the end of a wait
     * for a hang-up alone. */
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    printf("with data come first: %s\n", says(woken_after_data(sv[0], sv[1])));
    close(sv[0]);
    close(sv[1]);
    /* A SOCK_SEQPACKET pair, as gVisor's gofer connection is. */
    all = 1;
    for (int i = 0; i < rounds; i++) {
        socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv);
        long seen = woken(sv[0], i % 2 ? 1000 : 0);
        all &= (seen & (POLLHUP | POLLRDHUP)) == (POLLHUP | POLLRDHUP) && seen > 0;
        close(sv[0]);
        close(sv[1]);
    }
    printf("SOCK_SEQPACKET, every round: %s\n", all ? "yes" : "no");
    /* With a fork child holding both ends too, as the Sentry's stub
     * processes hold its gofer connections. */
    socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv);
    int child = fork();
    if (child == 0) {
        for (;;) pause();
    }
    printf("with a fork child holding it: %s\n", says(woken(sv[0], 1000)));
    kill(child, SIGKILL);
    waitpid(child, 0, 0);
    close(sv[0]);
    close(sv[1]);
    fflush(0);
    return 0;
}
