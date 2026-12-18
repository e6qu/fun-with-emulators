/* A thread waiting in ppoll() for a hang-up alone (POLLHUP | POLLRDHUP)
 * on a Unix SOCK_SEQPACKET socket is woken when the socket is shut down,
 * after messages have come and gone on it, while the process shares its
 * descriptor table (clone(CLONE_FILES)) with others: as gVisor's Sentry
 * waits on each gofer connection, its requests answered with descriptors
 * meanwhile, with its stub processes made one by another (CLONE_PARENT).
 * A lost wake-up ends the run (alarm()) rather than hanging it.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef unsigned long pthread_t;
typedef unsigned long size_t;
struct pollfd {
    int fd;
    short events, revents;
};
struct iovec {
    void *base;
    size_t len;
};
struct msghdr {
    void *name;
    unsigned namelen;
    struct iovec *iov;
    size_t iovlen;
    void *control;
    size_t controllen;
    int flags;
};
struct cmsghdr {
    size_t len;
    int level, type;
};

int socketpair(int domain, int type, int protocol, int sv[2]);
int fork(void);
int clone(int (*fn)(void *), void *stack, int flags, void *arg, ...);
int pause(void);
int kill(int pid, int sig);
int waitpid(int pid, int *status, int options);
int shutdown(int fd, int how);
int close(int fd);
long read(int fd, void *buf, size_t n);
long write(int fd, const void *buf, size_t n);
long pread(int fd, void *buf, size_t n, long off);
long sendmsg(int fd, const struct msghdr *m, int flags);
long recvmsg(int fd, struct msghdr *m, int flags);
int memfd_create(const char *name, unsigned flags);
int ppoll(struct pollfd *fds, unsigned long n, const void *timeout, const void *sigmask);
int pthread_create(pthread_t *t, const void *attr, void *(*f)(void *), void *arg);
int pthread_join(pthread_t t, void **ret);
int usleep(unsigned usec);
long syscall(long nr, ...);
int open(const char *path, int flags, ...);
int snprintf(char *s, size_t n, const char *fmt, ...);
unsigned alarm(unsigned seconds);
void _exit(int status);
int printf(const char *format, ...);
int fflush(void *stream);
void *memcpy(void *d, const void *s, size_t n);

#define AF_UNIX 1
#define SOCK_SEQPACKET 5
#define SOL_SOCKET 1
#define SCM_RIGHTS 1
#define SIGKILL 9
#define SHUT_RDWR 2
#define POLLHUP 0x10
#define POLLRDHUP 0x2000
#define CLONE_FILES 0x400
#define CLONE_PARENT 0x8000
#define SIGCHLD 17

static int conn[2];
static volatile int entering;
static volatile int waiter;

/* Wait, 10 s at most, until thread `tid` of this process sleeps in a
 * blocking call: state S in its stat file, after its name's ')'. */
static int await_sleeping(int tid) {
    char path[64], buf[512];
    snprintf(path, sizeof path, "/proc/self/task/%d/stat", tid);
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
static char stack1[65536] __attribute__((aligned(16)));
static char stack2[65536] __attribute__((aligned(16)));
static int stub2;

static void *waits(void *arg) {
    (void)arg;
    struct pollfd p = {conn[0], POLLHUP | POLLRDHUP, 0};
    waiter = (int)syscall(178); /* gettid */
    entering = 1;
    int n = ppoll(&p, 1, 0, 0);
    return (void *)(long)(n == 1 ? p.revents : -1);
}

/* A stub that waits to be killed. */
static int idles(void *arg) {
    (void)arg;
    for (;;) pause();
    return 0;
}

/* The first stub: makes the second, a sibling (CLONE_PARENT), then idles. */
static int first_stub(void *arg) {
    (void)arg;
    stub2 = clone(idles, stack2 + sizeof stack2, CLONE_FILES | CLONE_PARENT | SIGCHLD, 0);
    /* The other end of the pipe: read by the parent once both exist. */
    write(*(int *)arg, &stub2, sizeof stub2);
    for (;;) pause();
    return 0;
}

/* The gofer: answers each request on its end with a new memfd, then, its
 * end hung up, shuts it down and ends. */
static void gofer(int s) {
    for (;;) {
        char b[8];
        long n = read(s, b, sizeof b);
        if (n <= 0) break;
        int m = memfd_create("chan", 0);
        write(m, "data", 4);
        union {
            struct cmsghdr h;
            char buf[sizeof(struct cmsghdr) + 8];
        } c;
        c.h.len = sizeof(struct cmsghdr) + 4;
        c.h.level = SOL_SOCKET;
        c.h.type = SCM_RIGHTS;
        memcpy(c.buf + sizeof(struct cmsghdr), &m, 4);
        struct iovec v = {b, 1};
        struct msghdr msg = {0, 0, &v, 1, c.buf, sizeof c.buf, 0};
        sendmsg(s, &msg, 0);
        close(m);
    }
    shutdown(s, SHUT_RDWR);
    _exit(0);
}

/* A request to the gofer: the descriptor it answers with. */
static int request(void) {
    char b[8] = "r";
    write(conn[0], b, 1);
    union {
        struct cmsghdr h;
        char buf[sizeof(struct cmsghdr) + 8];
    } c;
    struct iovec v = {b, sizeof b};
    struct msghdr msg = {0, 0, &v, 1, c.buf, sizeof c.buf, 0};
    if (recvmsg(conn[0], &msg, 0) <= 0 || msg.controllen < sizeof(struct cmsghdr) + 4) return -1;
    int fd;
    memcpy(&fd, c.buf + sizeof(struct cmsghdr), 4);
    return fd;
}

int main(void) {
    alarm(60);
    socketpair(AF_UNIX, SOCK_SEQPACKET, 0, conn);
    int g = fork();
    if (g == 0) {
        close(conn[0]);
        gofer(conn[1]);
    }
    close(conn[1]);
    pthread_t t;
    entering = 0;
    pthread_create(&t, 0, waits, 0);
    while (!entering) usleep(10);
    /* The descriptor work goes on while it waits in its ppoll. */
    if (!await_sleeping(waiter))
        printf("the thread never waited\n");
    /* Descriptors received before the stubs exist, some closed. */
    int early = request();
    int gone = request();
    close(gone);
    int p[2];
    socketpair(AF_UNIX, SOCK_SEQPACKET, 0, p);
    int stub1 = clone(first_stub, stack1 + sizeof stack1, CLONE_FILES | SIGCHLD, &p[1]);
    int s2 = 0;
    read(p[0], &s2, sizeof s2);
    /* Descriptors received, opened and closed with the stubs there. */
    int ok = early >= 0;
    for (int i = 0; i < 20; i++) {
        int m = request();
        char b[4] = {0};
        ok &= m >= 0 && pread(m, b, 4, 0) == 4 && b[0] == 'd';
        int n = memfd_create("mine", 0);
        if (i % 2) close(m);
        close(n);
    }
    printf("descriptors received meanwhile: %s\n", ok ? "yes" : "no");
    if (!await_sleeping(waiter))
        printf("the thread no longer waits\n");
    shutdown(conn[0], SHUT_RDWR);
    void *seen;
    pthread_join(t, &seen);
    long r = (long)seen;
    printf("the waiting thread: %s\n",
           r < 0 ? "ppoll failed"
           : (r & (POLLHUP | POLLRDHUP)) == (POLLHUP | POLLRDHUP) ? "POLLHUP|POLLRDHUP"
                                                                  : "something else");
    kill(stub1, SIGKILL);
    kill(s2, SIGKILL);
    waitpid(stub1, 0, 0);
    waitpid(s2, 0, 0);
    close(conn[0]);
    int st = 0;
    waitpid(g, &st, 0);
    printf("the gofer ended: %d\n", st == 0);
    fflush(0);
    return 0;
}
