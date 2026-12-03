/* A message that passes a socket, never read because its receiver ends,
 * goes with the receiver's socket, and the passed socket with it: its
 * peer reads end-of-file. As Chromium's zygote waits for the browser's
 * answer on a socket pair whose other end it sent the browser, and sees
 * the browser go so. Once with the sender alone, once with a child it
 * forked after sending (which holds what it held then), alive meanwhile.
 * A wait that never ends ends the run (alarm()) instead.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef unsigned long size_t;
typedef long ssize_t;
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
int pipe(int fds[2]);
int fork(void);
int pause(void);
int kill(int pid, int sig);
int waitpid(int pid, int *status, int options);
int close(int fd);
ssize_t read(int fd, void *buf, size_t n);
ssize_t write(int fd, const void *buf, size_t n);
ssize_t sendmsg(int fd, const struct msghdr *m, int flags);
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

/* Send end `fd` over `s`, with a byte. */
static int pass(int s, int fd) {
    union {
        struct cmsghdr h;
        char buf[sizeof(struct cmsghdr) + 8];
    } c;
    c.h.len = sizeof(struct cmsghdr) + 4;
    c.h.level = SOL_SOCKET;
    c.h.type = SCM_RIGHTS;
    memcpy(c.buf + sizeof(struct cmsghdr), &fd, 4);
    char b = 'x';
    struct iovec v = {&b, 1};
    struct msghdr m = {0, 0, &v, 1, c.buf, sizeof c.buf, 0};
    return sendmsg(s, &m, 0) == 1;
}

static void probe(const char *name, int fork_after) {
    int ctl[2], reply[2], go[2];
    socketpair(AF_UNIX, SOCK_SEQPACKET, 0, ctl);
    pipe(go);
    int receiver = fork();
    if (receiver == 0) {
        /* Ends when told, reading nothing of ctl[1]. */
        close(ctl[0]);
        char c;
        read(go[0], &c, 1);
        _exit(0);
    }
    close(ctl[1]);
    close(go[0]);
    socketpair(AF_UNIX, SOCK_SEQPACKET, 0, reply);
    int sent = pass(ctl[0], reply[1]);
    close(reply[1]);
    int holder = 0;
    if (fork_after) {
        holder = fork();
        if (holder == 0) {
            for (;;) pause();
        }
    }
    write(go[1], "g", 1);
    waitpid(receiver, 0, 0);
    char b;
    ssize_t r = read(reply[0], &b, 1);
    printf("%s: sent %d, the answer's end read %s\n", name, sent,
           r == 0 ? "end-of-file" : r < 0 ? "an error" : "data");
    if (holder > 0) {
        kill(holder, SIGKILL);
        waitpid(holder, 0, 0);
    }
    close(reply[0]);
    close(ctl[0]);
    close(go[1]);
}

int main(void) {
    alarm(30);
    probe("the sender alone", 0);
    probe("a child forked after sending", 1);
    fflush(0);
    return 0;
}
