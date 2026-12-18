/* A listening Unix socket handed to the program as descriptor 3, as an X
 * server's `-listenfd 3` is (Xwayland's, by fwe's display): the program
 * asks its name and type as an X server does, waits on it with epoll,
 * accepts the connection that comes, reads the client's 12 bytes as they
 * come (waiting with epoll again) and answers "accepted", then prints what
 * it did.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef long ssize_t;
typedef unsigned long size_t;

struct epoll_event {
    unsigned events;
    unsigned long data;
};

ssize_t read(int fd, void *buf, size_t n);
ssize_t write(int fd, const void *buf, size_t n);
int epoll_create1(int flags);
int epoll_ctl(int ep, int op, int fd, struct epoll_event *ev);
int epoll_wait(int ep, struct epoll_event *evs, int n, int timeout);
int accept4(int fd, void *addr, void *len, int flags);
int printf(const char *fmt, ...);
int getsockname(int fd, void *addr, unsigned *len);
int getsockopt(int fd, int level, int name, void *value, unsigned *len);
int *__errno_location(void);

#define EPOLLIN 1
#define EPOLL_CTL_ADD 1
#define EPOLL_CTL_DEL 2
#define SOCK_NONBLOCK 04000
#define SOCK_CLOEXEC 02000000

int main(void) {
    /* What an X server asks of the socket it is handed: its family and
     * name, and its type. */
    struct {
        unsigned short family;
        char path[108];
    } addr = {0, {0}};
    unsigned len = sizeof addr;
    int r = getsockname(3, &addr, &len);
    printf("getsockname: %d family %u length %u path \"%s\"\n", r, addr.family, len, addr.path);
    int type = 0, accepting = 0;
    unsigned tl = sizeof type, al = sizeof accepting;
    getsockopt(3, 1, 3, &type, &tl);        /* SOL_SOCKET, SO_TYPE */
    getsockopt(3, 1, 30, &accepting, &al);  /* SO_ACCEPTCONN */
    printf("type %d accepting %d\n", type, accepting);
    int ep = epoll_create1(0);
    struct epoll_event ev = {EPOLLIN, 3};
    if (epoll_ctl(ep, EPOLL_CTL_ADD, 3, &ev) != 0) {
        printf("epoll_ctl(3): errno %d\n", *__errno_location());
        return 1;
    }
    struct epoll_event got;
    int n = epoll_wait(ep, &got, 1, 20000);
    printf("listening socket ready: %d\n", n);
    if (n != 1)
        return 1;
    int c = accept4(3, 0, 0, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (c < 0) {
        printf("accept4: errno %d\n", *__errno_location());
        return 1;
    }
    struct epoll_event cev = {EPOLLIN, (unsigned long)c};
    epoll_ctl(ep, EPOLL_CTL_ADD, c, &cev);
    char buf[12];
    size_t have = 0;
    while (have < sizeof buf) {
        if (epoll_wait(ep, &got, 1, 20000) != 1) {
            printf("no request after %lu bytes\n", have);
            return 1;
        }
        if (got.data != (unsigned long)c)
            continue;
        ssize_t r = read(c, buf + have, sizeof buf - have);
        if (r <= 0) {
            printf("read: %ld errno %d\n", r, *__errno_location());
            return 1;
        }
        have += (size_t)r;
    }
    printf("request: %lu bytes\n", have);
    write(c, "accepted", 8);
    return 0;
}
