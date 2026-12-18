/* Socket options and flags as Linux has them. The first argument names
 * the case.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef unsigned long size_t;
typedef unsigned socklen_t;

struct sockaddr_in {
    unsigned short sin_family;
    unsigned short sin_port;
    unsigned sin_addr;
    unsigned char zero[8];
};

int socket(int domain, int type, int protocol);
int bind(int fd, const void *addr, socklen_t len);
int getsockname(int fd, void *addr, socklen_t *len);
int setsockopt(int fd, int level, int name, const void *val, socklen_t len);
int getsockopt(int fd, int level, int name, void *val, socklen_t *len);
long sendto(int fd, const void *buf, size_t n, int flags, const void *addr, socklen_t len);
long recv(int fd, void *buf, size_t n, int flags);
int usleep(unsigned usec);
int listen(int fd, int backlog);
int accept(int fd, void *addr, socklen_t *len);
long read(int fd, void *buf, size_t n);
int close(int fd);
int open(const char *path, int flags, ...);
int unshare(int flags);
int socketpair(int domain, int type, int protocol, int sv[2]);
void *memcpy(void *d, const void *s, size_t n);
int connect(int fd, const void *addr, socklen_t len);
int pipe(int fds[2]);
long write(int fd, const void *buf, size_t n);
int shutdown(int fd, int how);
int epoll_create1(int flags);
int epoll_ctl(int ep, int op, int fd, void *event);
int epoll_wait(int ep, void *events, int max, int timeout);

struct pollfd {
    int fd;
    short events, revents;
};
int poll(struct pollfd *fds, unsigned long n, int timeout);

struct epoll_event {
    unsigned events;
    unsigned pad;
    unsigned long long data;
};
int *__errno_location(void);
int strcmp(const char *a, const char *b);
int printf(const char *format, ...);
void *memset(void *s, int c, size_t n);

#define AF_INET 2
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define MSG_FASTOPEN 0x20000000
#define SOL_UDP 17
#define UDP_CORK 1
#define UDP_ENCAP 100
#define UDP_SEGMENT 103
#define MSG_DONTWAIT 0x40
#define errno (*__errno_location())

/* A UDP receiver bound to a loopback port, and its address. */
static int receiver(struct sockaddr_in *a) {
    memset(a, 0, sizeof *a);
    a->sin_family = AF_INET;
    a->sin_addr = 0x0100007f;
    int rx = socket(AF_INET, SOCK_DGRAM, 0);
    bind(rx, a, sizeof *a);
    socklen_t len = sizeof *a;
    getsockname(rx, a, &len);
    return rx;
}

/* The sizes of the datagrams come to `rx`, printed: the `sent` that Linux
 * delivers, each waited for (up to five seconds), then any more come
 * within 20 ms. */
static void drain(int rx, int sent) {
    char b[64];
    long n;
    for (int i = 0; i < sent; i++) {
        struct pollfd p = {rx, 1 /* POLLIN */, 0};
        if (poll(&p, 1, 5000) != 1 || (n = recv(rx, b, sizeof b, MSG_DONTWAIT)) < 0)
            break;
        printf(" %ld", n);
    }
    usleep(20000);
    while ((n = recv(rx, b, sizeof b, MSG_DONTWAIT)) >= 0)
        printf(" %ld", n);
    printf("\n");
}

/* The UDP level: UDP_CORK holds sends until cleared, UDP_SEGMENT cuts a
 * send into datagrams, an option fwe cannot honour is refused. */
static int udp(void) {
    struct sockaddr_in a;
    int rx = receiver(&a);
    int tx = socket(AF_INET, SOCK_DGRAM, 0);
    int one = 1, zero = 0, four = 4;
    setsockopt(tx, SOL_UDP, UDP_CORK, &one, sizeof one);
    sendto(tx, "ab", 2, 0, &a, sizeof a);
    sendto(tx, "cde", 3, 0, &a, sizeof a);
    printf("corked:");
    drain(rx, 0);
    setsockopt(tx, SOL_UDP, UDP_CORK, &zero, sizeof zero);
    printf("uncorked:");
    drain(rx, 1);
    setsockopt(tx, SOL_UDP, UDP_SEGMENT, &four, sizeof four);
    sendto(tx, "0123456789", 10, 0, &a, sizeof a);
    printf("segmented:");
    drain(rx, 3);
    int r = setsockopt(tx, SOL_UDP, UDP_ENCAP, &one, sizeof one);
    printf("encap: %d errno %d\n", r, errno);
    return 0;
}

/* MSG_FASTOPEN on an unconnected TCP socket connects and sends; on a
 * connected one it is EISCONN. */
static int fastopen(void) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr = 0x0100007f;
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    bind(srv, &a, sizeof a);
    socklen_t len = sizeof a;
    getsockname(srv, &a, &len);
    listen(srv, 1);
    int cli = socket(AF_INET, SOCK_STREAM, 0);
    long sent = sendto(cli, "hello", 5, MSG_FASTOPEN, &a, sizeof a);
    int conn = accept(srv, 0, 0);
    char b[8];
    long got = read(conn, b, sizeof b);
    long again = sendto(cli, "x", 1, MSG_FASTOPEN, &a, sizeof a);
    printf("fast open: sent %ld, read %ld, again %ld errno %d\n", sent, got, again, errno);
    return 0;
}

/* SO_PROTOCOL is the protocol a socket was made with (ICMP for a ping
 * socket, which takes a group in net.ipv4.ping_group_range: set in a
 * network namespace of its own); a Unix socket's error queue is empty
 * (EAGAIN); SO_ACCEPTCONN tells whether a socket listens (a TCP one
 * before and after listen, its accepted connection, a Unix one). */
static int protocol(void) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr = 0x0100007f;
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    bind(srv, &a, sizeof a);
    socklen_t al = sizeof a;
    getsockname(srv, &a, &al);
    int before = -1, after = -1, conn = -1, unix_listens = -1;
    socklen_t len = sizeof before;
    getsockopt(srv, 1, 30, &before, &len);
    listen(srv, 1);
    getsockopt(srv, 1, 30, &after, &len);
    int cli = socket(AF_INET, SOCK_STREAM, 0);
    connect(cli, &a, sizeof a);
    int acc = accept(srv, 0, 0);
    getsockopt(acc, 1, 30, &conn, &len);
    int u = socket(1, SOCK_STREAM, 0);
    /* An abstract name: Linux listens on no unbound Unix socket. */
    struct {
        unsigned short family;
        char path[32];
    } un;
    memset(&un, 0, sizeof un);
    un.family = 1;
    memcpy(un.path + 1, "fwe-acceptconn", 14);
    bind(u, &un, 2 + 15);
    listen(u, 1);
    getsockopt(u, 1, 30, &unix_listens, &len);
    unshare(0x40000000);
    int range = open("/proc/sys/net/ipv4/ping_group_range", 1);
    write(range, "0 2147483647", 12);
    close(range);
    int ping = socket(AF_INET, SOCK_DGRAM, 1);
    int p = -1;
    len = sizeof p;
    getsockopt(ping, 1, 38, &p, &len);
    int sv[2];
    socketpair(1, SOCK_DGRAM, 0, sv);
    char b[4];
    long r = recv(sv[0], b, sizeof b, 0x2000);
    printf("ping protocol %d, unix error queue %ld errno %d\n", p, r, errno);
    printf("listens: tcp %d then %d, accepted %d, unix %d\n", before, after, conn, unix_listens);
    return 0;
}

/* poll and epoll events by Linux's numbers: a pipe's write end is
 * POLLWRNORM, a socket's POLLWRBAND too, POLLMSG never; a stream whose peer
 * shut its writing is POLLRDHUP; epoll's EPOLLRDNORM is a read. */
static int events(void) {
    int p[2], sv[2], other[2];
    pipe(p);
    socketpair(1, SOCK_STREAM, 0, sv);
    socketpair(1, SOCK_STREAM, 0, other);
    struct pollfd fds[3] = {{p[1], 0x100 | 0x400, 0}, {other[0], 0x200, 0}, {sv[1], 0x2001, 0}};
    shutdown(sv[0], 1);
    int n = poll(fds, 3, 1000);
    printf("poll %d: %#x %#x %#x\n", n, fds[0].revents, fds[1].revents, fds[2].revents & 0x2001);
    write(p[1], "x", 1);
    int ep = epoll_create1(0);
    struct epoll_event ev = {0x40, 0, 7}, out;
    epoll_ctl(ep, 1, p[0], &ev);
    n = epoll_wait(ep, &out, 1, 1000);
    printf("epoll %d: %#x\n", n, out.events);
    return 0;
}

/* A Unix stream socket's hang-up as Linux reports it: POLLHUP only once it
 * is shut both ways (its peer gone, or both its own shutdowns), POLLRDHUP
 * and readable once its peer shut its writing, writable once its own
 * writing is shut (a write fails at once); epoll reports the hang-up of a
 * socket asked for nothing, and EPOLLRDHUP alone without it. */
static int hangups(void) {
    int a[2], b[2], c[2], d[2], e[2];
    socketpair(1, SOCK_STREAM, 0, a);
    shutdown(a[1], 1);
    struct pollfd p = {a[0], 0x1 | 0x4 | 0x2000, 0};
    poll(&p, 1, 0);
    printf("peer shut writing: %#x\n", p.revents);
    socketpair(1, SOCK_STREAM, 0, b);
    shutdown(b[0], 1);
    p = (struct pollfd){b[0], 0x4, 0};
    poll(&p, 1, 0);
    printf("own writing shut: %#x\n", p.revents);
    shutdown(b[0], 0);
    p.revents = 0;
    poll(&p, 1, 0);
    printf("shut both ways: %#x\n", p.revents);
    socketpair(1, SOCK_STREAM, 0, c);
    close(c[1]);
    p = (struct pollfd){c[0], 0x1 | 0x2000, 0};
    poll(&p, 1, 0);
    printf("peer closed: %#x\n", p.revents);
    socketpair(1, SOCK_STREAM, 0, d);
    socketpair(1, SOCK_STREAM, 0, e);
    int ep = epoll_create1(0);
    struct epoll_event nothing = {0, 0, 1}, rdhup = {0x2000, 0, 2}, out[2];
    epoll_ctl(ep, 1, d[0], &nothing);
    epoll_ctl(ep, 1, e[0], &rdhup);
    shutdown(e[1], 1);
    int n = epoll_wait(ep, out, 2, 1000);
    printf("epoll, a peer shut writing: %d, %llu %#x\n", n, out[0].data, out[0].events);
    close(d[1]);
    close(e[1]);
    unsigned got[3] = {0, 0, 0};
    for (int i = 0; i < 20 && !(got[1] && got[2] & 0x10); i++) {
        n = epoll_wait(ep, out, 2, 100);
        for (int k = 0; k < n; k++) got[out[k].data] = out[k].events;
    }
    printf("epoll, the peers closed: nothing asked %#x, EPOLLRDHUP %#x\n", got[1], got[2]);
    return 0;
}

/* An entry changed (EPOLL_CTL_MOD) to level-triggered EPOLLIN is reported
 * at every wait while data waits, whether it was added asking for nothing
 * (as the X server adds its clients) or edge-triggered. */
static int changed(void) {
    int d[2], e[2];
    socketpair(1, SOCK_STREAM, 0, d);
    socketpair(1, SOCK_STREAM, 0, e);
    int ep = epoll_create1(0);
    struct epoll_event nothing = {0, 0, 1}, edge = {0x80000001u, 0, 2}, level, out[2];
    epoll_ctl(ep, 1, d[0], &nothing);
    epoll_ctl(ep, 1, e[0], &edge);
    write(d[1], "x", 1);
    write(e[1], "x", 1);
    epoll_wait(ep, out, 2, 0);
    level = (struct epoll_event){0x1, 0, 1};
    epoll_ctl(ep, 3, d[0], &level);
    level = (struct epoll_event){0x1, 0, 2};
    epoll_ctl(ep, 3, e[0], &level);
    int a = epoll_wait(ep, out, 2, 0), b = epoll_wait(ep, out, 2, 0), c = epoll_wait(ep, out, 2, 0);
    printf("level-triggered after a change: %d %d %d\n", a, b, c);
    return 0;
}

long send(int fd, const void *buf, size_t n, int flags);

/* A TCP socket's urgent data is EPOLLPRI. */
static int urgent(void) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr = 0x0100007f;
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    bind(srv, &a, sizeof a);
    socklen_t len = sizeof a;
    getsockname(srv, &a, &len);
    listen(srv, 1);
    int cli = socket(AF_INET, SOCK_STREAM, 0);
    connect(cli, &a, sizeof a);
    int conn = accept(srv, 0, 0);
    int ep = epoll_create1(0);
    struct epoll_event ev = {0x2, 0, 9}, out;
    epoll_ctl(ep, 1, conn, &ev);
    int before = epoll_wait(ep, &out, 1, 0);
    send(cli, "!", 1, 1);
    int after = epoll_wait(ep, &out, 1, 1000);
    printf("urgent: before %d, after %d events %#x\n", before, after, out.events);
    /* Edge-triggered, then changed to level-triggered: reported while the
     * urgent byte waits. */
    struct epoll_event edge = {0x80000002u, 0, 9};
    epoll_ctl(ep, 3, conn, &edge);
    epoll_wait(ep, &out, 1, 0);
    epoll_ctl(ep, 3, conn, &ev);
    int one = epoll_wait(ep, &out, 1, 0), two = epoll_wait(ep, &out, 1, 0);
    printf("level-triggered after a change: %d %d\n", one, two);
    return 0;
}

/* MSG_TRUNC gives a datagram's whole length; SO_LINGER is in seconds. */
static int trunc_linger(void) {
    struct sockaddr_in a;
    int rx = receiver(&a);
    int tx = socket(AF_INET, SOCK_DGRAM, 0);
    sendto(tx, "0123456789", 10, 0, &a, sizeof a);
    char b[4];
    long peek = recv(rx, b, 0, 0x2 | 0x20);
    long got = recv(rx, b, sizeof b, 0x20);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int linger[2] = {1, 7}, back[2] = {0, 0};
    setsockopt(s, 1, 13, linger, sizeof linger);
    socklen_t len = sizeof back;
    getsockopt(s, 1, 13, back, &len);
    printf("whole datagram: peeked %ld, read %ld; linger %d %d\n", peek, got, back[0] != 0, back[1]);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2)
        return 2;
    if (!strcmp(argv[1], "trunc"))
        return trunc_linger();
    if (!strcmp(argv[1], "urgent"))
        return urgent();
    if (!strcmp(argv[1], "events"))
        return events();
    if (!strcmp(argv[1], "hangups"))
        return hangups();
    if (!strcmp(argv[1], "changed"))
        return changed();
    if (!strcmp(argv[1], "protocol"))
        return protocol();
    if (!strcmp(argv[1], "fastopen"))
        return fastopen();
    if (!strcmp(argv[1], "udp"))
        return udp();
    return 2;
}
