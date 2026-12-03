/* Network namespaces joined by veth pairs and a bridge, made through
 * rtnetlink as `ip link` makes them, and sockets between them.
 *
 * The parent unshares a user and a network namespace (the hub); children
 * A and B each unshare a network namespace of their own. The parent makes
 * a veth pair for each, the other end moved into the child's namespace by
 * its pid, and a bridge with both hub ends as its ports; and a veth pair
 * straight to A. A and B give their ends addresses and bring them up;
 * then A reaches B through the bridge and the hub through the pair, by
 * TCP and UDP, each side seeing the other's address, and is refused where
 * Linux refuses. Last, the hub deletes its end of A's bridge pair, which
 * takes A's end with it. Then, as Podman and netavark do: a thread
 * unshares a network namespace and binds it to a file; another process
 * opens the file, makes a netlink socket there and comes back, makes a
 * pair whose peer goes there by the file's descriptor, and finds the peer
 * through that socket. The pair lasts while the mount or a descriptor
 * holds the namespace, and goes with it.
 *
 * With the argument `initial`, as rootful Podman and its aardvark-dns do
 * in the initial namespace: a bridge with a gateway address there, a
 * child namespace on it, and servers bound to the gateway's address that
 * the child reaches by datagram and stream, its answers from that address
 * (as a resolver checks them).
 *
 * With the argument `dual`, as a pod's server listens: a namespace on a
 * bridge of the initial namespace has an IPv6 socket on the wildcard,
 * which takes IPv4 too, reached over the bridge by IPv4 (its peer named
 * as an IPv4-mapped address) and on the namespace's loopback by IPv4
 * and IPv6 (an IPv6 client and its peer naming each other ::1); an
 * `IPV6_V6ONLY` one beside it refuses IPv4; an IPv4 socket and an
 * `IPV6_V6ONLY` one share a port, each reached by its own family; and
 * a dual-stack socket's port is not an IPv4 socket's to bind.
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
struct sockaddr_in6 {
    unsigned short sin6_family;
    unsigned short sin6_port;
    unsigned sin6_flowinfo;
    unsigned char sin6_addr[16];
    unsigned sin6_scope_id;
};
struct sockaddr_nl {
    unsigned short nl_family;
    unsigned short pad;
    unsigned nl_pid;
    unsigned nl_groups;
};
struct ifreq {
    char name[16];
    union {
        short flags;
        int index;
        struct sockaddr_in addr;
        char pad[24];
    } u;
};

int socket(int domain, int type, int protocol);
int bind(int fd, const void *addr, socklen_t len);
int listen(int fd, int backlog);
int setsockopt(int fd, int level, int name, const void *value, socklen_t len);
int getsockopt(int fd, int level, int name, void *value, socklen_t *len);
#define SOL_SOCKET 1
#define SO_REUSEADDR 2
int accept(int fd, void *addr, socklen_t *len);
int connect(int fd, const void *addr, socklen_t len);
int getsockname(int fd, void *addr, socklen_t *len);
int getpeername(int fd, void *addr, socklen_t *len);
long recvfrom(int fd, void *buf, size_t n, int flags, void *addr, socklen_t *len);
long sendto(int fd, const void *buf, size_t n, int flags, const void *addr, socklen_t len);
long send(int fd, const void *buf, size_t n, int flags);
long recv(int fd, void *buf, size_t n, int flags);
long read(int fd, void *buf, size_t n);
long write(int fd, const void *buf, size_t n);
int close(int fd);
int pipe(int fds[2]);
int fork(void);
int waitpid(int pid, int *status, int options);
void _exit(int status);
int unshare(int flags);
int setns(int fd, int type);
int open(const char *path, int flags, ...);
int unlink(const char *path);
int mount(const char *source, const char *target, const char *type, unsigned long flags,
          const void *data);
int umount2(const char *target, int flags);
typedef unsigned long pthread_t;
int pthread_create(pthread_t *t, const void *attr, void *(*f)(void *), void *arg);
int pthread_join(pthread_t t, void **result);
int ioctl(int fd, unsigned long req, ...);
unsigned if_nametoindex(const char *name);
int *__errno_location(void);
int printf(const char *format, ...);
int snprintf(char *s, size_t n, const char *format, ...);
int fflush(void *stream);
void *memset(void *s, int c, size_t n);
void *memcpy(void *d, const void *s, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);

#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_IPV6 41
#define IPV6_V6ONLY 26
#define AF_NETLINK 16
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_RAW 3
#define CLONE_NEWNET 0x40000000
#define CLONE_NEWUSER 0x10000000
#define CLONE_NEWNS 0x00020000
#define O_RDONLY 0
#define O_CREAT 0100
#define O_CLOEXEC 02000000
#define MS_BIND 4096
#define MNT_DETACH 2
#define SIOCGIFFLAGS 0x8913
#define SIOCSIFFLAGS 0x8914
#define IFF_UP 1
#define IFF_RUNNING 0x40
#define errno (*__errno_location())

#define RTM_NEWLINK 16
#define RTM_GETLINK 18
#define RTM_SETLINK 19
#define RTM_DELLINK 17
#define RTM_NEWADDR 20
#define NLM_F_REQUEST 1
#define NLM_F_ACK 4
#define NLM_F_EXCL 0x200
#define NLM_F_CREATE 0x400
#define NLMSG_ERROR 2
#define IFLA_IFNAME 3
#define IFLA_MTU 4
#define IFLA_MASTER 10
#define IFLA_LINKINFO 18
#define IFLA_NET_NS_PID 19
#define IFLA_NET_NS_FD 28
#define IFLA_INFO_KIND 1
#define IFLA_INFO_DATA 2
#define VETH_INFO_PEER 1
#define IFA_LOCAL 2
#define IFA_ADDRESS 1

static unsigned short htons(unsigned short v) { return (unsigned short)(v << 8 | v >> 8); }

/* An IPv4 address a.b.c.d, as a socket address holds it. */
static unsigned ip(unsigned a, unsigned b, unsigned c, unsigned d) {
    return a | b << 8 | c << 16 | d << 24;
}

static struct sockaddr_in at(unsigned addr, unsigned short port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr = addr;
    return a;
}

/* An address and port as text, into a buffer of the caller's. */
static const char *show(const struct sockaddr_in *a, char *buf) {
    unsigned v = a->sin_addr;
    int n = 0;
    for (int i = 0; i < 4; i++) {
        unsigned b = v >> (8 * i) & 0xff;
        char d[3];
        int k = 0;
        do {
            d[k++] = (char)('0' + b % 10);
            b /= 10;
        } while (b);
        while (k) buf[n++] = d[--k];
        buf[n++] = i < 3 ? '.' : ':';
    }
    unsigned p = htons(a->sin_port);
    char d[5];
    int k = 0;
    do {
        d[k++] = (char)('0' + p % 10);
        p /= 10;
    } while (p);
    while (k) buf[n++] = d[--k];
    buf[n] = 0;
    return buf;
}

/* A netlink request being built. */
struct msg {
    unsigned char b[512];
    unsigned len;
};

static void put32(unsigned char *p, unsigned v) { memcpy(p, &v, 4); }
static void put16(unsigned char *p, unsigned short v) { memcpy(p, &v, 2); }

static void start(struct msg *m, unsigned short type, unsigned short flags) {
    memset(m, 0, sizeof *m);
    m->len = 16;
    put16(m->b + 4, type);
    put16(m->b + 6, flags | NLM_F_REQUEST | NLM_F_ACK);
}

/* Room for a fixed header of `n` bytes; its offset. */
static unsigned fixed(struct msg *m, unsigned n) {
    unsigned o = m->len;
    m->len += (n + 3) & ~3u;
    return o;
}

static void attr(struct msg *m, unsigned short type, const void *v, unsigned n) {
    put16(m->b + m->len, (unsigned short)(4 + n));
    put16(m->b + m->len + 2, type);
    memcpy(m->b + m->len + 4, v, n);
    m->len += (4 + n + 3) & ~3u;
}

/* Open a nested attribute; its offset, for `end`. */
static unsigned nest(struct msg *m, unsigned short type) {
    unsigned o = m->len;
    put16(m->b + o + 2, type);
    m->len += 4;
    return o;
}

static void end(struct msg *m, unsigned o) { put16(m->b + o, (unsigned short)(m->len - o)); }

/* Send the request; its error (0, or a negative errno). */
static int request(struct msg *m) {
    int fd = socket(AF_NETLINK, SOCK_RAW, 0);
    if (fd < 0) return -errno;
    put32(m->b, m->len);
    struct sockaddr_nl k;
    memset(&k, 0, sizeof k);
    k.nl_family = AF_NETLINK;
    if (sendto(fd, m->b, m->len, 0, &k, sizeof k) < 0) {
        close(fd);
        return -errno;
    }
    unsigned char r[1024];
    long n = recv(fd, r, sizeof r, 0);
    close(fd);
    unsigned short type;
    memcpy(&type, r + 4, 2);
    if (n < 20 || type != NLMSG_ERROR) return -1000;
    int e;
    memcpy(&e, r + 16, 4);
    return e;
}

/* `ip link add NAME type veth peer name PEER`, the peer in the namespace
   of process `pid` (0: here) or of descriptor `nsfd` (-1: none). */
static int add_veth_on(const char *name, const char *peer, int pid, int nsfd,
                       const char *master) {
    struct msg m;
    start(&m, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL);
    fixed(&m, 16);
    attr(&m, IFLA_IFNAME, name, (unsigned)strlen(name) + 1);
    if (master) {
        unsigned b = if_nametoindex(master);
        attr(&m, IFLA_MASTER, &b, 4);
    }
    unsigned info = nest(&m, IFLA_LINKINFO);
    attr(&m, IFLA_INFO_KIND, "veth", 4);
    unsigned data = nest(&m, IFLA_INFO_DATA);
    unsigned p = nest(&m, VETH_INFO_PEER);
    fixed(&m, 16);
    attr(&m, IFLA_IFNAME, peer, (unsigned)strlen(peer) + 1);
    if (pid) attr(&m, IFLA_NET_NS_PID, &pid, 4);
    if (nsfd >= 0) attr(&m, IFLA_NET_NS_FD, &nsfd, 4);
    end(&m, p);
    end(&m, data);
    end(&m, info);
    return request(&m);
}

static int add_veth_to(const char *name, const char *peer, int pid, int nsfd) {
    return add_veth_on(name, peer, pid, nsfd, 0);
}

/* `ip link add NAME type veth peer name PEER [netns PID]` (`pid` 0: here). */
static int add_veth(const char *name, const char *peer, int pid) {
    return add_veth_to(name, peer, pid, -1);
}

/* The index of link NAME, asked through netlink socket `fd` (in its
   namespace): the index, or a negative errno. */
static int index_on(int fd, const char *name) {
    struct msg m;
    start(&m, RTM_GETLINK, 0);
    fixed(&m, 16);
    attr(&m, IFLA_IFNAME, name, (unsigned)strlen(name) + 1);
    put32(m.b, m.len);
    struct sockaddr_nl k;
    memset(&k, 0, sizeof k);
    k.nl_family = AF_NETLINK;
    if (sendto(fd, m.b, m.len, 0, &k, sizeof k) < 0) return -errno;
    unsigned char r[1024];
    long n = recv(fd, r, sizeof r, 0);
    unsigned short type;
    memcpy(&type, r + 4, 2);
    int v;
    memcpy(&v, r + (type == NLMSG_ERROR ? 16 : 20), 4);
    return n < 24 ? -1000 : v;
}

/* `ip link add NAME type bridge`. */
static int add_bridge(const char *name) {
    struct msg m;
    start(&m, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL);
    fixed(&m, 16);
    attr(&m, IFLA_IFNAME, name, (unsigned)strlen(name) + 1);
    unsigned info = nest(&m, IFLA_LINKINFO);
    attr(&m, IFLA_INFO_KIND, "bridge", 6);
    end(&m, info);
    return request(&m);
}

/* `ip link set NAME up [master MASTER]`. */
static int set_up(const char *name, const char *master) {
    struct msg m;
    start(&m, RTM_NEWLINK, 0);
    unsigned h = fixed(&m, 16);
    put32(m.b + h + 4, if_nametoindex(name));
    put32(m.b + h + 8, IFF_UP);
    put32(m.b + h + 12, IFF_UP);
    if (master) {
        unsigned b = if_nametoindex(master);
        attr(&m, IFLA_MASTER, &b, 4);
    }
    return request(&m);
}

/* A link's MTU set as Go's netlink library sets it: `RTM_SETLINK`, which
   changes a link that is there and never makes one. */
static int set_mtu(const char *name, unsigned mtu) {
    struct msg m;
    start(&m, RTM_SETLINK, NLM_F_CREATE);
    unsigned h = fixed(&m, 16);
    put32(m.b + h + 4, if_nametoindex(name));
    attr(&m, IFLA_IFNAME, name, (unsigned)strlen(name) + 1);
    attr(&m, IFLA_MTU, &mtu, 4);
    return request(&m);
}

/* `ip link del NAME`. */
static int del_link(const char *name) {
    struct msg m;
    start(&m, RTM_DELLINK, 0);
    unsigned h = fixed(&m, 16);
    put32(m.b + h + 4, if_nametoindex(name));
    return request(&m);
}

/* `ip addr add ADDR/PREFIX dev NAME`. */
static int add_addr(const char *name, unsigned addr, unsigned char prefix) {
    struct msg m;
    start(&m, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL);
    unsigned h = fixed(&m, 8);
    m.b[h] = AF_INET;
    m.b[h + 1] = prefix;
    put32(m.b + h + 4, if_nametoindex(name));
    attr(&m, IFA_LOCAL, &addr, 4);
    attr(&m, IFA_ADDRESS, &addr, 4);
    return request(&m);
}

/* `ip link set lo up`, as `ifconfig` does it. */
static int lo_up(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r;
    memset(&r, 0, sizeof r);
    memcpy(r.name, "lo", 3);
    r.u.flags = IFF_UP;
    int e = ioctl(s, SIOCSIFFLAGS, &r);
    close(s);
    return e;
}

/* Whether interface NAME is up and running. */
static int running(const char *name) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r;
    memset(&r, 0, sizeof r);
    memcpy(r.name, name, strlen(name) + 1);
    int e = ioctl(s, SIOCGIFFLAGS, &r);
    close(s);
    return e == 0 && (r.u.flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING);
}

static void signal_to(int fd) {
    char c = 1;
    write(fd, &c, 1);
}

static void wait_on(int fd) {
    char c;
    read(fd, &c, 1);
}

/* A stream to `to`: the connect's result, or -errno. */
static int dial(struct sockaddr_in to) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(s, &to, sizeof to) != 0) {
        int e = errno;
        close(s);
        return -e;
    }
    return s;
}

/* A listening stream at `a`. */
static int serve(struct sockaddr_in a) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (bind(s, &a, sizeof a) != 0 || listen(s, 4) != 0) return -errno;
    return s;
}

/* Child B: a stream server at 10.1.0.2:7000, a datagram one on every
 * address at 7001, and a stream server on its loopback alone at 7003. */
static void child_b(int go, int ready, int report) {
    wait_on(go);
    int e1 = add_addr("eth0", ip(10, 1, 0, 2), 24), e2 = set_up("eth0", 0), e3 = lo_up();
    int tcp = serve(at(ip(10, 1, 0, 2), 7000));
    int lo = serve(at(ip(127, 0, 0, 1), 7003));
    int udp = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in any = at(0, 7001);
    int e4 = bind(udp, &any, sizeof any);
    signal_to(ready);
    char line[4][128], a1[32], a2[32];
    struct sockaddr_in peer, own;
    socklen_t n = sizeof peer;
    int c = accept(tcp, &peer, &n);
    n = sizeof own;
    getsockname(c, &own, &n);
    char buf[16];
    long got = recv(c, buf, sizeof buf, 0);
    send(c, "pong", 4, 0);
    close(c);
    /* (Its port is the host's choice.) */
    peer.sin_port = 0;
    snprintf(line[0], 128, "B setup: %d %d %d %d, lo-only server %d", e1, e2, e3, e4,
                       lo >= 0);
    snprintf(line[1], 128, "B accepted %s at %s: %.*s", show(&peer, a1),
                       show(&own, a2), (int)(got > 0 ? got : 0), buf);
    n = sizeof peer;
    got = recvfrom(udp, buf, sizeof buf, 0, &peer, &n);
    sendto(udp, "u2", 2, 0, &peer, n);
    peer.sin_port = 0;
    snprintf(line[2], 128, "B datagram from %s: %.*s", show(&peer, a1),
                       (int)(got > 0 ? got : 0), buf);
    wait_on(report);
    for (int i = 0; i < 3; i++) printf("%s\n", line[i]);
    fflush(0);
    _exit(0);
}

/* Child A: its ends addressed and up, then B through the bridge and the
 * hub through the direct pair; what Linux refuses; its end gone with the
 * hub's. */
static void child_a(int go, int b_ready, int hub_ready, int deleted, int done) {
    wait_on(go);
    char a1[32], a2[32];
    int e1 = add_addr("eth0", ip(10, 1, 0, 1), 24), e2 = set_up("eth0", 0);
    int e3 = add_addr("d1", ip(10, 2, 0, 2), 24), e4 = set_up("d1", 0), e5 = lo_up();
    printf("A setup: %d %d %d %d %d\n", e1, e2, e3, e4, e5);
    wait_on(b_ready);
    wait_on(hub_ready);
    printf("A eth0 running: %d\n", running("eth0"));
    int s = dial(at(ip(10, 1, 0, 2), 7000));
    struct sockaddr_in peer, own;
    socklen_t n = sizeof peer;
    getpeername(s, &peer, &n);
    n = sizeof own;
    getsockname(s, &own, &n);
    own.sin_port = 0;
    send(s, "ping", 4, 0);
    char buf[16];
    long got = recv(s, buf, sizeof buf, 0);
    printf("A connected to %s from %s: %.*s\n", show(&peer, a1), show(&own, a2),
           (int)(got > 0 ? got : 0), buf);
    close(s);
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in b = at(ip(10, 1, 0, 2), 7001);
    sendto(u, "u1", 2, 0, &b, sizeof b);
    n = sizeof peer;
    got = recvfrom(u, buf, sizeof buf, 0, &peer, &n);
    printf("A datagram back from %s: %.*s\n", show(&peer, a1), (int)(got > 0 ? got : 0), buf);
    close(u);
    s = dial(at(ip(10, 2, 0, 1), 7100));
    n = sizeof peer;
    getpeername(s, &peer, &n);
    got = recv(s, buf, sizeof buf, 0);
    printf("A reached the hub at %s: %.*s\n", show(&peer, a1), (int)(got > 0 ? got : 0), buf);
    close(s);
    printf("unbound port: %d\n", dial(at(ip(10, 1, 0, 2), 7002)));
    printf("loopback-only server: %d\n", dial(at(ip(10, 1, 0, 2), 7003)));
    printf("no such host: %d\n", dial(at(ip(10, 1, 0, 3), 7000)));
    printf("no route: %d\n", dial(at(ip(10, 9, 0, 1), 7000)));
    int x = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in other = at(ip(10, 1, 0, 9), 0);
    printf("bind to an address not here: %d errno %d\n", bind(x, &other, sizeof other), errno);
    fflush(0);
    signal_to(done);
    wait_on(deleted);
    printf("A eth0 after the hub's end went: index %u\n", if_nametoindex("eth0"));
    fflush(0);
    _exit(0);
}

/* A thread's own network namespace, bound to the file `path` names, as
   Podman makes a container's: 0, or the step that failed. */
static void *bind_own_net(void *path) {
    if (unshare(CLONE_NEWNET) != 0) return (void *)1;
    if (mount("/proc/thread-self/ns/net", path, 0, MS_BIND, 0) != 0) return (void *)2;
    return 0;
}

int getpid(void);

/* A link, a namespace and servers in the initial namespace (`initial`). */
static int initial(void) {
    char br[16], hv[16], a1[32];
    int id = getpid();
    snprintf(br, sizeof br, "ib%d", id % 100000);
    snprintf(hv, sizeof hv, "iv%d", id % 100000);
    /* 198.18.0.0/15 is for tests (RFC 2544); a subnet of the process's. */
    unsigned gw = ip(198, 18, (unsigned)(id % 250 + 1), 1);
    unsigned cl = ip(198, 18, (unsigned)(id % 250 + 1), 2);
    int ready[2], go[2], st;
    pipe(ready), pipe(go);
    int c = fork();
    if (c == 0) {
        if (unshare(CLONE_NEWNET) != 0) _exit(10);
        signal_to(ready[1]);
        wait_on(go[0]);
        int e = add_addr("eth0", cl, 24) || set_up("eth0", 0) || lo_up();
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in to = at(gw, 53), from, any = at(0, 0);
        /* Bound first, to any address, as musl's resolver binds. */
        bind(u, &any, sizeof any);
        sendto(u, "q", 1, 0x4000 /* MSG_NOSIGNAL */, &to, sizeof to);
        socklen_t n = sizeof from;
        char buf[8];
        long got = recvfrom(u, buf, sizeof buf, 0, &from, &n);
        printf("namespace: setup %d, answer %.*s from the gateway's port %d\n", e,
               (int)(got > 0 ? got : 0), buf,
               from.sin_addr == gw && from.sin_port == htons(53));
        int t = dial(at(gw, 53));
        got = t < 0 ? 0 : recv(t, buf, sizeof buf, 0);
        printf("namespace: stream from the gateway: %.*s\n", (int)(got > 0 ? got : 0), buf);
        fflush(0);
        _exit(0);
    }
    wait_on(ready[0]);
    int e1 = add_bridge(br), e2 = add_addr(br, gw, 24), e3 = set_up(br, 0);
    /* A bridge's port as it is made, as netavark makes a container's. */
    int e4 = add_veth_on(hv, "eth0", c, -1, br), e5 = set_up(hv, 0);
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = at(gw, 53), peer;
    int e6 = bind(u, &a, sizeof a);
    /* With SO_REUSEADDR, as aardvark-dns binds: a run before this one left
       its connection in TIME_WAIT. */
    int t = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(t, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in ta = at(gw, 53);
    if (bind(t, &ta, sizeof ta) != 0 || listen(t, 4) != 0) t = -1;
    printf("initial: setup %d %d %d %d %d, bound %d %d\n", e1, e2, e3, e4, e5, e6, t >= 0);
    fflush(0);
    signal_to(go[1]);
    socklen_t n = sizeof peer;
    char buf[8];
    long got = recvfrom(u, buf, sizeof buf, 0, &peer, &n);
    sendto(u, "a", 1, 0, &peer, n);
    int from_client = peer.sin_addr == cl;
    n = sizeof peer;
    int s = accept(t, &peer, &n);
    send(s, "s", 1, 0);
    close(s);
    waitpid(c, &st, 0);
    printf("initial: datagram %.*s from the client's address %d; namespace exited %d\n",
           (int)(got > 0 ? got : 0), buf, from_client, st);
    printf("initial: deleted %d %d\n", del_link(hv), del_link(br));
    (void)a1;
    return 0;
}

/* An IPv6 stream server on the wildcard at `port`, `IPV6_V6ONLY` if
   `only`: the socket, or a negative errno. */
static int serve6(unsigned short port, int only) {
    int s = socket(AF_INET6, SOCK_STREAM, 0);
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof only);
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6;
    a.sin6_port = htons(port);
    if (bind(s, &a, sizeof a) != 0 || listen(s, 4) != 0) return -errno;
    return s;
}

/* A stream to [::1]:port: the socket, or a negative errno. */
static int dial6_loopback(unsigned short port) {
    int s = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6;
    a.sin6_port = htons(port);
    a.sin6_addr[15] = 1;
    if (connect(s, &a, sizeof a) != 0) {
        int e = errno;
        close(s);
        return -e;
    }
    return s;
}

/* Accept on `s`, send `what` and close: whether a connection came. */
static int answer(int s, const char *what) {
    int c = accept(s, 0, 0);
    if (c < 0) return 0;
    send(c, what, strlen(what), 0);
    close(c);
    return 1;
}

/* What a stream `t` (or a negative errno) reads. */
static void show_read(const char *who, int t) {
    char buf[8];
    long got = t < 0 ? 0 : recv(t, buf, sizeof buf, 0);
    printf("%s: %.*s (%d)\n", who, (int)(got > 0 ? got : 0), buf, t < 0 ? t : 0);
    if (t >= 0) close(t);
}

/* Whether `a` is [::1], at `port` if not 0. */
static int is_lo6(const struct sockaddr_in6 *a, unsigned short port) {
    static const unsigned char one[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    return a->sin6_family == AF_INET6 && memcmp(a->sin6_addr, one, 16) == 0 &&
           (port == 0 || a->sin6_port == htons(port));
}

/* An IPv6 server on the wildcard in a namespace, reached by IPv4 (`dual`). */
static int dual_stack(void) {
    char br[16], hv[16];
    int id = getpid();
    snprintf(br, sizeof br, "db%d", id % 100000);
    snprintf(hv, sizeof hv, "dv%d", id % 100000);
    unsigned gw = ip(198, 19, (unsigned)(id % 250 + 1), 1);
    unsigned cl = ip(198, 19, (unsigned)(id % 250 + 1), 2);
    int ready[2], go[2], bound[2], done[2], st;
    pipe(ready), pipe(go), pipe(bound), pipe(done);
    int c = fork();
    if (c == 0) {
        if (unshare(CLONE_NEWNET) != 0) _exit(10);
        signal_to(ready[1]);
        wait_on(go[0]);
        int e = add_addr("eth0", cl, 24) || set_up("eth0", 0) || lo_up();
        int s = serve6(8080, 0), only = serve6(8081, 1);
        printf("namespace: setup %d, servers %d %d\n", e, s >= 0, only >= 0);
        fflush(0);
        signal_to(bound[1]);
        /* The bridge's client, by IPv4: its address as an IPv4-mapped one. */
        struct sockaddr_in6 peer;
        socklen_t n = sizeof peer;
        int a = accept(s, &peer, &n);
        static const unsigned char prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        unsigned v4;
        memcpy(&v4, peer.sin6_addr + 12, 4);
        printf("namespace: accepted by IPv4 %d, its peer the gateway, mapped %d\n", a >= 0,
               peer.sin6_family == AF_INET6 && memcmp(peer.sin6_addr, prefix, 12) == 0 &&
                   v4 == gw);
        fflush(0);
        send(a, "d", 1, 0);
        close(a);
        /* Its own loopback, by IPv4 and by IPv6, once the client has said
           what it read. */
        wait_on(done[0]);
        int t4 = dial(at(ip(127, 0, 0, 1), 8080));
        int got4 = t4 >= 0 && answer(s, "4");
        show_read("namespace: IPv4 loopback", t4);
        int t6 = dial6_loopback(8080);
        /* Both ends of an IPv6 connection named by ::1. */
        struct sockaddr_in6 me6, to6, from6, at6;
        socklen_t l1 = sizeof me6, l2 = sizeof to6, l3 = sizeof from6, l4 = sizeof at6;
        getsockname(t6, &me6, &l1);
        getpeername(t6, &to6, &l2);
        int a6 = accept(s, &from6, &l3);
        getsockname(a6, &at6, &l4);
        int got6 = a6 >= 0;
        send(a6, "6", 1, 0);
        close(a6);
        show_read("namespace: IPv6 loopback", t6);
        printf("namespace: IPv6 names: client ::1 %d, its peer [::1]:8080 %d, accepted from it %d, "
               "at [::1]:8080 %d\n",
               is_lo6(&me6, 0), is_lo6(&to6, 8080),
               is_lo6(&from6, 0) && from6.sin6_port == me6.sin6_port, is_lo6(&at6, 8080));
        printf("namespace: accepted %d %d; IPv6 only, by IPv4: %d, by IPv6: %d\n", got4, got6,
               dial(at(ip(127, 0, 0, 1), 8081)), (t6 = dial6_loopback(8081)) >= 0);
        /* One port, an IPv4 socket's and an IPV6_V6ONLY one's. */
        int s4 = serve(at(0, 8082)), s6 = serve6(8082, 1);
        printf("namespace: port 8082 by IPv4 and by IPv6 only: %d %d\n", s4 >= 0, s6 >= 0);
        int ta = dial(at(ip(127, 0, 0, 1), 8082));
        answer(s4, "a");
        show_read("namespace: 8082 by IPv4", ta);
        int tb = dial6_loopback(8082);
        answer(s6, "b");
        show_read("namespace: 8082 by IPv6", tb);
        /* The dual-stack socket's port is IPv4's too. */
        int x = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in xa = at(0, 8080);
        int xr = bind(x, &xa, sizeof xa) == 0 ? 0 : -errno;
        int o = 0, z = 0;
        socklen_t ol = sizeof o;
        getsockopt(only, IPPROTO_IPV6, IPV6_V6ONLY, &o, &ol);
        int zr = setsockopt(only, IPPROTO_IPV6, IPV6_V6ONLY, &z, sizeof z) == 0 ? 0 : -errno;
        printf("namespace: IPv4 on the dual-stack port: %d; IPV6_V6ONLY reads %d, changed once "
               "bound %d\n",
               xr, o, zr);
        fflush(0);
        _exit(0);
    }
    wait_on(ready[0]);
    int e1 = add_bridge(br), e2 = add_addr(br, gw, 24), e3 = set_up(br, 0);
    int e4 = add_veth_on(hv, "eth0", c, -1, br), e5 = set_up(hv, 0);
    printf("initial: setup %d %d %d %d %d\n", e1, e2, e3, e4, e5);
    fflush(0);
    signal_to(go[1]);
    wait_on(bound[0]);
    show_read("initial: IPv4 over the bridge", dial(at(cl, 8080)));
    fflush(0);
    signal_to(done[1]);
    waitpid(c, &st, 0);
    printf("initial: namespace exited %d; deleted %d %d\n", st, del_link(hv), del_link(br));
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "initial") == 0) return initial();
    if (argc > 1 && strcmp(argv[1], "dual") == 0) return dual_stack();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS) != 0) {
        printf("unshare: errno %d\n", errno);
        return 1;
    }
    int go_a[2], go_b[2], b_ready[2], hub_ready[2], deleted[2], done[2], report[2];
    pipe(go_a), pipe(go_b), pipe(b_ready), pipe(hub_ready), pipe(deleted), pipe(done),
        pipe(report);
    int a = fork();
    if (a == 0) {
        if (unshare(CLONE_NEWNET) != 0) _exit(10);
        signal_to(done[1]);
        child_a(go_a[0], b_ready[0], hub_ready[0], deleted[0], done[1]);
    }
    wait_on(done[0]);
    int b = fork();
    if (b == 0) {
        if (unshare(CLONE_NEWNET) != 0) _exit(10);
        signal_to(done[1]);
        child_b(go_b[0], b_ready[1], report[0]);
    }
    wait_on(done[0]);
    printf("hub: veth to A %d, to B %d, direct %d, bridge %d\n",
           add_veth("pa", "eth0", a), add_veth("pb", "eth0", b), add_veth("d0", "d1", a),
           add_bridge("br0"));
    printf("hub: name taken %d\n", add_veth("pa", "x", 0));
    printf("hub: ports %d %d, bridge up %d\n", set_up("pa", "br0"), set_up("pb", "br0"),
           set_up("br0", 0));
    printf("hub: direct %d %d\n", add_addr("d0", ip(10, 2, 0, 1), 24), set_up("d0", 0));
    printf("hub: MTU set %d, of no link %d\n", set_mtu("br0", 1400), set_mtu("nope", 1400));
    fflush(0);
    int hub = serve(at(0, 7100));
    signal_to(go_a[1]);
    signal_to(go_b[1]);
    signal_to(hub_ready[1]);
    struct sockaddr_in peer;
    socklen_t n = sizeof peer;
    int c = accept(hub, &peer, &n);
    send(c, "hub", 3, 0);
    close(c);
    wait_on(done[0]);
    char a1[32];
    peer.sin_port = 0;
    printf("hub accepted %s\n", show(&peer, a1));
    printf("hub: deleted pa %d, lo %d\n", del_link("pa"), del_link("lo"));
    fflush(0);
    signal_to(deleted[1]);
    int st;
    waitpid(a, &st, 0);
    printf("A exited %d\n", st);
    fflush(0);
    signal_to(report[1]);
    waitpid(b, &st, 0);
    printf("B exited %d\n", st);
    const char *path = "/veth-netns";
    close(open(path, O_CREAT | O_CLOEXEC, 0600));
    pthread_t t;
    void *bound = (void *)9;
    pthread_create(&t, 0, bind_own_net, (void *)path);
    pthread_join(t, &bound);
    printf("hub: namespace bound to a file %ld\n", (long)bound);
    fflush(0);
    int nv = fork();
    if (nv == 0) {
        int nsfd = open(path, O_RDONLY | O_CLOEXEC);
        int home = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
        int joined = setns(nsfd, CLONE_NEWNET);
        int there = socket(AF_NETLINK, SOCK_DGRAM | O_CLOEXEC, 0);
        int back = setns(home, CLONE_NEWNET);
        int made = add_veth_to("pc", "eth0", 0, nsfd);
        printf("netavark: joined %d, back %d, made %d, peer there %d, here %d\n", joined, back,
               made, index_on(there, "eth0") > 0, if_nametoindex("eth0") != 0);
        fflush(0);
        _exit(0);
    }
    waitpid(nv, &st, 0);
    /* The namespace lasts while a mount or a descriptor holds it, and its
       links with it: the hub's end of the pair goes once nothing does. */
    int while_bound = if_nametoindex("pc") != 0;
    int nsfd = open(path, O_RDONLY | O_CLOEXEC);
    umount2(path, MNT_DETACH);
    int held = if_nametoindex("pc") != 0;
    close(nsfd);
    printf("hub: pc while bound %d, held by a descriptor %d, held by nothing %d\n", while_bound, held,
           if_nametoindex("pc") != 0);
    unlink(path);
    return 0;
}
