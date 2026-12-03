/* Where a datagram was sent (`IP_PKTINFO`, `IPV6_RECVPKTINFO`), as a DNS
 * server asks it of each query and answers from that address: Docker's
 * embedded resolver, bound to 127.0.0.11 in a container's namespace.
 *
 * In a network namespace of its own: a socket bound to 127.0.0.11 is told
 * each query went there, on the loopback, and answers from that address
 * (one from an address the namespace has not, or through an interface it
 * has not, is refused); a dual-stack IPv6 socket on the wildcard is told
 * an IPv4 datagram's destination as an IPv4-mapped IPv6 one, then as
 * IPv4, and an IPv6 one's as IPv6 alone; a socket that did not ask is
 * told nothing. In the initial namespace, a datagram to the loopback is
 * told so.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef unsigned long size_t;
typedef unsigned socklen_t;

struct sockaddr_in {
    unsigned short family, port;
    unsigned addr;
    unsigned char zero[8];
};
struct sockaddr_in6 {
    unsigned short family, port;
    unsigned flow;
    unsigned char addr[16];
    unsigned scope;
};
struct iovec {
    void *base;
    size_t len;
};
struct msghdr {
    void *name;
    socklen_t namelen;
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
struct ifreq {
    char name[16];
    short flags;
    char pad[22];
};

int socket(int domain, int type, int proto);
int bind(int fd, const void *addr, socklen_t len);
long sendto(int fd, const void *buf, size_t n, int flags, const void *to, socklen_t len);
long recvfrom(int fd, void *buf, size_t n, int flags, void *from, socklen_t *len);
long recvmsg(int fd, struct msghdr *m, int flags);
long sendmsg(int fd, const struct msghdr *m, int flags);
int setsockopt(int fd, int level, int name, const void *value, socklen_t len);
int getsockopt(int fd, int level, int name, void *value, socklen_t *len);
int getsockname(int fd, void *addr, socklen_t *len);
int ioctl(int fd, unsigned long req, ...);
int unshare(int flags);
int printf(const char *fmt, ...);
int fflush(void *f);
void *memset(void *s, int c, size_t n);
void *memcpy(void *d, const void *s, size_t n);
int *__errno_location(void);
#define errno (*__errno_location())

#define AF_INET 2
#define AF_INET6 10
#define SOCK_DGRAM 2
#define IPPROTO_IP 0
#define IPPROTO_IPV6 41
#define IP_PKTINFO 8
#define IPV6_RECVPKTINFO 49
#define IPV6_PKTINFO 50
#define CLONE_NEWUSER 0x10000000
#define CLONE_NEWNET 0x40000000
#define SIOCGIFFLAGS 0x8913
#define SIOCSIFFLAGS 0x8914
#define IFF_UP 1

static unsigned ip(unsigned a, unsigned b, unsigned c, unsigned d) {
    return a | b << 8 | c << 16 | d << 24;
}

static unsigned short htons(unsigned short p) { return (unsigned short)(p << 8 | p >> 8); }

static struct sockaddr_in at4(unsigned addr, unsigned short port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.family = AF_INET;
    a.port = htons(port);
    a.addr = addr;
    return a;
}

static struct sockaddr_in6 at6(int last, unsigned short port) {
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof a);
    a.family = AF_INET6;
    a.port = htons(port);
    a.addr[15] = (unsigned char)last;
    return a;
}

static void show4(const unsigned char *a) { printf("%u.%u.%u.%u", a[0], a[1], a[2], a[3]); }

static void show6(const unsigned char *a) {
    int mapped = 1;
    for (int i = 0; i < 10; i++) mapped &= a[i] == 0;
    if (mapped && a[10] == 0xff && a[11] == 0xff) {
        printf("::ffff:");
        show4(a + 12);
        return;
    }
    int lo = a[15] == 1;
    for (int i = 0; i < 15; i++) lo &= a[i] == 0;
    if (lo)
        printf("::1");
    else
        printf("(other)");
}

/* Receive one datagram on `s` and print what it was told of it. */
static void told(const char *what, int s) {
    char data[64], ctl[256];
    unsigned char from[28];
    struct iovec v = {data, sizeof data};
    struct msghdr m = {from, sizeof from, &v, 1, ctl, sizeof ctl, 0};
    long n = recvmsg(s, &m, 0);
    printf("%s: %ld bytes, from ", what, n);
    if (((struct sockaddr_in *)from)->family == AF_INET)
        show4((unsigned char *)&((struct sockaddr_in *)from)->addr);
    else
        show6(((struct sockaddr_in6 *)from)->addr);
    printf(";");
    if (m.controllen == 0) printf(" nothing told");
    for (size_t at = 0; at + sizeof(struct cmsghdr) <= m.controllen;) {
        struct cmsghdr *c = (struct cmsghdr *)(ctl + at);
        unsigned char *d = (unsigned char *)(c + 1);
        if (c->level == IPPROTO_IP && c->type == IP_PKTINFO) {
            int index;
            memcpy(&index, d, 4);
            printf(" IP_PKTINFO on %d, local ", index);
            show4(d + 4);
            printf(" to ");
            show4(d + 8);
        } else if (c->level == IPPROTO_IPV6 && c->type == IPV6_PKTINFO) {
            int index;
            memcpy(&index, d + 16, 4);
            printf(" IPV6_PKTINFO on %d to ", index);
            show6(d);
        } else {
            printf(" %d/%d", c->level, c->type);
        }
        at += (c->len + 7) & ~7ul;
    }
    printf("\n");
    fflush(0);
}

/* Answer on `s` to `to`, from `local` through interface `index`
 * (IP_PKTINFO): 0 or -errno. */
static int answer_from(int s, struct sockaddr_in *to, unsigned local, int index) {
    char ctl[32];
    memset(ctl, 0, sizeof ctl);
    struct cmsghdr *c = (struct cmsghdr *)ctl;
    c->len = sizeof(struct cmsghdr) + 12;
    c->level = IPPROTO_IP;
    c->type = IP_PKTINFO;
    unsigned char *d = (unsigned char *)(c + 1);
    memcpy(d, &index, 4);
    memcpy(d + 4, &local, 4);
    struct iovec v = {"a", 1};
    struct msghdr m = {to, sizeof *to, &v, 1, ctl, 32, 0};
    return sendmsg(s, &m, 0) == 1 ? 0 : -errno;
}

static void namespace(void) {
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) {
        printf("unshare: %d\n", errno);
        fflush(0);
        return;
    }
    struct ifreq r;
    memset(&r, 0, sizeof r);
    memcpy(r.name, "lo", 3);
    int t = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(t, SIOCGIFFLAGS, &r);
    r.flags |= IFF_UP;
    ioctl(t, SIOCSIFFLAGS, &r);

    /* Bound to 127.0.0.11, as Docker's resolver. */
    int one = 1, got = 0;
    socklen_t gl = sizeof got;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in dns = at4(ip(127, 0, 0, 11), 5353);
    int r1 = bind(s, &dns, sizeof dns);
    int r2 = setsockopt(s, IPPROTO_IP, IP_PKTINFO, &one, sizeof one);
    getsockopt(s, IPPROTO_IP, IP_PKTINFO, &got, &gl);
    int r3 = setsockopt(s, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof one) == 0 ? 0 : -errno;
    printf("namespace: bound %d, IP_PKTINFO %d reads %d, IPV6_RECVPKTINFO on IPv4 %d\n", r1, r2,
           got, r3);
    fflush(0);
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    sendto(c, "query", 5, 0, &dns, sizeof dns);
    told("namespace: to 127.0.0.11", s);
    struct sockaddr_in client;
    socklen_t cl = sizeof client;
    char buf[8];
    struct sockaddr_in me = at4(0, 0);
    socklen_t ml = sizeof me;
    /* The client's own address, which the answer goes to. */
    getsockname(c, &me, &ml);
    client = at4(ip(127, 0, 0, 1), htons(me.port));
    int ok = answer_from(s, &client, ip(127, 0, 0, 11), 0);
    long n = recvfrom(c, buf, sizeof buf, 0, &client, &cl);
    printf("namespace: answered from 127.0.0.11 %d, got %ld from ", ok, n);
    show4((unsigned char *)&client.addr);
    printf(":%u\n", htons(client.port));
    fflush(0);
    client = at4(ip(127, 0, 0, 1), htons(me.port));
    printf("namespace: answering from another address %d, through no interface %d\n",
           answer_from(s, &client, ip(10, 9, 9, 9), 0), answer_from(s, &client, 0, 999));
    fflush(0);

    /* A dual-stack socket on the wildcard. */
    int d = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 any = at6(0, 5354);
    bind(d, &any, sizeof any);
    setsockopt(d, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof one);
    setsockopt(d, IPPROTO_IP, IP_PKTINFO, &one, sizeof one);
    struct sockaddr_in five = at4(ip(127, 0, 0, 5), 5354);
    sendto(c, "four", 4, 0, &five, sizeof five);
    told("namespace: IPv4 to 127.0.0.5", d);
    int c6 = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 lo6 = at6(1, 5354);
    sendto(c6, "six", 3, 0, &lo6, sizeof lo6);
    told("namespace: IPv6 to ::1", d);

    /* One that did not ask. */
    int q = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in quiet = at4(ip(127, 0, 0, 1), 5355);
    bind(q, &quiet, sizeof quiet);
    sendto(c, "q", 1, 0, &quiet, sizeof quiet);
    told("namespace: not asked", q);
}

static void initial(void) {
    int one = 1;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in any = at4(0, 0);
    bind(s, &any, sizeof any);
    setsockopt(s, IPPROTO_IP, IP_PKTINFO, &one, sizeof one);
    struct sockaddr_in me;
    socklen_t ml = sizeof me;
    getsockname(s, &me, &ml);
    struct sockaddr_in to = at4(ip(127, 0, 0, 1), htons(me.port));
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    sendto(c, "x", 1, 0, &to, sizeof to);
    told("initial: to 127.0.0.1", s);
}

int main(void) {
    initial();
    namespace();
    return 0;
}
