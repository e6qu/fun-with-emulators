/* Socket filters as Linux keeps them: a socket's own, in every process
 * that has it, on every packet that arrives at it.
 *
 * - The options: SO_ATTACH_FILTER's checks, SO_GET_FILTER (counted in
 *   instructions), SO_DETACH_FILTER without one, SO_LOCK_FILTER for good,
 *   SO_BPF_EXTENSIONS, an ancillary load taken and an unknown one refused,
 *   and SO_GET_FILTER refused for an eBPF filter.
 * - Unix datagrams: the receiver's filter runs on what another process
 *   sends (a fork child), on what a new image sends (execve), and on what
 *   is sent to a socket passed to another process (SCM_RIGHTS) whose
 *   sender has let go of it; an eBPF filter counts in a map that the
 *   process sending holds no descriptor of. A socket made where a killed
 *   process's filtered ones were (the host gives a closed socket's handle
 *   to the next one made) has no filter.
 * - TCP: an accepted connection has its listener's filter and lock, kept
 *   when its connection is dropped (connect to AF_UNSPEC); bytes
 *   it drops are held back (not readable, not received) until it is taken
 *   off; bytes it trims are read in pieces. A listener's filter that drops
 *   SYNs holds a connection back (not writable) until it is taken off and
 *   the next SYN gets through; a connect that waits ends at its send
 *   timeout (EINPROGRESS) or with ETIMEDOUT once TCP_SYNCNT's SYNs are
 *   spent; a second connect says EALREADY. With `mac`: a connection from
 *   a process of the Mac's (the test's), held from accept while the
 *   listener's filter drops SYNs, accepted once it is taken off.
 * - UDP: a filter reading the IP header (from SKF_NET_OFF) and the UDP
 *   header drops datagrams (gone, and not readable), and one returning
 *   less trims them (no MSG_TRUNC); an eBPF filter reads the packet's
 *   protocol and device, and writes cb; one reading `data` is refused;
 *   one loads the payload with BPF_ABS.
 * - Netlink: a filter drops the kernel's replies, or keeps only NLMSG_DONE.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef unsigned long size_t;
typedef unsigned socklen_t;
typedef unsigned long long u64;

struct sock_filter {
    unsigned short code;
    unsigned char jt, jf;
    unsigned k;
};
struct sock_fprog {
    unsigned short len;
    struct sock_filter *filter;
};
struct sockaddr_in {
    unsigned short family, port;
    unsigned addr;
    unsigned char zero[8];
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
struct pollfd {
    int fd;
    short events, revents;
};
struct timespec {
    long sec, nsec;
};
struct timeval {
    long sec, usec;
};

int socket(int domain, int type, int proto);
int socketpair(int domain, int type, int proto, int sv[2]);
int bind(int fd, const void *addr, socklen_t len);
int listen(int fd, int backlog);
int accept(int fd, void *addr, socklen_t *len);
int connect(int fd, const void *addr, socklen_t len);
long send(int fd, const void *buf, size_t n, int flags);
long recv(int fd, void *buf, size_t n, int flags);
long sendto(int fd, const void *buf, size_t n, int flags, const void *to, socklen_t len);
long sendmsg(int fd, const struct msghdr *m, int flags);
long recvmsg(int fd, struct msghdr *m, int flags);
int setsockopt(int fd, int level, int name, const void *value, socklen_t len);
int getsockopt(int fd, int level, int name, void *value, socklen_t *len);
int getsockname(int fd, void *addr, socklen_t *len);
int poll(struct pollfd *fds, unsigned long n, int timeout);
int fcntl(int fd, int cmd, ...);
int fork(void);
int getpid(void);
int kill(int pid, int sig);
int waitpid(int pid, int *status, int options);
int execv(const char *path, char *const argv[]);
void _exit(int code);
int close(int fd);
long syscall(long n, ...);
int clock_gettime(int clock, struct timespec *ts);
int printf(const char *fmt, ...);
int dprintf(int fd, const char *fmt, ...);
int snprintf(char *s, size_t n, const char *fmt, ...);
int fflush(void *f);
void *memset(void *s, int c, size_t n);
void *memcpy(void *d, const void *s, size_t n);
int memcmp(const void *a, const void *b, size_t n);
int strcmp(const char *a, const char *b);
int *__errno_location(void);
#define errno (*__errno_location())

#define AF_UNIX 1
#define AF_INET 2
#define AF_NETLINK 16
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_RAW 3
#define SOL_SOCKET 1
#define SO_ERROR 4
#define SO_SNDTIMEO 21
#define SO_ATTACH_FILTER 26
#define SO_GET_FILTER 26
#define SO_DETACH_FILTER 27
#define SO_LOCK_FILTER 44
#define SO_BPF_EXTENSIONS 48
#define SO_ATTACH_BPF 50
#define SCM_RIGHTS 1
#define IPPROTO_TCP 6
#define TCP_SYNCNT 7
#define MSG_DONTWAIT 0x40
#define MSG_TRUNC 0x20
#define POLLIN 1
#define POLLOUT 4
#define F_GETFL 3
#define F_SETFL 4
#define O_NONBLOCK 04000
#define SKF_AD_OFF (-0x1000)
#define SKF_NET_OFF (-0x100000)

/* Classic instructions. */
#define LD_W_ABS 0x20
#define LD_H_ABS 0x28
#define LD_B_ABS 0x30
#define LD_B_IND 0x50
#define LD_W_LEN 0x80
#define ALU_ADD_K 0x04
#define ALU_LSH_K 0x64
#define ALU_RSH_K 0x74
#define JEQ_K 0x15
#define JGT_X 0x2d
#define RET_K 0x06
#define RET_A 0x16
#define TAX 0x07

static struct sock_filter ins(unsigned short code, unsigned char jt, unsigned char jf, unsigned k) {
    struct sock_filter f = {code, jt, jf, k};
    return f;
}

static int attach(int fd, struct sock_filter *f, unsigned short n) {
    struct sock_fprog p = {n, f};
    return setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &p, sizeof p) == 0 ? 0 : -errno;
}

static int opt(int fd, int level, int name, int v) {
    return setsockopt(fd, level, name, &v, sizeof v) == 0 ? 0 : -errno;
}

static int get_int(int fd, int level, int name) {
    int v = -1;
    socklen_t l = sizeof v;
    return getsockopt(fd, level, name, &v, &l) == 0 ? v : -errno;
}

static double now(void) {
    struct timespec t;
    clock_gettime(1, &t);
    return t.sec + t.nsec / 1e9;
}

/* Datagrams arriving at `fd`, one word each, joined by spaces: each
 * waited for a while (a loopback datagram can arrive after its send
 * returns), until none comes. */
static void drain(const char *what, int fd) {
    char buf[64];
    printf("%s:", what);
    for (;;) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 300) <= 0) break;
        long n = recv(fd, buf, sizeof buf - 1, MSG_DONTWAIT);
        if (n < 0) break;
        buf[n] = 0;
        printf(" %s", buf);
    }
    printf("\n");
    fflush(0);
}

/* Drops what starts with `x`. */
static struct sock_filter no_x[4];
static void make_no_x(void) {
    no_x[0] = ins(LD_B_ABS, 0, 0, 0);
    no_x[1] = ins(JEQ_K, 0, 1, 'x');
    no_x[2] = ins(RET_K, 0, 0, 0);
    no_x[3] = ins(RET_K, 0, 0, 0xffff);
}

static void options(void) {
    int s = socket(AF_UNIX, SOCK_DGRAM, 0);
    struct sock_fprog p = {4, no_x};
    int short_len = setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &p, 8) == 0 ? 0 : -errno;
    struct sock_filter back[8];
    socklen_t l = 0;
    int none = getsockopt(s, SOL_SOCKET, SO_GET_FILTER, back, &l) == 0 ? (int)l : -errno;
    int detach_none = opt(s, SOL_SOCKET, SO_DETACH_FILTER, 0);
    int attached = attach(s, no_x, 4);
    l = 0;
    getsockopt(s, SOL_SOCKET, SO_GET_FILTER, back, &l);
    int count = (int)l;
    l = 2;
    int small = getsockopt(s, SOL_SOCKET, SO_GET_FILTER, back, &l) == 0 ? 0 : -errno;
    l = 8;
    int got = getsockopt(s, SOL_SOCKET, SO_GET_FILTER, back, &l) == 0 ? (int)l : -errno;
    int same = memcmp(back, no_x, sizeof no_x) == 0;
    printf("options: short %d, none %d, detach none %d, attached %d, count %d, too small %d, "
           "got %d the same %d, extensions %d\n",
           short_len, none, detach_none, attached, count, small, got, same,
           get_int(s, SOL_SOCKET, SO_BPF_EXTENSIONS));
    int lock = opt(s, SOL_SOCKET, SO_LOCK_FILTER, 1);
    printf("locked: %d reads %d, unlock %d, attach %d, detach %d\n", lock,
           get_int(s, SOL_SOCKET, SO_LOCK_FILTER), opt(s, SOL_SOCKET, SO_LOCK_FILTER, 0),
           attach(s, no_x, 4), opt(s, SOL_SOCKET, SO_DETACH_FILTER, 0));
    int t = socket(AF_UNIX, SOCK_DGRAM, 0);
    struct sock_filter noret[1] = {ins(LD_W_LEN, 0, 0, 0)};
    struct sock_filter bad_anc[2] = {ins(LD_W_ABS, 0, 0, SKF_AD_OFF + 64), ins(RET_A, 0, 0, 0)};
    struct sock_filter anc[2] = {ins(LD_W_ABS, 0, 0, SKF_AD_OFF + 0), ins(RET_K, 0, 0, 0xffff)};
    printf("checked: no return %d, unknown ancillary %d, protocol %d\n", attach(t, noret, 1),
           attach(t, bad_anc, 2), attach(t, anc, 2));
    fflush(0);
    close(s);
    close(t);
}

/* A Unix datagram socket's filter on what a fork child sends. */
static void forked(void) {
    int sv[2];
    socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
    attach(sv[1], no_x, 4);
    int pid = fork();
    if (pid == 0) {
        close(sv[1]);
        long a = send(sv[0], "x1", 2, 0), b = send(sv[0], "k1", 2, 0);
        printf("child sent: %ld %ld\n", a, b);
        fflush(0);
        _exit(0);
    }
    waitpid(pid, 0, 0);
    drain("from a fork child", sv[1]);
    close(sv[0]);
    close(sv[1]);
}

/* Sockets made after a process with filtered ones was killed: none has a
 * filter, whichever of the killed process's handles the host gives it. */
static void gone(void) {
    int pid = fork();
    if (pid == 0) {
        for (int i = 0; i < 16; i++)
            attach(socket(AF_UNIX, SOCK_DGRAM, 0), no_x, 4);
        kill(getpid(), 9);
    }
    waitpid(pid, 0, 0);
    int fds[64], filtered = 0;
    for (int i = 0; i < 64; i++) {
        fds[i] = socket(AF_UNIX, SOCK_DGRAM, 0);
        struct sock_filter back[1];
        socklen_t l = 0;
        if (getsockopt(fds[i], SOL_SOCKET, SO_GET_FILTER, back, &l) != 0 || l != 0)
            filtered++;
    }
    for (int i = 0; i < 64; i++)
        close(fds[i]);
    printf("made after a filtered process was killed: filtered %d\n", filtered);
    fflush(0);
}

/* ... and on what a new image sends, the socket kept across execve. */
static void exec_kept(const char *self) {
    int sv[2];
    socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
    attach(sv[1], no_x, 4);
    int pid = fork();
    if (pid == 0) {
        char a[16], b[16];
        snprintf(a, sizeof a, "%d", sv[0]);
        snprintf(b, sizeof b, "%d", sv[1]);
        char *argv[] = {(char *)self, "exec", a, b, 0};
        execv("/proc/self/exe", argv);
        _exit(1);
    }
    close(sv[0]);
    close(sv[1]);
    waitpid(pid, 0, 0);
}

static int number(const char *s) {
    int n = 0;
    while (*s >= '0' && *s <= '9') n = n * 10 + (*s++ - '0');
    return n;
}

static void exec_image(int a, int b) {
    send(a, "x2", 2, 0);
    send(a, "k2", 2, 0);
    drain("after execve", b);
}

/* ... and on a socket passed to another process, whose sender let go of
 * it before it was received. */
static void passed(void) {
    int ch[2], d[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, ch);
    socketpair(AF_UNIX, SOCK_DGRAM, 0, d);
    attach(d[1], no_x, 4);
    char ctl[64];
    memset(ctl, 0, sizeof ctl);
    struct cmsghdr *c = (struct cmsghdr *)ctl;
    c->len = sizeof(struct cmsghdr) + 4;
    c->level = SOL_SOCKET;
    c->type = SCM_RIGHTS;
    memcpy(c + 1, &d[1], 4);
    struct iovec v = {"f", 1};
    struct msghdr m = {0, 0, &v, 1, ctl, sizeof(struct cmsghdr) + 8, 0};
    sendmsg(ch[0], &m, 0);
    close(d[1]);
    int pid = fork();
    if (pid == 0) {
        char got[64], one;
        memset(got, 0, sizeof got);
        struct iovec w = {&one, 1};
        struct msghdr r = {0, 0, &w, 1, got, sizeof got, 0};
        recvmsg(ch[1], &r, 0);
        int fd;
        memcpy(&fd, got + sizeof(struct cmsghdr), 4);
        send(ch[1], "r", 1, 0);
        recv(ch[1], &one, 1, 0);
        drain("passed", fd);
        _exit(0);
    }
    char one;
    recv(ch[0], &one, 1, 0);
    send(d[0], "x3", 2, 0);
    send(d[0], "k3", 2, 0);
    send(ch[0], "g", 1, 0);
    waitpid(pid, 0, 0);
    close(ch[0]);
    close(ch[1]);
    close(d[0]);
}

/* eBPF. */
static u64 ebpf(unsigned char code, int dst, int src, short off, int imm) {
    u64 v = code | (u64)(unsigned char)(dst | src << 4) << 8 | (u64)(unsigned short)off << 16 |
            (u64)(unsigned)imm << 32;
    return v;
}

static int bpf(int cmd, void *attr, unsigned size) { return (int)syscall(280, cmd, attr, size); }

static int load(u64 *insns, int n) {
    unsigned char attr[128];
    memset(attr, 0, sizeof attr);
    unsigned v = 1; /* BPF_PROG_TYPE_SOCKET_FILTER */
    memcpy(attr, &v, 4);
    v = n;
    memcpy(attr + 4, &v, 4);
    u64 p = (u64)(unsigned long)insns;
    memcpy(attr + 8, &p, 8);
    p = (u64)(unsigned long)"GPL";
    memcpy(attr + 16, &p, 8);
    int fd = bpf(5, attr, sizeof attr);
    return fd >= 0 ? fd : -errno;
}

/* A filter counting datagrams in an array map, run by a process that
 * holds no descriptor of the map. */
static void counted(void) {
    unsigned char attr[128];
    memset(attr, 0, sizeof attr);
    unsigned w[4] = {2, 4, 8, 1}; /* BPF_MAP_TYPE_ARRAY, key 4, value 8, 1 */
    memcpy(attr, w, sizeof w);
    int map = bpf(0, attr, sizeof attr);
    u64 prog[] = {
        ebpf(0x18, 1, 1, 0, map), ebpf(0, 0, 0, 0, 0), /* r1 = map */
        ebpf(0x62, 10, 0, -4, 0),                      /* *(u32 *)(fp - 4) = 0 */
        ebpf(0xbf, 2, 10, 0, 0), ebpf(0x07, 2, 0, 0, -4), /* r2 = fp - 4 */
        ebpf(0x85, 0, 0, 0, 1),                        /* lookup */
        ebpf(0x15, 0, 0, 3, 0),                        /* if r0 == 0 skip */
        ebpf(0x79, 1, 0, 0, 0), ebpf(0x07, 1, 0, 0, 1), ebpf(0x7b, 0, 1, 0, 0),
        ebpf(0xb7, 0, 0, 0, 0xffff), ebpf(0x95, 0, 0, 0, 0),
    };
    int p = load(prog, sizeof prog / 8);
    int sv[2];
    socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
    int a = setsockopt(sv[1], SOL_SOCKET, SO_ATTACH_BPF, &p, 4) == 0 ? 0 : -errno;
    struct sock_filter back[4];
    socklen_t l = 4;
    int dump = getsockopt(sv[1], SOL_SOCKET, SO_GET_FILTER, back, &l) == 0 ? 0 : -errno;
    close(p);
    int pid = fork();
    if (pid == 0) {
        close(map);
        close(sv[1]);
        send(sv[0], "a", 1, 0);
        send(sv[0], "b", 1, 0);
        _exit(0);
    }
    waitpid(pid, 0, 0);
    unsigned key = 0;
    u64 value = 0;
    memset(attr, 0, sizeof attr);
    memcpy(attr, &map, 4);
    u64 kp = (u64)(unsigned long)&key, vp = (u64)(unsigned long)&value;
    memcpy(attr + 8, &kp, 8);
    memcpy(attr + 16, &vp, 8);
    bpf(1, attr, sizeof attr);
    printf("eBPF on a Unix socket: attached %d, dump %d, counted %llu by a process without the map\n",
           a, dump, value);
    drain("received", sv[1]);
    close(sv[0]);
    close(sv[1]);
    close(map);
}

static struct sockaddr_in lo(unsigned short port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.family = AF_INET;
    a.port = (unsigned short)(port << 8 | port >> 8);
    a.addr = 0x0100007f;
    return a;
}

static unsigned short port_of(int fd) {
    struct sockaddr_in a;
    socklen_t l = sizeof a;
    getsockname(fd, &a, &l);
    return (unsigned short)(a.port << 8 | a.port >> 8);
}

static int listener(void) {
    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = lo(0);
    bind(l, &a, sizeof a);
    listen(l, 8);
    return l;
}

static int client(int l) {
    int c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = lo(port_of(l));
    connect(c, &a, sizeof a);
    return c;
}

/* Drops a TCP segment whose payload starts with `x` (one with none, a SYN
 * or an ACK, passes). */
static struct sock_filter tcp_no_x[9];
static void make_tcp_no_x(void) {
    tcp_no_x[0] = ins(LD_B_ABS, 0, 0, 12);     /* data offset */
    tcp_no_x[1] = ins(ALU_RSH_K, 0, 0, 4);
    tcp_no_x[2] = ins(ALU_LSH_K, 0, 0, 2);
    tcp_no_x[3] = ins(TAX, 0, 0, 0);           /* X = header length */
    tcp_no_x[4] = ins(LD_W_LEN, 0, 0, 0);
    tcp_no_x[5] = ins(JGT_X, 0, 2, 0);         /* no payload: keep */
    tcp_no_x[6] = ins(LD_B_IND, 0, 0, 0);
    tcp_no_x[7] = ins(JEQ_K, 1, 0, 'x');
    tcp_no_x[8] = ins(RET_K, 0, 0, 0xffff);
}

static void tcp(void) {
    struct sock_filter drop_x[10];
    memcpy(drop_x, tcp_no_x, sizeof tcp_no_x);
    drop_x[9] = ins(RET_K, 0, 0, 0);
    /* An accepted connection has its listener's filter and lock. */
    int l1 = listener();
    attach(l1, drop_x, 10);
    opt(l1, SOL_SOCKET, SO_LOCK_FILTER, 1);
    int c1 = client(l1);
    int a1 = accept(l1, 0, 0);
    socklen_t n = 0;
    struct sock_filter back[10];
    getsockopt(a1, SOL_SOCKET, SO_GET_FILTER, back, &n);
    printf("accepted: filter of %u, locked %d\n", n, get_int(a1, SOL_SOCKET, SO_LOCK_FILTER));
    /* ... which it keeps when its connection is dropped (AF_UNSPEC). */
    struct sockaddr_in unspec;
    memset(&unspec, 0, sizeof unspec);
    int dropped = connect(a1, &unspec, sizeof unspec) == 0 ? 0 : -errno;
    n = 0;
    getsockopt(a1, SOL_SOCKET, SO_GET_FILTER, back, &n);
    printf("dropped: %d, filter of %u, locked %d\n", dropped, n,
           get_int(a1, SOL_SOCKET, SO_LOCK_FILTER));
    /* Bytes it drops are held back, until it is taken off. */
    int l2 = listener();
    attach(l2, drop_x, 10);
    int c2 = client(l2);
    int a2 = accept(l2, 0, 0);
    send(c2, "xdata", 5, 0);
    struct pollfd p = {a2, POLLIN, 0};
    int ready = poll(&p, 1, 300);
    char buf[64];
    long r = recv(a2, buf, sizeof buf, MSG_DONTWAIT);
    int e = r < 0 ? -errno : 0;
    int off = opt(a2, SOL_SOCKET, SO_DETACH_FILTER, 0);
    p.revents = 0;
    int later = poll(&p, 1, 3000);
    r = recv(a2, buf, sizeof buf - 1, 0);
    buf[r > 0 ? r : 0] = 0;
    printf("held back: ready %d, receive %d; taken off %d: ready %d, got %s\n", ready, e, off,
           later, buf);
    /* Bytes it trims are read in pieces. */
    int l3 = listener();
    struct sock_filter three[5] = {
        ins(LD_B_ABS, 0, 0, 12), ins(ALU_RSH_K, 0, 0, 4), ins(ALU_LSH_K, 0, 0, 2),
        ins(ALU_ADD_K, 0, 0, 3), ins(RET_A, 0, 0, 0),
    };
    attach(l3, three, 5);
    int c3 = client(l3);
    int a3 = accept(l3, 0, 0);
    send(c3, "abcdefgh", 8, 0);
    printf("trimmed:");
    int total = 0;
    while (total < 8) {
        long got = recv(a3, buf, sizeof buf - 1, 0);
        if (got <= 0) break;
        buf[got] = 0;
        printf(" %s", buf);
        total += (int)got;
    }
    printf("\n");
    fflush(0);
    int fds[] = {l1, c1, a1, l2, c2, a2, l3, c3, a3};
    for (unsigned i = 0; i < sizeof fds / sizeof *fds; i++) close(fds[i]);
}

/* A listener's filter that drops SYNs. */
static void syn(void) {
    struct sock_filter drop[1] = {ins(RET_K, 0, 0, 0)};
    int l = listener();
    attach(l, drop, 1);
    struct sockaddr_in to = lo(port_of(l));
    int c = socket(AF_INET, SOCK_STREAM, 0);
    fcntl(c, F_SETFL, fcntl(c, F_GETFL) | O_NONBLOCK);
    double start = now();
    int first = connect(c, &to, sizeof to) == 0 ? 0 : -errno;
    int again = connect(c, &to, sizeof to) == 0 ? 0 : -errno;
    struct pollfd p = {c, POLLOUT, 0};
    int held = poll(&p, 1, 1500);
    opt(l, SOL_SOCKET, SO_DETACH_FILTER, 0);
    p.revents = 0;
    int through = poll(&p, 1, 5000);
    double at = now() - start;
    int a = accept(l, 0, 0);
    /* SYNs go out a second apart: the third at two seconds. Not before it
     * (the filter came off at 1.5 s), and not as late as the fourth, at
     * three; the time between allows for a loaded host's late wake. */
    printf("SYN dropped: connect %d, again %d, writable %d; taken off: writable %d at the third SYN %d, "
           "error %d, accepted %d\n",
           first, again, held, through, at > 1.8 && at < 2.95, get_int(c, SOL_SOCKET, SO_ERROR),
           a >= 0);
    if (!(at > 1.8 && at < 2.95)) dprintf(2, "SYN dropped: writable after %.3f s\n", at);
    fflush(0);
    close(a);
    close(c);
    /* A connect that waits: its send timeout, then TCP_SYNCNT's end. */
    attach(l, drop, 1);
    c = socket(AF_INET, SOCK_STREAM, 0);
    struct timeval tv = {1, 0};
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    start = now();
    int timed = connect(c, &to, sizeof to) == 0 ? 0 : -errno;
    double waited = now() - start;
    /* Not before the second, and not as late as twice it or TCP_SYNCNT's
     * end; the time between allows for a loaded host's late wake. */
    printf("waiting: timed out %d after a second %d\n", timed, waited > 0.8 && waited < 1.95);
    if (!(waited > 0.8 && waited < 1.95)) dprintf(2, "waiting: timed out after %.3f s\n", waited);
    close(c);
    c = socket(AF_INET, SOCK_STREAM, 0);
    int syncnt = get_int(c, IPPROTO_TCP, TCP_SYNCNT);
    int zero = opt(c, IPPROTO_TCP, TCP_SYNCNT, 0);
    int one = opt(c, IPPROTO_TCP, TCP_SYNCNT, 1);
    start = now();
    int gave_up = connect(c, &to, sizeof to) == 0 ? 0 : -errno;
    waited = now() - start;
    printf("TCP_SYNCNT %d, 0 %d, 1 %d reads %d: connect %d after 7 seconds %d\n", syncnt, zero, one,
           get_int(c, IPPROTO_TCP, TCP_SYNCNT), gave_up, waited > 6.5 && waited < 8);
    fflush(0);
    close(c);
    close(l);
}

/* UDP: the IP and UDP headers, drops, trims, eBPF. */
static void udp(void) {
    int r = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in at = lo(0);
    bind(r, &at, sizeof at);
    unsigned short port = port_of(r);
    at = lo(port);
    /* Keeps all but a datagram to this port whose payload starts with
       `x`; the IP protocol read from the network header. */
    struct sock_filter g[8] = {
        ins(LD_B_ABS, 0, 0, SKF_NET_OFF + 9),
        ins(JEQ_K, 0, 5, 17),
        ins(LD_H_ABS, 0, 0, 2),
        ins(JEQ_K, 0, 3, port),
        ins(LD_B_ABS, 0, 0, 8),
        ins(JEQ_K, 0, 1, 'x'),
        ins(RET_K, 0, 0, 0),
        ins(RET_K, 0, 0, 0xffff),
    };
    printf("UDP: attached %d\n", attach(r, g, 8));
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    const char *words[] = {"x1", "k1", "x2", "k2"};
    for (int i = 0; i < 4; i++) sendto(s, words[i], 2, 0, &at, sizeof at);
    drain("UDP", r);
    sendto(s, "x3", 2, 0, &at, sizeof at);
    struct pollfd p = {r, POLLIN, 0};
    int ready = poll(&p, 1, 200);
    char buf[64];
    int gone = recv(r, buf, sizeof buf, MSG_DONTWAIT) < 0 ? -errno : 0;
    printf("UDP dropped: ready %d, receive %d\n", ready, gone);
    struct sock_filter eleven[1] = {ins(RET_K, 0, 0, 11)};
    attach(r, eleven, 1);
    sendto(s, "abcdef", 6, 0, &at, sizeof at);
    struct iovec v = {buf, sizeof buf};
    struct msghdr m = {0, 0, &v, 1, 0, 0, 0};
    long n = recvmsg(r, &m, 0);
    buf[n > 0 ? n : 0] = 0;
    printf("UDP trimmed: %ld bytes %s, truncated %d\n", n, buf, (m.flags & MSG_TRUNC) != 0);
    /* eBPF: the protocol (in network byte order) and the device. */
    u64 prog[] = {
        ebpf(0x61, 2, 1, 16, 0), ebpf(0x55, 2, 0, 5, 0x0008), /* protocol: ETH_P_IP */
        ebpf(0x61, 2, 1, 40, 0), ebpf(0x55, 2, 0, 3, 1),       /* ifindex: lo */
        ebpf(0x62, 1, 0, 48, 7),                               /* cb[0] = 7 */
        ebpf(0x61, 0, 1, 0, 0), ebpf(0x95, 0, 0, 0, 0),        /* r0 = len */
        ebpf(0xb7, 0, 0, 0, 0), ebpf(0x95, 0, 0, 0, 0),
    };
    int pf = load(prog, sizeof prog / 8);
    u64 data[] = {ebpf(0x61, 0, 1, 76, 0), ebpf(0x95, 0, 0, 0, 0)};
    int refused = load(data, 2);
    int a = setsockopt(r, SOL_SOCKET, SO_ATTACH_BPF, &pf, 4) == 0 ? 0 : -errno;
    sendto(s, "e1", 2, 0, &at, sizeof at);
    printf("UDP eBPF: attached %d, reading data refused %d\n", a, refused);
    drain("UDP eBPF", r);
    /* eBPF's packet loads (BPF_ABS): the payload's first byte. */
    u64 abs[] = {
        ebpf(0xbf, 6, 1, 0, 0), ebpf(0x30, 0, 0, 0, 8),         /* r6 = ctx; r0 = data[8] */
        ebpf(0x15, 0, 0, 2, 'x'),                               /* if r0 == 'x' drop */
        ebpf(0xb7, 0, 0, 0, 0xffff), ebpf(0x95, 0, 0, 0, 0),
        ebpf(0xb7, 0, 0, 0, 0), ebpf(0x95, 0, 0, 0, 0),
    };
    int pa = load(abs, sizeof abs / 8);
    setsockopt(r, SOL_SOCKET, SO_ATTACH_BPF, &pa, 4);
    sendto(s, "x9", 2, 0, &at, sizeof at);
    sendto(s, "k9", 2, 0, &at, sizeof at);
    drain("UDP eBPF packet loads", r);
    close(pa);
    close(pf);
    close(r);
    close(s);
}

/* Netlink: the kernel's replies through the socket's filter. */
static void netlink(void) {
    int s = socket(AF_NETLINK, SOCK_RAW, 0);
    struct sock_filter drop[1] = {ins(RET_K, 0, 0, 0)};
    attach(s, drop, 1);
    unsigned char req[32];
    memset(req, 0, sizeof req);
    unsigned len = 32;
    unsigned short type = 18, flags = 0x301; /* RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP */
    memcpy(req, &len, 4);
    memcpy(req + 4, &type, 2);
    memcpy(req + 6, &flags, 2);
    send(s, req, sizeof req, 0);
    char buf[16384];
    int none = recv(s, buf, sizeof buf, MSG_DONTWAIT) < 0 ? -errno : 0;
    /* Only NLMSG_DONE (3, little-endian: 0x0300 loaded as network order). */
    struct sock_filter done[4] = {
        ins(LD_H_ABS, 0, 0, 4), ins(JEQ_K, 0, 1, 0x0300), ins(RET_K, 0, 0, 0xffff),
        ins(RET_K, 0, 0, 0),
    };
    attach(s, done, 4);
    send(s, req, sizeof req, 0);
    long n = recv(s, buf, sizeof buf, MSG_DONTWAIT);
    unsigned short t = 0;
    if (n >= 6) memcpy(&t, buf + 4, 2);
    int after = recv(s, buf, sizeof buf, MSG_DONTWAIT) < 0 ? -errno : 0;
    printf("netlink: all dropped %d; only the end: type %u, then %d\n", none, t, after);
    fflush(0);
    close(s);
}

/* A connection from a process of the Mac's (the test's) to a listener
 * whose filter drops SYNs: not accepted while it drops them, accepted
 * (with what was sent) once it is taken off. */
static void from_the_mac(void) {
    struct sock_filter drop[1] = {ins(RET_K, 0, 0, 0)};
    int l = listener();
    attach(l, drop, 1);
    printf("port %u\n", port_of(l));
    fflush(0);
    fcntl(l, F_SETFL, fcntl(l, F_GETFL) | O_NONBLOCK);
    double start = now();
    int taken = 0, e = 0;
    while (now() - start < 1.5) {
        int a = accept(l, 0, 0);
        if (a >= 0) {
            taken++;
            close(a);
        }
        e = errno;
        poll(0, 0, 50);
    }
    printf("held: accepted %d, %d\n", taken, -e);
    fflush(0);
    opt(l, SOL_SOCKET, SO_DETACH_FILTER, 0);
    fcntl(l, F_SETFL, fcntl(l, F_GETFL) & ~O_NONBLOCK);
    struct sockaddr_in peer;
    socklen_t pl = sizeof peer;
    int a = accept(l, &peer, &pl);
    char buf[16];
    long n = recv(a, buf, sizeof buf - 1, 0);
    buf[n > 0 ? n : 0] = 0;
    unsigned char *ip = (unsigned char *)&peer.addr;
    printf("taken off: accepted from %u.%u.%u.%u, got %s\n", ip[0], ip[1], ip[2], ip[3], buf);
    fflush(0);
}

int main(int argc, char **argv) {
    make_no_x();
    make_tcp_no_x();
    if (argc > 1 && strcmp(argv[1], "mac") == 0) {
        from_the_mac();
        return 0;
    }
    if (argc > 3 && strcmp(argv[1], "exec") == 0) {
        exec_image(number(argv[2]), number(argv[3]));
        return 0;
    }
    options();
    forked();
    gone();
    exec_kept(argv[0]);
    passed();
    counted();
    tcp();
    udp();
    syn();
    netlink();
    return 0;
}
