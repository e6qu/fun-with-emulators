/* A reply to a datagram that a DNAT rule sent elsewhere comes from the
 * address it was sent to, as Linux's conntrack undoes the DNAT on it:
 * Docker's embedded resolver, which its rules move from 127.0.0.11:53 to
 * a port of its own, and musl's resolver, which takes a reply only from
 * the server it asked. Run in a network namespace whose rules move UDP
 * to 127.0.0.11:53 to 127.0.0.11:5353: a server there answers a client
 * that sent to port 53, and a client that connected there.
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

int socket(int domain, int type, int proto);
int bind(int fd, const void *addr, socklen_t len);
int connect(int fd, const void *addr, socklen_t len);
long sendto(int fd, const void *buf, size_t n, int flags, const void *to, socklen_t len);
long recvfrom(int fd, void *buf, size_t n, int flags, void *from, socklen_t *len);
long send(int fd, const void *buf, size_t n, int flags);
int printf(const char *fmt, ...);
int fflush(void *f);
void *memset(void *s, int c, size_t n);
int *__errno_location(void);
#define errno (*__errno_location())

#define AF_INET 2
#define SOCK_DGRAM 2

static unsigned short htons(unsigned short p) { return (unsigned short)(p << 8 | p >> 8); }

static struct sockaddr_in at(unsigned short port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.family = AF_INET;
    a.port = htons(port);
    a.addr = 127 | 11u << 24;
    return a;
}

/* The server answers what it got; the client tells where the answer came
 * from. */
static void exchange(const char *what, int server, int client, int connected) {
    struct sockaddr_in to = at(53), from;
    socklen_t fl = sizeof from;
    char buf[8];
    long sent = connected ? send(client, "q", 1, 0) : sendto(client, "q", 1, 0, &to, sizeof to);
    long got = recvfrom(server, buf, sizeof buf, 0, &from, &fl);
    sendto(server, "a", 1, 0, &from, fl);
    fl = sizeof from;
    memset(&from, 0, sizeof from);
    long back = recvfrom(client, buf, sizeof buf, 0, &from, &fl);
    unsigned char *a = (unsigned char *)&from.addr;
    printf("%s: sent %ld, served %ld, answered %ld from %u.%u.%u.%u:%u\n", what, sent, got, back,
           a[0], a[1], a[2], a[3], htons(from.port));
    fflush(0);
}

int main(void) {
    int server = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in there = at(5353);
    if (bind(server, &there, sizeof there) != 0) {
        printf("bind: %d\n", errno);
        return 1;
    }
    exchange("sent to", server, socket(AF_INET, SOCK_DGRAM, 0), 0);
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = at(53);
    connect(c, &to, sizeof to);
    exchange("connected", server, c, 1);
    return 0;
}
