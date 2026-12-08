/* A Wayland client on the wire protocol itself, as libwayland speaks it:
 * it connects to `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY`, binds the
 * compositor, shared memory, the shell and the seat, makes a toplevel
 * titled by its first argument, and once the toplevel is configured draws
 * it from a pool of a memfd (passed with SCM_RIGHTS): 64x48 pixels of
 * 0xff2080c0, then, the memfd and the pool grown to 3 MiB, a second buffer
 * of 0xff40c020 at 2.5 MiB, past the file's first 2 MiB (fwe's store keeps
 * a file's data in extents, the first of which is sized as the file first
 * holds data), which is the one shown. It says
 * "drawn", then reports each key ("key CODE 1|0"), answers pings, and ends
 * when asked to close ("closed"). Given a user id second, it becomes that
 * user (and group) before it connects, as a program run as another user
 * of the session's is.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

struct iovec {
    void *iov_base;
    unsigned long iov_len;
};
struct msghdr {
    void *msg_name;
    unsigned msg_namelen;
    struct iovec *msg_iov;
    unsigned long msg_iovlen;
    void *msg_control;
    unsigned long msg_controllen;
    int msg_flags;
};
struct cmsghdr {
    unsigned long cmsg_len;
    int cmsg_level, cmsg_type;
};
struct sockaddr_un {
    unsigned short sun_family;
    char sun_path[108];
};

int socket(int domain, int type, int proto);
int connect(int fd, const void *addr, unsigned len);
long sendmsg(int sock, const struct msghdr *m, int flags);
long recvmsg(int sock, struct msghdr *m, int flags);
int memfd_create(const char *name, unsigned flags);
int ftruncate(int fd, long len);
void *mmap(void *at, unsigned long len, int prot, int flags, int fd, long off);
int close(int fd);
char *getenv(const char *name);
int printf(const char *fmt, ...);
int snprintf(char *s, unsigned long n, const char *fmt, ...);
int fflush(void *f);
unsigned long strlen(const char *s);
int strcmp(const char *a, const char *b);
void *memcpy(void *d, const void *s, unsigned long n);
void *memset(void *d, int c, unsigned long n);
void exit(int status);
int setgid(unsigned gid);
int setuid(unsigned uid);
long strtol(const char *s, char **end, int base);

#define AF_UNIX 1
#define SOCK_STREAM 1
#define SOL_SOCKET 1
#define SCM_RIGHTS 1
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_SHARED 1
#define MAP_FAILED ((void *)-1)
#define MFD_CLOEXEC 1

#define WIDTH 64
#define HEIGHT 48
#define COLOUR 0xff2080c0u
#define COLOUR_B 0xff40c020u
#define GROWN (3u << 20)
#define AT_B (5u << 19)

/* The objects' ids, the client's to choose. */
enum {
    DISPLAY = 1,
    REGISTRY,
    SYNC,
    COMPOSITOR,
    SHM,
    WM_BASE,
    SEAT,
    SURFACE,
    XDG_SURFACE,
    TOPLEVEL,
    KEYBOARD,
    POOL,
    BUFFER_A,
    BUFFER_B,
};

static int sock;

static void fail(const char *what) {
    printf("failed: %s\n", what);
    fflush(0);
    exit(1);
}

/* A request being built: words, and a descriptor to pass with it. */
static unsigned msg[256];
static int words, pass_fd = -1;

static void begin(unsigned object, unsigned opcode) {
    msg[0] = object;
    msg[1] = opcode;
    words = 2;
}

static void put(unsigned w) {
    msg[words++] = w;
}

static void put_string(const char *s) {
    unsigned n = strlen(s) + 1;
    put(n);
    memset(&msg[words], 0, (n + 3) & ~3u);
    memcpy(&msg[words], s, n);
    words += (n + 3) / 4;
}

static void send_msg(void) {
    msg[1] |= (unsigned)(words * 4) << 16;
    struct iovec iov = {msg, (unsigned long)words * 4};
    struct msghdr m = {0, 0, &iov, 1, 0, 0, 0};
    unsigned long ctl[3];
    if (pass_fd >= 0) {
        struct cmsghdr *c = (struct cmsghdr *)ctl;
        c->cmsg_len = sizeof(struct cmsghdr) + sizeof(int);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        memcpy(c + 1, &pass_fd, sizeof(int));
        m.msg_control = ctl;
        m.msg_controllen = sizeof ctl;
    }
    if (sendmsg(sock, &m, 0) != words * 4)
        fail("sendmsg");
    pass_fd = -1;
}

/* Received bytes not yet taken as events. */
static unsigned char in[65536];
static unsigned have;

static void receive(void) {
    unsigned long ctl[16];
    struct iovec iov = {in + have, sizeof in - have};
    struct msghdr m = {0, 0, &iov, 1, ctl, sizeof ctl, 0};
    long n = recvmsg(sock, &m, 0);
    if (n <= 0)
        fail("the compositor closed the connection");
    have += n;
    /* Descriptors (the keymap's) are closed: this client reads none. */
    if (m.msg_controllen >= sizeof(struct cmsghdr)) {
        struct cmsghdr *c = (struct cmsghdr *)ctl;
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
            int fd;
            memcpy(&fd, c + 1, sizeof fd);
            close(fd);
        }
    }
}

/* The next event: its object, opcode, and argument words. */
static unsigned ev_object, ev_opcode, ev_args[1024];

static void next_event(void) {
    for (;;) {
        if (have >= 8) {
            unsigned head[2];
            memcpy(head, in, 8);
            unsigned size = head[1] >> 16;
            if (size < 8 || size > sizeof in)
                fail("a malformed event");
            if (have >= size) {
                ev_object = head[0];
                ev_opcode = head[1] & 0xffff;
                memcpy(ev_args, in + 8, size - 8);
                memcpy(in, in + size, have - size);
                have -= size;
                return;
            }
        }
        receive();
    }
}

/* The interface string an event's argument at word `at` holds. */
static const char *string_at(unsigned at) {
    return (const char *)&ev_args[at + 1];
}

static void bind(unsigned name, const char *interface, unsigned version, unsigned id) {
    begin(REGISTRY, 0);
    put(name);
    put_string(interface);
    put(version);
    put(id);
    send_msg();
}

/* A shared-memory buffer of the pool at `offset`, attached and shown. */
static void show(unsigned buffer, unsigned offset) {
    begin(POOL, 0); /* create_buffer */
    put(buffer);
    put(offset);
    put(WIDTH);
    put(HEIGHT);
    put(WIDTH * 4);
    put(0); /* ARGB8888 */
    send_msg();
    begin(SURFACE, 1); /* attach */
    put(buffer);
    put(0);
    put(0);
    send_msg();
    begin(SURFACE, 6); /* commit */
    send_msg();
}

int main(int argc, char **argv) {
    const char *title = argc > 1 ? argv[1] : "wlclient";
    const char *dir = getenv("XDG_RUNTIME_DIR");
    const char *name = getenv("WAYLAND_DISPLAY");
    if (!dir)
        fail("XDG_RUNTIME_DIR is not set");
    if (argc > 2) {
        unsigned id = (unsigned)strtol(argv[2], 0, 10);
        if (setgid(id) != 0 || setuid(id) != 0)
            fail("setuid");
    }
    struct sockaddr_un addr = {AF_UNIX, {0}};
    snprintf(addr.sun_path, sizeof addr.sun_path, "%s/%s", dir, name ? name : "wayland-0");
    sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock < 0 || connect(sock, &addr, sizeof addr) != 0)
        fail("connect");

    begin(DISPLAY, 1); /* get_registry */
    put(REGISTRY);
    send_msg();
    begin(DISPLAY, 0); /* sync */
    put(SYNC);
    send_msg();
    int bound = 0;
    for (;;) {
        next_event();
        if (ev_object == SYNC)
            break;
        if (ev_object == REGISTRY && ev_opcode == 0) {
            const char *iface = string_at(1);
            unsigned gname = ev_args[0];
            if (!strcmp(iface, "wl_compositor"))
                bind(gname, iface, 4, COMPOSITOR), bound++;
            else if (!strcmp(iface, "wl_shm"))
                bind(gname, iface, 1, SHM), bound++;
            else if (!strcmp(iface, "xdg_wm_base"))
                bind(gname, iface, 1, WM_BASE), bound++;
            else if (!strcmp(iface, "wl_seat"))
                bind(gname, iface, 5, SEAT), bound++;
        }
    }
    if (bound != 4)
        fail("the compositor lacks a global this client binds");

    begin(COMPOSITOR, 0); /* create_surface */
    put(SURFACE);
    send_msg();
    begin(WM_BASE, 2); /* get_xdg_surface */
    put(XDG_SURFACE);
    put(SURFACE);
    send_msg();
    begin(XDG_SURFACE, 1); /* get_toplevel */
    put(TOPLEVEL);
    send_msg();
    begin(TOPLEVEL, 2); /* set_title */
    put_string(title);
    send_msg();
    begin(SEAT, 1); /* get_keyboard */
    put(KEYBOARD);
    send_msg();
    begin(SURFACE, 6); /* commit */
    send_msg();

    unsigned frame = WIDTH * HEIGHT * 4;
    int fd = memfd_create("wl_shm", MFD_CLOEXEC);
    if (fd < 0 || ftruncate(fd, frame) != 0)
        fail("memfd");
    unsigned *pixels = mmap(0, frame, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (pixels == MAP_FAILED)
        fail("mmap");
    for (unsigned i = 0; i < WIDTH * HEIGHT; i++)
        pixels[i] = COLOUR;

    int drawn = 0;
    for (;;) {
        next_event();
        if (ev_object == WM_BASE && ev_opcode == 0) { /* ping */
            begin(WM_BASE, 3);
            put(ev_args[0]);
            send_msg();
        } else if (ev_object == XDG_SURFACE && ev_opcode == 0) { /* configure */
            begin(XDG_SURFACE, 4); /* ack_configure */
            put(ev_args[0]);
            send_msg();
            if (!drawn) {
                /* A pool of one frame, then grown to two, the second shown. */
                begin(SHM, 0); /* create_pool */
                put(POOL);
                put(frame);
                pass_fd = fd;
                send_msg();
                show(BUFFER_A, 0);
                if (ftruncate(fd, GROWN) != 0)
                    fail("ftruncate");
                unsigned char *grown =
                    mmap(0, GROWN, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
                if (grown == MAP_FAILED)
                    fail("mmap");
                unsigned *b = (unsigned *)(grown + AT_B);
                for (unsigned i = 0; i < WIDTH * HEIGHT; i++)
                    b[i] = COLOUR_B;
                begin(POOL, 2); /* resize */
                put(GROWN);
                send_msg();
                show(BUFFER_B, AT_B);
                drawn = 1;
                printf("drawn\n");
                fflush(0);
            }
        } else if (ev_object == KEYBOARD && ev_opcode == 3) { /* key */
            printf("key %u %u\n", ev_args[2], ev_args[3]);
            fflush(0);
        } else if (ev_object == TOPLEVEL && ev_opcode == 1) { /* close */
            printf("closed\n");
            fflush(0);
            return 0;
        } else if (ev_object == DISPLAY && ev_opcode == 0) { /* error */
            printf("protocol error %u on object %u: %s\n", ev_args[1], ev_args[0], string_at(2));
            fflush(0);
            return 1;
        }
    }
}
