/* A directory of an overlay, opened by one process and sent to another
 * over a Unix socket (SCM_RIGHTS), as runsc's gofer sends the container's
 * root to its Sentry: the receiver's lookups relative to it find the files
 * of every layer, not those of one. The receiver was forked before the
 * overlay was mounted, in a mount namespace of its own, so it holds the
 * directory only through the descriptor it received. The layers are on a
 * tmpfs, or with `host`, in the root's own directories. */
typedef long ssize_t;
typedef unsigned long size_t;

struct iovec { void *base; size_t len; };
struct msghdr {
    void *name; unsigned namelen; struct iovec *iov; size_t iovlen;
    void *control; size_t controllen; int flags;
};

int fork(void);
int socketpair(int domain, int type, int protocol, int fds[2]);
ssize_t sendmsg(int fd, const struct msghdr *m, int flags);
ssize_t recvmsg(int fd, struct msghdr *m, int flags);
ssize_t read(int fd, void *buf, size_t n);
ssize_t write(int fd, const void *buf, size_t n);
int open(const char *path, int flags, ...);
int openat(int dirfd, const char *path, int flags, ...);
int close(int fd);
int unshare(int flags);
unsigned getuid(void);
int mount(const char *src, const char *target, const char *type, unsigned long flags, const void *data);
int mkdir(const char *path, unsigned mode);
int waitpid(int pid, int *status, int options);
int printf(const char *format, ...);
int snprintf(char *s, size_t n, const char *format, ...);
void *memcpy(void *d, const void *s, size_t n);
void _exit(int status);
int *__errno_location(void);

#define CLONE_NEWNS 0x20000
#define CLONE_NEWUSER 0x10000000
#define MS_REC 0x4000
#define MS_PRIVATE 0x40000
#define O_WRONLY 1
#define O_CREAT 0x40
#define O_DIRECTORY 0x4000
#define O_PATH 0x200000
#define AF_UNIX 1
#define SOCK_STREAM 1

/* Write `text` to a new file at `path`. */
static void put(const char *path, const char *text, size_t n) {
    int fd = open(path, O_WRONLY | O_CREAT, 0644);
    write(fd, text, n);
    close(fd);
}

/* What reading `name` relative to `dir` gives: its text, or the errno. */
static void show(int dir, const char *name) {
    char buf[32] = {0}, line[96];
    int fd = openat(dir, name, 0);
    int n;
    if (fd < 0) {
        n = snprintf(line, sizeof line, "%s: errno %d\n", name, *__errno_location());
    } else {
        ssize_t got = read(fd, buf, sizeof buf - 1);
        close(fd);
        n = snprintf(line, sizeof line, "%s: %s\n", name, got > 0 ? buf : "(empty)");
    }
    write(1, line, n);
}

/* Receive one descriptor on `s`. */
static int receive(int s) {
    char c, ctl[24];
    struct iovec iov = {&c, 1};
    struct msghdr m = {0, 0, &iov, 1, ctl, sizeof ctl, 0};
    if (recvmsg(s, &m, 0) != 1) return -1;
    int fd;
    memcpy(&fd, ctl + 16, 4);
    return fd;
}

/* Send descriptor `fd` on `s`. */
static void send_fd(int s, int fd) {
    char c = 'f';
    char ctl[24] = {0};
    unsigned long len = 20;
    int level = 1, type = 1; /* SOL_SOCKET, SCM_RIGHTS */
    memcpy(ctl, &len, 8);
    memcpy(ctl + 8, &level, 4);
    memcpy(ctl + 12, &type, 4);
    memcpy(ctl + 16, &fd, 4);
    struct iovec iov = {&c, 1};
    struct msghdr m = {0, 0, &iov, 1, ctl, sizeof ctl, 0};
    sendmsg(s, &m, 0);
}

int strcmp(const char *a, const char *b);

int main(int argc, char **argv) {
    int host = argc > 1 && strcmp(argv[1], "host") == 0;
    int s[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, s);
    int child = fork();
    if (child == 0) {
        close(s[0]);
        const char *how[] = {"received as a directory:\n", "received O_PATH:\n"};
        for (int i = 0; i < 2; i++) {
            int dir = receive(s[1]);
            if (dir < 0) _exit(1);
            write(1, how[i], i ? 17 : 25);
            show(dir, "lower-file");
            show(dir, "upper-file");
            close(dir);
        }
        _exit(0);
    }
    close(s[1]);
    if (unshare(CLONE_NEWNS | (getuid() ? CLONE_NEWUSER : 0)) != 0) return 2;
    mount("none", "/", 0, MS_REC | MS_PRIVATE, 0);
    mkdir("/tmp", 01777);
    mkdir("/tmp/ovlpass", 0755);
    if (!host && mount("tmpfs", "/tmp/ovlpass", "tmpfs", 0, 0) != 0) return 3;
    const char *dirs[] = {"/tmp/ovlpass/lower", "/tmp/ovlpass/upper", "/tmp/ovlpass/work",
                          "/tmp/ovlpass/merged"};
    for (int i = 0; i < 4; i++) mkdir(dirs[i], 0755);
    put("/tmp/ovlpass/lower/lower-file", "from the lower layer", 20);
    put("/tmp/ovlpass/upper/upper-file", "from the upper layer", 20);
    if (mount("overlay", "/tmp/ovlpass/merged", "overlay", 0,
              "lowerdir=/tmp/ovlpass/lower,upperdir=/tmp/ovlpass/upper,workdir=/tmp/ovlpass/work") !=
        0) {
        printf("overlay: errno %d\n", *__errno_location());
        return 4;
    }
    int fd = open("/tmp/ovlpass/merged", O_DIRECTORY);
    send_fd(s[0], fd);
    close(fd);
    fd = open("/tmp/ovlpass/merged", O_PATH | O_DIRECTORY);
    send_fd(s[0], fd);
    close(fd);
    close(s[0]);
    int status;
    waitpid(child, &status, 0);
    printf("receiver exited: %d\n", status >> 8);
    return 0;
}
