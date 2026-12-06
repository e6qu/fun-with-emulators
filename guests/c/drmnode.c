/* The GPU's DRM device, as libdrm finds and asks it: `/dev/dri` listed,
 * its nodes' numbers, their device in `/sys` through
 * `/sys/dev/char/MAJOR:MINOR` (the `drm` directory there, the bus its
 * `subsystem` names, the device's own directory by `realpath`, one for
 * both nodes, its driver, its `uevent` that libdrm takes a platform
 * device's names from, a node's `uevent`), `/sys/class/drm`; the render
 * node's ioctls (the driver's version and name, its capabilities, a buffer call
 * it has not, a primary node's call it refuses) and the primary node's
 * (the device's unique name, a magic number, a master the display holds,
 * a modesetting call the driver has not); the render node and
 * `/dev/full` sent to another process (`SCM_RIGHTS`, as Xwayland sends its
 * render node to an X client that asks for it with DRI3), which takes
 * them for what they are; and the driconf file naming Mesa's driver for
 * the nodes' kernel driver. Each line says what was found. Run as root.
 *
 * Built freestanding against glibc's shared library (no system headers),
 * as the other kernel-interface guests. */

#include "kapi.h"

char *realpath(const char *path, char *resolved);

#define SYS_getdents64 61
#define SYS_readlinkat 78
#define SYS_newfstatat 79
#define SYS_fstat 80
#define AT_FDCWD -100
#define S_IFMT 0170000
#define S_IFCHR 0020000
#define EOPNOTSUPP 95
#define EINVAL 22
#define EBUSY 16
#define ENOSPC 28
#define AF_UNIX 1
#define SOCK_STREAM 1
#define SOL_SOCKET 1
#define SCM_RIGHTS 1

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
int socketpair(int domain, int type, int protocol, int fds[2]);
ssize_t sendmsg(int fd, const struct msghdr *m, int flags);
ssize_t recvmsg(int fd, struct msghdr *m, int flags);

/* arm64's `struct stat`, as far as the test reads it. */
struct kstat {
    unsigned long dev, ino;
    unsigned mode, nlink, uid, gid;
    unsigned long rdev, pad;
    long size;
    char rest[72];
};

static unsigned major_of(unsigned long d) { return ((d >> 8) & 0xfff) | ((d >> 32) & ~0xfffu); }
static unsigned minor_of(unsigned long d) { return (d & 0xff) | ((d >> 12) & ~0xffu); }

static void describe(const char *what, long r, const struct kstat *st) {
    if (r != 0)
        printf("%s: errno %d\n", what, errno);
    else
        printf("%s: %s %u:%u\n", what, (st->mode & S_IFMT) == S_IFCHR ? "char" : "not char",
               major_of(st->rdev), minor_of(st->rdev));
}

/* `s` appended to the name list `d` (of 1024 bytes). */
static void strcpy_into(char *d, const char *s) {
    size_t n = strlen(d);
    while (*s && n < 1023) d[n++] = *s++;
    d[n] = 0;
}

/* Whether `needle` is in `hay`. */
static int contains(const char *hay, const char *needle) {
    size_t n = strlen(needle);
    for (; *hay; hay++)
        if (!strncmp(hay, needle, n)) return 1;
    return 0;
}

/* The last `c` in `s`, or none. */
static const char *strrchr_of(const char *s, int c) {
    const char *r = 0;
    for (; *s; s++)
        if (*s == c) r = s;
    return r;
}

/* File `path`'s text, its lines joined by spaces. */
static void show_file(const char *what, const char *path) {
    char text[256] = "";
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    long n = fd >= 0 ? read(fd, text, sizeof text - 1) : -1;
    if (fd >= 0) close(fd);
    if (n > 0) text[n] = 0;
    for (char *c = text; *c; c++)
        if (*c == '\n') *c = ' ';
    printf("%s: %s\n", what, text);
}

/* The names in directory `path` other than `.` and `..`, in order,
 * space-separated. */
static void list(const char *what, const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        printf("%s: errno %d\n", what, errno);
        return;
    }
    char buf[4096], found[8][64];
    int count = 0;
    long n;
    while ((n = syscall(SYS_getdents64, fd, buf, sizeof buf)) > 0) {
        for (long at = 0; at < n;) {
            unsigned short reclen = *(unsigned short *)(buf + at + 16);
            const char *name = buf + at + 19;
            if (strcmp(name, ".") && strcmp(name, "..") && count < 8)
                snprintf(found[count++], sizeof found[0], "%s", name);
            at += reclen;
        }
    }
    close(fd);
    for (int i = 1; i < count; i++)
        for (int j = i; j > 0 && strcmp(found[j - 1], found[j]) > 0; j--) {
            char t[64];
            memcpy(t, found[j], sizeof t);
            memcpy(found[j], found[j - 1], sizeof t);
            memcpy(found[j - 1], t, sizeof t);
        }
    char names[1024] = "";
    for (int i = 0; i < count; i++) {
        if (names[0]) strcpy_into(names, " ");
        strcpy_into(names, found[i]);
    }
    printf("%s: %s\n", what, names);
}

/* `struct drm_version`, `struct drm_get_cap`, `struct drm_prime_handle`. */
struct drm_version {
    int major, minor, patch;
    size_t name_len;
    char *name;
    size_t date_len;
    char *date;
    size_t desc_len;
    char *desc;
};
struct drm_get_cap {
    unsigned long capability, value;
};
struct drm_prime_handle {
    unsigned handle, flags;
    int fd;
};
#define DRM_IOCTL_VERSION 0xc0406400ul
#define DRM_IOCTL_GET_CAP 0xc010640cul
#define DRM_IOCTL_PRIME_FD_TO_HANDLE 0xc00c642eul
#define DRM_IOCTL_GET_UNIQUE 0xc0106401ul
#define DRM_IOCTL_GET_MAGIC 0x80046402ul
#define DRM_IOCTL_SET_MASTER 0x641eul
#define DRM_IOCTL_MODE_GETRESOURCES 0xc04064a0ul
#define DRM_CAP_PRIME 0x5
#define DRM_CAP_TIMESTAMP_MONOTONIC 0x6

static unsigned long cap(int fd, unsigned long which) {
    struct drm_get_cap c = {which, 99};
    if (ioctl(fd, DRM_IOCTL_GET_CAP, &c) != 0) return 1000 + errno;
    return c.value;
}

/* The render node `node` and `/dev/full` sent to a fork child, which
 * receives them at numbers of its own and asks the node the driver's
 * name and writes to `/dev/full`. */
static void sent(int node) {
    int full = open("/dev/full", O_WRONLY | O_CLOEXEC);
    int s[2];
    if (full < 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, s) != 0) {
        printf("sent: errno %d\n", errno);
        return;
    }
    fflush(0);
    pid_t child = fork();
    if (child == 0) {
        close(s[0]);
        char byte;
        struct iovec iov = {&byte, 1};
        unsigned long ctl[4] = {0};
        struct msghdr m = {0, 0, &iov, 1, ctl, sizeof ctl, 0};
        if (recvmsg(s[1], &m, 0) != 1) {
            printf("received: errno %d\n", errno);
            fflush(0);
            _exit(1);
        }
        int *fds = (int *)((char *)ctl + 16);
        int got = fds[0], dev_full = fds[1];
        char name[64] = "";
        struct drm_version v = {0, 0, 0, sizeof name - 1, name, 0, 0, 0, 0};
        int other = got != node && dev_full != full;
        if (ioctl(got, DRM_IOCTL_VERSION, &v) != 0)
            printf("sent render node's version: errno %d\n", errno);
        else
            printf("sent render node's version: %s%s\n", name, other ? "" : " (at the same number)");
        int w = write(dev_full, "x", 1);
        printf("write to sent /dev/full: %s\n", w < 0 && errno == ENOSPC ? "ENOSPC" : "another result");
        fflush(0);
        _exit(0);
    }
    close(s[1]);
    char byte = 'f';
    struct iovec iov = {&byte, 1};
    unsigned long ctl[3] = {24, (unsigned long)SOL_SOCKET | ((unsigned long)SCM_RIGHTS << 32),
                            (unsigned long)(unsigned)node | ((unsigned long)(unsigned)full << 32)};
    struct msghdr m = {0, 0, &iov, 1, ctl, 24, 0};
    if (sendmsg(s[0], &m, 0) != 1) printf("send: errno %d\n", errno);
    int status = 0;
    waitpid(child, &status, 0);
    close(s[0]);
    close(full);
}

int main(void) {
    list("/dev/dri", "/dev/dri");
    struct kstat st;
    describe("node", syscall(SYS_newfstatat, AT_FDCWD, "/dev/dri/renderD128", &st, 0), &st);
    struct kstat there;
    printf("/sys/dev/char/226:128/device/drm: %s\n",
           syscall(SYS_newfstatat, AT_FDCWD, "/sys/dev/char/226:128/device/drm", &there, 0) == 0 ? "there"
                                                                                               : "missing");
    char link[256] = "";
    long n = syscall(SYS_readlinkat, AT_FDCWD, "/sys/dev/char/226:128/device/subsystem", link, sizeof link - 1);
    if (n > 0) link[n] = 0;
    const char *bus = strrchr_of(link, '/');
    printf("subsystem: %s\n", n > 0 && bus ? bus + 1 : "unreadable");
    char real[4096];
    printf("device: %s\n", realpath("/sys/dev/char/226:128/device", real) ? real : "unresolved");
    list("its drm", "/sys/dev/char/226:128/device/drm");
    n = syscall(SYS_readlinkat, AT_FDCWD, "/sys/dev/char/226:128/device/driver", link, sizeof link - 1);
    if (n > 0) link[n] = 0;
    const char *driver = strrchr_of(link, '/');
    printf("its driver: %s\n", n > 0 && driver ? driver + 1 : "unreadable");
    show_file("its uevent", "/sys/dev/char/226:128/device/uevent");
    show_file("uevent", "/sys/dev/char/226:128/uevent");
    list("/sys/class/drm", "/sys/class/drm");

    int fd = open("/dev/dri/renderD128", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        printf("open: errno %d\n", errno);
        return 1;
    }
    describe("open", syscall(SYS_fstat, fd, &st), &st);
    char name[64] = "", date[64] = "", desc[128] = "";
    struct drm_version v = {0, 0, 0, sizeof name - 1, name, sizeof date - 1, date, sizeof desc - 1, desc};
    if (ioctl(fd, DRM_IOCTL_VERSION, &v) != 0)
        printf("version: errno %d\n", errno);
    else
        printf("version: %s %d.%d.%d, its name %lu bytes\n", name, v.major, v.minor, v.patch, v.name_len);
    printf("timestamps monotonic: %lu, prime: %lu\n", cap(fd, DRM_CAP_TIMESTAMP_MONOTONIC), cap(fd, DRM_CAP_PRIME));
    struct drm_prime_handle h = {0, 0, 0};
    int r = ioctl(fd, DRM_IOCTL_PRIME_FD_TO_HANDLE, &h);
    printf("prime import of no dma-buf: %s\n", r == 0 ? "works" : errno == EINVAL ? "EINVAL" : "another error");
    unsigned magic = 0;
    printf("render node's magic: errno %d\n", ioctl(fd, DRM_IOCTL_GET_MAGIC, &magic) ? errno : 0);
    sent(fd);
    close(fd);

    describe("primary node", syscall(SYS_newfstatat, AT_FDCWD, "/dev/dri/card0", &st, 0), &st);
    printf("its device: %s\n", realpath("/sys/dev/char/226:0/device", real) ? real : "unresolved");
    fd = open("/dev/dri/card0", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        printf("open card0: errno %d\n", errno);
        return 1;
    }
    v = (struct drm_version){0, 0, 0, sizeof name - 1, name, sizeof date - 1, date, sizeof desc - 1, desc};
    name[0] = 0;
    printf("its version: %s\n", ioctl(fd, DRM_IOCTL_VERSION, &v) ? "unreadable" : name);
    char unique[64] = "";
    struct {
        size_t len;
        char *unique;
    } un = {sizeof unique - 1, unique};
    printf("unique: %s\n", ioctl(fd, DRM_IOCTL_GET_UNIQUE, &un) ? "unreadable" : unique);
    magic = 0;
    printf("magic: %s\n", ioctl(fd, DRM_IOCTL_GET_MAGIC, &magic) ? "errno" : magic ? "given" : "zero");
    r = ioctl(fd, DRM_IOCTL_SET_MASTER, 0);
    printf("set master: %s\n", r == 0 ? "works" : errno == EBUSY ? "EBUSY" : "another error");
    char resources[64] = {0};
    r = ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, resources);
    printf("modesetting: %s\n", r == 0 ? "works" : errno == EOPNOTSUPP ? "EOPNOTSUPP" : "another error");
    close(fd);

    char conf[2048] = "";
    int c = open("/etc/drirc", O_RDONLY | O_CLOEXEC);
    n = c >= 0 ? read(c, conf, sizeof conf - 1) : -1;
    if (c >= 0) close(c);
    if (n > 0) conf[n] = 0;
    printf("driconf: %s\n", n <= 0                                     ? "unreadable"
                            : contains(conf, "kernel_driver=\"fwe\"") &&
                                      contains(conf, "<option name=\"dri_driver\" value=\"zink\" />")
                                ? "the node's kernel driver takes zink"
                                : "something else");
    return 0;
}
