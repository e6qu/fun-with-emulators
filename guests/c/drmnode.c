/* The GPU's DRM render node, as libdrm finds and asks it: `/dev/dri`
 * listed, the node's numbers, its device in `/sys` through
 * `/sys/dev/char/MAJOR:MINOR` (the `drm` directory there, the bus its
 * `subsystem` names, the device's own directory by `realpath`, the
 * node's `uevent`), `/sys/class/drm`, and the node's ioctls: the driver's
 * version and name, its capabilities, and a buffer call it has not; and
 * the driconf file naming Mesa's driver for the node's kernel driver. Each
 * line says what was found.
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
#define O_RDONLY 0
#define O_RDWR 2
#define O_DIRECTORY 0200000
#define O_CLOEXEC 02000000
#define S_IFMT 0170000
#define S_IFCHR 0020000
#define EOPNOTSUPP 95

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

/* The names in directory `path` other than `.` and `..`, space-separated. */
static void list(const char *what, const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        printf("%s: errno %d\n", what, errno);
        return;
    }
    char buf[4096], names[1024] = "";
    long n;
    while ((n = syscall(SYS_getdents64, fd, buf, sizeof buf)) > 0) {
        for (long at = 0; at < n;) {
            unsigned short reclen = *(unsigned short *)(buf + at + 16);
            const char *name = buf + at + 19;
            if (strcmp(name, ".") && strcmp(name, "..")) {
                if (names[0]) strcpy_into(names, " ");
                strcpy_into(names, name);
            }
            at += reclen;
        }
    }
    close(fd);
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
#define DRM_CAP_PRIME 0x5
#define DRM_CAP_TIMESTAMP_MONOTONIC 0x6

static unsigned long cap(int fd, unsigned long which) {
    struct drm_get_cap c = {which, 99};
    if (ioctl(fd, DRM_IOCTL_GET_CAP, &c) != 0) return 1000 + errno;
    return c.value;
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
    char uevent[256] = "";
    int u = open("/sys/dev/char/226:128/uevent", O_RDONLY | O_CLOEXEC);
    n = u >= 0 ? read(u, uevent, sizeof uevent - 1) : -1;
    if (u >= 0) close(u);
    if (n > 0) uevent[n] = 0;
    for (char *c = uevent; *c; c++)
        if (*c == '\n') *c = ' ';
    printf("uevent: %s\n", uevent);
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
    printf("prime import: %s\n", r == 0 ? "works" : errno == EOPNOTSUPP ? "EOPNOTSUPP" : "another error");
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
