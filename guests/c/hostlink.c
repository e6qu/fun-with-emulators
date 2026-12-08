/* A link on the disk to a file fwe makes up (as Debian's /etc/mtab is to
 * /proc/self/mounts), which the host cannot follow: stat and open follow
 * it to that file. A name missing beside it, a link to nothing and a
 * name under a missing directory are ENOENT, through stat and open.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

int printf(const char *fmt, ...);
int symlink(const char *target, const char *path);
int unlink(const char *path);
int stat(const char *path, void *buf);
int open(const char *path, int flags, ...);
long read(int fd, void *buf, unsigned long n);
int close(int fd);
int *__errno_location(void);

#define O_RDONLY 0
#define S_IFMT 0170000
#define S_IFREG 0100000

/* arm64's `struct stat`: `st_mode` after `st_dev` and `st_ino`. */
static unsigned mode_of(const unsigned char *st) {
    return *(const unsigned *)(st + 16);
}

static void looked(const char *what, const char *path) {
    unsigned char st[128];
    int r = stat(path, st);
    int e = r < 0 ? *__errno_location() : 0;
    int fd = open(path, O_RDONLY);
    int oe = fd < 0 ? *__errno_location() : 0;
    char buf[64];
    long n = fd < 0 ? -1 : read(fd, buf, sizeof buf);
    if (fd >= 0) {
        close(fd);
    }
    if (r == 0) {
        printf("%s: stat a %s, open read %s\n", what,
               (mode_of(st) & S_IFMT) == S_IFREG ? "regular file" : "other",
               n > 0 ? "some" : "nothing");
    } else {
        printf("%s: stat errno %d, open errno %d\n", what, e, oe);
    }
}

int main(void) {
    unlink("/mounts-link");
    unlink("/nothing-link");
    symlink("/proc/self/mounts", "/mounts-link");
    symlink("/no-such-file", "/nothing-link");
    looked("a link to /proc/self/mounts", "/mounts-link");
    looked("a missing name", "/no-such-file");
    looked("a link to nothing", "/nothing-link");
    looked("under a missing directory", "/no-such-dir/file");
    unlink("/mounts-link");
    unlink("/nothing-link");
    return 0;
}
