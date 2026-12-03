/* A mount made through a descriptor's /proc link and the mountpoint opened
 * again inside the root, as runc 1.4 mounts a container's filesystems: an
 * O_PATH descriptor of the mountpoint, `mount(..., "/proc/thread-self/fd/N")`,
 * then `openat2(root, path, RESOLVE_IN_ROOT)` and a check that the new
 * descriptor's link names what the old one's did; that descriptor opened
 * again through its own link (O_PATH) names it too. The root is a tmpfs, or
 * with `overlay` an overlay on one, as Docker's container root is. */
typedef unsigned long size_t;

int open(const char *path, int flags, ...);
int openat(int dir, const char *path, int flags, ...);
int close(int fd);
long readlink(const char *path, char *buf, size_t n);
long syscall(long n, ...);
int unshare(int flags);
unsigned getuid(void);
int mount(const char *src, const char *target, const char *type, unsigned long flags, const void *data);
int mkdir(const char *path, unsigned mode);
int printf(const char *fmt, ...);
int snprintf(char *s, size_t n, const char *fmt, ...);
int strcmp(const char *a, const char *b);

#define O_PATH 010000000
#define O_DIRECTORY 040000
#define O_CLOEXEC 02000000
#define RESOLVE_NO_MAGICLINKS 0x02
#define RESOLVE_IN_ROOT 0x10
#define SYS_OPENAT2 437

/* The text of descriptor `fd`'s link, into `buf`. */
static const char *link_of(int fd, char *buf, size_t n) {
    char at[64];
    snprintf(at, sizeof at, "/proc/thread-self/fd/%d", fd);
    long got = readlink(at, buf, n - 1);
    buf[got > 0 ? got : 0] = 0;
    return buf;
}

int main(int argc, char **argv) {
    int overlay = argc > 1 && strcmp(argv[1], "overlay") == 0;
    /* CLONE_NEWNS, with CLONE_NEWUSER where it is not root. */
    if (unshare(0x20000 | (getuid() ? 0x10000000 : 0)) != 0) {
        printf("unshare failed\n");
        return 1;
    }
    /* MS_PRIVATE | MS_REC */
    mount("none", "/", 0, 0x40000 | 0x4000, 0);
    mkdir("/m", 0755);
    int r1 = mount("tmpfs", "/m", "tmpfs", 0, 0);
    const char *root = "/m";
    if (overlay) {
        mkdir("/m/lower", 0755);
        mkdir("/m/lower/dev", 0755);
        mkdir("/m/upper", 0755);
        mkdir("/m/work", 0755);
        mkdir("/m/merged", 0755);
        r1 |= mount("overlay", "/m/merged", "overlay", 0,
                    "lowerdir=/m/lower,upperdir=/m/upper,workdir=/m/work");
        root = "/m/merged";
    } else {
        mkdir("/m/dev", 0755);
    }
    /* The root bound onto itself, as runc binds a container's (MS_BIND |
       MS_REC). */
    r1 |= mount(root, root, 0, 0x1000 | 0x4000, 0);
    char path[64], before[256], after[256], at[64];
    snprintf(path, sizeof path, "%s/dev", root);
    int dst = open(path, O_PATH | O_CLOEXEC);
    snprintf(at, sizeof at, "/proc/thread-self/fd/%d", dst);
    /* MS_NOSUID | MS_STRICTATIME */
    int r2 = mount("tmpfs", at, "tmpfs", 0x2 | 0x1000000, "mode=755");
    link_of(dst, before, sizeof before);
    int rootfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    unsigned long long how[3] = {O_PATH | O_CLOEXEC, 0, RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS};
    int again = (int)syscall(SYS_OPENAT2, rootfd, "/dev", how, sizeof how);
    link_of(again, after, sizeof after);
    printf("mounted: %d %d, reopened %d, the same path: %d\n", r1, r2, again >= 0,
           strcmp(before, after) == 0);
    if (strcmp(before, after) != 0) printf("before %s, after %s\n", before, after);
    /* That descriptor reopened through its own link, as runc reopens it. */
    int fds = open("/proc/thread-self/fd", O_PATH | O_DIRECTORY | O_CLOEXEC);
    char name[16], third[256];
    snprintf(name, sizeof name, "%d", again);
    int third_fd = openat(fds, name, O_PATH | O_CLOEXEC);
    link_of(third_fd, third, sizeof third);
    printf("reopened through its link %d, the same path: %d\n", third_fd >= 0,
           strcmp(before, third) == 0);
    if (strcmp(before, third) != 0) printf("through its link %s\n", third);
    return 0;
}
