/* gVisor's gofer making its root (runsc/cmd/sandboxsetup/gofer_mount.go):
 * a mount pinned by an O_PATH descriptor and checked through
 * /proc/self/fd, a tmpfs mounted on /proc/fs and made unbindable, /proc
 * bound recursively inside it (the unbindable tmpfs left out), the bound
 * proc's self/fd bound onto its own fs directory, a root bound beside it
 * and pinned through the bound proc, the tmpfs remounted read-only and
 * made the root with pivot_root(".", "."), the bound proc unmounted, and
 * a chroot into the bound root. */
int open(const char *path, int flags, ...);
int close(int fd);
long readlink(const char *path, char *buf, unsigned long n);
int printf(const char *fmt, ...);
int snprintf(char *s, unsigned long n, const char *fmt, ...);
int strcmp(const char *a, const char *b);
int unshare(int flags);
int mount(const char *src, const char *dst, const char *type, unsigned long flags, const void *data);
int umount2(const char *path, int flags);
int mkdir(const char *path, unsigned mode);
int chdir(const char *path);
int chroot(const char *path);
int access(const char *path, int mode);
long syscall(long n, ...);
unsigned getuid(void);
int *__errno_location(void);
#define errno (*__errno_location())

#define O_PATH 0x200000
#define O_CLOEXEC 0x80000
#define MS_RDONLY 0x1
#define MS_NOSUID 0x2
#define MS_NODEV 0x4
#define MS_NOEXEC 0x8
#define MS_REMOUNT 0x20
#define MS_BIND 0x1000
#define MS_REC 0x4000
#define MS_UNBINDABLE 0x20000
#define MS_SLAVE 0x80000
#define MNT_DETACH 2
#define SYS_pivot_root 41

static int step(const char *what, int r) {
    printf("%s: %s\n", what, r == 0 ? "ok" : "failed");
    if (r != 0)
        printf("  errno %d\n", errno);
    return r;
}

/* specutils.SafeMount: pin `dst`, check its link under `proc`, mount
 * through it. */
static int safe_mount(const char *src, const char *dst, const char *type, unsigned long flags,
                      const char *proc) {
    int fd = open(dst, O_PATH | O_CLOEXEC);
    if (fd < 0)
        return -1;
    char at[64], target[256] = {0};
    snprintf(at, sizeof at, "%s/self/fd/%d", proc, fd);
    long n = readlink(at, target, sizeof target - 1);
    if (n < 0 || strcmp(target, dst) != 0) {
        printf("  %s reads %s\n", at, n < 0 ? "nothing" : target);
        close(fd);
        return -1;
    }
    int r = mount(src, at, type, flags, 0);
    close(fd);
    return r;
}

int main(void) {
    /* CLONE_NEWNS, with CLONE_NEWUSER where it is not root. */
    if (unshare(0x20000 | (getuid() ? 0x10000000 : 0)) != 0) {
        printf("unshare failed\n");
        return 1;
    }
    unsigned long flags = MS_NOSUID | MS_NODEV | MS_NOEXEC;
    if (step("slave", safe_mount("", "/", 0, MS_SLAVE | MS_REC, "/proc")) ||
        step("tmpfs on /proc/fs", safe_mount("runsc-root", "/proc/fs", "tmpfs", flags, "/proc")) ||
        step("unbindable", mount("", "/proc/fs", 0, MS_UNBINDABLE, 0)) ||
        step("mkdir", mkdir("/proc/fs/proc", 0755) | mkdir("/proc/fs/root", 0755) |
                          mkdir("/proc/fs/etc", 0755)) ||
        step("proc bound in it",
             mount("/proc", "/proc/fs/proc", 0, flags | MS_RDONLY | MS_BIND | MS_REC, 0)) ||
        step("self/fd bound", mount("/proc/fs/proc/self/fd", "/proc/fs/proc/fs", 0,
                                    MS_RDONLY | MS_BIND | flags, 0)) ||
        step("root bound", mount("/lib", "/proc/fs/root", 0, MS_BIND | MS_REC, 0)) ||
        step("root read-only",
             safe_mount("/proc/fs/root", "/proc/fs/root", "bind",
                        MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV,
                        "/proc/fs/proc")) ||
        step("tmpfs read-only", mount("", "/proc/fs", 0,
                                      MS_REMOUNT | MS_BIND | MS_RDONLY | flags, 0)) ||
        step("pivot", chdir("/proc/fs") | (int)syscall(SYS_pivot_root, ".", ".") |
                          umount2(".", MNT_DETACH) | chdir("/")))
        return 1;
    int fd = open("/etc", O_PATH);
    char at[32], target[64] = {0};
    snprintf(at, sizeof at, "/proc/fs/%d", fd);
    readlink(at, target, sizeof target - 1);
    printf("descriptors through the bound self/fd: %s\n", target);
    step("proc unmounted", umount2("/proc", MNT_DETACH));
    printf("/proc/self: %s\n", access("/proc/self", 0) == 0 ? "still there" : "gone");
    step("chroot", chroot("/root") | chdir("/"));
    printf("the root's file: %s\n",
           access("/ld-musl-aarch64.so.1", 0) == 0 ? "there" : "missing");
    return 0;
}
