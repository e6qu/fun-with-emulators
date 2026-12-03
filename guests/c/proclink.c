/* A proc mounted inside a tmpfs and reached through the tmpfs's link, as
 * gVisor's sandbox lays out its /proc: a tmpfs whose `self` links to
 * `sandbox-proc/self`, a proc mounted at `sandbox-proc`. A file of proc
 * opens through the link, the link reads as itself, and a program runs
 * through its descriptor's link there (runsc's umounter is run as
 * /proc/self/fd/N). proc's `self/fd` bound onto the tmpfs's `fd` reopens a
 * descriptor by its number, as the Sentry's directfs reopens files (an
 * O_PATH directory's as a directory to list). */
int open(const char *path, int flags, ...);
int openat(int dir, const char *path, int flags, ...);
long write(int fd, const void *buf, unsigned long n);
long syscall(long n, ...);
long read(int fd, void *buf, unsigned long n);
long readlink(const char *path, char *buf, unsigned long n);
int close(int fd);
int printf(const char *fmt, ...);
int fflush(void *f);
int snprintf(char *s, unsigned long n, const char *fmt, ...);
int strncmp(const char *a, const char *b, unsigned long n);
int unshare(int flags);
int mount(const char *src, const char *dst, const char *type, unsigned long flags, const void *data);
int mkdir(const char *path, unsigned mode);
int symlink(const char *target, const char *path);
int execve(const char *path, char *const argv[], char *const envp[]);
unsigned getuid(void);
int *__errno_location(void);
extern char **environ;

int main(int argc, char **argv) {
    (void)argv;
    if (argc > 1) {
        printf("run through the link\n");
        return 0;
    }
    /* The program, by a descriptor opened before the mounts. */
    int exe = open("/proc/self/exe", 0x200000 /* O_PATH */);
    /* CLONE_NEWNS, with CLONE_NEWUSER where it is not root. */
    if (unshare(0x20000 | (getuid() ? 0x10000000 : 0)) != 0) {
        printf("unshare failed\n");
        return 1;
    }
    /* MS_PRIVATE | MS_REC */
    mount("none", "/", 0, 0x40000 | 0x4000, 0);
    mkdir("/t", 0755);
    int r1 = mount("tmpfs", "/t", "tmpfs", 0, 0);
    mkdir("/t/proc", 0755);
    mkdir("/t/proc/sandbox-proc", 0755);
    int r2 = mount("proc", "/t/proc/sandbox-proc", "proc", 0x2 | 0x4 | 0x8, 0);
    int r3 = symlink("sandbox-proc/self", "/t/proc/self");
    printf("mounted: %d %d %d\n", r1, r2, r3);
    char link[64] = {0};
    long n = readlink("/t/proc/self", link, sizeof link - 1);
    printf("the link: %ld %s\n", n, n > 0 ? link : "");
    int fd = open("/t/proc/self/status", 0);
    char b[8] = {0};
    long got = fd >= 0 ? read(fd, b, 5) : -1;
    printf("status through the link: %s\n", got == 5 && strncmp(b, "Name:", 5) == 0 ? "read" : "missing");
    mkdir("/t/proc/fd", 0777);
    /* MS_BIND */
    int r4 = mount("/t/proc/sandbox-proc/self/fd", "/t/proc/fd", 0, 0x1000, 0);
    /* O_DIRECTORY | O_CLOEXEC */
    int dir = open("/t/proc/fd", 0x4000 | 0x80000);
    /* O_WRONLY | O_CREAT */
    int f = open("/t/file", 0x1 | 0x40, 0644);
    write(f, "again", 5);
    char name[16];
    snprintf(name, sizeof name, "%d", f);
    /* O_NOCTTY | O_CLOEXEC */
    int again = openat(dir, name, 0x100 | 0x80000);
    char a[8] = {0};
    long ra = again >= 0 ? read(again, a, 5) : -1;
    printf("bound self/fd: %d, reopened by number: %s\n", r4,
           ra == 5 && strncmp(a, "again", 5) == 0 ? "read" : "missing");
    /* An O_PATH directory reopened to read: a directory open to list, the
     * tmpfs's and the host's. */
    const char *dirs[] = {"/t/proc", "/"};
    for (int i = 0; i < 2; i++) {
        int named = open(dirs[i], 0x200000 | 0x80000);
        snprintf(name, sizeof name, "%d", named);
        int listed = openat(dir, name, 0x100 | 0x80000);
        char d[256];
        long nd = listed >= 0 ? syscall(61, listed, d, sizeof d) : -1;
        printf("an O_PATH directory reopened lists: %s\n", nd > 0 ? "yes" : "no");
    }
    char path[64];
    snprintf(path, sizeof path, "/t/proc/self/fd/%d", exe);
    char *args[] = {"proclink", "again", 0};
    fflush(0);
    execve(path, args, environ);
    printf("execve: errno %d\n", *__errno_location());
    return 1;
}
