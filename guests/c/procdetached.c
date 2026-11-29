/* A descriptor of proc's `self/fd`, bound into a tmpfs, outlives the
 * lazy unmounting of that tmpfs (MNT_DETACH, by another process): a
 * descriptor reopens through it by its number, as gVisor's Sentry reopens
 * host files through its `/proc/fd` after its proc-umounter detaches
 * `/proc`. */
int open(const char *path, int flags, ...);
int openat(int dir, const char *path, int flags, ...);
long syscall(long n, ...);
int printf(const char *fmt, ...);
int snprintf(char *s, unsigned long n, const char *fmt, ...);
int unshare(int flags);
int mount(const char *src, const char *dst, const char *type, unsigned long flags, const void *data);
int umount2(const char *path, int flags);
int mkdir(const char *path, unsigned mode);
int fork(void);
int waitpid(int pid, int *st, int o);
void _exit(int c);
unsigned getuid(void);
int *__errno_location(void);

int main(void) {
    /* CLONE_NEWNS, with CLONE_NEWUSER where it is not root. */
    if (unshare(0x20000 | (getuid() ? 0x10000000 : 0)) != 0) {
        printf("unshare failed\n");
        return 1;
    }
    /* MS_PRIVATE | MS_REC */
    mount("none", "/", 0, 0x40000 | 0x4000, 0);
    mkdir("/t", 0755);
    mount("tmpfs", "/t", "tmpfs", 0, 0);
    mkdir("/t/proc", 0755);
    mount("tmpfs", "/t/proc", "tmpfs", 0, 0);
    mkdir("/t/proc/sandbox-proc", 0755);
    mount("proc", "/t/proc/sandbox-proc", "proc", 0x2 | 0x4 | 0x8, 0);
    mkdir("/t/proc/fd", 0777);
    /* MS_BIND */
    int bound = mount("/t/proc/sandbox-proc/self/fd", "/t/proc/fd", 0, 0x1000, 0);
    /* O_DIRECTORY | O_CLOEXEC */
    int dir = open("/t/proc/fd", 0x4000 | 0x80000);
    /* O_PATH | O_CLOEXEC */
    int named = open("/", 0x200000 | 0x80000);
    char name[16];
    snprintf(name, sizeof name, "%d", named);
    int child = fork();
    if (child == 0)
        _exit(umount2("/t/proc", 2 /* MNT_DETACH */) == 0 ? 0 : 1);
    int st = 0;
    waitpid(child, &st, 0);
    /* O_NOCTTY | O_CLOEXEC */
    int again = openat(dir, name, 0x100 | 0x80000);
    char d[256];
    long n = again >= 0 ? syscall(61 /* getdents64 */, again, d, sizeof d) : -1;
    printf("bound: %d, detached: %d\n", bound, st == 0);
    printf("reopened through the detached self/fd: %s\n", n > 0 ? "lists" : "failed");
    return 0;
}
