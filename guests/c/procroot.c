/* Paths through another process's root and working directory
 * (/proc/PID/root, /proc/PID/cwd) go on in that process's mount namespace,
 * as runsc reaches a container's root through its gofer's: a child mounts
 * a tmpfs in a mount namespace of its own, writes a file there and moves
 * into it; its parent reads the file through the child's root and working
 * directory, and does not see it in its own namespace. */
typedef long ssize_t;
typedef unsigned long size_t;

int fork(void);
int pipe(int fds[2]);
ssize_t read(int fd, void *buf, size_t n);
ssize_t write(int fd, const void *buf, size_t n);
int open(const char *path, int flags, ...);
int close(int fd);
int unshare(int flags);
unsigned getuid(void);
int mount(const char *src, const char *target, const char *type, unsigned long flags, const void *data);
int mkdir(const char *path, unsigned mode);
int chdir(const char *path);
int kill(int pid, int sig);
int waitpid(int pid, int *status, int options);
int printf(const char *format, ...);
int snprintf(char *s, size_t n, const char *format, ...);
void _exit(int status);
int *__errno_location(void);

#define CLONE_NEWNS 0x20000
#define CLONE_NEWUSER 0x10000000
#define MS_REC 0x4000
#define MS_PRIVATE 0x40000
#define O_WRONLY 1
#define O_CREAT 0x40

/* The first bytes of the file at `path`, or the errno its open gave. */
static void show(const char *what, const char *path) {
    char buf[32] = {0};
    int fd = open(path, 0);
    if (fd < 0) {
        printf("%s: errno %d\n", what, *__errno_location());
        return;
    }
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    printf("%s: %s\n", what, n > 0 ? buf : "(empty)");
}

int main(void) {
    int ready[2], done[2];
    pipe(ready);
    pipe(done);
    mkdir("/tmp", 01777);
    mkdir("/tmp/procroot", 0755);
    int child = fork();
    if (child == 0) {
        close(ready[0]);
        close(done[1]);
        /* Unprivileged: in a user namespace of its own too. */
        if (unshare(CLONE_NEWNS | (getuid() ? CLONE_NEWUSER : 0)) != 0) _exit(2);
        mount("none", "/", 0, MS_REC | MS_PRIVATE, 0);
        if (mount("tmpfs", "/tmp/procroot", "tmpfs", 0, 0) != 0) {
            char line[48];
            int n = snprintf(line, sizeof line, "the child's mount: errno %d\n", *__errno_location());
            write(1, line, n);
            _exit(3);
        }
        int fd = open("/tmp/procroot/inside", O_WRONLY | O_CREAT, 0644);
        write(fd, "the child's", 11);
        close(fd);
        chdir("/tmp/procroot");
        write(ready[1], "r", 1);
        char c;
        read(done[0], &c, 1);
        _exit(0);
    }
    close(ready[1]);
    close(done[0]);
    char c;
    if (read(ready[0], &c, 1) != 1) {
        int status;
        waitpid(child, &status, 0);
        printf("child failed: %d\n", status >> 8);
        return 1;
    }
    char path[96];
    snprintf(path, sizeof path, "/proc/%d/root/tmp/procroot/inside", child);
    show("through its root", path);
    snprintf(path, sizeof path, "/proc/%d/cwd/inside", child);
    show("through its working directory", path);
    show("in the parent's namespace", "/tmp/procroot/inside");
    write(done[1], "d", 1);
    int status;
    waitpid(child, &status, 0);
    printf("child exited: %d\n", status >> 8);
    return 0;
}
