/* The files of /proc/<pid> are timed when their inodes are made, at about
 * the process's start, as runsc takes its own start from
 * /proc/self/status's modification time: this process's, opened or not,
 * and a child's, each within the last hour and not after now. */
typedef long time_t;
struct timespec { time_t sec; long nsec; };
struct stat {
    unsigned long dev, ino;
    unsigned mode, nlink, uid, gid;
    unsigned long rdev, pad1;
    long size;
    int blksize, pad2;
    long blocks;
    struct timespec atime, mtime, ctime;
    unsigned unused[2];
};

int stat(const char *path, struct stat *st);
int fstat(int fd, struct stat *st);
int open(const char *path, int flags, ...);
int close(int fd);
time_t time(time_t *t);
int fork(void);
int pipe(int fds[2]);
long read(int fd, void *buf, unsigned long n);
int waitpid(int pid, int *status, int options);
int printf(const char *format, ...);
int snprintf(char *s, unsigned long n, const char *format, ...);
void _exit(int status);

/* Whether `st`'s times are within the last hour and not after now. */
static int recent(const struct stat *st) {
    time_t now = time(0);
    return st->mtime.sec > now - 3600 && st->mtime.sec <= now && st->ctime.sec == st->mtime.sec;
}

int main(void) {
    struct stat st;
    printf("its status: %d\n", stat("/proc/self/status", &st) == 0 && recent(&st));
    int fd = open("/proc/self/status", 0);
    printf("its status, opened: %d\n", fstat(fd, &st) == 0 && recent(&st));
    close(fd);
    int p[2];
    pipe(p);
    int child = fork();
    if (child == 0) {
        char c;
        close(p[1]);
        read(p[0], &c, 1);
        _exit(0);
    }
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/status", child);
    printf("a child's status: %d\n", stat(path, &st) == 0 && recent(&st));
    close(p[1]);
    int status;
    waitpid(child, &status, 0);
    return 0;
}
