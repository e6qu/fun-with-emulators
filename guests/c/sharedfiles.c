/* Processes sharing one descriptor table (clone with CLONE_FILES and
 * without CLONE_VM), as gVisor's Sentry and its stub processes do: a
 * descriptor either opens after the clone is the other's at the same
 * number (an eventfd with its count too), a new descriptor takes the
 * lowest number free in the one table, a close by either is both's (a
 * pipe's reader then sees its end), a dup2 over a number the other opened
 * is both's, close-on-exec is the table's, an exec keeps a copy, and one
 * that ends hands what only it held to the other. */
int printf(const char *fmt, ...);
int fflush(void *f);
int clone(int (*fn)(void *), void *stack, int flags, void *arg, ...);
int waitpid(int pid, int *status, int options);
long read(int fd, void *buf, unsigned long n);
long write(int fd, const void *buf, unsigned long n);
long pread(int fd, void *buf, unsigned long n, long off);
int pipe(int fds[2]);
int close(int fd);
int dup(int fd);
int dup2(int from, int to);
int fcntl(int fd, int cmd, ...);
int eventfd(unsigned initval, int flags);
int memfd_create(const char *name, unsigned flags);
int execve(const char *path, char *const argv[], char *const envp[]);
int snprintf(char *s, unsigned long n, const char *fmt, ...);
int atoi(const char *s);
unsigned alarm(unsigned s);
int *__errno_location(void);
int getpgid(int pid);
long readlink(const char *path, char *buf, unsigned long n);
extern char **environ;

#define CLONE_FILES 0x400
#define SIGCHLD 17
#define F_GETFD 1
#define F_SETFD 2
#define FD_CLOEXEC 1
#define EBADF 9

static char stack[1 << 16] __attribute__((aligned(16)));
/* Commands one way and answers the other, both opened before the clone. */
static int to_child[2], to_parent[2];

static void say(int fd, int v) { write(fd, &v, sizeof v); }
static int hear(int fd) {
    int v = -1;
    read(fd, &v, sizeof v);
    return v;
}

static int child(void *arg) {
    (void)arg;
    /* 1: a memfd the parent opened after the clone. */
    int n = hear(to_child[0]);
    char b[8] = {0};
    say(to_parent[1], pread(n, b, 5, 0) == 5 && b[0] == 'h' && b[4] == 'o');
    /* 2: an eventfd made here, its count set here. */
    int e = eventfd(0, 0);
    unsigned long long five = 5;
    write(e, &five, sizeof five);
    say(to_parent[1], e);
    /* 3: a new number, after the parent's. */
    hear(to_child[0]);
    say(to_parent[1], dup(0));
    /* 4: the memfd, closed by the parent. */
    hear(to_child[0]);
    say(to_parent[1], pread(n, b, 1, 0) < 0 && *__errno_location() == EBADF);
    /* 5: a pipe's write end the parent made: written here, then the
     * parent closes it. */
    int w = hear(to_child[0]);
    say(to_parent[1], write(w, "x", 1) == 1);
    /* 6: a memfd here, which the parent puts its own over. */
    int m = memfd_create("child", 0);
    write(m, "child", 5);
    say(to_parent[1], m);
    hear(to_child[0]);
    say(to_parent[1], pread(m, b, 5, 0) == 5 && b[0] == 'h');
    /* 7: close-on-exec the parent set. */
    int c = hear(to_child[0]);
    say(to_parent[1], fcntl(c, F_GETFD) == FD_CLOEXEC);
    /* 8: an exec, its program given a number the parent opened. */
    int k = hear(to_child[0]);
    char num[16];
    snprintf(num, sizeof num, "%d", k);
    char *argv[] = {"sharedfiles", num, 0};
    fflush(0);
    execve("/proc/self/exe", argv, environ);
    return 99;
}

/* Opens a memfd and ends, before the parent uses it. */
static int short_lived(void *arg) {
    (void)arg;
    int m = memfd_create("ended", 0);
    write(m, "hello", 5);
    say(to_parent[1], m);
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1) {
        /* The exec'd child: the number holds the parent's memfd. */
        char b[8] = {0};
        return pread(atoi(argv[1]), b, 5, 0) == 5 && b[0] == 'h' ? 7 : 1;
    }
    alarm(20);
    pipe(to_child);
    pipe(to_parent);
    int pid = clone(child, stack + sizeof stack, CLONE_FILES | SIGCHLD, 0);
    int fd = memfd_create("parent", 0);
    write(fd, "hello", 5);
    say(to_child[1], fd);
    printf("opened after the clone, read by the other: %d\n", hear(to_parent[0]));
    int e = hear(to_parent[0]);
    /* A number that is a pid here, not a descriptor: not fetched. */
    getpgid(e);
    char l[64], at[32];
    snprintf(at, sizeof at, "/proc/self/fd/%d", e);
    printf("the number as a pid, not fetched: %d\n", readlink(at, l, sizeof l) < 0);
    unsigned long long v = 0;
    read(e, &v, sizeof v);
    printf("the other's eventfd, its count: %llu\n", v);
    int a = dup(0);
    say(to_child[1], 0);
    int b = hear(to_parent[0]);
    printf("lowest free across both: %d\n", b == a + 1);
    close(fd);
    say(to_child[1], 0);
    printf("closed by one, gone for the other: %d\n", hear(to_parent[0]));
    int p[2];
    pipe(p);
    say(to_child[1], p[1]);
    int wrote = hear(to_parent[0]);
    close(p[1]);
    char c = 0;
    long first = read(p[0], &c, 1), second = read(p[0], &c, 1);
    printf("the other wrote %d; read %ld then %ld at the end\n", wrote, first, second);
    int m = hear(to_parent[0]);
    int mine = memfd_create("parent2", 0);
    write(mine, "hello", 5);
    dup2(mine, m);
    say(to_child[1], 0);
    printf("dup2 over the other's number: %d\n", hear(to_parent[0]));
    fcntl(mine, F_SETFD, FD_CLOEXEC);
    say(to_child[1], mine);
    printf("close-on-exec the table's: %d\n", hear(to_parent[0]));
    int k = memfd_create("kept", 0);
    write(k, "hello", 5);
    say(to_child[1], k);
    int status = 0;
    waitpid(pid, &status, 0);
    printf("the exec'd child read it: %d\n", (status >> 8) & 0xff);
    pid = clone(short_lived, stack + sizeof stack, CLONE_FILES | SIGCHLD, 0);
    int gone = hear(to_parent[0]);
    waitpid(pid, &status, 0);
    char h[8] = {0};
    printf("opened by one that ended: %d\n", pread(gone, h, 5, 0) == 5 && h[0] == 'h');
    return 0;
}
