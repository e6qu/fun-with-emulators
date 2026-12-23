/* What each process is, as /proc shows it: its command line, state,
 * parent, pid in its namespace and signal masks, its descriptors (the
 * first 200, by number) with what each names, and each thread's state
 * and signal masks; then the Unix sockets. Each process's lines are
 * written out as they are read: a read that never returns (a process
 * that cannot answer for its signal masks) leaves those before it. (fwe has no /proc/<pid>/syscall: the host's
 * samples of a timed-out run tell where each thread waits.) The test
 * harness prints it for a run that timed out, run in the run's own root,
 * whatever that root holds besides its libc (a shell or none).
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef unsigned long size_t;
typedef long ssize_t;

/* Linux's struct dirent on arm64, musl's and glibc's alike. */
struct dirent {
    unsigned long ino;
    long off;
    unsigned short reclen;
    unsigned char type;
    char name[256];
};

void *opendir(const char *path);
struct dirent *readdir(void *dir);
int closedir(void *dir);
int open(const char *path, int flags, ...);
ssize_t read(int fd, void *buf, size_t n);
int close(int fd);
ssize_t readlink(const char *path, char *buf, size_t n);
int printf(const char *format, ...);
int snprintf(char *s, size_t n, const char *format, ...);
int fflush(void *stream);
int strncmp(const char *a, const char *b, size_t n);

#define O_RDONLY 0
#define MAX_FDS 200
#define MAX_TASKS 512

static char buf[65536];

/* The whole of file `path`, NUL-terminated (none if it cannot be read):
 * its length. */
static long slurp(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        buf[0] = 0;
        return 0;
    }
    long n = 0;
    for (;;) {
        ssize_t r = read(fd, buf + n, sizeof buf - 1 - n);
        if (r <= 0) break;
        n += r;
    }
    close(fd);
    buf[n] = 0;
    return n;
}

static int number(const char *s, int *out) {
    int v = 0;
    if (!*s) return 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return 0;
        v = v * 10 + (*s - '0');
    }
    *out = v;
    return 1;
}

/* The numbered entries of directory `path`, sorted, at most `max`. */
static int numbers(const char *path, int *out, int max) {
    void *d = opendir(path);
    if (!d) return 0;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) && n < max) {
        int v;
        if (number(e->name, &v)) out[n++] = v;
    }
    closedir(d);
    for (int i = 1; i < n; i++) {
        int v = out[i], j = i;
        for (; j > 0 && out[j - 1] > v; j--) out[j] = out[j - 1];
        out[j] = v;
    }
    return n;
}

/* The lines of the file in `buf` that start with one of `keys`, each's
 * tab and newline as a space. */
static void status_lines(void) {
    static const char *keys[] = {"State:", "PPid:", "NSpid:", "SigQ:", "SigPnd:",
                                 "ShdPnd:", "SigBlk:", "SigCgt:"};
    char *line = buf;
    while (*line) {
        char *end = line;
        while (*end && *end != '\n') end++;
        for (unsigned k = 0; k < sizeof keys / sizeof *keys; k++) {
            int len = 0;
            while (keys[k][len]) len++;
            if (strncmp(line, keys[k], len) == 0) {
                for (char *c = line; c < end; c++) printf("%c", *c == '\t' ? ' ' : *c);
                printf(" ");
            }
        }
        line = *end ? end + 1 : end;
    }
    printf("\n");
}

/* The third field of a stat line: the state, past the name in parentheses. */
static char stat_state(void) {
    char *c = buf, *close_paren = 0;
    for (; *c; c++)
        if (*c == ')') close_paren = c;
    return close_paren && close_paren[1] && close_paren[2] ? close_paren[2] : '?';
}

static void one(int pid) {
    char path[256], link[1024];
    snprintf(path, sizeof path, "/proc/%d/cmdline", pid);
    long n = slurp(path);
    for (long i = 0; i < n; i++)
        if (!buf[i]) buf[i] = ' ';
    printf("== %d: %s\n", pid, buf);
    fflush(0);
    snprintf(path, sizeof path, "/proc/%d/status", pid);
    slurp(path);
    status_lines();
    static int fds[MAX_FDS];
    snprintf(path, sizeof path, "/proc/%d/fd", pid);
    int nfds = numbers(path, fds, MAX_FDS);
    for (int i = 0; i < nfds; i++) {
        snprintf(path, sizeof path, "/proc/%d/fd/%d", pid, fds[i]);
        ssize_t l = readlink(path, link, sizeof link - 1);
        link[l < 0 ? 0 : l] = 0;
        printf("  fd %d -> %s\n", fds[i], link);
    }
    static int tasks[MAX_TASKS];
    snprintf(path, sizeof path, "/proc/%d/task", pid);
    int ntasks = numbers(path, tasks, MAX_TASKS);
    for (int i = 0; i < ntasks; i++) {
        snprintf(path, sizeof path, "/proc/%d/task/%d/stat", pid, tasks[i]);
        slurp(path);
        printf("  task %d: %c ", tasks[i], stat_state());
        fflush(0);
        snprintf(path, sizeof path, "/proc/%d/task/%d/status", pid, tasks[i]);
        slurp(path);
        status_lines();
    }
    fflush(0);
}

int main(void) {
    static int pids[4096];
    int n = numbers("/proc", pids, 4096);
    for (int i = 0; i < n; i++) one(pids[i]);
    printf("== /proc/net/unix\n");
    slurp("/proc/net/unix");
    printf("%s", buf);
    fflush(0);
    return 0;
}
