/* cgroups made, joined, left and removed by processes side by side, as
 * LTP's tests that use cgroups do under one shared parent: each makes a
 * cgroup of its own under the parent (made by whichever comes first, and
 * removed by whichever finds it empty), moves into it and out, and removes
 * it. None of that fails for another's removal of the parent: a removal
 * that finds a child is EBUSY, whatever comes between. A failed step is
 * named with its count and the errno it last failed with.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef long ssize_t;
typedef unsigned long size_t;

int open(const char *path, int flags, ...);
ssize_t read(int fd, void *buf, size_t n);
ssize_t write(int fd, const void *buf, size_t n);
int close(int fd);
int mkdir(const char *path, unsigned mode);
int rmdir(const char *path);
int fork(void);
int getpid(void);
int waitpid(int pid, int *status, int options);
int pipe(int fds[2]);
void _exit(int status);
int snprintf(char *s, size_t n, const char *format, ...);
int printf(const char *format, ...);
size_t strlen(const char *s);
int *__errno_location(void);

#define EEXIST 17
#define ENOENT 2
#define EBUSY 16
#define WORKERS 24
#define ROUNDS 30

static int put(const char *path, const char *text) {
    int fd = open(path, 1);
    if (fd < 0)
        return -1;
    int r = write(fd, text, strlen(text)) == (ssize_t)strlen(text) ? 0 : -1;
    close(fd);
    return r;
}

/* The steps of a round, by what each does: a failed one is counted with
 * the errno it failed with, which the parent reports. */
enum { MAKE_PARENT, MAKE_MINE, JOIN_MINE, JOIN_ROOT, REMOVE_MINE, REMOVE_PARENT, STEPS };
static const char *const step_names[STEPS] = {
    "mkdir of the parent", "mkdir of its own", "move into its own",
    "move back to the root", "rmdir of its own", "rmdir of the parent",
};

/* What a worker sends its parent: how often each step failed and the
 * errno it last failed with (smaller than PIPE_BUF: one write). */
struct report {
    int failed[STEPS];
    int errno_of[STEPS];
};

static void fail(struct report *r, int step) {
    r->failed[step]++;
    r->errno_of[step] = *__errno_location();
}

/* One worker's rounds. */
static void worker(const char *parent, struct report *r) {
    char mine[96], procs[128], pid[16];
    snprintf(mine, sizeof mine, "%s/w-%d", parent, getpid());
    snprintf(procs, sizeof procs, "%s/cgroup.procs", mine);
    snprintf(pid, sizeof pid, "%d", getpid());
    for (int round = 0; round < ROUNDS; round++) {
        /* (The parent can go between, removed by another: made again.) */
        int made;
        do {
            if (mkdir(parent, 0755) != 0 && *__errno_location() != EEXIST)
                fail(r, MAKE_PARENT);
            made = mkdir(mine, 0755) == 0;
        } while (!made && *__errno_location() == ENOENT);
        if (!made) {
            fail(r, MAKE_MINE);
            continue;
        }
        if (put(procs, pid) != 0)
            fail(r, JOIN_MINE);
        if (put("/sys/fs/cgroup/cgroup.procs", pid) != 0)
            fail(r, JOIN_ROOT);
        if (rmdir(mine) != 0)
            fail(r, REMOVE_MINE);
        /* The last one out takes the parent. */
        if (rmdir(parent) != 0 && *__errno_location() != EBUSY && *__errno_location() != ENOENT)
            fail(r, REMOVE_PARENT);
    }
}

int main(void) {
    char parent[64];
    snprintf(parent, sizeof parent, "/sys/fs/cgroup/race-%d", getpid());
    int fds[2];
    if (pipe(fds) != 0)
        return 2;
    int pids[WORKERS];
    for (int w = 0; w < WORKERS; w++) {
        pids[w] = fork();
        if (pids[w] < 0)
            return 2;
        if (pids[w] == 0) {
            struct report r = {0};
            worker(parent, &r);
            write(fds[1], &r, sizeof r);
            _exit(0);
        }
    }
    struct report all = {0};
    int total = 0;
    for (int w = 0; w < WORKERS; w++) {
        struct report r = {0};
        ssize_t n = read(fds[0], &r, sizeof r);
        if (n != (ssize_t)sizeof r) {
            printf("the parent's read of a report: %ld, errno %d\n", (long)n, *__errno_location());
            total++;
        }
        for (int s = 0; s < STEPS; s++) {
            all.failed[s] += r.failed[s];
            if (r.failed[s])
                all.errno_of[s] = r.errno_of[s];
        }
        waitpid(pids[w], 0, 0);
    }
    rmdir(parent);
    for (int s = 0; s < STEPS; s++) {
        total += all.failed[s];
        if (all.failed[s])
            printf("%s: %d failed, errno %d\n", step_names[s], all.failed[s], all.errno_of[s]);
    }
    printf("failed steps: %d\n", total);
    return 0;
}
