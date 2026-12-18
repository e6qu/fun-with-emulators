/* A tracer that ends without detaching, as Linux leaves its tracee:
 * one attached (its SIGSTOP's stop) and one continued after it, each
 * then waited for by its parent, which reports how it stands: stopped,
 * running, or ended. Then a tracer that asked for its tracee to end with
 * it (PTRACE_O_EXITKILL) and outlived it: it ends with nothing to kill.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef long ssize_t;
typedef unsigned long size_t;

long ptrace(int request, ...);
int fork(void);
int getppid(void);
int kill(int pid, int sig);
int pipe(int fds[2]);
ssize_t read(int fd, void *buf, size_t n);
ssize_t write(int fd, const void *buf, size_t n);
int usleep(unsigned us);
void *mmap(void *addr, size_t len, int prot, int flags, int fd, long off);
unsigned alarm(unsigned s);
int waitpid(int pid, int *status, int options);
int printf(const char *format, ...);
int fflush(void *f);
void _exit(int status);

#define PTRACE_CONT 7
#define PTRACE_ATTACH 16
#define PTRACE_SEIZE 0x4206
#define PTRACE_O_EXITKILL 0x100000
#define WNOHANG 1
#define WUNTRACED 2
#define WALL 0x40000000
#define PROT_RW 3
#define MAP_SHARED_ANON 0x21

/* Steps the target has counted, in memory its parent shares. */
static volatile long *steps;

/* A target that counts, a tracer that attaches to it and ends (having
 * continued it first if `cont`), and how the target stands after. */
static void run(const char *name, int cont) {
    int ready[2];
    pipe(ready);
    *steps = 0;
    int target = fork();
    if (target == 0) {
        write(ready[1], "r", 1);
        for (;;) {
            (*steps)++;
            usleep(1000);
        }
    }
    char c;
    read(ready[0], &c, 1);
    int tracer = fork();
    if (tracer == 0) {
        int status = 0;
        if (ptrace(PTRACE_ATTACH, target, 0, 0) != 0) _exit(2);
        waitpid(target, &status, WALL);
        if (cont) ptrace(PTRACE_CONT, target, 0, 0);
        _exit(0);
    }
    int status = 0;
    waitpid(tracer, &status, 0);
    /* The target runs once it counts on after its tracer ended: looked
     * for for up to ten seconds. */
    long then = *steps;
    int moved = 0;
    for (int i = 0; i < 10000 && !moved; i++) {
        usleep(1000);
        moved = *steps != then;
    }
    /* Then time for a stop that comes late to show: one that does not
     * come is nothing to wait for. */
    usleep(200000);
    int r = waitpid(target, &status, WNOHANG | WUNTRACED);
    if (r == 0 && !moved) printf("%s: neither counting nor stopped in 10 s\n", name);
    else if (r == 0) printf("%s: running\n", name);
    else if (r == target && (status & 0xff) == 0x7f)
        printf("%s: stopped by %d\n", name, (status >> 8) & 0xff);
    else printf("%s: status %#x\n", name, status);
    kill(target, 9);
    waitpid(target, &status, 0);
}

/* A tracer whose tracee, seized with PTRACE_O_EXITKILL, ends first. */
static void outlived(void) {
    int tracer = fork();
    if (tracer == 0) {
        int target = fork();
        if (target == 0)
            for (;;) usleep(1000);
        int status = 0;
        if (ptrace(PTRACE_SEIZE, target, 0, PTRACE_O_EXITKILL) != 0) _exit(2);
        kill(target, 9);
        waitpid(target, &status, WALL);
        _exit((status & 0x7f) == 9 ? 0 : 3);
    }
    int status = 0;
    waitpid(tracer, &status, 0);
    printf("a tracer that outlived its tracee ends: %#x\n", status);
}

int main(void) {
    steps = mmap(0, sizeof *steps, PROT_RW, MAP_SHARED_ANON, -1, 0);
    alarm(20);
    run("left at the attach's stop", 0);
    run("continued, then left", 1);
    outlived();
    fflush(0);
    return 0;
}
