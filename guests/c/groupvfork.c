/* A vfork child of a process that shares its address space with another
 * (clone with CLONE_VM and without CLONE_THREAD) runs in that address
 * space as it is changed: memory the other maps after the vfork is the
 * child's too, and what the child writes there is the other's. And a
 * process reading memory never faults while another changes the
 * protections around it without taking its access away, as on Linux,
 * where a sibling's mprotect is seen all at once. */
int printf(const char *fmt, ...);
void perror(const char *s);
int clone(int (*fn)(void *), void *stack, int flags, void *arg, ...);
int waitpid(int pid, int *status, int options);
__attribute__((noreturn)) void _exit(int status);
long syscall(long n, ...);
void *mmap(void *addr, unsigned long len, int prot, int flags, int fd, long off);
int mprotect(void *addr, unsigned long len, int prot);
struct sigaction {
    void (*sa_sigaction)(int, void *, void *);
    unsigned long sa_mask[16];
    int sa_flags;
    void (*sa_restorer)(void);
};
int sigaction(int sig, const struct sigaction *act, struct sigaction *old);

#define NULL ((void *)0)
#define CLONE_VM 0x100
#define CLONE_VFORK 0x4000
#define SIGCHLD 17
#define SIGSEGV 11
#define SA_SIGINFO 4
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_PRIVATE 2
#define MAP_ANONYMOUS 0x20
#define SYS_futex 98
#define FUTEX_WAIT_PRIVATE 128
#define FUTEX_WAKE_PRIVATE 129
#define WIFEXITED(s) (((s) & 0x7f) == 0)
#define WEXITSTATUS(s) (((s) >> 8) & 0xff)
#define ROUNDS 300

static volatile int phase;
static int *volatile made;
static volatile int seen, kept;
static volatile int done_reading;
static volatile char *page;
static char stack[1 << 16] __attribute__((aligned(16)));
static char vstack[1 << 16] __attribute__((aligned(16)));

static void on_fault(int sig, void *info, void *uc) {
    (void)sig;
    (void)info;
    (void)uc;
    _exit(3);
}

/* Waits until `phase` reaches `n`, the value waited on the one looked at:
 * read again, it could be one a step already woke for. */
static void wait_for(int n) {
    int now;
    while ((now = phase) < n)
        syscall(SYS_futex, &phase, FUTEX_WAIT_PRIVATE, now, NULL, NULL, 0);
}

static void step(int n) {
    phase = n;
    syscall(SYS_futex, &phase, FUTEX_WAKE_PRIVATE, 16, NULL, NULL, 0);
}

/* The other member: maps memory once the vfork child runs, writes it,
 * and reads back what the child wrote. */
static int other(void *arg) {
    (void)arg;
    wait_for(1);
    int *p = mmap(NULL, 1 << 14, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == (void *)-1)
        _exit(4);
    p[0] = 42;
    made = p;
    step(2);
    wait_for(3);
    kept = p[0] == 43;
    step(4);
    /* Then it reads a page while the vfork's parent, back, changes the
     * protections around it, never taking reading away. */
    wait_for(5);
    for (;;) {
        (void)page[0];
        if (done_reading)
            break;
    }
    return 0;
}

/* The vfork child: memory the other maps after it started is there for
 * it, and its write there is the other's. */
static int child(void *arg) {
    (void)arg;
    step(1);
    wait_for(2);
    seen = made[0] == 42;
    made[0] = 43;
    step(3);
    wait_for(4);
    _exit(0);
}

int main(void) {
    struct sigaction sa = {0};
    sa.sa_sigaction = on_fault;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    page = mmap(NULL, 3 << 14, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == (void *)-1) {
        perror("mmap");
        return 1;
    }
    page = page + (1 << 14);
    page[0] = 1;
    int pid = clone(other, stack + sizeof stack, CLONE_VM | SIGCHLD, NULL);
    if (pid < 0) {
        perror("clone");
        return 1;
    }
    int vpid = clone(child, vstack + sizeof vstack, CLONE_VM | CLONE_VFORK | SIGCHLD, NULL);
    if (vpid < 0) {
        perror("vfork");
        return 1;
    }
    int status = 0;
    waitpid(vpid, &status, 0);
    printf("the vfork child saw memory mapped after it started: %d, its write seen there: %d, "
           "it exited %d\n",
           seen, kept, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    step(5);
    /* The page and its neighbours: readable throughout, executable or not. */
    for (int i = 0; i < ROUNDS; i++)
        mprotect((char *)page - (1 << 14), 3 << 14,
                 PROT_READ | PROT_WRITE | (i % 2 ? PROT_EXEC : 0));
    done_reading = 1;
    waitpid(pid, &status, 0);
    printf("a reader beside %d protection changes: exited %d\n", ROUNDS,
           WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}
