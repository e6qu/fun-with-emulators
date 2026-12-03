/* Processes sharing one address space (clone with CLONE_VM and without
 * CLONE_THREAD), as gVisor's systrap stubs are: memory either maps after
 * the clone is the other's too (a private mapping as well); an munmap or
 * mprotect by one holds for the other; the break is one; a private futex
 * one waits on the other wakes; a fork child of either has a copy of its
 * own; code one writes the other runs; a third member's mapping outlives
 * it; a member that execs leaves the others' memory as it was. */
int printf(const char *fmt, ...);
void perror(const char *s);
int clone(int (*fn)(void *), void *stack, int flags, void *arg, ...);
int fork(void);
int waitpid(int pid, int *status, int options);
void _exit(int status);
int usleep(unsigned us);
long syscall(long n, ...);
void *mmap(void *addr, unsigned long len, int prot, int flags, int fd, long off);
int mprotect(void *addr, unsigned long len, int prot);
int munmap(void *addr, unsigned long len);
char *strcpy(char *d, const char *s);
int strcmp(const char *a, const char *b);
int execve(const char *path, char *const argv[], char *const envp[]);
extern char **environ;
struct sigaction {
    void (*sa_sigaction)(int, void *, void *);
    unsigned long sa_mask[16];
    int sa_flags;
    void (*sa_restorer)(void);
};
int sigaction(int sig, const struct sigaction *act, struct sigaction *old);

#define NULL ((void *)0)
#define CLONE_VM 0x100
#define SIGCHLD 17
#define SIGSEGV 11
#define SA_SIGINFO 4
/* Where a Linux arm64 ucontext keeps the pc. */
#define PC_OFF 440
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_PRIVATE 2
#define MAP_ANONYMOUS 0x20
#define SYS_futex 98
#define SYS_brk 214
#define FUTEX_WAIT_PRIVATE 128
#define FUTEX_WAKE_PRIVATE 129
#define WIFEXITED(s) (((s) & 0x7f) == 0)
#define WEXITSTATUS(s) (((s) >> 8) & 0xff)

static volatile int phase;
static char *volatile shared_map;
static volatile int results[8];
static volatile int word;
static volatile long child_brk;
static char *volatile shared_code;
static char *volatile third_map;
static char stack[1 << 16] __attribute__((aligned(16)));
static char stack3[1 << 16] __attribute__((aligned(16)));
static volatile int fault;

/* A fault is noted and the access (one instruction) skipped. */
static void on_fault(int sig, void *info, void *uc) {
    (void)info;
    fault = sig;
    *(unsigned long *)((char *)uc + PC_OFF) += 4;
}

/* The signal reading (or, with `write`, writing) `p` raised, or 0. */
static int faults(volatile char *p, int write) {
    fault = 0;
    if (write)
        __asm__ volatile("strb wzr, [%0]" : : "r"(p) : "memory");
    else
        __asm__ volatile("ldrb w9, [%0]" : : "r"(p) : "memory", "x9");
    return fault;
}

static void wait_for(int n) {
    /* The value waited on is the one looked at: read again, it could be
       one a step already woke for. */
    int now;
    while ((now = phase) < n)
        syscall(SYS_futex, &phase, FUTEX_WAIT_PRIVATE, now, NULL, NULL, 0);
}

static void step(int n) {
    phase = n;
    syscall(SYS_futex, &phase, FUTEX_WAKE_PRIVATE, 0x7fffffff, NULL, NULL, 0);
}

/* A third member: maps memory, and ends. */
static int third(void *arg) {
    (void)arg;
    char *p = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    strcpy(p, "mapped by a third");
    third_map = p;
    return 0;
}

static int child(void *arg) {
    (void)arg;
    struct sigaction sa = {0};
    sa.sa_sigaction = on_fault;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    /* Mapped after the clone, private: the parent's too. */
    char *p = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    strcpy(p, "made by the child");
    shared_map = p;
    step(1);
    wait_for(2);
    results[0] = strcmp(p + 32, "written by the parent") == 0;
    step(3);
    /* The parent made it read-only, then unmapped half of it. */
    wait_for(4);
    results[1] = faults(p, 1);
    results[2] = faults(p + 32768, 0);
    results[3] = faults(p, 0);
    /* The break the parent moved. */
    child_brk = syscall(SYS_brk, 0);
    step(5);
    /* A private futex the parent wakes. */
    results[4] = syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0) == 0;
    /* A fork child's memory is its own. */
    int pid = fork();
    if (pid == 0) {
        word = 42;
        _exit(0);
    }
    waitpid(pid, NULL, 0);
    results[5] = word != 42;
    step(6);
    /* Code the parent wrote. */
    wait_for(7);
    results[6] = ((int (*)(void))shared_code)();
    pid = clone(third, stack3 + sizeof stack3, CLONE_VM | SIGCHLD, NULL);
    waitpid(pid, NULL, 0);
    step(8);
    /* Out of the group, the others' memory as it was. */
    char *argv[] = {"sharedvm", "exec", NULL};
    execve("/proc/self/exe", argv, environ);
    perror("execve");
    return 1;
}

int main(int argc, char **argv) {
    if (argc > 1) {
        /* The member's exec: an address space of its own. */
        char *q = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        q[0] = 7;
        return q[0];
    }
    (void)argv;
    long brk0 = syscall(SYS_brk, 0);
    int pid = clone(child, stack + sizeof stack, CLONE_VM | SIGCHLD, NULL);
    if (pid < 0) {
        perror("clone");
        return 1;
    }
    wait_for(1);
    char *p = shared_map;
    printf("mapped by the child: %s\n", p);
    strcpy(p + 32, "written by the parent");
    step(2);
    wait_for(3);
    printf("the child read the parent's write: %d\n", results[0]);
    mprotect(p, 65536, PROT_READ);
    munmap(p + 32768, 32768);
    long brk1 = syscall(SYS_brk, brk0 + 3 * 65536);
    step(4);
    wait_for(5);
    printf("in the child: write to read-only %d, read of unmapped %d, read %d\n", results[1],
           results[2], results[3]);
    printf("the break moved for both: %d\n", child_brk == brk1 && brk1 > brk0);
    /* Wake the child's private futex once it waits. */
    for (int i = 0; i < 2000 && syscall(SYS_futex, &word, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0) == 0; i++)
        usleep(1000);
    wait_for(6);
    printf("private futex woken across: %d, fork child's write its own: %d\n", results[4],
           results[5]);
    /* mov w0, #42; ret */
    unsigned *code = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    code[0] = 0x52800540;
    code[1] = 0xd65f03c0;
    mprotect(code, 65536, PROT_READ | PROT_EXEC);
    __asm__ volatile("dc cvau, %0\n dsb ish\n ic ivau, %0\n dsb ish\n isb" : : "r"(code) : "memory");
    shared_code = (char *)code;
    step(7);
    wait_for(8);
    printf("code the parent wrote, run by the child: %d\n", results[6]);
    printf("%s, which ended\n", third_map);
    int status = 0;
    waitpid(pid, &status, 0);
    printf("child exit %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    /* Alone again: mapping goes on as ever. */
    char *q = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    q[0] = 1;
    printf("mapped alone: %d\n", q[0]);
    return 0;
}
