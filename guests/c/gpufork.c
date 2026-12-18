/* fwe's GPU device across fork and exec: a fork child's copy of its
 * parent's open fails with ENODEV (the driver's objects are the parent's),
 * whether its parent used the driver or, with `fresh`, never opened the
 * device; its own open works, as fwe moves it into a fresh fwe: its pid,
 * its memory and its other threads (blocked meanwhile in a read, a futex
 * wait and an epoll wait, their thread-local values kept) go on as they
 * were, and its heap: chunks allocated before are kept and freed after, and
 * it goes on growing; code it made at run time, called before the move,
 * is called after it as well; a signal it handles before the move is
 * handled after it too (with glibc, its handler returns through fwe's
 * trampoline, which goes along); memory it shares with its parent
 * (anonymous, a memfd's) stays shared. After an execve its own
 * open works too; the parent's open goes on working. The driver's one
 * ioctl is used directly, its interface from fwe's driver's generated
 * header.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

#include "kapi.h"
#include "../../driver/vulkan/generated.h"

int execv(const char *path, char *const argv[]);
int ftruncate(int fd, long len);

#define SYS_memfd_create 279
#define SHARE_PROT 3 /* PROT_READ | PROT_WRITE */
#define SHARE_ANON 0x21 /* MAP_SHARED | MAP_ANONYMOUS */
#define SHARE_FILE 0x01 /* MAP_SHARED */
void *malloc(unsigned long n);
void free(void *p);

/* Signals handled: SIGUSR1's handler counts them. Linux's `struct
 * sigaction` as the C library takes it. */
struct sig_action {
    void (*handler)(int);
    unsigned long mask[16];
    int flags;
    void (*restorer)(void);
};
int sigaction(int sig, const struct sig_action *act, struct sig_action *old);
#define SIGUSR1 10
static volatile int handled;
static void count_signal(int sig) {
    (void)sig;
    handled++;
}

/* Code made at run time, called through a register from the program's own
 * code, before the move and after: fwe links the call site to the code's
 * translation through a stub of its own, which goes on in the fresh fwe. */
static unsigned *made;

static long call_made(long v) {
    register long x0 __asm__("x0") = v;
    register void *t __asm__("x9") = made;
    __asm__ volatile("blr %1" : "+r"(x0) : "r"(t) : "x30", "memory");
    return x0;
}

#define MADE_CALLS 2000
/* The sum of the calls' results: each adds 5 to its argument. */
#define MADE_SUM ((long)MADE_CALLS * (MADE_CALLS - 1) / 2 + 5L * MADE_CALLS)

static long calls_made(void) {
    long sum = 0;
    for (int k = 0; k < MADE_CALLS; k++) sum += call_made(k);
    return sum;
}

static void make_code(void) {
    made = mmap(0, 16384, 7, 0x22, -1, 0); /* read, write, run; private, anonymous */
    made[0] = 0x91001400;                   /* add x0, x0, #5 */
    made[1] = 0xd65f03c0;                   /* ret */
    __asm__ volatile("dc cvau, %0\n\tdsb ish\n\tic ivau, %0\n\tdsb ish\n\tisb" ::"r"(made) : "memory");
}

/* Chunks of the heap the child allocates before the move, of many sizes
 * (the small ones' records in memory the break grows, as musl's malloc
 * keeps them; the big ones mapped), every third freed before it. */
#define CHUNKS 3000
static unsigned char *chunk[CHUNKS];

static unsigned long chunk_size(int k) { return 16 + (unsigned long)(k * 37) % 4000 + (k % 100 == 0 ? 200000 : 0); }

static void heap_before(void) {
    for (int k = 0; k < CHUNKS; k++) {
        chunk[k] = malloc(chunk_size(k));
        memset(chunk[k], k & 0xff, chunk_size(k));
    }
    for (int k = 0; k < CHUNKS; k += 3) {
        free(chunk[k]);
        chunk[k] = 0;
    }
}

/* After the move: the chunks hold what they held, are freed, and the heap
 * goes on (more allocated and freed). */
static int heap_after(void) {
    int ok = 1;
    for (int k = 0; k < CHUNKS; k++) {
        if (!chunk[k]) continue;
        ok &= chunk[k][0] == (k & 0xff) && chunk[k][chunk_size(k) - 1] == (k & 0xff);
        free(chunk[k]);
    }
    for (int round = 0; round < 3; round++) {
        for (int k = 0; k < CHUNKS; k++) {
            chunk[k] = malloc(chunk_size(k + round));
            ok &= chunk[k] != 0;
            if (chunk[k]) memset(chunk[k], 1, chunk_size(k + round));
        }
        for (int k = 0; k < CHUNKS; k++) free(chunk[k]);
    }
    return ok;
}

/* The child's other threads: each says it is ready, then waits (the move
 * happens meanwhile) and reports its thread-local value: one in a read of
 * `wake`, one in a futex wait on `gate`, one in an epoll wait for
 * `wake_epoll`. */
static __thread long mine;
static int ready[2], wake[2], wake_epoll[2];
static int gate;

#define SYS_epoll_create1 20
#define SYS_epoll_ctl 21
#define SYS_epoll_pwait 22
#define SYS_futex 98
#define FUTEX_WAIT_PRIVATE 128
#define FUTEX_WAKE_PRIVATE 129

static void *reader(void *seen) {
    mine = 77;
    char c = 'r';
    write(ready[1], &c, 1);
    read(wake[0], &c, 1);
    *(long *)seen = mine;
    return 0;
}

static void *futex_waiter(void *seen) {
    mine = 78;
    char c = 'f';
    write(ready[1], &c, 1);
    while (!__atomic_load_n(&gate, __ATOMIC_SEQ_CST)) syscall(SYS_futex, &gate, FUTEX_WAIT_PRIVATE, 0, 0, 0, 0);
    *(long *)seen = mine;
    return 0;
}

static void *epoll_waiter(void *seen) {
    mine = 79;
    int ep = syscall(SYS_epoll_create1, 0);
    unsigned long ev[2] = {1 /* EPOLLIN */, 0};
    syscall(SYS_epoll_ctl, ep, 1 /* EPOLL_CTL_ADD */, wake_epoll[0], ev);
    char c = 'e';
    write(ready[1], &c, 1);
    while (syscall(SYS_epoll_pwait, ep, ev, 1, -1, 0, 8) != 1) {
    }
    read(wake_epoll[0], &c, 1);
    *(long *)seen = mine;
    return 0;
}

#define ENODEV 19
#define EPROTO 71

typedef unsigned int u32;
typedef unsigned long u64;

struct call {
    u32 command, words;
    u64 args, result;
};

/* vkEnumerateInstanceVersion on device `fd`: 0, or -errno. */
static long version(int fd) {
    if (fd < 0) return -errno;
    u32 v = 0;
    u64 w[1] = {(u64)&v};
    struct call c = {FWE_VK_CMD_vkEnumerateInstanceVersion, 1, (u64)w, 0};
    if (ioctl(fd, FWE_VK_IOCTL_CALL, &c) != 0) return -errno;
    return c.result == 0 && v >= (1u << 22) ? 0 : -EPROTO;
}

static const char *outcome(long r) {
    if (r == 0) return "works";
    if (r == -ENODEV) return "ENODEV";
    static char other[32];
    snprintf(other, sizeof other, "errno %ld", -r);
    return other;
}

static int open_device(void) { return open("/dev/fwe-gpu", O_RDWR | O_CLOEXEC); }

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "exec")) {
        printf("exec'd child: its own open %s\n", outcome(version(open_device())));
        return 0;
    }
    int fresh = argc > 1 && !strcmp(argv[1], "fresh");
    int fd = fresh ? -1 : open_device();
    if (!fresh) printf("parent: the driver %s\n", outcome(version(fd)));
    fflush(0);
    /* Memory shared with the child before its fork: anonymous, and a
     * memfd's; the child writes both after its move. */
    volatile int *shared_anon = mmap(0, 4096, SHARE_PROT, SHARE_ANON, -1, 0);
    int mfd = syscall(SYS_memfd_create, "gpufork", 0, 0, 0, 0, 0);
    ftruncate(mfd, 4096);
    volatile int *shared_file = mmap(0, 4096, SHARE_PROT, SHARE_FILE, mfd, 0);
    pid_t pid = fork();
    if (pid == 0) {
        pid_t me = getpid();
        unsigned long size = 1 << 20;
        char *heap = malloc(size);
        memset(heap, 0x5a, size);
        heap_before();
        pipe(ready);
        pipe(wake);
        pipe(wake_epoll);
        void *(*waiters[3])(void *) = {reader, futex_waiter, epoll_waiter};
        pthread_t t[3];
        long seen[3] = {0, 0, 0};
        for (int k = 0; k < 3; k++) pthread_create(&t[k], 0, waiters[k], &seen[k]);
        char c;
        for (int k = 0; k < 3; k++) read(ready[0], &c, 1);
        make_code();
        struct sig_action sa;
        memset(&sa, 0, sizeof sa);
        sa.handler = count_signal;
        sigaction(SIGUSR1, &sa, 0);
        kill(getpid(), SIGUSR1);
        long before = calls_made();
        long own = version(open_device());
        long after = calls_made();
        kill(getpid(), SIGUSR1);
        write(wake[1], "w", 1);
        write(wake_epoll[1], "w", 1);
        __atomic_store_n(&gate, 1, __ATOMIC_SEQ_CST);
        syscall(SYS_futex, &gate, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
        for (int k = 0; k < 3; k++) pthread_join(t[k], 0);
        int heap_ok = heap_after();
        *shared_anon = 41;
        *shared_file = 42;
        int went_on = seen[0] == 77 && seen[1] == 78 && seen[2] == 79;
        if (fresh)
            printf("child: own open %s\n", outcome(own));
        else
            printf("child: inherited open %s, own open %s\n", outcome(version(fd)), outcome(own));
        printf("child: pid %s, memory %s, its threads %s\n", getpid() == me ? "kept" : "changed",
               heap[0] == 0x5a && heap[size - 1] == 0x5a ? "kept" : "lost", went_on ? "went on" : "lost");
        printf("child: its heap %s\n", heap_ok ? "kept and goes on" : "lost");
        printf("child: code made at run time %s\n",
               before == MADE_SUM && after == MADE_SUM ? "called before and after" : "lost");
        printf("child: a signal %s\n", handled == 2 ? "handled before and after" : "lost");
        fflush(0);
        char *again[] = {argv[0], "exec", 0};
        execv("/proc/self/exe", again);
        printf("child: execv: errno %d\n", errno);
        return 1;
    }
    int status = 0;
    waitpid(pid, &status, 0);
    /* A child a signal ended says so (its exit code would read 0). */
    if (status & 0x7f)
        printf("parent: child ended by signal %d\n", status & 0x7f);
    printf("parent: shared memory %s\n",
           *shared_anon == 41 && *shared_file == 42 ? "written by the moved child" : "not shared");
    if (fresh)
        printf("parent: child exit %d\n", (status >> 8) & 0xff);
    else
        printf("parent: child exit %d, its open %s\n", (status >> 8) & 0xff, outcome(version(fd)));
    return 0;
}
