/* fwe's GPU device across fork and exec: a fork child's copy of its
 * parent's open fails with ENODEV (the driver's objects are the parent's),
 * whether its parent used the driver or, with `fresh`, never opened the
 * device; its own open works, as fwe moves it into a fresh fwe: its pid,
 * its memory and its other thread (blocked in a read meanwhile, its
 * thread-local value kept) go on as they were. After an execve its own
 * open works too; the parent's open goes on working. The driver's one
 * ioctl is used directly, its interface from fwe's driver's generated
 * header.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

#include "kapi.h"
#include "../../driver/vulkan/generated.h"

int execv(const char *path, char *const argv[]);
void *malloc(unsigned long n);

/* The child's other thread: says it is ready, then waits on `wake` (the
 * move happens meanwhile) and reports its thread-local value. */
static __thread long mine;
static int ready[2], wake[2];

static void *waiter(void *seen) {
    mine = 77;
    char c = 'r';
    write(ready[1], &c, 1);
    read(wake[0], &c, 1);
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
    pid_t pid = fork();
    if (pid == 0) {
        pid_t me = getpid();
        unsigned long size = 1 << 20;
        char *heap = malloc(size);
        memset(heap, 0x5a, size);
        pipe(ready);
        pipe(wake);
        pthread_t t;
        long seen = 0;
        pthread_create(&t, 0, waiter, &seen);
        char c;
        read(ready[0], &c, 1);
        long own = version(open_device());
        write(wake[1], "w", 1);
        pthread_join(t, 0);
        if (fresh)
            printf("child: own open %s\n", outcome(own));
        else
            printf("child: inherited open %s, own open %s\n", outcome(version(fd)), outcome(own));
        printf("child: pid %s, memory %s, its thread %s\n", getpid() == me ? "kept" : "changed",
               heap[0] == 0x5a && heap[size - 1] == 0x5a ? "kept" : "lost", seen == 77 ? "went on" : "lost");
        fflush(0);
        char *again[] = {argv[0], "exec", 0};
        execv("/proc/self/exe", again);
        printf("child: execv: errno %d\n", errno);
        return 1;
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (fresh)
        printf("parent: child exit %d\n", (status >> 8) & 0xff);
    else
        printf("parent: child exit %d, its open %s\n", (status >> 8) & 0xff, outcome(version(fd)));
    return 0;
}
