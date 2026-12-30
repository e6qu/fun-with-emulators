/* NT synchronization objects (`/dev/ntsync`) as wineserver and Wine's
 * processes use them: the device opened, objects made, a wait in a fork
 * child (which has the descriptors) served by its parent's post, an
 * object made after the fork passed to the child over a Unix socket
 * (`SCM_RIGHTS`) and waited on there, a thread's wait for all of two
 * objects served once both are posted, and a mutex its owner in another
 * process left, killed as wineserver kills a dead thread's mutexes, then
 * taken as abandoned (`EOWNERDEAD`). Each line says what a step gave.
 *
 * Built freestanding against the libc's shared library (no system
 * headers), as the other kernel-interface guests. */

#include "kapi.h"

struct iovec {
    void *base;
    size_t len;
};

struct msghdr {
    void *name;
    unsigned namelen;
    struct iovec *iov;
    size_t iovlen;
    void *control;
    size_t controllen;
    int flags;
};

int socketpair(int domain, int type, int protocol, int fds[2]);
ssize_t sendmsg(int fd, const struct msghdr *msg, int flags);
ssize_t recvmsg(int fd, struct msghdr *msg, int flags);
ssize_t readlink(const char *path, char *buf, size_t n);

#define AF_UNIX 1
#define SOCK_STREAM 1
#define SOL_SOCKET 1
#define SCM_RIGHTS 1
#define EOWNERDEAD 130

/* include/uapi/linux/ntsync.h */
#define NTSYNC_IOC_CREATE_SEM 0x40084e80
#define NTSYNC_IOC_WAIT_ANY 0xc0284e82
#define NTSYNC_IOC_WAIT_ALL 0xc0284e83
#define NTSYNC_IOC_CREATE_MUTEX 0x40084e84
#define NTSYNC_IOC_CREATE_EVENT 0x40084e87
#define NTSYNC_IOC_SEM_RELEASE 0xc0044e81
#define NTSYNC_IOC_MUTEX_KILL 0x40044e86
#define NTSYNC_IOC_EVENT_SET 0x80044e88

struct wait_args {
    unsigned long timeout;
    unsigned long objs;
    unsigned count, index, flags, owner, alert, pad;
};

static int dev;

/* Make an object by `req` with the two words `a`, `b`. */
static int make(unsigned long req, unsigned a, unsigned b) {
    unsigned w[2] = {a, b};
    return ioctl(dev, req, w);
}

/* Wait for any (or `all`) of `n` objects `fds` as `owner`, with no
 * timeout: the index, or -errno. */
static int wait_for(int *fds, unsigned n, int all, unsigned owner) {
    struct wait_args w = {~0ul, (unsigned long)fds, n, ~0u, 0, owner, 0, 0};
    int r = ioctl(dev, all ? NTSYNC_IOC_WAIT_ALL : NTSYNC_IOC_WAIT_ANY, &w);
    return r < 0 ? -errno : (int)w.index;
}

static void post_event(int fd) {
    unsigned prev;
    ioctl(fd, NTSYNC_IOC_EVENT_SET, &prev);
}

static void post_sem(int fd) {
    unsigned add = 1;
    ioctl(fd, NTSYNC_IOC_SEM_RELEASE, &add);
}

static int both[2];

static void *waits_for_both(void *arg) {
    (void)arg;
    long r = wait_for(both, 2, 1, 3);
    return (void *)r;
}

int main(void) {
    dev = open("/dev/ntsync", O_RDONLY | O_CLOEXEC);
    printf("device: %s\n", dev >= 0 ? "open" : "none");
    if (dev < 0) {
        return 1;
    }
    int ev = make(NTSYNC_IOC_CREATE_EVENT, 0, 0);
    char link[64] = {0}, path[32];
    snprintf(path, sizeof path, "/proc/self/fd/%d", ev);
    readlink(path, link, sizeof link - 1);
    printf("event: %s\n", link);

    /* A fork child's wait, served by its parent's post. */
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    pid_t child = fork();
    if (child == 0) {
        int r = wait_for(&ev, 1, 0, 2);
        /* The semaphore its parent makes and sends. */
        char byte;
        char control[24];
        struct iovec iov = {&byte, 1};
        struct msghdr m = {0, 0, &iov, 1, control, sizeof control, 0};
        recvmsg(sv[1], &m, 0);
        int sem;
        memcpy(&sem, control + 16, 4);
        int s = wait_for(&sem, 1, 0, 2);
        _exit(r == 0 && s == 0 ? 0 : 1);
    }
    usleep(50000);
    post_event(ev);
    int sem = make(NTSYNC_IOC_CREATE_SEM, 0, 1);
    char byte = 'x';
    char control[24] = {0};
    unsigned long len = 20;
    int level = SOL_SOCKET, type = SCM_RIGHTS;
    memcpy(control, &len, 8);
    memcpy(control + 8, &level, 4);
    memcpy(control + 12, &type, 4);
    memcpy(control + 16, &sem, 4);
    struct iovec iov = {&byte, 1};
    struct msghdr m = {0, 0, &iov, 1, control, sizeof control, 0};
    sendmsg(sv[0], &m, 0);
    usleep(50000);
    post_sem(sem);
    printf("fork child, then a passed semaphore: status %d\n", reap(child));

    /* A thread's wait for all of two objects. */
    both[0] = make(NTSYNC_IOC_CREATE_SEM, 0, 1);
    both[1] = make(NTSYNC_IOC_CREATE_EVENT, 1, 0);
    pthread_t t;
    pthread_create(&t, 0, waits_for_both, 0);
    usleep(30000);
    post_sem(both[0]);
    usleep(30000);
    post_event(both[1]);
    void *got;
    pthread_join(t, &got);
    printf("a thread's wait for both: %ld\n", (long)got);

    /* A mutex its owner, another process, left: killed, then abandoned. */
    int mutex = make(NTSYNC_IOC_CREATE_MUTEX, 0, 0);
    child = fork();
    if (child == 0) {
        _exit(wait_for(&mutex, 1, 0, 77) == 0 ? 0 : 1);
    }
    printf("owner's child: status %d\n", reap(child));
    unsigned owner = 77;
    printf("killed: %d\n", ioctl(mutex, NTSYNC_IOC_MUTEX_KILL, &owner));
    printf("taken: %s\n", wait_for(&mutex, 1, 0, 5) == -EOWNERDEAD ? "EOWNERDEAD" : "another way");
    return 0;
}
