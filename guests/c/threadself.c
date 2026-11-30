/* /proc/thread-self/ns/net, as runsc saves a thread's network namespace
 * before it joins a container's: read as a link and opened, from the main
 * thread and from another. */
typedef long ssize_t;
typedef unsigned long size_t;
typedef unsigned long pthread_t;

int open(const char *path, int flags, ...);
int close(int fd);
ssize_t readlink(const char *path, char *buf, size_t n);
int strncmp(const char *a, const char *b, size_t n);
int printf(const char *format, ...);
int fflush(void *f);
int *__errno_location(void);
int pthread_create(pthread_t *t, const void *attr, void *(*fn)(void *), void *arg);
int pthread_join(pthread_t t, void **ret);

static void *check(void *who) {
    char buf[64] = {0};
    ssize_t n = readlink("/proc/thread-self/ns/net", buf, sizeof buf - 1);
    int link = n > 0 && strncmp(buf, "net:[", 5) == 0;
    int fd = open("/proc/thread-self/ns/net", 0);
    printf("%s: a net link %d, opened %d (errno %d)\n", (const char *)who, link, fd >= 0,
           fd >= 0 ? 0 : *__errno_location());
    fflush(0);
    if (fd >= 0) close(fd);
    return 0;
}

int main(void) {
    check("main thread");
    pthread_t t;
    pthread_create(&t, 0, check, "other thread");
    pthread_join(t, 0);
    return 0;
}
