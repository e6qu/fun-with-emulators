/* vm.mmap_min_addr is the lowest address a mapping can be at: a fixed
 * mapping below it is refused (EPERM), and a hint below it is not taken,
 * as on Linux, for a process without CAP_SYS_RAWIO (the program runs as
 * nobody). Natively it is 4 GiB, which macOS reserves on arm64, so a
 * program that places its own processes' memory (gVisor's Sentry) keeps
 * it where fwe can map it. Root, with CAP_SYS_RAWIO, maps below it where
 * nothing is; natively the host's reserved memory is there, and so is the
 * space from 4 GiB to fwe's own image, which ASLR slides above it: a
 * place there asked for with MAP_FIXED_NOREPLACE is taken (EEXIST), as a
 * program that looks for room so (LTP's munmap04, from a fork child, from
 * 256 MiB up past 4 GiB) expects, never out of memory. */
typedef unsigned long size_t;

void *mmap(void *addr, size_t len, int prot, int flags, int fd, long off);
int open(const char *path, int flags, ...);
long read(int fd, void *buf, size_t n);
int close(int fd);
int printf(const char *format, ...);
unsigned long strtoul(const char *s, char **end, int base);
int *__errno_location(void);
unsigned getuid(void);
int setgid(unsigned gid);
int setuid(unsigned uid);

#define PROT_READ 1
#define MAP_PRIVATE 2
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define MAP_FIXED_NOREPLACE 0x100000
#define FAILED ((void *)-1)
#define EEXIST 17
#define LOW ((void *)0x10000000UL)
int munmap(void *addr, size_t len);
int fork(void);
int waitpid(int pid, int *status, int options);
void _exit(int status);

/* A place asked for without replacing: mapped, or taken. */
static int mapped_or_taken(void *at) {
    void *p = mmap(at, 3 << 14, 0, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    int placed = p == at && munmap(p, 3 << 14) == 0;
    return placed || (p == FAILED && *__errno_location() == EEXIST);
}

/* Below 4 GiB, and at 4 GiB, where the host's reserved part ends. */
static int low_mapped_or_taken(void) {
    return mapped_or_taken(LOW) && mapped_or_taken((void *)0x100000000UL);
}

int main(void) {
    if (getuid() != 0) return 3;
    printf("as root, not replacing, below it: mapped or taken: %d\n", low_mapped_or_taken());
    int pid = fork();
    if (pid == 0)
        _exit(low_mapped_or_taken() ? 0 : 1);
    int status = -1;
    waitpid(pid, &status, 0);
    printf("so in a fork child: %d\n", status == 0);
    if (setgid(65534) != 0 || setuid(65534) != 0) return 2;
    char buf[32] = {0};
    int fd = open("/proc/sys/vm/mmap_min_addr", 0);
    read(fd, buf, sizeof buf - 1);
    close(fd);
    unsigned long min = strtoul(buf, 0, 10);
    printf("vm.mmap_min_addr: %lu\n", min);
    void *below = (void *)(min - 0x100000);
    void *p = mmap(below, 65536, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    printf("fixed below it: errno %d\n", p == FAILED ? *__errno_location() : 0);
    p = mmap(below, 65536, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    printf("fixed, not replacing, below it: errno %d\n", p == FAILED ? *__errno_location() : 0);
    p = mmap(below, 65536, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    printf("a hint below it, placed at or above it: %d\n", p != FAILED && (unsigned long)p >= min);
    return 0;
}
