/* Memory below 4 GiB at a fixed address, which macOS keeps from every
 * arm64 program: to the program the low 4 GiB are a mapping of the
 * host's, so `MAP_FIXED_NOREPLACE` finds the place taken (`EEXIST`), as
 * HotSpot's heap's first choice is, and a hint is placed elsewhere; and
 * `MAP_FIXED` replaces it, as Wine's copy of Windows' shared user data at
 * 0x7ffe0000 does. The memory so mapped is then used as any: loads and
 * stores of each size, atomics and an exclusive pair, a buffer handed to
 * the kernel both ways, a shared mapping of a file that shows the file's
 * later writes, a thread's and a fork child's reads, `mprotect`, its line
 * in /proc/self/maps, and `munmap`, after which the place is the host's
 * again. Code there is refused (`ENOMEM`, `EACCES`). Each line says what
 * the call gave. With the argument `elsewhere`, as HotSpot does when its
 * heap's first choice is refused, it maps anywhere instead; with `fail`, as
 * an unpatched Wine does, it ends with status 1 (and fwe names its VM).
 *
 * Built freestanding against the libc's shared library (no system
 * headers), as the other kernel-interface guests. */

#include "kapi.h"

int mprotect(void *addr, size_t len, int prot);

#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_SHARED 0x01
#define MAP_PRIVATE 0x02
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define MAP_FIXED_NOREPLACE 0x100000
#define MAP_FAILED ((void *)-1)
#define EACCES 13
#define ENOMEM 12
#define EEXIST 17
#define LEN 0x10000

static const char *name(int e) {
    return e == ENOMEM ? "ENOMEM" : e == EEXIST ? "EEXIST" : e == EACCES ? "EACCES" : "another error";
}

static void *ask(const char *what, unsigned long at, int prot, int flags, int fd) {
    void *p = mmap((void *)at, LEN, prot, flags | (fd < 0 ? MAP_ANONYMOUS : 0), fd, 0);
    if (p == MAP_FAILED)
        printf("%s: %s\n", what, name(errno));
    else
        printf("%s: %s\n", what, p == (void *)at ? "mapped there" : "mapped elsewhere");
    return p;
}

static void *reader(void *arg) {
    return (void *)(unsigned long)*(volatile unsigned *)arg;
}

int main(int argc, char **argv) {
    ask("noreplace at 0x7ffe0000", 0x7ffe0000ul, PROT_READ, MAP_PRIVATE | MAP_FIXED_NOREPLACE, -1);
    if (argc > 1 && strcmp(argv[1], "elsewhere") == 0) {
        ask("anywhere", 0, PROT_READ | PROT_WRITE, MAP_PRIVATE, -1);
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "fail") == 0)
        return 1;
    ask("code at 0x30000000", 0x30000000ul, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, -1);
    unsigned char *m = ask("fixed at 0x10000000", 0x10000000ul, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, -1);
    if (m == MAP_FAILED)
        return 1;

    /* Loads and stores of each size, and a copy. */
    volatile unsigned char *b = m;
    b[1] = 0x11;
    *(volatile unsigned short *)(m + 2) = 0x2222;
    *(volatile unsigned *)(m + 4) = 0x33333333;
    *(volatile unsigned long *)(m + 8) = 0x4444444444444444ul;
    memcpy(m + 0x100, "copied below 4 GiB", 19);
    printf("stores: %s\n", b[1] == 0x11 && *(volatile unsigned short *)(m + 2) == 0x2222 &&
                                   *(volatile unsigned *)(m + 4) == 0x33333333 &&
                                   *(volatile unsigned long *)(m + 8) == 0x4444444444444444ul &&
                                   strcmp((char *)m + 0x100, "copied below 4 GiB") == 0
                               ? "read back"
                               : "lost");

    /* Atomics: an add, and a compare-and-swap. */
    unsigned long *counter = (unsigned long *)(m + 0x200);
    *counter = 40;
    __atomic_fetch_add(counter, 2, __ATOMIC_SEQ_CST);
    unsigned long want = 42;
    int swapped = __atomic_compare_exchange_n(counter, &want, 7, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    printf("atomics: %s\n", swapped && *counter == 7 ? "42, then 7" : "wrong");

    /* A buffer handed to the kernel: written from, then read into. */
    int fds[2];
    pipe(fds);
    write(fds[1], m + 0x100, 19);
    ssize_t got = read(fds[0], m + 0x300, 19);
    printf("kernel: %s\n", got == 19 && memcmp(m + 0x300, "copied below 4 GiB", 19) == 0 ? "both ways" : "wrong");

    /* A thread's read, and a fork child's. */
    *(volatile unsigned *)(m + 0x400) = 1234;
    pthread_t t;
    void *seen;
    pthread_create(&t, 0, reader, m + 0x400);
    pthread_join(t, &seen);
    pid_t child = fork();
    if (child == 0)
        _exit(*(volatile unsigned *)(m + 0x400) == 1234 ? 7 : 1);
    int status = 0;
    waitpid(child, &status, 0);
    printf("thread and child: %s\n",
           (unsigned long)seen == 1234 && (status >> 8 & 0xff) == 7 ? "1234 each" : "wrong");

    /* A shared mapping of a file: the file's later writes show. */
    int fd = open("/tmp/lowmap-file", O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        printf("file: not opened\n");
        return 1;
    }
    char page[LEN];
    memset(page, 0, sizeof page);
    memcpy(page, "first", 6);
    write(fd, page, sizeof page);
    volatile char *f = ask("shared file at 0x20000000", 0x20000000ul, PROT_READ, MAP_SHARED | MAP_FIXED, fd);
    if (f == MAP_FAILED)
        return 1;
    int first = strcmp((char *)f, "first") == 0;
    syscall(68 /* pwrite64 */, fd, "later", 6, 0L);
    printf("file: %s\n", first && strcmp((char *)f, "later") == 0 ? "first, then later" : "wrong");
    close(fd);
    unlink("/tmp/lowmap-file");

    /* Its line in /proc/self/maps. */
    /* (After a newline of its own, the first line starts as the others.) */
    char maps[16384] = "\n";
    int mfd = open("/proc/self/maps", O_RDONLY);
    ssize_t n = 1, r;
    while (n < (ssize_t)sizeof maps - 1 && (r = read(mfd, maps + n, sizeof maps - 1 - n)) > 0)
        n += r;
    maps[n] = 0;
    close(mfd);
    printf("maps: %s\n", strstr(maps, "\n10000000-10010000 rw-p") ? "listed" : "missing");

    /* Protections: code refused; read-only kept. */
    int x = mprotect(m, LEN, PROT_READ | PROT_EXEC);
    printf("mprotect exec: %s\n", x == 0 ? "allowed" : name(errno));
    printf("mprotect read: %s\n", mprotect(m, LEN, PROT_READ) == 0 && b[1] == 0x11 ? "read" : "wrong");

    /* Unmapped: the place is the host's again. */
    printf("munmap: %s\n", munmap(m, LEN) == 0 ? "done" : name(errno));
    ask("noreplace at 0x10000000", 0x10000000ul, PROT_READ, MAP_PRIVATE | MAP_FIXED_NOREPLACE, -1);
    return 0;
}
