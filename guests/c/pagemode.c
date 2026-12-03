/* The memory calls in the page size the guest is shown (`AT_PAGESZ`), as
 * a Linux kernel built with that page size takes them: mappings placed on
 * a page, and every object loaded (the program, the dynamic linker) at its
 * segments' largest alignment; a start a quarter of a page off one refused
 * by munmap, mprotect, a fixed mmap, madvise and shmat; lengths rounded up
 * to whole pages; a file read as zeros past its end within its last page,
 * and SIGBUS past that page; the break on a page; the huge page size of
 * that page size. */
int printf(const char *fmt, ...);
long syscall(long n, ...);
void *mmap(void *addr, unsigned long len, int prot, int flags, int fd, long off);
void *mremap(void *old, unsigned long old_len, unsigned long new_len, int flags, ...);
int open(const char *path, int flags, ...);
long read(int fd, void *buf, unsigned long n);
long write(int fd, const void *buf, unsigned long n);
int close(int fd);
int unlink(const char *path);
char *strstr(const char *s, const char *t);
int snprintf(char *s, unsigned long n, const char *fmt, ...);
unsigned long getauxval(unsigned long type);
long sysconf(int name);
int shmget(int key, unsigned long size, int flags);
void *shmat(int id, const void *addr, int flags);
int shmctl(int id, int cmd, void *buf);
int fork(void);
int waitpid(int pid, int *status, int options);
int fflush(void *f);
void _exit(int status);
int *__errno_location(void);
struct phdr {
    unsigned type, flags;
    unsigned long offset, vaddr, paddr, filesz, memsz, align;
};
struct dl_phdr_info {
    unsigned long addr;
    const char *name;
    const struct phdr *phdr;
    unsigned short phnum;
};
int dl_iterate_phdr(int (*cb)(struct dl_phdr_info *, unsigned long, void *), void *data);
#define errno (*__errno_location())

#define AT_PAGESZ 6
#define AT_BASE 7
#define _SC_PAGESIZE 30
#define SYS_brk 214
#define SYS_munmap 215
#define SYS_mprotect 226
#define SYS_madvise 233
/* The calls themselves: a C library can round a start down to a page. */
#define munmap(a, l) syscall(SYS_munmap, a, l)
#define mprotect(a, l, p) syscall(SYS_mprotect, a, l, p)
#define madvise(a, l, v) syscall(SYS_madvise, a, l, v)
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define MAP_FAILED ((void *)-1)
#define MADV_DONTNEED 4
#define MREMAP_MAYMOVE 1
#define O_RDWR 2
#define O_CREAT 0100
#define O_TRUNC 01000
#define IPC_PRIVATE 0
#define IPC_CREAT 01000
#define IPC_RMID 0
#define RW (PROT_READ | PROT_WRITE)
#define ANON (MAP_PRIVATE | MAP_ANONYMOUS)

/* "ok", or the errno a call failed with. */
static const char *res(int failed) {
    static char buf[16];
    if (!failed)
        return "ok";
    snprintf(buf, sizeof buf, "errno %d", errno);
    return buf;
}

/* Whether /proc/self/maps has a mapping from `start` to `end`. */
static int mapped(unsigned long start, unsigned long end) {
    static char buf[1 << 16];
    char want[64];
    int fd = open("/proc/self/maps", 0);
    long n = 0, r;
    while (n < (long)sizeof buf - 1 && (r = read(fd, buf + n, sizeof buf - 1 - n)) > 0)
        n += r;
    close(fd);
    buf[n] = 0;
    snprintf(want, sizeof want, "%lx-%lx ", start, end);
    return strstr(buf, want) != 0;
}

/* Whether an object is loaded at its segments' largest alignment: its
 * bias a multiple of it. Counts those that are not in `data`. */
static int misplaced(struct dl_phdr_info *info, unsigned long size, void *data) {
    (void)size;
    unsigned long align = 1;
    for (int i = 0; i < info->phnum; i++)
        if (info->phdr[i].type == 1 && info->phdr[i].align > align)
            align = info->phdr[i].align;
    if (info->addr % align != 0)
        ++*(int *)data;
    return 0;
}

/* The `Hugepagesize` line of /proc/meminfo. */
static void huge_page_size(void) {
    static char buf[1 << 13];
    int fd = open("/proc/meminfo", 0);
    long n = read(fd, buf, sizeof buf - 1);
    close(fd);
    buf[n > 0 ? n : 0] = 0;
    char *l = strstr(buf, "Hugepagesize:");
    char *e = l;
    while (e && *e && *e != '\n')
        e++;
    printf("%.*s\n", l ? (int)(e - l) : 0, l ? l : "");
}

int main(void) {
    unsigned long P = getauxval(AT_PAGESZ), Q = P / 4;
    printf("page %lu, sysconf %ld\n", P, sysconf(_SC_PAGESIZE));
    huge_page_size();

    char *p = mmap(0, 4 * P, RW, ANON, -1, 0);
    char *small = mmap(0, 100, PROT_READ, ANON, -1, 0);
    printf("placed on pages: %d %d\n", (unsigned long)p % P == 0, (unsigned long)small % P == 0);
    int off = 0;
    dl_iterate_phdr(misplaced, &off);
    printf("the dynamic linker on a page: %d, every object at its alignment: %d\n",
           getauxval(AT_BASE) % P == 0, off == 0);
    printf("a small mapping is a page: %d\n", mapped((unsigned long)small, (unsigned long)small + P));

    printf("munmap off a page: %s\n", res(munmap(p + Q, P)));
    printf("mprotect off a page: %s\n", res(mprotect(p + Q, P, PROT_READ)));
    printf("fixed mmap off a page: %s\n",
           res(mmap(p + Q, P, RW, ANON | MAP_FIXED, -1, 0) == MAP_FAILED));
    printf("madvise off a page: %s\n", res(madvise(p + Q, P, MADV_DONTNEED)));
    int shm = shmget(IPC_PRIVATE, P, IPC_CREAT | 0600);
    printf("shmat off a page: %s\n", res(shmat(shm, p + Q, 0) == (void *)-1));
    shmctl(shm, IPC_RMID, 0);

    /* One byte is a whole page. */
    mprotect(p, 1, PROT_READ);
    printf("mprotect of a byte: %d\n", mapped((unsigned long)p, (unsigned long)p + P));
    munmap(p + 2 * P, 1);
    printf("munmap of a byte: %d %d\n", mapped((unsigned long)p + P, (unsigned long)p + 2 * P),
           mapped((unsigned long)p + 3 * P, (unsigned long)p + 4 * P));
    char *moved = mremap(p + P, P, 16 * P, MREMAP_MAYMOVE);
    printf("moved on a page: %d\n", moved != MAP_FAILED && (unsigned long)moved % P == 0);

    /* A file of 100 bytes: zeros to the end of its page, SIGBUS past. */
    int fd = open("/pagemode.dat", O_RDWR | O_CREAT | O_TRUNC, 0600);
    char x[100];
    for (int i = 0; i < 100; i++)
        x[i] = 'x';
    write(fd, x, sizeof x);
    char *f = mmap(0, 2 * P, PROT_READ, MAP_SHARED, fd, 0);
    printf("file: %c, its page past the end %d %d\n", f[99], f[100], f[P - 1]);
    fflush(0);
    int pid = fork();
    if (pid == 0) {
        volatile char c = f[P];
        (void)c;
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    printf("past its page: signal %d\n", status & 0x7f);
    close(fd);
    unlink("/pagemode.dat");

    unsigned long brk = syscall(SYS_brk, 0);
    printf("break on a page: %d\n", brk % P == 0);
    return 0;
}
