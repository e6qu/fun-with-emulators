/* Futexes in a shared mapping of a file are told apart by the offset in
 * the file, as Linux keys a file's page: processes that map different
 * pages of one memfd each on its own wait on the first word of their page,
 * and a wake of one page's word, through a mapping of the whole file,
 * wakes that page's waiter alone (as gVisor's Sentry wakes each stub's
 * syscall thread on its own page of its memory file). */
int printf(const char *fmt, ...);
long syscall(long n, ...);
int memfd_create(const char *name, unsigned flags);
int ftruncate(int fd, long len);
void *mmap(void *a, unsigned long n, int prot, int flags, int fd, long off);
int fork(void);
int waitpid(int pid, int *st, int o);
void _exit(int c);
unsigned alarm(unsigned s);
unsigned long getauxval(unsigned long type);

#define SYS_futex 98
#define SYS_nanosleep 101
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define MAP_SHARED 1
#define AT_PAGESZ 6

/* Waits on the first word of page `page` of `fd`: 0 if woken, 1 if not
 * within `secs` seconds. */
static int waiter(int fd, unsigned long page, long secs) {
    unsigned long p = getauxval(AT_PAGESZ);
    volatile unsigned *w = mmap(0, p, 3, MAP_SHARED, fd, page * p);
    long ts[2] = {secs, 0};
    return syscall(SYS_futex, w, FUTEX_WAIT, 0, ts, 0, 0) == 0 ? 0 : 1;
}

int main(void) {
    alarm(20);
    unsigned long p = getauxval(AT_PAGESZ);
    int fd = memfd_create("pages", 0);
    ftruncate(fd, 2 * p);
    volatile char *whole = mmap(0, 2 * p, 3, MAP_SHARED, fd, 0);
    int first = fork();
    if (first == 0)
        _exit(waiter(fd, 0, 2));
    int second = fork();
    if (second == 0)
        _exit(waiter(fd, 1, 5));
    /* Woken once the second page's waiter waits: tried for three seconds. */
    long woken = 0;
    for (int i = 0; i < 30 && woken == 0; i++) {
        long ts[2] = {0, 100 * 1000 * 1000};
        syscall(SYS_nanosleep, ts, 0);
        woken = syscall(SYS_futex, whole + p, FUTEX_WAKE, 1, 0, 0, 0);
    }
    int st1 = 0, st2 = 0;
    waitpid(second, &st2, 0);
    waitpid(first, &st1, 0);
    printf("woken: %ld; the second page's waiter woken: %d, the first's not: %d\n", woken,
           ((st2 >> 8) & 0xff) == 0, ((st1 >> 8) & 0xff) == 1);
    return 0;
}
