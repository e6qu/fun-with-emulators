/* A program linked for 4 KiB pages (-z max-page-size=4096), as Linux runs
 * one on 4 KiB pages: fwe gives it 4 KiB pages on the Mac's 16 KiB ones.
 *   - AT_PAGESZ is 4096, and the program's segments are where it was
 *     linked to have them;
 *   - the program placed so that where its memory is writable from for
 *     good (the end of PT_GNU_RELRO, else its first writable segment)
 *     starts a 16 KiB page: its data shares none with read-only memory;
 *   - one 4 KiB page of a mapping replaced at a fixed place, unmapped, made
 *     read-only or inaccessible, its neighbours in the same 16 KiB page
 *     keep their contents and protections: an access the neighbours allow
 *     works, one the page refuses faults (a fork child's, which dies of
 *     SIGSEGV);
 *   - plain, atomic and exclusive accesses (two threads counting with
 *     both) in a page whose neighbour is read-only;
 *   - read(2) into a writable page beside a read-only one, and into the
 *     read-only one (EFAULT);
 *   - a private mapping of a file at a 4 KiB offset;
 *   - code written into a page beside one of other protections (its
 *     host page inaccessible), the caches cleaned there, then run;
 *   - a fork child, whose copy of all of it behaves the same;
 *   - shared mappings fwe places (anonymous, and of a file open only for
 *     reading), private memory placed after them, and a fork child's
 *     writes to the shared one seen; a writable shared mapping of that
 *     file refused (EACCES);
 *   - a private file mapping grown by mremap, its new part the file's;
 *     a mapping grown past the address space refused (ENOMEM), in place
 *     or moved, and an old range past it (EFAULT);
 *   - a handler of SIGSEGV run for faults on an inaccessible 4 KiB page,
 *     its program going on past each, as the handler had it;
 *   - a vfork child's write seen by its parent.
 * Each case prints "NAME: ok", or what it found, and the last line counts
 * them.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

#include "kapi.h"

unsigned long getauxval(unsigned long type);
int mprotect(void *addr, size_t len, int prot);
void *mremap(void *old, size_t old_len, size_t new_len, int flags, ...);
pid_t vfork(void);

/* Linux's sigaction as musl takes it. */
struct ksigaction {
    void (*handler)(int, void *, void *);
    unsigned long mask[16];
    int flags;
    void (*restorer)(void);
};
int sigaction(int sig, const struct ksigaction *act, struct ksigaction *old);
#define SA_SIGINFO 4

#define AT_PHDR 3
#define AT_PHNUM 5
#define AT_PAGESZ 6
#define PT_LOAD 1
#define PT_PHDR 6
#define PT_GNU_RELRO 0x6474e552
#define PF_W 2

/* An ELF64 program header. */
struct phdr {
    unsigned int type, flags;
    unsigned long offset, vaddr, paddr, filesz, memsz, align;
};
#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define PAGE 4096ul
#define HOST (16 * 1024ul)
#define ENOMEM 12
#define EFAULT 14
#define EACCES 13
#define MREMAP_MAYMOVE 1
#define SIGSEGV 11

static int passed, cases;

/* SIGSEGV's handler for the fault case: the address noted, and the
 * program on past the faulting load (`uc_mcontext.pc`, at 440 in arm64's
 * ucontext; `si_addr` at 16 in its siginfo). */
static volatile unsigned long handled, handled_at;
static void step_past(int sig, void *si, void *ctx) {
    (void)sig;
    handled_at = *(unsigned long *)((char *)si + 16);
    *(unsigned long *)((char *)ctx + 440) += 4;
    handled++;
}

static void check(const char *name, int ok, const char *detail, unsigned long value) {
    cases++;
    if (ok) {
        passed++;
        printf("%s: ok\n", name);
    } else {
        printf("%s: %s %#lx\n", name, detail, value);
    }
    fflush(0);
}

/* Whether `*at` (written if `write`) faults: a fork child's access, which
 * dies of SIGSEGV if it does. */
static int faults(volatile unsigned char *at, int write) {
    fflush(0);
    pid_t pid = fork();
    if (pid == 0) {
        if (write)
            *at = 1;
        else
            (void)*at;
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return (status & 0x7f) == SIGSEGV;
}

/* A host page's worth of 4 KiB pages, on a 16 KiB boundary, each filled
 * with its own byte. */
static unsigned char *host_page(void) {
    unsigned char *m = mmap(0, 2 * HOST, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == (void *)-1)
        return 0;
    unsigned char *at = (unsigned char *)(((unsigned long)m + HOST - 1) & ~(HOST - 1));
    for (int k = 0; k < 4; k++)
        memset(at + k * PAGE, 0x10 + k, PAGE);
    return at;
}

static int all(const unsigned char *at, unsigned char b, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (at[i] != b)
            return 0;
    return 1;
}

static unsigned long counter_at;

static void *count(void *arg) {
    (void)arg;
    volatile unsigned long *c = (unsigned long *)counter_at;
    for (int i = 0; i < 20000; i++) {
        if (i & 1) {
            __atomic_fetch_add(c, 1, __ATOMIC_SEQ_CST);
        } else {
            unsigned long old = __atomic_load_n(c, __ATOMIC_RELAXED);
            while (!__atomic_compare_exchange_n(c, &old, old + 1, 1, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED))
                ;
        }
    }
    return 0;
}

/* Clean and invalidate the caches over `[at, at + n)` for code written
 * there, as __clear_cache does. */
static void sync_code(unsigned char *at, size_t n) {
    for (size_t i = 0; i < n; i += 64)
        __asm__ volatile("dc cvau, %0" ::"r"(at + i) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (size_t i = 0; i < n; i += 64)
        __asm__ volatile("ic ivau, %0" ::"r"(at + i) : "memory");
    __asm__ volatile("dsb ish\n isb" ::: "memory");
}

/* The cases on host page `h`, its pages 1 read-only and 2 inaccessible,
 * 0 and 3 writable: in this process or a fork child's copy. */
static int mixed_ok(unsigned char *h) {
    h[0] = 0x55;
    h[3 * PAGE + 7] = 0x66;
    return h[0] == 0x55 && h[3 * PAGE + 7] == 0x66 && all(h + PAGE, 0x11, PAGE);
}

/* Where the program's memory is writable from for good, loaded: the end
 * of PT_GNU_RELRO, else its first writable segment's start, as a page. */
static unsigned long writable_from(void) {
    const struct phdr *ph = (const struct phdr *)getauxval(AT_PHDR);
    unsigned long n = getauxval(AT_PHNUM), bias = 0, relro = 0, rw = 0;
    for (unsigned long i = 0; i < n; i++) {
        if (ph[i].type == PT_PHDR) bias = (unsigned long)ph - ph[i].vaddr;
        if (ph[i].type == PT_GNU_RELRO) relro = ph[i].vaddr + ph[i].memsz;
        if (ph[i].type == PT_LOAD && ph[i].flags & PF_W && !rw) rw = ph[i].vaddr;
    }
    return (bias + (relro ? relro : rw)) & ~(PAGE - 1);
}

int main(void) {
    check("page size", getauxval(AT_PAGESZ) == PAGE, "AT_PAGESZ", getauxval(AT_PAGESZ));
    unsigned long writable = writable_from();
    check("data on host pages of its own", writable % HOST == 0, "from", writable);

    /* One page replaced at a fixed place. */
    unsigned char *h = host_page();
    unsigned char *p = mmap(h + PAGE, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    check("a page replaced", p == h + PAGE && all(h + PAGE, 0, PAGE) && all(h, 0x10, PAGE) && all(h + 2 * PAGE, 0x12, PAGE) &&
              all(h + 3 * PAGE, 0x13, PAGE),
          "at", (unsigned long)p);

    /* One page unmapped. */
    h = host_page();
    int r = munmap(h + 2 * PAGE, PAGE);
    check("a page unmapped", r == 0 && faults(h + 2 * PAGE, 0) && all(h + PAGE, 0x11, PAGE) && all(h + 3 * PAGE, 0x13, PAGE),
          "munmap", (unsigned long)r);

    /* Pages of other protections beside writable ones. */
    h = host_page();
    r = mprotect(h + PAGE, PAGE, PROT_READ) | mprotect(h + 2 * PAGE, PAGE, PROT_NONE);
    check("mixed protections", r == 0 && mixed_ok(h), "mprotect", (unsigned long)r);
    check("a read-only page", faults(h + PAGE, 1) && !faults(h + PAGE, 0), "page", (unsigned long)(h + PAGE));
    check("an inaccessible page", faults(h + 2 * PAGE, 0), "page", (unsigned long)(h + 2 * PAGE));

    /* Atomics and exclusives beside the read-only page, from two threads. */
    counter_at = (unsigned long)(h + 3 * PAGE + 64);
    *(unsigned long *)counter_at = 0;
    pthread_t t1, t2;
    pthread_create(&t1, 0, count, 0);
    pthread_create(&t2, 0, count, 0);
    pthread_join(t1, 0);
    pthread_join(t2, 0);
    check("atomics beside a read-only page", *(unsigned long *)counter_at == 40000, "count", *(unsigned long *)counter_at);

    /* read(2) into the writable page and into the read-only one. */
    int fds[2];
    pipe(fds);
    write(fds[1], "abcdef", 6);
    ssize_t n = read(fds[0], h + 3 * PAGE + 128, 3);
    errno = 0;
    ssize_t refused = read(fds[0], h + PAGE, 3);
    int e = errno;
    check("read into pages beside a read-only one",
          n == 3 && !memcmp(h + 3 * PAGE + 128, "abc", 3) && refused == -1 && e == EFAULT, "errno", (unsigned long)e);
    close(fds[0]);
    close(fds[1]);

    /* A file mapped at a 4 KiB offset. */
    mkdir("/tmp", 01777);
    int fd = open("/tmp/smallpages.data", O_RDWR | O_CREAT | O_TRUNC, 0600);
    static unsigned char data[3 * PAGE];
    for (int k = 0; k < 3; k++)
        memset(data + k * PAGE, 0x40 + k, PAGE);
    write(fd, data, sizeof data);
    unsigned char *f = mmap(0, PAGE, PROT_READ, MAP_PRIVATE, fd, PAGE);
    check("a file at a 4 KiB offset", f != (void *)-1 && all(f, 0x41, PAGE), "byte", f != (void *)-1 ? f[0] : 0);
    close(fd);
    unlink("/tmp/smallpages.data");

    /* Code in a page beside one of other protections: its host page
     * inaccessible while the code is written and the caches cleaned. */
    unsigned char *c = host_page();
    static const unsigned words[] = {0x52800540, 0xd65f03c0}; /* mov w0, #42; ret */
    r = mprotect(c + 2 * PAGE, PAGE, PROT_READ | PROT_EXEC);
    memcpy(c + PAGE, words, sizeof words);
    sync_code(c + PAGE, sizeof words);
    r |= mprotect(c + PAGE, PAGE, PROT_READ | PROT_EXEC);
    int (*fn)(void) = (int (*)(void))(c + PAGE);
    int got = r == 0 ? fn() : -1;
    c[0] = 1;
    check("code beside a writable page", got == 42 && c[0] == 1, "returned", (unsigned long)got);

    /* A fork child's copy. */
    fflush(0);
    pid_t pid = fork();
    if (pid == 0) {
        __atomic_fetch_add((unsigned long *)counter_at, 1, __ATOMIC_SEQ_CST);
        _exit(mixed_ok(h) && *(unsigned long *)counter_at == 40001 && fn() == 42 ? 0 : 1);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    check("a fork child's copy", status == 0 && *(unsigned long *)counter_at == 40000, "status", (unsigned long)status);

    /* Shared mappings fwe places, and private memory placed after them. */
    unsigned char *sh = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    unsigned char *pv = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int ok = sh != (void *)-1 && pv != (void *)-1;
    if (ok) {
        sh[5] = 1;
        pv[5] = 2;
        fflush(0);
        pid = fork();
        if (pid == 0) {
            sh[6] = 3;
            pv[6] = 4;
            _exit(0);
        }
        waitpid(pid, &status, 0);
        ok = sh[5] == 1 && sh[6] == 3 && pv[5] == 2 && pv[6] == 0;
    }
    check("shared memory fwe places", ok, "at", (unsigned long)sh);

    /* A file open only for reading, mapped shared at 4 KiB offsets. */
    fd = open("/tmp/smallpages.ro", O_RDWR | O_CREAT | O_TRUNC, 0600);
    write(fd, data, sizeof data);
    close(fd);
    fd = open("/tmp/smallpages.ro", O_RDONLY);
    unsigned char *ro = mmap(0, PAGE, PROT_READ, MAP_SHARED, fd, 2 * PAGE);
    errno = 0;
    void *rw = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    e = errno;
    check("a read-only file mapped shared", ro != (void *)-1 && all(ro, 0x42, PAGE) && rw == (void *)-1 && e == EACCES,
          "errno", (unsigned long)e);

    /* A private mapping of it grown: the new part the file's. */
    unsigned char *g = mmap(0, PAGE, PROT_READ, MAP_PRIVATE, fd, 0);
    unsigned char *g2 = g != (void *)-1 ? mremap(g, PAGE, 3 * PAGE, MREMAP_MAYMOVE) : (void *)-1;
    check("a private file mapping grown",
          g2 != (void *)-1 && all(g2, 0x40, PAGE) && all(g2 + PAGE, 0x41, PAGE) && all(g2 + 2 * PAGE, 0x42, PAGE),
          "byte", g2 != (void *)-1 ? g2[PAGE] : 0);
    close(fd);
    unlink("/tmp/smallpages.ro");

    /* Grown past the address space, in place or moved: no room (ENOMEM);
     * an old range past it: not mapped (EFAULT). */
    unsigned char *a = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    errno = 0;
    void *in_place = mremap(a, PAGE, 0xffffffffffff0000UL, 0);
    int e_in_place = errno;
    errno = 0;
    void *moved = mremap(a, PAGE, 0xffffffffffff0000UL, MREMAP_MAYMOVE);
    int e_moved = errno;
    errno = 0;
    void *old_past = mremap(a, 0xffffffffffff0000UL, 2 * PAGE, MREMAP_MAYMOVE);
    int e_old_past = errno;
    check("growth past the address space",
          in_place == (void *)-1 && e_in_place == ENOMEM && moved == (void *)-1 && e_moved == ENOMEM &&
              old_past == (void *)-1 && e_old_past == EFAULT && a[0] == 0,
          "errno", (unsigned long)(e_in_place << 16 | e_moved << 8 | e_old_past));

    /* Faults on an inaccessible 4 KiB page beside a writable one, each
     * handled and stepped past. */
    unsigned char *faulty = mmap(0, HOST, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect(faulty + PAGE, PAGE, PROT_NONE);
    struct ksigaction sa = {0}, old;
    sa.handler = step_past;
    sa.flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, &old);
    int wrong_at = 0;
    for (int i = 0; i < 1000; i++) {
        faulty[0] = (unsigned char)i;
        __asm__ volatile("ldr x9, [%0]" ::"r"(faulty + PAGE) : "x9", "memory");
        wrong_at |= handled_at != (unsigned long)(faulty + PAGE);
    }
    sigaction(SIGSEGV, &old, 0);
    check("a fault's handler, returned from", handled == 1000 && !wrong_at && faulty[0] == (unsigned char)999,
          "handled", handled);

    /* A vfork child's write, in its parent's memory. */
    static volatile int from_child;
    fflush(0);
    pid = vfork();
    if (pid == 0) {
        from_child = 7;
        _exit(0);
    }
    waitpid(pid, &status, 0);
    check("a vfork child's write", from_child == 7, "value", (unsigned long)from_child);

    printf("%d of %d cases ok\n", passed, cases);
    return passed == cases ? 0 : 1;
}
