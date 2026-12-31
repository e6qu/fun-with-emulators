/* Micro-benchmarks, built for Linux (run under fwe or on Linux) and for
 * macOS (run natively), from this one source:
 *
 *   bench syscall N      N getppid calls; prints nanoseconds per call
 *   bench getpid N       N getpid system calls (not a C library's cached
 *                        value); nanoseconds per call
 *   bench nr K N         N calls of system call number K, no arguments
 *   bench fork N         N fork + _exit + waitpid; prints microseconds each
 *   bench forkparts N [KIND K]...
 *                        N fork + _exit + waitpid, each timed in parts:
 *                        prints the medians, in microseconds, of the
 *                        parent's fork call, the child's start (from the
 *                        call to the child running), its end and reaping
 *                        (from the child running to the parent's waitpid
 *                        returning) and the whole, then on a second
 *                        line the first fork's whole and, for each part,
 *                        the mean, the 90th and 99th percentiles and the
 *                        longest (how much of a mean a few slow forks
 *                        make); the process first
 *                        taking on, for each KIND K, what a fork copies
 *                        and a child's end tears down: shm (a shared
 *                        memory object of K GiB mapped whole, a page of it
 *                        written), reserve (macOS: K TiB reserved, no
 *                        access, as fwe holds its room; reserve-shared
 *                        and reserve-unpassed the same, shared with the
 *                        child or not passed to it),
 *                        regions (K regions apart, each a page written),
 *                        fds (K more descriptors), malloc (K blocks of
 *                        16 bytes allocated) or dirty (K MiB of private
 *                        memory written)
 *   bench forkexec N P   N fork + execve(P) + waitpid; microseconds each
 *   bench thread N       N pthread_create + join; microseconds each
 *   bench par OP T N     T threads at once, each N calls of OP (getppid,
 *                        uname, fstat of its own pipe, or dup of it and
 *                        close of the copy, two calls each holding the
 *                        kernel's lock for itself); nanoseconds per call
 *                        per thread (the same for any T when calls run in
 *                        parallel)
 *   bench file OP N      N calls of OP on a file of 64 KiB in /tmp: pread
 *                        (4 KiB at offset 0), stat (of its path), absent
 *                        (stat of a name beside it that is not there),
 *                        layer (stat of a file through an overlay of two
 *                        layers, an image's, by a program a child process
 *                        runs with the overlay its root, in a user and
 *                        mount namespace of its own, as a container's
 *                        command; on macOS, which has no overlay, of the
 *                        file in its layer), open (open + close), proc
 *                        (/proc/self/stat opened, read whole, closed), mmap
 *                        (64 KiB anonymous, mapped and unmapped);
 *                        nanoseconds per call; and on Linux watched (open +
 *                        close with an inotify watch on another directory),
 *                        nanoseconds per call, and maps (/proc/self/maps
 *                        read whole, with 2000 mappings), microseconds per
 *                        read
 *   bench container DIR N PROG [ARG...]
 *                        PROG started N times (fork, execv, wait) in a
 *                        container: on Linux, in a user and mount namespace
 *                        of its own, with an overlay its root whose lower
 *                        layer is the process's root and whose upper layer
 *                        and work directory are in DIR (an empty
 *                        directory), as a container runtime makes one of
 *                        an image; on macOS, which has none, natively;
 *                        milliseconds each, the first start (whose looks
 *                        are the image's first) left out
 *   bench fault N        N loads through a null pointer, each a SIGSEGV
 *                        (or macOS's SIGBUS) its handler steps past, as a
 *                        JIT's implicit null checks are; microseconds each
 *   bench jit KIND N     the same machine code (`kernels` below) copied into
 *                        memory made executable at run time, as a JIT's
 *                        code is (fwe runs it by translation, macOS as it
 *                        is), run N rounds: `calls` (calls and returns,
 *                        fib 20 a round), `indirect` (a switch dispatched
 *                        through `br`, 12 a round), `pointers` (calls
 *                        through a register), `loop`, `functions` (4096
 *                        functions of 16 instructions called in a random
 *                        order: code larger than the instruction cache);
 *                        nanoseconds each; and `made` (N functions written
 *                        and each run once: making new code), microseconds
 *                        each
 *   bench x11 WHAT N     on the X display DISPLAY names (`:<n>`, by its
 *                        Unix socket), with the protocol written here:
 *                        `rtt`, N requests each waiting for its reply
 *                        (GetInputFocus), microseconds each; `shm`, N
 *                        frames of 512x512 written into a System V shared
 *                        memory segment and drawn into a window from it
 *                        (MIT-SHM's ShmPutImage), each waited for,
 *                        microseconds each for the drawing (the writing of
 *                        the pixels, the compiler's loop, not counted)
 *   bench ipc OP N       N rounds of OP, nanoseconds each: `sem` (a System
 *                        V semaphore raised and lowered), `msg` (a message
 *                        of 64 bytes sent and received), `shm` (a segment of
 *                        64 KiB made, attached, written, detached and
 *                        removed), `pshm` (a POSIX shared memory object of
 *                        64 KiB made, sized, mapped, touched, unmapped and
 *                        removed: the host's least cost of a System V
 *                        segment under fwe), and on Linux `eventfd` (written
 *                        and read), `futex` (a process-shared wake, none
 *                        waiting, on memory mapped shared) and `epollet` (a
 *                        byte through a pipe in an edge-triggered epoll set:
 *                        written, reported by the wait, read) and `ntsync`
 *                        (two threads handing a turn back and forth through
 *                        two auto-reset NT events of `/dev/ntsync`, as
 *                        Wine's do: each round one handoff)
 *   bench mem WHAT DIR N N rounds of a file's life, microseconds each:
 *                        `life` (a file made in DIR, 4 KiB written and
 *                        read back, closed and removed), `segment` (a file
 *                        made in DIR, sized to 64 KiB, mapped shared,
 *                        written, unmapped, closed and removed: a POSIX
 *                        shared memory object's life, as `shm_open` makes
 *                        it in /dev/shm), and on Linux `tmpfile` (a file
 *                        with no name made in DIR, `O_TMPFILE`, 4 KiB
 *                        written and read back, closed) and `memfd` (the
 *                        same of a memfd; DIR unused)
 *   bench net WHAT N     on Linux, TCP between two processes in a network
 *                        namespace of their own (a user namespace's):
 *                        `lo-rtt` and `veth-rtt` (N one-byte round trips),
 *                        microseconds each; `lo-stream` and `veth-stream`
 *                        (N MiB sent in writes of 64 KiB, then answered),
 *                        microseconds per MiB. `lo-` is over the
 *                        namespace's loopback; `veth-` between two
 *                        namespaces, each joined to a third by a veth
 *                        pair whose ends there are ports of one bridge
 *   bench tables WHERE N on macOS, the host's own cost of a mapping fwe
 *                        makes for a guest: N rounds of 64 KiB of anonymous
 *                        memory mapped over an inaccessible reservation
 *                        (`MAP_FIXED`), its first page written, and the
 *                        reservation made again over it (`mach_vm_map`
 *                        overwriting, as fwe gives memory back to the
 *                        guest's room); `alone` in its last-level page
 *                        table (32 MiB of addresses), which the host so
 *                        makes and frees each round, or `beside` a page
 *                        mapped and written in the same 32 MiB, which
 *                        keeps it; nanoseconds each
 *   bench exit           returns at once (for startup time)
 */
#ifdef __linux__
#define _GNU_SOURCE /* memfd_create, O_TMPFILE */
#endif
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#ifdef __APPLE__
#include <sys/ucontext.h>
#else
#include <ucontext.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_vm.h>
#endif
#ifdef __linux__
#include <linux/futex.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/epoll.h>
#include <sys/mount.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#endif

static double now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e9 + ts.tv_nsec;
}

static void *nothing(void *arg) {
    return arg;
}

static long par_calls;
static const char *par_op;

static void *par(void *arg) {
    int fds[2];
    if (pipe(fds) != 0) {
        return NULL;
    }
    struct stat st;
    struct utsname u;
    volatile long sink = 0;
    for (long i = 0; i < par_calls; i++) {
        if (par_op[0] == 'f') {
            fstat(fds[0], &st);
        } else if (par_op[0] == 'd') {
            close(dup(fds[0]));
        } else if (par_op[0] == 'u') {
            uname(&u);
        } else {
            sink += getppid();
        }
    }
    close(fds[0]);
    close(fds[1]);
    return arg;
}

static volatile long faults;

/* The `jit` benchmarks' machine code, made by clang from this assembly
 * (local labels only, so it runs wherever it is copied):
 *
 *   fib:    cmp x0, #2; b.lt 1f; stp x29, x30, [sp, #-32]!; mov x29, sp
 *           str x19, [sp, #16]; mov x19, x0; sub x0, x0, #1; bl fib
 *           sub x1, x19, #2; mov x19, x0; mov x0, x1; bl fib
 *           add x0, x0, x19; ldr x19, [sp, #16]; ldp x29, x30, [sp], #32
 *       1:  ret
 *   interp: (x0 bytecode, x1 rounds) mov x2, #0; mov x3, #0; mov x4, #0
 *           adr x5, 2f
 *       3:  ldrb w6, [x0, x3]; add x7, x5, x6, lsl #3; br x7
 *       2:  eight cases of two words each, on to 4f (the last to 5f):
 *           add x2, x2, #1 | eor x2, x2, #3 | lsl x2, x2, #1 |
 *           lsr x2, x2, #1 | sub x2, x2, #2 | orr x2, x2, #8 |
 *           and x2, x2, #0xffff | (b 5f; nop)
 *       4:  add x3, x3, #1; b 3b
 *       5:  add x4, x4, #1; mov x3, #0; cmp x4, x1; b.lt 3b; mov x0, x2; ret
 *   ptrs:   (x0 a table of 4 functions, x1 calls) a frame saving x19-x21;
 *           x0 = 0; for i < x1: blr table[i & 3] (and x9, x21, #3;
 *           ldr x9, [x19, x9, lsl #3]; blr x9); ret x0
 *   f0..f3: add x0, x0, #1 | eor x0, x0, #6 | add x0, x0, x0, lsl #1 |
 *           sub x0, x0, #7; each then ret
 *   loop:   (x0 n) v = 0; for i < n: v = v * 31 + i (madd); ret v
 *   driver: (x0 indexes as u32, x1 a table of functions, x2 calls) a
 *           frame saving x19-x22; x0 = x1 = 0, x2 = 1000; for each i:
 *           blr table[indexes[i]]; ret
 */
static const unsigned kernels[] = {
    0xf100081f, 0x540001cb, 0xa9be7bfd, 0x910003fd, 0xf9000bf3, 0xaa0003f3,
    0xd1000400, 0x97fffff9, 0xd1000a61, 0xaa0003f3, 0xaa0103e0, 0x97fffff5,
    0x8b130000, 0xf9400bf3, 0xa8c27bfd, 0xd65f03c0, 0xd2800002, 0xd2800003,
    0xd2800004, 0x10000085, 0x38636806, 0x8b060ca7, 0xd61f00e0, 0x91000442,
    0x1400000f, 0xd2400442, 0x1400000d, 0xd37ff842, 0x1400000b, 0xd341fc42,
    0x14000009, 0xd1000842, 0x14000007, 0xb27d0042, 0x14000005, 0x92403c42,
    0x14000003, 0x14000004, 0xd503201f, 0x91000463, 0x17ffffec, 0x91000484,
    0xd2800003, 0xeb01009f, 0x54fffd0b, 0xaa0203e0, 0xd65f03c0, 0xa9bd7bfd,
    0x910003fd, 0xa90153f3, 0xf90013f5, 0xaa0003f3, 0xaa0103f4, 0xd2800015,
    0xd2800000, 0x924006a9, 0xf8697a69, 0xd63f0120, 0x910006b5, 0xeb1402bf,
    0x54ffff6b, 0xa94153f3, 0xf94013f5, 0xa8c37bfd, 0xd65f03c0, 0x91000400,
    0xd65f03c0, 0xd27f0400, 0xd65f03c0, 0x8b000400, 0xd65f03c0, 0xd1001c00,
    0xd65f03c0, 0xd2800002, 0xd2800003, 0xd28003e4, 0x9b040c42, 0x91000463,
    0xeb00007f, 0x54ffffab, 0xaa0203e0, 0xd65f03c0, 0xa9bd7bfd, 0x910003fd,
    0xa90153f3, 0xa9025bf5, 0xaa0003f3, 0xaa0103f4, 0xaa0203f5, 0xd2800016,
    0xd2800000, 0xd2800001, 0xd2807d02, 0xb8767a69, 0xf8697a89, 0xd63f0120,
    0x910006d6, 0xeb1502df, 0x54ffff6b, 0xa94153f3, 0xa9425bf5, 0xa8c37bfd,
    0xd65f03c0,
};
/* Where each function starts in `kernels`, in bytes. */
enum { FIB = 0x0, INTERP = 0x40, PTRS = 0xbc, F0 = 0x104, F1 = 0x10c, F2 = 0x114,
       F3 = 0x11c, LOOP = 0x124, DRIVER = 0x148 };

/* One of the `functions` benchmark's: 16 words, the first's immediate
 * made the function's own (reads x2, writes x0, x1 and x3). */
static const unsigned body[16] = {
    0x91000000, /* add x0, x0, #k */
    0xca000021, /* eor x1, x1, x0 */
    0xeb02001f, /* cmp x0, x2 */
    0x5400004b, /* b.lt +8 */
    0xd1000400, /* sub x0, x0, #1 */
    0x8b000421, /* add x1, x1, x0, lsl #1 */
    0x93c00c23, /* extr x3, x1, x0, #3 */
    0xca030000, /* eor x0, x0, x3 */
    0xf100047f, /* cmp x3, #1 */
    0x54000040, /* b.eq +8 */
    0x91000821, /* add x1, x1, #2 */
    0x8a010003, /* and x3, x0, x1 */
    0xaa030021, /* orr x1, x1, x3 */
    0xd341fc00, /* lsr x0, x0, #1 */
    0x8b010000, /* add x0, x0, x1 */
    0xd65f03c0, /* ret */
};

/* Memory to write code into and run it from: writable and executable at
 * once (macOS: `MAP_JIT`, writable or executable for each thread in
 * turn). */
static unsigned *code_room(size_t bytes) {
#ifdef __APPLE__
    int flags = MAP_PRIVATE | MAP_ANON | MAP_JIT;
#else
    int flags = MAP_PRIVATE | MAP_ANON;
#endif
    void *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE | PROT_EXEC, flags, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

static void code_writable(int on) {
#ifdef __APPLE__
    pthread_jit_write_protect_np(!on);
#else
    (void)on;
#endif
}

/* Words written at `p`, made visible to instruction fetch. */
static void code_ready(unsigned *p, size_t words) {
    code_writable(0);
    __builtin___clear_cache((char *)p, (char *)(p + words));
}

/* A random number (a linear congruential generator). */
static unsigned long lcg = 12345;
static unsigned long rnd(void) {
    lcg = lcg * 6364136223846793005ul + 1442695040888963407ul;
    return lcg >> 33;
}

/* `jit pages`'s functions of the program's file, each on a 16 KiB page of
 * its own (the Mac's page size): each sums bits of its index and a value
 * the compiler cannot know in a loop, into `page_sums`. The first call
 * into each from code made at run time costs, natively, the page's first
 * run; under fwe, the page's translations (taken, in a process after the
 * first, from those an earlier one kept). */
enum { PAGES = 32 };
static volatile long page_salt = 1;
static long page_sums[PAGES + 1];

static long page_sum(long k) {
    long s = 0, v = page_salt + k;
    for (long b = 0; b < 12; b++) {
        s += (v >> b) & 1 ? b * 3 + 1 : s >> 2;
    }
    return s;
}

#define PAGE_FN(k)                                                    \
    __attribute__((noinline, aligned(16384))) static long page_fn##k(long x) { \
        long s = page_sum(k);                                         \
        page_sums[k] = s;                                             \
        return s + x;                                                 \
    }
PAGE_FN(0) PAGE_FN(1) PAGE_FN(2) PAGE_FN(3) PAGE_FN(4) PAGE_FN(5) PAGE_FN(6) PAGE_FN(7)
PAGE_FN(8) PAGE_FN(9) PAGE_FN(10) PAGE_FN(11) PAGE_FN(12) PAGE_FN(13) PAGE_FN(14)
PAGE_FN(15) PAGE_FN(16) PAGE_FN(17) PAGE_FN(18) PAGE_FN(19) PAGE_FN(20) PAGE_FN(21)
PAGE_FN(22) PAGE_FN(23) PAGE_FN(24) PAGE_FN(25) PAGE_FN(26) PAGE_FN(27) PAGE_FN(28)
PAGE_FN(29) PAGE_FN(30) PAGE_FN(31) PAGE_FN(32)
static long (*const page_fns[PAGES + 1])(long) = {
    page_fn0,  page_fn1,  page_fn2,  page_fn3,  page_fn4,  page_fn5,  page_fn6,
    page_fn7,  page_fn8,  page_fn9,  page_fn10, page_fn11, page_fn12, page_fn13,
    page_fn14, page_fn15, page_fn16, page_fn17, page_fn18, page_fn19, page_fn20,
    page_fn21, page_fn22, page_fn23, page_fn24, page_fn25, page_fn26, page_fn27,
    page_fn28, page_fn29, page_fn30, page_fn31, page_fn32,
};

/* `bench jit KIND N`: nanoseconds (microseconds for `made` and `pages`)
 * each, or -1 if the code computed something else. */
static double jit(const char *kind, long n) {
    unsigned *c = code_room(1 << 22);
    if (c == NULL) {
        return -1;
    }
    code_writable(1);
    memcpy(c, kernels, sizeof kernels);
    code_ready(c, sizeof kernels / 4);
    char *at = (char *)c;
    double start;
    if (strcmp(kind, "calls") == 0) {
        long (*fib)(long) = (long (*)(long))(at + FIB);
        fib(20);
        start = now_ns();
        long sum = 0;
        for (long i = 0; i < n; i++) {
            sum += fib(20);
        }
        /* fib 20 is 6765, made in 21891 calls. */
        return sum == 6765 * n ? (now_ns() - start) / n / 21891 : -1;
    }
    if (strcmp(kind, "indirect") == 0) {
        static const unsigned char prog[] = {0, 1, 2, 3, 4, 5, 6, 0, 2, 3, 1, 7};
        long (*interp)(const unsigned char *, long) =
            (long (*)(const unsigned char *, long))(at + INTERP);
        interp(prog, 1000);
        start = now_ns();
        interp(prog, n);
        return (now_ns() - start) / n / 12;
    }
    if (strcmp(kind, "pointers") == 0) {
        long (*table[4])(long);
        int offs[4] = {F0, F1, F2, F3};
        for (int i = 0; i < 4; i++) {
            table[i] = (long (*)(long))(at + offs[i]);
        }
        long (*ptrs)(long (**)(long), long) = (long (*)(long (**)(long), long))(at + PTRS);
        ptrs(table, 1000);
        start = now_ns();
        ptrs(table, n);
        return (now_ns() - start) / n;
    }
    if (strcmp(kind, "loop") == 0) {
        long (*loop)(long) = (long (*)(long))(at + LOOP);
        long v = 0;
        for (long i = 0; i < 1000; i++) {
            v = v * 31 + i;
        }
        if (loop(1000) != v) {
            return -1;
        }
        start = now_ns();
        loop(n);
        return (now_ns() - start) / n;
    }
    if (strcmp(kind, "functions") == 0) {
        enum { K = 4096 };
        unsigned *f = c + (1 << 16);
        static long (*table[K])(long);
        code_writable(1);
        for (int k = 0; k < K; k++) {
            memcpy(f + 16 * k, body, sizeof body);
            f[16 * k] |= (unsigned)(k & 0xfff) << 10;
            table[k] = (long (*)(long))(f + 16 * k);
        }
        code_ready(f, 16 * K);
        unsigned *idx = malloc(n * sizeof *idx);
        if (idx == NULL) {
            return -1;
        }
        for (long i = 0; i < n; i++) {
            idx[i] = (unsigned)(rnd() % K);
        }
        void (*driver)(unsigned *, long (**)(long), long) =
            (void (*)(unsigned *, long (**)(long), long))(at + DRIVER);
        driver(idx, table, n);
        start = now_ns();
        driver(idx, table, n);
        double ns = (now_ns() - start) / n;
        free(idx);
        return ns;
    }
    if (strcmp(kind, "pages") == 0) {
        /* The driver calls the first page's function (its way into the
         * file's code made, under fwe), then each other page's once,
         * timed: the first call into each of `PAGES` pages. */
        void (*driver)(unsigned *, long (**)(long), long) =
            (void (*)(unsigned *, long (**)(long), long))(at + DRIVER);
        static unsigned idx[PAGES];
        static long (*table[PAGES + 1])(long);
        for (int k = 0; k <= PAGES; k++) {
            table[k] = page_fns[k];
        }
        driver(idx, table, 1);
        for (int k = 0; k < PAGES; k++) {
            idx[k] = (unsigned)k + 1;
        }
        start = now_ns();
        driver(idx, table, PAGES);
        double us = (now_ns() - start) / PAGES / 1e3;
        for (int k = 0; k <= PAGES; k++) {
            if (page_sums[k] != page_sum(k)) {
                return -1;
            }
        }
        return us;
    }
    if (strcmp(kind, "made") == 0) {
        /* Each function `add x0, x0, #(k + salt)`, `ret`, 16 bytes apart,
         * `salt` this process's own: words no earlier process wrote there,
         * so their translations are made, not taken from those kept. */
        unsigned *f = c + (1 << 16);
        if (n > (1 << 16)) {
            return -1;
        }
        long salt = (long)now_ns() >> 10;
        code_writable(1);
        for (long k = 0; k < n; k++) {
            f[4 * k] = 0x91000000 | (unsigned)((k + salt) & 0xfff) << 10;
            f[4 * k + 1] = 0xd65f03c0;
        }
        code_ready(f, 4 * n);
        long v = 0;
        start = now_ns();
        for (long k = 0; k < n; k++) {
            v = ((long (*)(long))(f + 4 * k))(v);
        }
        double us = (now_ns() - start) / n / 1e3;
        long want = 0;
        for (long k = 0; k < n; k++) {
            want += (k + salt) & 0xfff;
        }
        return v == want ? us : -1;
    }
    return -1;
}

/* The X connection: its socket, a buffer for replies, the next
 * resource id. */
static int xfd = -1;
static unsigned char xbuf[1 << 16];
static unsigned xid;

static int xput(const void *p, size_t n) {
    const unsigned char *b = p;
    while (n > 0) {
        ssize_t r = write(xfd, b, n);
        if (r <= 0) return -1;
        b += r;
        n -= (size_t)r;
    }
    return 0;
}

static int xget(void *p, size_t n) {
    unsigned char *b = p;
    while (n > 0) {
        ssize_t r = read(xfd, b, n);
        if (r <= 0) return -1;
        b += r;
        n -= (size_t)r;
    }
    return 0;
}

static unsigned x16(const unsigned char *p) { return p[0] | p[1] << 8; }
static unsigned x32(const unsigned char *p) { return p[0] | p[1] << 8 | p[2] << 16 | (unsigned)p[3] << 24; }

/* The next reply into xbuf (an error is -1; events are passed over). */
static int xreply(void) {
    for (;;) {
        if (xget(xbuf, 32) < 0 || xbuf[0] == 0) return -1;
        if (xbuf[0] == 1) {
            size_t more = 4 * (size_t)x32(xbuf + 4);
            return more > sizeof xbuf - 32 || xget(xbuf + 32, more) < 0 ? -1 : 0;
        }
    }
}

/* A request: its words, the length put in. */
static int xreq(unsigned *w, unsigned words) {
    w[0] |= words << 16;
    return xput(w, 4 * words);
}

/* GetInputFocus, waited for: a round trip. */
static int xsync(void) {
    unsigned w[1] = {43};
    return xreq(w, 1) < 0 ? -1 : xreply();
}

/* Connect to DISPLAY with no authorization: the root window and depth. */
static int xconnect(unsigned *root, unsigned *depth) {
    const char *d = getenv("DISPLAY");
    if (!d || d[0] != ':') return -1;
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path, sizeof a.sun_path, "/tmp/.X11-unix/X%d", atoi(d + 1));
    xfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (xfd < 0 || connect(xfd, (struct sockaddr *)&a, sizeof a) != 0) return -1;
    unsigned char setup[12] = {'l', 0, 11, 0};
    if (xput(setup, 12) < 0 || xget(xbuf, 8) < 0 || xbuf[0] != 1) return -1;
    if (xget(xbuf + 8, 4 * x16(xbuf + 6)) < 0) return -1;
    xid = x32(xbuf + 12);
    unsigned vendor = x16(xbuf + 24), formats = xbuf[29];
    const unsigned char *screen = xbuf + 40 + ((vendor + 3) & ~3u) + 8 * formats;
    *root = x32(screen);
    *depth = screen[38];
    return 0;
}

static double x11(const char *what, long n) {
    unsigned root, depth;
    if (xconnect(&root, &depth) < 0) return -1;
    if (strcmp(what, "rtt") == 0) {
        double start = now_ns();
        for (long i = 0; i < n; i++)
            if (xsync() < 0) return -1;
        return (now_ns() - start) / n / 1e3;
    }
    if (strcmp(what, "shm") != 0) return -1;
    enum { W = 512, H = 512 };
    /* QueryExtension("MIT-SHM"). */
    unsigned q[4] = {98, 7};
    memcpy(q + 2, "MIT-SHM\0", 8);
    if (xreq(q, 4) < 0 || xreply() < 0 || !xbuf[8]) return -1;
    unsigned shm = xbuf[9];
    unsigned win = xid++, gc = xid++, seg = xid++;
    /* CreateWindow (copying the parent's depth and visual), mapped. */
    unsigned cw[8] = {1 | depth << 8, win, root, 0, W | H << 16, 0, 0, 0};
    unsigned map[2] = {8, win};
    unsigned cg[4] = {55, gc, win, 0};
    if (xreq(cw, 8) < 0 || xreq(map, 2) < 0 || xreq(cg, 4) < 0) return -1;
    int id = shmget(IPC_PRIVATE, W * H * 4, IPC_CREAT | 0600);
    unsigned *pixels = id < 0 ? (void *)-1 : shmat(id, 0, 0);
    if (pixels == (void *)-1) return -1;
    /* ShmAttach (read-write). */
    unsigned at[4] = {shm | 1 << 8, seg, (unsigned)id, 0};
    if (xreq(at, 4) < 0 || xsync() < 0) {
        shmctl(id, IPC_RMID, 0);
        return -1;
    }
    /* Each frame's pixels are new, but only their trip is timed: the loop
       that makes them is the compiler's (each side's build vectorizes it
       differently), not the system's. */
    double took = 0;
    for (long i = 0; i < n; i++) {
        for (unsigned k = 0; k < W * H; k++) pixels[k] = (k + (unsigned)i) * 2654435761u;
        double start = now_ns();
        /* ShmPutImage: all of it, ZPixmap, at the window's origin. */
        unsigned put[10] = {shm | 3 << 8, win, gc, W | H << 16, 0, W | H << 16, 0,
                            depth | 2 << 8, seg, 0};
        if (xreq(put, 10) < 0 || xsync() < 0) {
            shmctl(id, IPC_RMID, 0);
            return -1;
        }
        took += now_ns() - start;
    }
    double us = took / n / 1e3;
    shmctl(id, IPC_RMID, 0);
    return us;
}

#ifdef __linux__
/* include/uapi/linux/ntsync.h */
#define NTSYNC_IOC_WAIT_ANY 0xc0284e82
#define NTSYNC_IOC_CREATE_EVENT 0x40084e87
#define NTSYNC_IOC_EVENT_SET 0x80044e88
struct ntsync_wait {
    uint64_t timeout, objs;
    uint32_t count, index, flags, owner, alert, pad;
};
static int nt_dev, nt_events[2], nt_alerts[2];
static long nt_rounds;
/* Wait for event `i`, as thread `i` (Wine passes each thread's alert). */
static int nt_take(int i) {
    struct ntsync_wait w = {~0ull, (uintptr_t)&nt_events[i], 1, ~0u, 0, (uint32_t)i + 1,
                            (uint32_t)nt_alerts[i], 0};
    return ioctl(nt_dev, NTSYNC_IOC_WAIT_ANY, &w);
}
static int nt_give(int i) {
    uint32_t prev;
    return ioctl(nt_events[i], NTSYNC_IOC_EVENT_SET, &prev);
}
static void *nt_other(void *arg) {
    for (long i = 0; i < nt_rounds; i += 2)
        if (nt_take(1) != 0 || nt_give(0) != 0) return (void *)1;
    return arg;
}
/* `n` handoffs between two threads through auto-reset events. */
static double ntsync_handoffs(long n) {
    nt_dev = open("/dev/ntsync", O_RDONLY | O_CLOEXEC);
    if (nt_dev < 0) return -1;
    uint32_t args[2] = {0, 0};
    for (int i = 0; i < 2; i++) {
        nt_events[i] = ioctl(nt_dev, NTSYNC_IOC_CREATE_EVENT, args);
        nt_alerts[i] = ioctl(nt_dev, NTSYNC_IOC_CREATE_EVENT, args);
        if (nt_events[i] < 0 || nt_alerts[i] < 0) return -1;
    }
    nt_rounds = n;
    pthread_t t;
    double start = now_ns();
    if (pthread_create(&t, NULL, nt_other, NULL) != 0) return -1;
    int bad = 0;
    for (long i = 0; i < n; i += 2)
        if (nt_give(1) != 0 || nt_take(0) != 0) bad = 1;
    void *ret;
    pthread_join(t, &ret);
    double each = (now_ns() - start) / n;
    for (int i = 0; i < 2; i++) {
        close(nt_events[i]);
        close(nt_alerts[i]);
    }
    close(nt_dev);
    return bad || ret ? -1 : each;
}
#endif

/* `bench ipc OP N`: nanoseconds a round, or -1 if OP failed or is not
   offered here. */
static double ipc(const char *op, long n) {
    double start;
    if (strcmp(op, "sem") == 0) {
        int id = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600);
        if (id < 0) return -1;
        struct sembuf up = {0, 1, 0}, down = {0, -1, 0};
        start = now_ns();
        for (long i = 0; i < n; i++)
            if (semop(id, &up, 1) != 0 || semop(id, &down, 1) != 0) {
                semctl(id, 0, IPC_RMID);
                return -1;
            }
        double each = (now_ns() - start) / n;
        semctl(id, 0, IPC_RMID);
        return each;
    }
    if (strcmp(op, "msg") == 0) {
        int id = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
        if (id < 0) return -1;
        struct { long type; char text[64]; } m = {1, {0}};
        start = now_ns();
        for (long i = 0; i < n; i++)
            if (msgsnd(id, &m, sizeof m.text, 0) != 0 ||
                msgrcv(id, &m, sizeof m.text, 0, 0) != (ssize_t)sizeof m.text) {
                msgctl(id, IPC_RMID, NULL);
                return -1;
            }
        double each = (now_ns() - start) / n;
        msgctl(id, IPC_RMID, NULL);
        return each;
    }
    if (strcmp(op, "shm") == 0) {
        start = now_ns();
        for (long i = 0; i < n; i++) {
            int id = shmget(IPC_PRIVATE, 65536, IPC_CREAT | 0600);
            if (id < 0) return -1;
            volatile char *p = shmat(id, NULL, 0);
            if (p == (void *)-1) return -1;
            p[0] = (char)i;
            shmdt((void *)p);
            shmctl(id, IPC_RMID, NULL);
        }
        return (now_ns() - start) / n;
    }
    if (strcmp(op, "pshm") == 0) {
        /* What a segment of its own costs the host at least: a POSIX
           shared memory object made, sized, mapped, touched, unmapped and
           removed, as fwe makes each System V segment. */
        char name[32];
        snprintf(name, sizeof name, "/fwe-bench-%d", (int)getpid());
        start = now_ns();
        for (long i = 0; i < n; i++) {
            int fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
            if (fd < 0) return -1;
            if (ftruncate(fd, 65536) != 0) return -1;
            volatile char *p = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            close(fd);
            if (p == MAP_FAILED) return -1;
            p[0] = (char)i;
            munmap((void *)p, 65536);
            shm_unlink(name);
        }
        return (now_ns() - start) / n;
    }
#ifdef __linux__
    if (strcmp(op, "eventfd") == 0) {
        int fd = eventfd(0, 0);
        if (fd < 0) return -1;
        uint64_t v = 1;
        start = now_ns();
        for (long i = 0; i < n; i++)
            if (write(fd, &v, 8) != 8 || read(fd, &v, 8) != 8) return -1;
        double each = (now_ns() - start) / n;
        close(fd);
        return each;
    }
    if (strcmp(op, "futex") == 0) {
        int *w = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (w == MAP_FAILED) return -1;
        start = now_ns();
        for (long i = 0; i < n; i++)
            if (syscall(SYS_futex, w, FUTEX_WAKE, 1, NULL, NULL, 0) < 0) return -1;
        double each = (now_ns() - start) / n;
        munmap(w, 4096);
        return each;
    }
    if (strcmp(op, "ntsync") == 0)
        return ntsync_handoffs(n);
    if (strcmp(op, "epollet") == 0) {
        /* A pipe in an edge-triggered set, as an event loop watches one: a
           byte written, the wait reporting it, the byte read. */
        int p[2];
        int ep = epoll_create1(0);
        if (ep < 0 || pipe(p) != 0) return -1;
        struct epoll_event ev = {EPOLLIN | EPOLLET, {.fd = p[0]}}, got;
        if (epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev) != 0) return -1;
        char b = 0;
        start = now_ns();
        for (long i = 0; i < n; i++)
            if (write(p[1], &b, 1) != 1 || epoll_wait(ep, &got, 1, -1) != 1 ||
                read(p[0], &b, 1) != 1)
                return -1;
        double each = (now_ns() - start) / n;
        close(p[0]);
        close(p[1]);
        close(ep);
        return each;
    }
#endif
    return -1;
}

/* `bench mem WHAT DIR N`: microseconds a round, or -1 if WHAT failed or
   is not offered here. */
static double mem(const char *what, const char *dir, long n) {
    static char page[4096];
    char path[256];
    snprintf(path, sizeof path, "%s/fwe-bench-%d", dir, (int)getpid());
    double start = now_ns();
    for (long i = 0; i < n; i++) {
        int fd;
        if (strcmp(what, "life") == 0 || strcmp(what, "segment") == 0) {
            fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
#ifdef __linux__
        } else if (strcmp(what, "tmpfile") == 0) {
            fd = open(dir, O_RDWR | O_TMPFILE | O_CLOEXEC, 0600);
        } else if (strcmp(what, "memfd") == 0) {
            fd = memfd_create("fwe-bench", MFD_CLOEXEC);
#endif
        } else {
            return -1;
        }
        if (fd < 0) return -1;
        if (strcmp(what, "segment") == 0) {
            if (ftruncate(fd, 65536) != 0) return -1;
            volatile char *p = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            if (p == MAP_FAILED) return -1;
            p[0] = (char)i;
            munmap((void *)p, 65536);
        } else {
            page[0] = (char)i;
            if (write(fd, page, sizeof page) != (long)sizeof page) return -1;
            if (pread(fd, page, sizeof page, 0) != (long)sizeof page) return -1;
        }
        close(fd);
        if ((strcmp(what, "life") == 0 || strcmp(what, "segment") == 0) && unlink(path) != 0)
            return -1;
    }
    return (now_ns() - start) / n / 1e3;
}

#ifdef __APPLE__
/* `bench tables WHERE N`: nanoseconds a round, or -1. */
static double tables(const char *where, long n) {
    const mach_vm_size_t len = 65536, span = 32ull << 20;
    int beside = strcmp(where, "beside") == 0;
    if (!beside && strcmp(where, "alone") != 0) return -1;
    /* A reservation of its own, as the guest's room is: inaccessible, at
       most accessible as anything. Two spans, the place on a span's
       boundary. */
    mach_vm_address_t base = 0;
    if (mach_vm_map(mach_task_self(), &base, 3 * span, span - 1, VM_FLAGS_ANYWHERE, 0, 0, 0,
                    VM_PROT_NONE, VM_PROT_ALL, VM_INHERIT_DEFAULT) != KERN_SUCCESS)
        return -1;
    mach_vm_address_t at = (base + span - 1) & ~(span - 1);
    if (beside) {
        volatile char *q = mmap((void *)(at + len), 16384, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
        if (q == MAP_FAILED) return -1;
        q[0] = 1;
    }
    double start = now_ns();
    for (long i = 0; i < n; i++) {
        volatile char *p = mmap((void *)at, len, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
        if (p == MAP_FAILED) return -1;
        p[0] = (char)i;
        mach_vm_address_t back = at;
        if (mach_vm_map(mach_task_self(), &back, len, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, 0,
                        0, 0, VM_PROT_NONE, VM_PROT_ALL, VM_INHERIT_DEFAULT) != KERN_SUCCESS)
            return -1;
    }
    double each = (now_ns() - start) / n;
    mach_vm_deallocate(mach_task_self(), base, 3 * span);
    return each;
}
#endif

/* A fault's handler: on past the faulting load. */
static void step_past(int sig, siginfo_t *si, void *ctx) {
    (void)sig;
    (void)si;
    ucontext_t *uc = ctx;
#ifdef __APPLE__
    uc->uc_mcontext->__ss.__pc += 4;
#else
    uc->uc_mcontext.pc += 4;
#endif
    faults++;
}

#ifdef __linux__
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>

/* A netlink socket's address (Linux's `struct sockaddr_nl`). */
struct nl_address {
    unsigned short family;
    unsigned short pad;
    unsigned pid;
    unsigned groups;
};

/* A netlink request being built (rtnetlink, as `ip link` sends it). */
struct nlreq {
    unsigned char b[512];
    unsigned len;
};

static void nl_start(struct nlreq *m, unsigned short type, unsigned short flags) {
    memset(m, 0, sizeof *m);
    m->len = 16;
    /* NLM_F_REQUEST | NLM_F_ACK */
    flags |= 1 | 4;
    memcpy(m->b + 4, &type, 2);
    memcpy(m->b + 6, &flags, 2);
}

static unsigned nl_fixed(struct nlreq *m, unsigned n) {
    unsigned o = m->len;
    m->len += (n + 3) & ~3u;
    return o;
}

static void nl_attr(struct nlreq *m, unsigned short type, const void *v, unsigned n) {
    unsigned short l = (unsigned short)(4 + n);
    memcpy(m->b + m->len, &l, 2);
    memcpy(m->b + m->len + 2, &type, 2);
    memcpy(m->b + m->len + 4, v, n);
    m->len += (4 + n + 3) & ~3u;
}

static unsigned nl_nest(struct nlreq *m, unsigned short type) {
    unsigned o = m->len;
    memcpy(m->b + o + 2, &type, 2);
    m->len += 4;
    return o;
}

static void nl_end(struct nlreq *m, unsigned o) {
    unsigned short l = (unsigned short)(m->len - o);
    memcpy(m->b + o, &l, 2);
}

/* Send the request; 0 or the error it was answered with. */
static int nl_send(struct nlreq *m) {
    int fd = socket(AF_NETLINK, SOCK_RAW, 0);
    if (fd < 0) return -1;
    memcpy(m->b, &m->len, 4);
    struct nl_address k = {.family = AF_NETLINK};
    unsigned char r[1024];
    int e = -1;
    if (sendto(fd, m->b, m->len, 0, (struct sockaddr *)&k, sizeof k) >= 0 &&
        recv(fd, r, sizeof r, 0) >= 20)
        memcpy(&e, r + 16, 4);
    close(fd);
    return e;
}

/* `ip link add NAME type veth peer name PEER netns PID`. */
static int nl_veth(const char *name, const char *peer, int pid) {
    struct nlreq m;
    nl_start(&m, 16, 0x400 | 0x200);
    nl_fixed(&m, 16);
    nl_attr(&m, 3, name, strlen(name) + 1);
    unsigned info = nl_nest(&m, 18);
    nl_attr(&m, 1, "veth", 4);
    unsigned data = nl_nest(&m, 2);
    unsigned p = nl_nest(&m, 1);
    nl_fixed(&m, 16);
    nl_attr(&m, 3, peer, strlen(peer) + 1);
    nl_attr(&m, 19, &pid, 4);
    nl_end(&m, p);
    nl_end(&m, data);
    nl_end(&m, info);
    return nl_send(&m);
}

/* `ip link add NAME type bridge`. */
static int nl_bridge(const char *name) {
    struct nlreq m;
    nl_start(&m, 16, 0x400 | 0x200);
    nl_fixed(&m, 16);
    nl_attr(&m, 3, name, strlen(name) + 1);
    unsigned info = nl_nest(&m, 18);
    nl_attr(&m, 1, "bridge", 6);
    nl_end(&m, info);
    return nl_send(&m);
}

/* `ip link set NAME up [master MASTER]`. */
static int nl_up(const char *name, const char *master) {
    struct nlreq m;
    nl_start(&m, 16, 0);
    unsigned h = nl_fixed(&m, 16);
    unsigned index = if_nametoindex(name), up = 1;
    memcpy(m.b + h + 4, &index, 4);
    memcpy(m.b + h + 8, &up, 4);
    memcpy(m.b + h + 12, &up, 4);
    if (master) {
        unsigned b = if_nametoindex(master);
        nl_attr(&m, 10, &b, 4);
    }
    return nl_send(&m);
}

/* `ip addr add ADDR/24 dev NAME`. */
static int nl_addr(const char *name, in_addr_t addr) {
    struct nlreq m;
    nl_start(&m, 20, 0x400 | 0x200);
    unsigned h = nl_fixed(&m, 8);
    unsigned index = if_nametoindex(name);
    m.b[h] = AF_INET;
    m.b[h + 1] = 24;
    memcpy(m.b + h + 4, &index, 4);
    nl_attr(&m, 2, &addr, 4);
    nl_attr(&m, 1, &addr, 4);
    return nl_send(&m);
}

static int net_wait(int fd) {
    char c;
    return read(fd, &c, 1) == 1 ? 0 : -1;
}

static void net_signal(int fd) {
    char c = 1;
    if (write(fd, &c, 1) != 1) _exit(3);
}

/* The server's side: one connection at `addr`, answered per `stream`. */
static void net_server(in_addr_t addr, int ready, int stream) {
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(7200), .sin_addr = {addr}};
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0 || listen(s, 1) != 0) _exit(4);
    net_signal(ready);
    int c = accept(s, NULL, NULL);
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    static char buf[65536];
    long got;
    if (stream) {
        while ((got = recv(c, buf, sizeof buf, 0)) > 0) {
        }
        send(c, "k", 1, 0);
    } else {
        while (recv(c, buf, 1, 0) == 1)
            send(c, buf, 1, 0);
    }
    _exit(0);
}

/* The client's side: connected to `addr`, N round trips or N MiB; each's
   microseconds, or -1. */
static double net_client(in_addr_t addr, long n, int stream) {
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(7200), .sin_addr = {addr}};
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0) return -1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    static char buf[65536];
    double start = now_ns();
    if (stream) {
        for (long i = 0; i < n * 16; i++)
            for (long sent = 0; sent < (long)sizeof buf;) {
                long w = send(s, buf + sent, sizeof buf - sent, 0);
                if (w <= 0) return -1;
                sent += w;
            }
        shutdown(s, SHUT_WR);
        if (recv(s, buf, 1, 0) != 1) return -1;
    } else {
        for (long i = 0; i < n; i++)
            if (send(s, "p", 1, 0) != 1 || recv(s, buf, 1, 0) != 1) return -1;
    }
    double each = (now_ns() - start) / n / 1e3;
    close(s);
    return each;
}

/* A child that unshares a network namespace, tells `made`, and waits on
   `go`; its pid. */
static int net_child(int made, int go) {
    int pid = fork();
    if (pid != 0) return pid;
    if (unshare(CLONE_NEWNET) != 0) _exit(5);
    net_signal(made);
    if (net_wait(go) != 0) _exit(6);
    return 0;
}

/* Bring `lo` up in the caller's namespace. */
static int net_lo_up(void) {
    struct nlreq m;
    nl_start(&m, 16, 0);
    unsigned h = nl_fixed(&m, 16), index = 1, up = 1;
    memcpy(m.b + h + 4, &index, 4);
    memcpy(m.b + h + 8, &up, 4);
    memcpy(m.b + h + 12, &up, 4);
    return nl_send(&m);
}

/* `bench net WHAT N`. */
static double net(const char *what, long n) {
    int veth = strncmp(what, "veth-", 5) == 0;
    int stream = strstr(what, "-stream") != NULL;
    if (!veth && strncmp(what, "lo-", 3) != 0) return -1;
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0 || net_lo_up() != 0) return -1;
    int made[2], go[2], ready[2], out[2];
    if (pipe(made) || pipe(go) || pipe(ready) || pipe(out)) return -1;
    in_addr_t server_addr = htonl(veth ? 0x0a030002 : 0x7f000001);
    int server, client;
    if (!veth) {
        server = fork();
        if (server == 0) net_server(server_addr, ready[1], stream);
        if (net_wait(ready[0]) != 0) return -1;
        double each = net_client(server_addr, n, stream);
        waitpid(server, NULL, 0);
        return each;
    }
    server = net_child(made[1], go[0]);
    if (server == 0) {
        if (net_lo_up() || nl_addr("eth0", server_addr) || nl_up("eth0", NULL)) _exit(7);
        net_server(server_addr, ready[1], stream);
    }
    client = net_child(made[1], go[0]);
    if (client == 0) {
        in_addr_t own = htonl(0x0a030001);
        if (net_lo_up() || nl_addr("eth0", own) || nl_up("eth0", NULL)) _exit(7);
        if (net_wait(ready[0]) != 0) _exit(8);
        double each = net_client(server_addr, n, stream);
        if (write(out[1], &each, sizeof each) != sizeof each) _exit(9);
        _exit(0);
    }
    if (net_wait(made[0]) || net_wait(made[0]) || nl_veth("ps", "eth0", server) ||
        nl_veth("pc", "eth0", client) || nl_bridge("br0") || nl_up("ps", "br0") ||
        nl_up("pc", "br0") || nl_up("br0", NULL)) {
        /* The children wait for a go that will not come (each holds the
           pipe's other end too): they end here. */
        kill(server, SIGKILL);
        kill(client, SIGKILL);
        waitpid(client, NULL, 0);
        waitpid(server, NULL, 0);
        return -1;
    }
    net_signal(go[1]);
    net_signal(go[1]);
    double each = -1;
    if (read(out[0], &each, sizeof each) != sizeof each) each = -1;
    waitpid(client, NULL, 0);
    waitpid(server, NULL, 0);
    return each;
}
#else
static double net(const char *what, long n) {
    (void)what;
    (void)n;
    return -1;
}
#endif

#ifdef __linux__
/* Write `text` to the file at `path`. */
static int put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    int ok = fd >= 0 && write(fd, text, strlen(text)) == (long)strlen(text);
    if (fd >= 0) close(fd);
    return ok ? 0 : -1;
}
#endif

/* PROG (ARGV[0], with ARGV) started once and waited for; whether it ended
   with status 0. */
static int started(char **argv) {
    pid_t pid = fork();
    if (pid == 0) {
        execv(argv[0], argv);
        _exit(127);
    }
    int status = -1;
    if (pid > 0) waitpid(pid, &status, 0);
    return status == 0;
}

/* `bench container`: PROG (ARGV) started N times in a container whose
   layers are in DIR (see the usage above); milliseconds each, or -1. */
static double container(const char *dir, long n, char **argv) {
#ifdef __linux__
    char p[600], opts[2000], map[64], gmap[64];
    const char *dirs[] = {"upper", "work", "merged"};
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
        snprintf(p, sizeof p, "%s/%s", dir, dirs[i]);
        if (mkdir(p, 0700) != 0) return -1;
    }
    snprintf(map, sizeof map, "0 %d 1", (int)getuid());
    snprintf(gmap, sizeof gmap, "0 %d 1", (int)getgid());
    snprintf(opts, sizeof opts, "lowerdir=/,upperdir=%s/upper,workdir=%s/work", dir, dir);
    snprintf(p, sizeof p, "%s/merged", dir);
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0 || put("/proc/self/setgroups", "deny") != 0
        || put("/proc/self/uid_map", map) != 0 || put("/proc/self/gid_map", gmap) != 0
        || mount("overlay", p, "overlay", 0, opts) != 0 || chroot(p) != 0 || chdir("/") != 0) {
        return -1;
    }
#else
    (void)dir;
#endif
    if (!started(argv)) return -1;
    double start = now_ns();
    for (long i = 0; i < n; i++) {
        if (!started(argv)) return -1;
    }
    return (now_ns() - start) / n / 1e6;
}

/* `bench file layer`: in BASE, a bottom layer holding lib/file and a top
   layer over it (holding lib, empty). On Linux, a child process mounts the
   two as an overlay at BASE/merged, in a user and mount namespace of its
   own, and runs this program again (`layer-in`), which takes the overlay
   as its root and looks at /lib/file N times, as a container's command
   does. On macOS, which has no overlay, the file is looked at in its
   layer. Nanoseconds each, or -1. */
static double layer_bench(const char *base, long n) {
    char p[512];
    if (mkdir(base, 0700) != 0) return -1;
    const char *dirs[] = {"bottom", "bottom/lib", "top", "top/lib", "merged"};
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
        snprintf(p, sizeof p, "%s/%s", base, dirs[i]);
        if (mkdir(p, 0700) != 0) return -1;
    }
    snprintf(p, sizeof p, "%s/bottom/lib/file", base);
    int fd = open(p, O_WRONLY | O_CREAT, 0600);
    if (fd < 0) return -1;
    close(fd);
#ifdef __linux__
    int out[2];
    if (pipe(out) != 0) return -1;
    int child = fork();
    if (child == 0) {
        char map[64], gmap[64], opts[1100], merged[512];
        snprintf(map, sizeof map, "0 %d 1", (int)getuid());
        snprintf(gmap, sizeof gmap, "0 %d 1", (int)getgid());
        snprintf(opts, sizeof opts, "lowerdir=%s/top:%s/bottom", base, base);
        snprintf(merged, sizeof merged, "%s/merged", base);
        if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0 || put("/proc/self/setgroups", "deny") != 0
            || put("/proc/self/uid_map", map) != 0 || put("/proc/self/gid_map", gmap) != 0
            || mount("overlay", merged, "overlay", MS_RDONLY, opts) != 0
            || dup2(out[1], 1) != 1) {
            _exit(1);
        }
        char count[32];
        snprintf(count, sizeof count, "%ld", n);
        char *args[] = {"bench", "layer-in", merged, count, NULL};
        execv("/proc/self/exe", args);
        _exit(1);
    }
    close(out[1]);
    double each = -1;
    char got[64] = {0};
    if (child > 0 && read(out[0], got, sizeof got - 1) > 0) each = atof(got);
    close(out[0]);
    int status;
    if (child > 0) waitpid(child, &status, 0);
    return each;
#else
    struct stat st;
    volatile long sink = 0;
    double start = now_ns();
    for (long i = 0; i < n; i++) sink += stat(p, &st);
    return (now_ns() - start) / n;
#endif
}

static int by_value(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

/* The median of the N values at V (sorted in place). */
static double median(double *v, long n) {
    qsort(v, n, sizeof *v, by_value);
    return v[n / 2];
}

/* The mean of the N values at V. */
static double mean(const double *v, long n) {
    double sum = 0;
    for (long i = 0; i < n; i++) sum += v[i];
    return sum / n;
}

/* What `bench forkparts N KIND K...` takes on before it forks: the KIND K
 * pairs of the COUNT words at LOAD. Whether all were. */
static int fork_load(char **load, int count) {
    long page = sysconf(_SC_PAGESIZE);
    for (int i = 0; i + 1 < count; i += 2) {
        long k = atol(load[i + 1]);
        if (strcmp(load[i], "shm") == 0) {
            char name[64];
            snprintf(name, sizeof name, "/bench-fork-%d-%d", (int)getpid(), i);
            int fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
            if (fd < 0) {
                return 1;
            }
            shm_unlink(name);
            size_t len = (size_t)k << 30;
            char *p = ftruncate(fd, (off_t)len) == 0
                          ? mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0)
                          : MAP_FAILED;
            close(fd);
            if (p == MAP_FAILED) {
                return 1;
            }
            p[0] = 1;
        } else if (strncmp(load[i], "reserve", 7) == 0) {
#ifdef __APPLE__
            /* As fwe holds its room: no access, and none ever (the host
             * spends time on a fork and an end in proportion to the size
             * of what can be made accessible), in pieces of 16 TiB;
             * copied into a child (reserve), shared with it
             * (reserve-shared) or not passed to it (reserve-unpassed). */
            vm_inherit_t inherit;
            if (strcmp(load[i], "reserve") == 0) {
                inherit = VM_INHERIT_COPY;
            } else if (strcmp(load[i], "reserve-shared") == 0) {
                inherit = VM_INHERIT_SHARE;
            } else if (strcmp(load[i], "reserve-unpassed") == 0) {
                inherit = VM_INHERIT_NONE;
            } else {
                return 1;
            }
            for (long left = k; left > 0; left -= 16) {
                mach_vm_address_t at = 0;
                if (mach_vm_map(mach_task_self(), &at, (mach_vm_size_t)(left < 16 ? left : 16) << 40,
                                0, VM_FLAGS_ANYWHERE, 0, 0, 0, VM_PROT_NONE, VM_PROT_NONE,
                                inherit) != KERN_SUCCESS) {
                    return 1;
                }
            }
#else
            return 1;
#endif
        } else if (strcmp(load[i], "regions") == 0) {
            /* Every other page read-only: K regions the host cannot join. */
            char *p = mmap(NULL, 2 * k * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (p == MAP_FAILED) {
                return 1;
            }
            for (long j = 0; j < 2 * k; j++) {
                p[j * page] = 1;
            }
            for (long j = 0; j < k; j++) {
                if (mprotect(p + (2 * j + 1) * page, page, PROT_READ) != 0) {
                    return 1;
                }
            }
        } else if (strcmp(load[i], "fds") == 0) {
            for (long j = 0; j < k; j++) {
                if (dup(1) < 0) {
                    return 1;
                }
            }
        } else if (strcmp(load[i], "malloc") == 0) {
            /* K blocks of 16 bytes, kept: the allocator's smallest. */
            for (long j = 0; j < k; j++) {
                if (malloc(16) == NULL) {
                    return 1;
                }
            }
        } else if (strcmp(load[i], "dirty") == 0) {
            size_t len = (size_t)k << 20;
            char *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (p == MAP_FAILED) {
                return 1;
            }
            memset(p, 1, len);
        } else {
            return 1;
        }
    }
    return 0;
}

/* `bench forkparts N`: N forks timed in parts, the child's time read in
 * memory both processes share. */
static int fork_parts(long n) {
    volatile double *child = mmap(NULL, sizeof(double), PROT_READ | PROT_WRITE,
                                  MAP_SHARED | MAP_ANON, -1, 0);
    double *parts = malloc(4 * n * sizeof(double));
    if (child == MAP_FAILED || parts == NULL || n < 1) {
        return 1;
    }
    for (long i = 0; i < n; i++) {
        double t0 = now_ns();
        pid_t pid = fork();
        if (pid == 0) {
            *child = now_ns();
            _exit(0);
        }
        double t1 = now_ns();
        waitpid(pid, NULL, 0);
        double t2 = now_ns();
        parts[i] = (t1 - t0) / 1e3;
        parts[n + i] = (*child - t0) / 1e3;
        parts[2 * n + i] = (t2 - *child) / 1e3;
        parts[3 * n + i] = (t2 - t0) / 1e3;
    }
    double first = parts[3 * n], means[4];
    for (int k = 0; k < 4; k++) {
        means[k] = mean(parts + k * n, n);
    }
    printf("%.1f %.1f %.1f %.1f\n", median(parts, n), median(parts + n, n),
           median(parts + 2 * n, n), median(parts + 3 * n, n));
    /* Each part sorted by its median above. */
    printf("%.1f", first);
    for (int k = 0; k < 4; k++) {
        double *v = parts + k * n;
        printf(" %.1f %.1f %.1f %.1f", means[k], v[n * 9 / 10], v[n * 99 / 100], v[n - 1]);
    }
    printf("\n");
    return 0;
}

/* Remove what `layer_bench` made in BASE. */
static void layer_remove(const char *base) {
    char p[512];
    const char *gone[] = {"bottom/lib/file", "bottom/lib", "bottom", "top/lib", "top", "merged"};
    for (size_t i = 0; i < sizeof gone / sizeof *gone; i++) {
        snprintf(p, sizeof p, "%s/%s", base, gone[i]);
        if (unlink(p) != 0) rmdir(p);
    }
    rmdir(base);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "exit") == 0) {
        return 0;
    }
    long n = argc > 2 ? atol(argv[2]) : 1000;
    double start = now_ns();
    if (strcmp(argv[1], "syscall") == 0) {
        volatile long sink = 0;
        for (long i = 0; i < n; i++) {
            sink += getppid();
        }
        printf("%.1f\n", (now_ns() - start) / n);
    } else if (strcmp(argv[1], "getpid") == 0) {
        for (long i = 0; i < n; i++) {
            syscall(SYS_getpid);
        }
        printf("%.1f\n", (now_ns() - start) / n);
    } else if (strcmp(argv[1], "nr") == 0) {
        long nr = n;
        n = argc > 3 ? atol(argv[3]) : 1000;
        start = now_ns();
        for (long i = 0; i < n; i++) {
            syscall(nr);
        }
        printf("%.1f\n", (now_ns() - start) / n);
    } else if (strcmp(argv[1], "fork") == 0) {
        for (long i = 0; i < n; i++) {
            pid_t pid = fork();
            if (pid == 0) {
                _exit(0);
            }
            waitpid(pid, NULL, 0);
        }
        printf("%.1f\n", (now_ns() - start) / n / 1e3);
    } else if (strcmp(argv[1], "forkparts") == 0) {
        if (fork_load(argv + 3, argc > 3 ? argc - 3 : 0) != 0 || fork_parts(n) != 0) {
            return 1;
        }
    } else if (strcmp(argv[1], "container") == 0 && argc > 4) {
        double each = container(argv[2], atol(argv[3]), &argv[4]);
        if (each < 0) {
            fprintf(stderr, "container: failed\n");
            return 1;
        }
        printf("%.3f\n", each);
    } else if (strcmp(argv[1], "forkexec") == 0) {
        char *const args[] = {argv[3], "exit", NULL};
        for (long i = 0; i < n; i++) {
            pid_t pid = fork();
            if (pid == 0) {
                execv(argv[3], args);
                _exit(127);
            }
            int status = 0;
            waitpid(pid, &status, 0);
            if (status != 0) {
                fprintf(stderr, "child failed: %d\n", status);
                return 1;
            }
        }
        printf("%.1f\n", (now_ns() - start) / n / 1e3);
    } else if (strcmp(argv[1], "fault") == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_sigaction = step_past;
        sa.sa_flags = SA_SIGINFO;
        sigaction(SIGSEGV, &sa, NULL);
        sigaction(SIGBUS, &sa, NULL);
        start = now_ns();
        for (long i = 0; i < n; i++) {
            /* One load, through a register holding 0. */
            __asm__ volatile("mov x10, #0\n ldr x9, [x10]" ::: "x9", "x10", "memory");
        }
        if (faults != n) {
            return 1;
        }
        printf("%.2f\n", (now_ns() - start) / n / 1e3);
    } else if (strcmp(argv[1], "thread") == 0) {
        for (long i = 0; i < n; i++) {
            pthread_t t;
            pthread_create(&t, NULL, nothing, NULL);
            pthread_join(t, NULL);
        }
        printf("%.1f\n", (now_ns() - start) / n / 1e3);
    } else if (strcmp(argv[1], "par") == 0) {
        par_op = argv[2];
        long threads = argc > 3 ? atol(argv[3]) : 1;
        par_calls = argc > 4 ? atol(argv[4]) : 1000;
        pthread_t t[64];
        if (threads < 1 || threads > 64) {
            return 2;
        }
        start = now_ns();
        for (long i = 0; i < threads; i++) {
            pthread_create(&t[i], NULL, par, NULL);
        }
        for (long i = 0; i < threads; i++) {
            pthread_join(t[i], NULL);
        }
        printf("%.1f\n", (now_ns() - start) / par_calls);
    } else if (strcmp(argv[1], "jit") == 0) {
        double each = jit(argv[2], argc > 3 ? atol(argv[3]) : 1000);
        if (each < 0) {
            return 1;
        }
        printf("%.2f\n", each);
#ifdef __linux__
    } else if (strcmp(argv[1], "layer-in") == 0 && argc > 3) {
        /* `bench file layer`'s command: ARGV[2] as its root, ARGV[3] stats
           of /lib/file in it; nanoseconds each. */
        struct stat st;
        volatile long sink = 0;
        long n = atol(argv[3]);
        if (chroot(argv[2]) != 0 || chdir("/") != 0) return 1;
        double start = now_ns();
        for (long i = 0; i < n; i++) sink += stat("/lib/file", &st);
        printf("%.1f\n", (now_ns() - start) / n);
#endif
    } else if (strcmp(argv[1], "file") == 0) {
        const char *op = argv[2];
        n = argc > 3 ? atol(argv[3]) : 1000;
        char path[] = "/tmp/fwe-bench-XXXXXX";
        int fd = mkstemp(path);
        static char buf[65536];
        if (fd < 0 || write(fd, buf, sizeof buf) != (long)sizeof buf) {
            return 1;
        }
        struct stat st;
        volatile long sink = 0;
        char absent[sizeof path + 8];
        snprintf(absent, sizeof absent, "%s-absent", path);
        if (strcmp(op, "layer") == 0) {
            char layers[sizeof path + 8];
            snprintf(layers, sizeof layers, "%s-layers", path);
            double each = layer_bench(layers, n);
            close(fd);
            unlink(path);
            layer_remove(layers);
            if (each < 0) {
                fprintf(stderr, "file layer: no overlay\n");
                return 1;
            }
            printf("%.1f\n", each);
            return 0;
        }
#ifdef __linux__
        /* `watched`: a watch on a directory elsewhere, for entries made and
           removed there, as a browser keeps some; `maps`: 2000 mappings,
           each its own (alternate protections keep them apart). */
        int watcher = -1;
        if (strcmp(op, "watched") == 0) {
            watcher = inotify_init1(IN_CLOEXEC);
            if (watcher < 0 || inotify_add_watch(watcher, "/", IN_CREATE | IN_DELETE) < 0) {
                return 1;
            }
        }
        if (strcmp(op, "maps") == 0) {
            for (int i = 0; i < 2000; i++) {
                if (mmap(NULL, 16384, i % 2 ? PROT_READ : PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANON, -1, 0) == MAP_FAILED) {
                    return 1;
                }
            }
        }
#endif
        start = now_ns();
        for (long i = 0; i < n; i++) {
            if (strcmp(op, "pread") == 0) {
                sink += pread(fd, buf, 4096, 0);
            } else if (strcmp(op, "stat") == 0) {
                sink += stat(path, &st);
            } else if (strcmp(op, "absent") == 0) {
                sink += stat(absent, &st);
            } else if (strcmp(op, "open") == 0) {
                int f = open(path, O_RDONLY);
                sink += close(f);
            } else if (strcmp(op, "mmap") == 0) {
                void *m = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
                sink += munmap(m, 65536);
#ifdef __linux__
            } else if (strcmp(op, "proc") == 0) {
                /* A synthetic file: opened, read whole, closed. */
                int f = open("/proc/self/stat", O_RDONLY);
                sink += read(f, buf, 4096);
                sink += close(f);
            } else if (strcmp(op, "watched") == 0) {
                int f = open(path, O_RDONLY);
                sink += close(f);
            } else if (strcmp(op, "maps") == 0) {
                /* Read whole, as a program reading its own mappings does. */
                int f = open("/proc/self/maps", O_RDONLY);
                long r;
                while ((r = read(f, buf, sizeof buf)) > 0) {
                    sink += r;
                }
                sink += close(f);
#endif
            } else {
                return 2;
            }
        }
        double took = now_ns() - start;
        /* Microseconds a read of the mappings, nanoseconds a call else. */
        printf("%.1f\n", strcmp(op, "maps") == 0 ? took / n / 1e3 : took / n);
#ifdef __linux__
        if (watcher >= 0) {
            close(watcher);
        }
#endif
        close(fd);
        unlink(path);
    } else if (strcmp(argv[1], "mem") == 0) {
        double each = mem(argv[2], argc > 3 ? argv[3] : "/tmp", argc > 4 ? atol(argv[4]) : 1000);
        if (each < 0) {
            fprintf(stderr, "mem %s: failed, or not offered here\n", argv[2]);
            return 1;
        }
        printf("%.2f\n", each);
#ifdef __APPLE__
    } else if (strcmp(argv[1], "tables") == 0 && argc > 2) {
        double each = tables(argv[2], argc > 3 ? atol(argv[3]) : 1000);
        if (each < 0) {
            fprintf(stderr, "tables %s: failed\n", argv[2]);
            return 1;
        }
        printf("%.1f\n", each);
#endif
    } else if (strcmp(argv[1], "ipc") == 0) {
        double each = ipc(argv[2], argc > 3 ? atol(argv[3]) : 1000);
        if (each < 0) {
            fprintf(stderr, "ipc %s: failed, or not offered here\n", argv[2]);
            return 1;
        }
        printf("%.1f\n", each);
    } else if (strcmp(argv[1], "net") == 0) {
        double each = net(argv[2], argc > 3 ? atol(argv[3]) : 1000);
        if (each < 0) {
            fprintf(stderr, "net %s: failed, or not offered here\n", argv[2]);
            return 1;
        }
        printf("%.2f\n", each);
    } else if (strcmp(argv[1], "x11") == 0) {
        double each = x11(argv[2], argc > 3 ? atol(argv[3]) : 1000);
        if (each < 0) {
            fprintf(stderr, "x11 %s: no X display, or it refused\n", argv[2]);
            return 1;
        }
        printf("%.2f\n", each);
    } else {
        fprintf(stderr, "unknown benchmark %s\n", argv[1]);
        return 2;
    }
    return 0;
}
