// Probe: private memory carried across a process's own exec by descriptor.
// Stage 1 fills MB megabytes (every other 16 KiB page touched, the rest
// never), copies the touched pages into a POSIX shared memory object (the
// untouched ones are zero there too), and execs itself with the descriptor
// (pid kept); stage 2 maps the object privately at the same address and
// checks it. Times: the copy, the exec, the map, the first touch.
#include <fcntl.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

int main(int argc, char **argv) {
    const uint64_t at = 0x300000000ULL;
    if (argc == 5) {
        double t0 = strtod(argv[4], 0);
        int fd = atoi(argv[2]);
        size_t len = strtoull(argv[3], 0, 0);
        double t1 = now();
        unsigned char *p = mmap((void *)at, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 0);
        double t2 = now();
        int ok = p != MAP_FAILED;
        for (size_t i = 0; ok && i < len; i += 16384)
            ok &= p[i] == ((i / 16384) % 2 == 0 ? (unsigned char)(i >> 14) | 1 : 0);
        double t3 = now();
        p[0] = 7; // a private copy of the page, not the object's
        close(fd);
        printf("pid %d: exec %.2f ms, map %.3f ms, every page read %.2f ms, contents %s\n", getpid(), t1 - t0,
               t2 - t1, t3 - t2, ok ? "kept" : "LOST");
        return 0;
    }
    size_t mb = argc > 1 ? strtoull(argv[1], 0, 0) : 128;
    size_t len = mb << 20;
    unsigned char *p = mmap((void *)at, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
    for (size_t i = 0; i < len; i += 16384)
        if ((i / 16384) % 2 == 0) memset(p + i, (unsigned char)(i >> 14) | 1, 16384);
    printf("pid %d: %zu MiB, half its pages touched\n", getpid(), mb);
    double t0 = now();
    char name[64];
    snprintf(name, sizeof name, "/fwe-probe-%d", getpid());
    int fd = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
    shm_unlink(name);
    if (fd < 0 || ftruncate(fd, len) != 0) {
        perror("shm");
        return 1;
    }
    unsigned char *q = mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    // Only the pages that hold something: what the region says is resident.
    char *vec = malloc(len / 16384);
    mincore(p, len, vec);
    size_t copied = 0;
    for (size_t k = 0; k < len / 16384; k++)
        if (vec[k] & 1) {
            memcpy(q + k * 16384, p + k * 16384, 16384);
            copied++;
        }
    munmap(q, len);
    double t1 = now();
    printf("copied %zu pages (%zu MiB) in %.2f ms\n", copied, copied * 16384 >> 20, t1 - t0);
    fcntl(fd, F_SETFD, 0);
    char a[16], l[32], t[32];
    snprintf(a, sizeof a, "%d", fd);
    snprintf(l, sizeof l, "%zu", len);
    snprintf(t, sizeof t, "%f", now());
    char *args[] = {argv[0], a, l, t, 0};
    char *args5[] = {argv[0], "2", a, l, t, 0};
    (void)args;
    fflush(stdout);
    // argv: [prog, "2", fd, len, t] -> argc 5 with argv[2] = fd.
    char *e[] = {argv[0], "stage2", a, l, t, 0};
    (void)args5;
    execve(argv[0], e, environ);
    perror("execve");
    return 1;
}
