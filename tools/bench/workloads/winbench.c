/* The Windows program benchmark: one source, built for ARM64 Windows (run
 * through Wine under fwe) and for macOS (run natively), each part timed by
 * the program itself, so Wine's own start (its loader, wineserver, the
 * prefix) is outside the figures:
 *
 *   compute  a hash over 64 MiB, written then read (memory and the CPU);
 *   files    2,000 files of 4 KiB written, read back and deleted;
 *   threads  200 threads made and joined, then 4 hashing side by side;
 *   events   20,000 wakes passed back and forth between two threads.
 *
 * It prints each part's result (the same on both sides), then on standard
 * error each part's milliseconds as `PART MS`. With an argument, it runs
 * compute and the part that names alone (`files`, `threads` or `events`),
 * for a look at where that part's time goes. Windows: built by
 * `zig cc -target aarch64-windows-gnu`; macOS: by clang.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
typedef HANDLE thread_t;
static double now_ms(void) {
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1e3 / (double)f.QuadPart;
}
typedef struct {
    void *(*fn)(void *);
    void *arg;
} start_t;
static DWORD WINAPI trampoline(LPVOID p) {
    start_t s = *(start_t *)p;
    free(p);
    s.fn(s.arg);
    return 0;
}
static thread_t spawn(void *(*fn)(void *), void *arg) {
    start_t *s = malloc(sizeof *s);
    s->fn = fn;
    s->arg = arg;
    return CreateThread(NULL, 0, trampoline, s, 0, NULL);
}
static void join(thread_t t) {
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
}
/* A wake: an auto-reset event. */
typedef HANDLE wake_t;
static wake_t wake_new(void) { return CreateEventA(NULL, FALSE, FALSE, NULL); }
static void wake_give(wake_t *w) { SetEvent(*w); }
static void wake_take(wake_t *w) { WaitForSingleObject(*w, INFINITE); }
#else
#include <pthread.h>
#include <time.h>
typedef pthread_t thread_t;
static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}
static thread_t spawn(void *(*fn)(void *), void *arg) {
    pthread_t t;
    pthread_create(&t, NULL, fn, arg);
    return t;
}
static void join(thread_t t) { pthread_join(t, NULL); }
/* A wake: a count under a mutex, as an auto-reset event is. */
typedef struct {
    pthread_mutex_t m;
    pthread_cond_t c;
    int set;
} wake_t;
static wake_t wake_new(void) {
    wake_t w = {PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0};
    return w;
}
static void wake_give(wake_t *w) {
    pthread_mutex_lock(&w->m);
    w->set = 1;
    pthread_cond_signal(&w->c);
    pthread_mutex_unlock(&w->m);
}
static void wake_take(wake_t *w) {
    pthread_mutex_lock(&w->m);
    while (!w->set)
        pthread_cond_wait(&w->c, &w->m);
    w->set = 0;
    pthread_mutex_unlock(&w->m);
}
#endif

#define BIG (64u << 20)
#define FILES 2000
#define WAKES 20000

static uint64_t hash(const uint8_t *p, size_t n, uint64_t h) {
    for (size_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 0x100000001b3ull;
    return h;
}

static uint8_t *big;

/* A quarter of `big` hashed by a thread of its own. */
static uint64_t quarters[4];
static void *quarter(void *arg) {
    size_t i = (size_t)(uintptr_t)arg;
    quarters[i] = hash(big + i * (BIG / 4), BIG / 4, 0xcbf29ce484222325ull);
    return NULL;
}

static void *nothing(void *arg) { return arg; }

static wake_t ping, pong;
static void *ponger(void *arg) {
    for (int i = 0; i < WAKES; i++) {
        wake_take(&ping);
        wake_give(&pong);
    }
    return arg;
}

int main(int argc, char **argv) {
    const char *only = argc > 1 ? argv[1] : NULL;
    double t0 = now_ms();
    big = malloc(BIG);
    for (size_t i = 0; i < BIG; i++)
        big[i] = (uint8_t)(i * 7 + (i >> 12));
    printf("compute: %016llx\n", (unsigned long long)hash(big, BIG, 0xcbf29ce484222325ull));
    double t1 = now_ms();

    uint8_t page[4096];
    memset(page, 'w', sizeof page);
    uint64_t files = 0xcbf29ce484222325ull;
    int run_files = !only || !strcmp(only, "files");
    for (int i = 0; run_files && i < FILES; i++) {
        char name[32];
        snprintf(name, sizeof name, "winbench-%d.tmp", i);
        page[0] = (uint8_t)i;
        FILE *f = fopen(name, "wb");
        fwrite(page, 1, sizeof page, f);
        fclose(f);
    }
    for (int i = 0; run_files && i < FILES; i++) {
        char name[32];
        uint8_t back[4096];
        snprintf(name, sizeof name, "winbench-%d.tmp", i);
        FILE *f = fopen(name, "rb");
        size_t got = fread(back, 1, sizeof back, f);
        fclose(f);
        files = hash(back, got, files);
        remove(name);
    }
    printf("files: %016llx\n", (unsigned long long)files);
    double t2 = now_ms();

    int run_threads = !only || !strcmp(only, "threads");
    for (int i = 0; run_threads && i < 200; i++)
        join(spawn(nothing, NULL));
    thread_t t[4];
    for (uintptr_t i = 0; run_threads && i < 4; i++)
        t[i] = spawn(quarter, (void *)i);
    for (int i = 0; run_threads && i < 4; i++)
        join(t[i]);
    uint64_t together = 0;
    for (int i = 0; i < 4; i++)
        together = together * 31 + quarters[i] + (uint64_t)i;
    printf("threads: %016llx\n", (unsigned long long)together);
    double t3 = now_ms();

    if (!only || !strcmp(only, "events")) {
        ping = wake_new();
        pong = wake_new();
        thread_t other = spawn(ponger, NULL);
        for (int i = 0; i < WAKES; i++) {
            wake_give(&ping);
            wake_take(&pong);
        }
        join(other);
    }
    printf("events: %d\n", WAKES);
    double t4 = now_ms();

    fflush(stdout);
    fprintf(stderr, "compute %.1f\nfiles %.1f\nthreads %.1f\nevents %.1f\n", t1 - t0, t2 - t1,
            t3 - t2, t4 - t3);
    return 0;
}
