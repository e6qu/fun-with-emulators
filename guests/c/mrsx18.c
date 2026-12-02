/* A thread reading CTR_EL0 into x18 (`mrs x18, ctr_el0`, which macOS
 * traps and fwe emulates) as many times as the argument says, while
 * another thread sends it SIGUSR1 as fast as it can, its handler making a
 * system call: the registers the read leaves are its own, x18 the
 * register's value and x0 as it was, wherever a signal came.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef unsigned long pthread_t;

int pthread_create(pthread_t *t, const void *attr, void *(*f)(void *), void *arg);
int pthread_join(pthread_t t, void **ret);
int pthread_kill(pthread_t t, int sig);
pthread_t pthread_self(void);
void (*signal(int sig, void (*handler)(int)))(int);
int getppid(void);
int sched_yield(void);
int printf(const char *format, ...);
int fflush(void *stream);
long atol(const char *s);

#define SIGUSR1 10

/* spin(n): n reads of CTR_EL0 into x18, x0 holding a mark across each;
 * returns how many reads left x0 or x18 wrong. */
unsigned long spin(unsigned long n);
__asm__(".text\n"
        ".global spin\n"
        ".type spin, %function\n"
        "spin:\n"
        "  mov x4, x0\n"
        "  mov x5, #0\n"
        "  movz x6, #0x5678\n"
        "  movk x6, #0x1234, lsl #16\n"
        "  mov x0, x6\n"
        "1:\n"
        "  mrs x18, ctr_el0\n"
        "  cmp x0, x6\n"
        "  cinc x5, x5, ne\n"
        "  mov x0, x6\n"
        "  mrs x7, ctr_el0\n"
        "  cmp x18, x7\n"
        "  cinc x5, x5, ne\n"
        "  subs x4, x4, #1\n"
        "  b.ne 1b\n"
        "  mov x0, x5\n"
        "  ret\n"
        ".size spin, . - spin\n");

static volatile int done;
static volatile unsigned long handled;

static void on_usr1(int sig) {
    (void)sig;
    handled++;
    /* A system call: what the handler runs uses what a stub of fwe's
     * keeps a register in. */
    getppid();
}

static void *reads(void *rounds) {
    unsigned long wrong = spin((unsigned long)rounds);
    done = 1;
    return (void *)wrong;
}

int main(int argc, char **argv) {
    unsigned long rounds = argc > 1 ? (unsigned long)atol(argv[1]) : 0;
    if (rounds == 0) return 2;
    signal(SIGUSR1, on_usr1);
    pthread_t t;
    if (pthread_create(&t, 0, reads, (void *)rounds) != 0) return 1;
    while (!done) {
        pthread_kill(t, SIGUSR1);
        sched_yield();
    }
    void *wrong;
    pthread_join(t, &wrong);
    printf("signals handled: %s\nreads left wrong: %lu\n", handled ? "yes" : "no",
           (unsigned long)wrong);
    fflush(0);
    return 0;
}
