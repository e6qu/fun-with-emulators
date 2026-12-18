/* A wait for a child's stop or end (WUNTRACED) returns as the child ends,
 * whichever thread its SIGCHLD comes to, as Linux's wait wakes on the
 * child's end itself: here the main thread waits with SIGCHLD blocked
 * while four others take it (a handler, SIGCHLD not blocked), spinning.
 * 300 rounds, each child ending a little later than the one before, so
 * that some end while the waiter looks and some while it sleeps.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

typedef unsigned long pthread_t;
typedef struct { unsigned long bits[16]; } sigset_t;

int fork(void);
int usleep(unsigned usec);
int waitpid(int pid, int *status, int options);
int pthread_create(pthread_t *t, const void *attr, void *(*f)(void *), void *arg);
int pthread_sigmask(int how, const sigset_t *set, sigset_t *old);
int sigemptyset(sigset_t *set);
int sigaddset(sigset_t *set, int sig);
void (*signal(int sig, void (*handler)(int)))(int);
int printf(const char *format, ...);
int fflush(void *stream);
void _exit(int status);

#define SIGCHLD 17
#define SIG_BLOCK 0
#define WUNTRACED 2

static volatile unsigned long taken;
static void on_child(int sig) {
    (void)sig;
    taken++;
}

/* A thread that takes SIGCHLD, spinning in the program's own code. */
static void *spins(void *arg) {
    (void)arg;
    for (;;) {
        for (volatile int i = 0; i < 1000; i++) {
        }
    }
    return 0;
}

int main(void) {
    signal(SIGCHLD, on_child);
    pthread_t t;
    for (int i = 0; i < 4; i++)
        pthread_create(&t, 0, spins, 0);
    /* Blocked here: the child's SIGCHLD goes to a spinning thread. */
    sigset_t child;
    sigemptyset(&child);
    sigaddset(&child, SIGCHLD);
    pthread_sigmask(SIG_BLOCK, &child, 0);
    int reaped = 0;
    for (int round = 0; round < 300; round++) {
        int pid = fork();
        if (pid == 0) {
            if (round % 3)
                usleep(round % 50 * 20);
            _exit(round & 0x7f);
        }
        int status = -1;
        if (waitpid(pid, &status, WUNTRACED) == pid && status == (round & 0x7f) << 8)
            reaped++;
    }
    printf("children reaped as they ended: %d of 300\n", reaped);
    fflush(0);
    _exit(0);
}
