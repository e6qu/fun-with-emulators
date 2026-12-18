/* Which children a wait reports, as Linux's eligible_child has it: a
 * child made with an exit signal other than SIGCHLD (here none, by a raw
 * clone) is a clone child, which only a wait with __WCLONE or __WALL
 * reports; with __WCLONE alone, the other children are not reported.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

long syscall(long n, ...);
int fork(void);
int waitpid(int pid, int *status, int options);
int waitid(int idtype, int id, void *info, int options);
int printf(const char *format, ...);
int fflush(void *stream);
void _exit(int status);
int *__errno_location(void);

#define SYS_clone 220
#define P_PID 1
#define WNOHANG 1
#define WEXITED 4
#define WNOWAIT 0x01000000
#define WALL 0x40000000
#define WCLONE ((int)0x80000000u)
#define ECHILD 10

/* Wait, without reaping it, until child `pid` has ended. */
static void ended(int pid) {
    unsigned char info[128];
    waitid(P_PID, pid, info, WEXITED | WNOWAIT | WALL);
}

int main(void) {
    /* A clone child (no exit signal), and a plain one. */
    int cloned = syscall(SYS_clone, 0, 0, 0, 0, 0);
    if (cloned == 0)
        _exit(3);
    int plain = fork();
    if (plain == 0)
        _exit(4);
    ended(cloned);
    ended(plain);
    int status = 0;
    int r = waitpid(-1, &status, WNOHANG);
    printf("a plain wait reaps the plain child: %d\n", r == plain && status == 4 << 8);
    r = waitpid(-1, &status, WNOHANG);
    printf("and then finds no child: %d\n", r == -1 && *__errno_location() == ECHILD);
    r = waitpid(cloned, &status, 0);
    printf("nor the clone child, named: %d\n", r == -1 && *__errno_location() == ECHILD);
    r = waitpid(-1, &status, WCLONE);
    printf("__WCLONE reaps it: %d\n", r == cloned && status == 3 << 8);

    /* __WCLONE does not report a plain child; __WALL reports both. */
    cloned = syscall(SYS_clone, 0, 0, 0, 0, 0);
    if (cloned == 0)
        _exit(5);
    plain = fork();
    if (plain == 0)
        _exit(6);
    ended(cloned);
    ended(plain);
    r = waitpid(plain, &status, WCLONE | WNOHANG);
    printf("__WCLONE passes the plain child over: %d\n", r == -1 && *__errno_location() == ECHILD);
    int first = waitpid(-1, &status, WALL);
    int second = waitpid(-1, &status, WALL);
    printf("__WALL reaps both: %d\n",
           (first == cloned && second == plain) || (first == plain && second == cloned));
    fflush(0);
    _exit(0);
}
