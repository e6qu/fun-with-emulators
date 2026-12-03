/* A tracer attaching to a child in a job-control stop, once with
 * PTRACE_ATTACH and once with PTRACE_SEIZE: as on Linux, the stop goes on
 * as one the tracer sees (its SIGSTOP's stop for an attach, a group-stop
 * reported as PTRACE_EVENT_STOP for a seize), and no continue is reported
 * to the parent, which nothing continued.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

long ptrace(int request, ...);
int fork(void);
int kill(int pid, int sig);
int raise(int sig);
int waitpid(int pid, int *status, int options);
int printf(const char *format, ...);
int fflush(void *stream);
void _exit(int status) __attribute__((noreturn));

#define PTRACE_ATTACH 16
#define PTRACE_SEIZE 0x4206
#define PTRACE_EVENT_STOP 128
#define SIGKILL 9
#define SIGSTOP 19
#define WNOHANG 1
#define WUNTRACED 2
#define WCONTINUED 8

static int stopped_child(void) {
    int pid = fork();
    if (pid == 0) {
        raise(SIGSTOP);
        _exit(7);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, WUNTRACED) != pid || (status & 0xff) != 0x7f)
        return -1;
    return pid;
}

static void attach_to(const char *how, int request) {
    int pid = stopped_child();
    if (pid < 0) {
        printf("%s: no stopped child\n", how);
        return;
    }
    if (ptrace(request, pid, 0, 0) != 0) {
        printf("%s: refused\n", how);
        kill(pid, SIGKILL);
        waitpid(pid, 0, 0);
        return;
    }
    int status = 0;
    int r = waitpid(pid, &status, 0);
    int stop = (status >> 8) & 0xff, event = (status >> 16) & 0xff;
    int other = 0;
    int c = waitpid(pid, &other, WNOHANG | WCONTINUED);
    printf("%s: stopped %d, signal %d, event %d, a continue reported: %s\n", how,
           r == pid && (status & 0xff) == 0x7f, stop, event, c > 0 ? "yes" : "no");
    kill(pid, SIGKILL);
    waitpid(pid, 0, 0);
}

int main(void) {
    attach_to("attach", PTRACE_ATTACH);
    attach_to("seize", PTRACE_SEIZE);
    fflush(0);
    return 0;
}
