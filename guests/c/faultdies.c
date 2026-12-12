/* A read of an address nothing is mapped at, with no handler for the
 * fault: the process dies of SIGSEGV. A child of it dies of the same
 * fault first, and the kernel log (`klogctl`, the syslog call) names it,
 * as Linux's arm64 kernel logs a fault a process dies of: the program
 * says whether it does.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

int fork(void);
int waitpid(int pid, int *status, int options);
int klogctl(int type, char *buf, int len);
long write(int fd, const void *buf, unsigned long n);
int snprintf(char *s, unsigned long n, const char *fmt, ...);
char *strstr(const char *haystack, const char *needle);

/* SYSLOG_ACTION_READ_ALL: the whole log, left as it is. */
#define READ_ALL 3

static char text[1 << 17];

static int fault(void) {
    volatile int *p = (volatile int *)8;
    return *p;
}

int main(void) {
    int pid = fork();
    if (pid == 0)
        return fault();
    int status = 0;
    waitpid(pid, &status, 0);
    int n = klogctl(READ_ALL, text, sizeof text - 1);
    text[n > 0 ? n : 0] = 0;
    char want[80];
    snprintf(want, sizeof want, "[%d]: unhandled exception: DABT (lower EL), ESR 0x", pid);
    char line[32];
    int len = snprintf(line, sizeof line, "child's fault logged: %s\n",
                       n > 0 && strstr(text, want) ? "yes" : "no");
    write(1, line, len);
    return fault();
}
