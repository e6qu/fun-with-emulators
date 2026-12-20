/* An open with O_CREAT never fails for want of the file: processes open
 * one name (argv[1]) with O_CREAT while one of them removes it as often,
 * so an open finds the file made by another (which a look then misses,
 * removed again) as often as not. Linux makes the file again; an open
 * that fails with ENOENT is what SQLite takes for a file it may only
 * read (it opens its write-ahead log so, and then cannot write). */
int printf(const char *fmt, ...);
int open(const char *path, int flags, ...);
int close(int fd);
int unlink(const char *path);
int fork(void);
int waitpid(int pid, int *st, int o);
void _exit(int c);
unsigned alarm(unsigned s);
int *__errno_location(void);

#define O_RDWR 02
#define O_CREAT 0100
#define ENOENT 2
#define ROUNDS 20000
#define OPENERS 3

int main(int argc, char **argv) {
    if (argc < 2)
        return 2;
    const char *const NAME = argv[1];
    alarm(120);
    int pids[OPENERS + 1];
    for (int k = 0; k <= OPENERS; k++) {
        int pid = fork();
        if (pid == 0) {
            int missing = 0, other = 0;
            for (int i = 0; i < ROUNDS; i++) {
                int fd = open(NAME, O_RDWR | O_CREAT, 0600);
                if (fd < 0) {
                    if (*__errno_location() == ENOENT)
                        missing++;
                    else
                        other++;
                    continue;
                }
                close(fd);
                /* The last process removes the name each time. */
                if (k == OPENERS)
                    unlink(NAME);
            }
            /* Each opener's count of failures, as its exit status. */
            _exit(missing > 100 ? 100 : missing + (other ? 101 : 0));
        }
        pids[k] = pid;
    }
    int missing = 0, other = 0;
    for (int k = 0; k <= OPENERS; k++) {
        int st = 0;
        waitpid(pids[k], &st, 0);
        int code = (st >> 8) & 0xff;
        if (code > 100) {
            other++;
            code -= 101;
        }
        missing += code;
    }
    unlink(NAME);
    printf("opens with O_CREAT that found no file: %d; that failed otherwise: %d\n", missing,
           other);
    return 0;
}
