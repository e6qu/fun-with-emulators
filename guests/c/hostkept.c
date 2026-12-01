/* What of the address space the host keeps, under fwe on macOS (the range
 * macOS keeps in every process from 63 GiB, its GPU carveout from 64 GiB),
 * is listed in the program's /proc/<pid>/maps as Linux lists a mapping:
 * inaccessible and anonymous, so a program that looks there for free
 * address space finds it taken. A fixed mapping there fails as one over a
 * mapping the program cannot remove; a hint there is placed elsewhere. A
 * fork child sees the same in its parent's listing. On Linux nothing is
 * kept, and each line says so. */
typedef unsigned long size_t;
typedef struct FILE FILE;
int printf(const char *format, ...);
int snprintf(char *s, size_t n, const char *format, ...);
int sscanf(const char *s, const char *format, ...);
FILE *fopen(const char *path, const char *mode);
char *fgets(char *s, int n, FILE *f);
int fclose(FILE *f);
int fflush(FILE *f);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n);
int *__errno_location(void);
void *mmap(void *addr, size_t len, int prot, int flags, int fd, long off);
int getpid(void);
int fork(void);
int waitpid(int pid, int *status, int options);
void _exit(int status);

#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 2
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define MAP_FIXED_NOREPLACE 0x100000
#define MAP_FAILED ((void *)-1)
#define ENOMEM 12
#define EEXIST 17

#define AT (64UL << 30)
#define LEN (16UL << 10)

/* The line of `pid`'s listing that holds address `at`: its protections and
 * its name, or "none". */
static void line_at(int pid, unsigned long at, char *out, size_t n) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/maps", pid);
    FILE *f = fopen(path, "r");
    snprintf(out, n, "none");
    if (!f) return;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        unsigned long lo, hi;
        char perms[8], name[256] = "";
        if (sscanf(line, "%lx-%lx %7s %*s %*s %*s %255[^\n]", &lo, &hi, perms, name) < 3) continue;
        if (lo <= at && at < hi) {
            snprintf(out, n, "%s %s", perms, name[0] ? name : "(anonymous)");
            break;
        }
    }
    fclose(f);
}

static const char *err(void *p) {
    if (p != MAP_FAILED) return "mapped";
    int e = *__errno_location();
    return e == EEXIST ? "EEXIST" : e == ENOMEM ? "ENOMEM" : "another error";
}

int main(void) {
    char own[300];
    line_at(getpid(), AT, own, sizeof own);
    int kept = strcmp(own, "none") != 0;
    printf("64 GiB listed: %s\n", own);
    void *p = mmap((void *)AT, LEN, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    printf("a mapping there, not replacing: %s\n", kept ? err(p) : "(nothing kept)");
    p = mmap((void *)AT, LEN, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
             -1, 0);
    printf("a fixed mapping there: %s\n", kept ? err(p) : "(nothing kept)");
    p = mmap((void *)AT, LEN, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char there[300];
    line_at(getpid(), (unsigned long)p, there, sizeof there);
    printf("a hint there placed elsewhere, in a listed mapping: %d\n",
           p != MAP_FAILED && (!kept || (unsigned long)p != AT) && strncmp(there, "rw-p", 4) == 0);
    fflush(0);
    int parent = getpid();
    int child = fork();
    if (child == 0) {
        char seen[300];
        line_at(parent, AT, seen, sizeof seen);
        printf("its fork child sees the same: %d\n", strcmp(seen, own) == 0);
        fflush(0);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    return 0;
}
