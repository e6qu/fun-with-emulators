/* Memory below 4 GiB asked for at a fixed address, as Wine asks for
 * Windows' shared user data at 0x7ffe0000 (MAP_FIXED_NOREPLACE) and for
 * its first thread's block (MAP_FIXED): natively, macOS keeps the low
 * 4 GiB from every arm64 program, so both fail (`EEXIST` for a range the
 * process's maps list as taken, `ENOMEM` for a fixed mapping the host
 * refuses). Then, as Wine, it ends with status 1, and fwe says once that
 * such a program runs in its VM; or, with the argument `elsewhere`, as
 * HotSpot does when its heap's first choice is refused, it maps anywhere
 * and ends well, and fwe says nothing of it. Each line says what the call
 * gave.
 *
 * Built freestanding against the libc's shared library (no system
 * headers), as the other kernel-interface guests. */

#include "kapi.h"

void *mmap(void *addr, size_t len, int prot, int flags, int fd, long off);

#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 0x02
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define MAP_FIXED_NOREPLACE 0x100000
#define MAP_FAILED ((void *)-1)
#define ENOMEM 12
#define EEXIST 17

static void ask(const char *what, unsigned long at, int flags) {
    void *p = mmap((void *)at, 0x10000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | flags, -1, 0);
    if (p == MAP_FAILED)
        printf("%s: %s\n", what, errno == ENOMEM ? "ENOMEM" : errno == EEXIST ? "EEXIST" : "another error");
    else
        printf("%s: %s\n", what, p == (void *)at ? "mapped there" : "mapped elsewhere");
}

int main(int argc, char **argv) {
    ask("noreplace at 0x7ffe0000", 0x7ffe0000ul, MAP_FIXED_NOREPLACE);
    ask("fixed at 0x10000000", 0x10000000ul, MAP_FIXED);
    if (argc > 1 && strcmp(argv[1], "elsewhere") == 0) {
        ask("anywhere", 0, 0);
        return 0;
    }
    return 1;
}
