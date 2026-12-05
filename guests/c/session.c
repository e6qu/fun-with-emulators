/* What a program of a userland's session is given (`fwe -r`): it prints
 * its arguments, its working directory and the variables of its
 * environment a session sets, one per line, and whether fwe's own
 * environment reached it (FWE_LEAK). */
#include <stddef.h>

int printf(const char *fmt, ...);
char *getenv(const char *name);
char *getcwd(char *buf, size_t size);

int main(int argc, char **argv) {
    for (int i = 0; i < argc; i++) printf("argv[%d] %s\n", i, argv[i]);
    char cwd[256];
    printf("cwd %s\n", getcwd(cwd, sizeof cwd) ? cwd : "?");
    static const char *names[] = {"HOME", "USER",   "LOGNAME", "SHELL",    "PATH",
                                  "LANG", "TERM",   "EDITOR",  "FROM_E",   "FWE_LEAK"};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        const char *v = getenv(names[i]);
        if (v) printf("%s=%s\n", names[i], v);
    }
    return 0;
}
