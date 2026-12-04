// Probe: Metal's compiler in a fork child, without exec (fails, as fwe sees)
// and after the child execs itself with its pid kept (POSIX_SPAWN_SETEXEC).
// Each compile is of a source no earlier run compiled (a fresh name), so
// Metal's shader cache cannot answer it.
#import <Metal/Metal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int compile(const char *who) {
    @autoreleasepool {
        id<MTLDevice> d = MTLCreateSystemDefaultDevice();
        NSString *src = [NSString stringWithFormat:
            @"kernel void k%u_%d(device uint *o [[buffer(0)]]) { o[0] = %u; }", arc4random(), getpid(), arc4random()];
        NSError *e = nil;
        id<MTLLibrary> l = [d newLibraryWithSource:src options:nil error:&e];
        printf("%s pid %d: device %s, compile %s %s\n", who, getpid(), d ? d.name.UTF8String : "none",
               l ? "works" : "FAILS", e ? e.localizedDescription.UTF8String : "");
        return l ? 0 : 1;
    }
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "compile")) return compile("after setexec");
    compile("parent");
    pid_t c = fork();
    if (c == 0) _exit(compile("fork child, no exec"));
    int st;
    waitpid(c, &st, 0);
    c = fork();
    if (c == 0) {
        posix_spawnattr_t a;
        posix_spawnattr_init(&a);
        posix_spawnattr_setflags(&a, POSIX_SPAWN_SETEXEC);
        char *args[] = {argv[0], "compile", 0};
        printf("fork child pid %d execs itself\n", getpid());
        fflush(stdout);
        posix_spawn(0, argv[0], 0, &a, args, environ);
        _exit(9);
    }
    waitpid(c, &st, 0);
    printf("parent waited for %d: exit %d\n", c, WEXITSTATUS(st));
    return 0;
}
