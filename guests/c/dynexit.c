/* A minimal dynamically linked program for a libc whose functions need the
 * thread setup only `__libc_start_main` does (glibc's). Its own `_start`
 * calls `_exit`, a plain system-call wrapper that needs none, so it tests
 * the dynamic linker (interpreter loaded, shared libc mapped, one symbol
 * resolved, control handed over) without C runtime startup. */

void _exit(int code);

void _start(void) {
    _exit(42);
}
