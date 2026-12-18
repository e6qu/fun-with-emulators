/* A minimal dynamically linked program: its own `_start` calls two libc
 * functions (`write` and `_exit`) the dynamic linker resolves from the
 * shared libc at load time. With no C runtime startup objects, this tests
 * the dynamic linker alone: `ld-musl` relocates itself, applies this
 * program's `R_AARCH64_JUMP_SLOT` relocations against libc, sets up the
 * thread pointer and jumps here. */

long write(int fd, const void *buf, unsigned long len);
void _exit(int code);

void _start(void) {
    static const char msg[] = "dynamic-min: hello from musl\n";
    write(1, msg, sizeof(msg) - 1);
    _exit(0);
}
