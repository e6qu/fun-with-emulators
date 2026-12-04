// Probe: can a process carry private memory across its own exec as Mach
// memory entries? Stage 1 maps and fills memory, makes a copy-on-write
// memory entry of it, and execs itself (plain execve, or posix_spawn with
// POSIX_SPAWN_SETEXEC), passing the entry's port name; stage 2 looks the
// name up and maps it at the same address. Also: a special port
// (TASK_BOOTSTRAP_PORT replaced for the spawn) as the carrier.
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern char **environ;
int posix_spawnattr_setspecialport_np(posix_spawnattr_t *, mach_port_t, int);

static const size_t LEN = 64 << 20;

static void stage2(const char *how, mach_port_t name, uint64_t at) {
    mach_port_type_t type = 0;
    kern_return_t kr = mach_port_type(mach_task_self(), name, &type);
    printf("[%s] after exec: port %#x type %#x (%s)\n", how, name, type, mach_error_string(kr));
    mach_port_t carrier = MACH_PORT_NULL;
    task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &carrier);
    printf("[%s] bootstrap special port now %#x\n", how, carrier);
    if (kr != KERN_SUCCESS || !(type & MACH_PORT_TYPE_SEND)) {
        printf("[%s] the entry did not survive exec\n", how);
        return;
    }
    mach_vm_address_t a = at;
    kr = mach_vm_map(mach_task_self(), &a, LEN, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, name, 0, FALSE,
                     VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_COPY);
    printf("[%s] mapped at %#llx: %s\n", how, a, mach_error_string(kr));
    if (kr == KERN_SUCCESS) {
        unsigned char *p = (unsigned char *)a;
        int ok = 1;
        for (size_t i = 0; i < LEN; i += 4096) ok &= p[i] == (unsigned char)(i >> 12);
        printf("[%s] contents %s\n", how, ok ? "kept" : "LOST");
    }
}

int main(int argc, char **argv) {
    if (argc == 5) {
        stage2(argv[2], (mach_port_t)strtoul(argv[3], 0, 0), strtoull(argv[4], 0, 0));
        return 0;
    }
    const char *how = argc > 1 ? argv[1] : "execve";
    unsigned char *p = mmap((void *)0x300000000ULL, LEN, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
    for (size_t i = 0; i < LEN; i += 4096) p[i] = (unsigned char)(i >> 12);
    memory_object_size_t size = LEN;
    mach_port_t entry = MACH_PORT_NULL;
    kern_return_t kr = mach_make_memory_entry_64(mach_task_self(), &size, (memory_object_offset_t)p,
                                                 MAP_MEM_VM_COPY | VM_PROT_READ | VM_PROT_WRITE, &entry, MACH_PORT_NULL);
    printf("[%s] entry %#x size %#llx: %s\n", how, entry, size, mach_error_string(kr));
    char name[32], at[32];
    snprintf(name, sizeof name, "%#x", entry);
    snprintf(at, sizeof at, "%#llx", (unsigned long long)p);
    char *args[] = {argv[0], "stage2", (char *)how, name, at, 0};
    // The 5-argument form: argv[1] is "stage2".
    char *args5[] = {argv[0], "stage2", (char *)how, name, at, 0};
    (void)args;
    fflush(stdout);
    if (!strcmp(how, "execve")) {
        execve(argv[0], args5, environ);
        perror("execve");
        return 1;
    }
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC);
    if (!strcmp(how, "special")) {
        // The entry itself as the bootstrap port of the new image.
        posix_spawnattr_setspecialport_np(&attr, entry, TASK_BOOTSTRAP_PORT);
    }
    int r = posix_spawn(0, argv[0], 0, &attr, args5, environ);
    printf("posix_spawn: %s\n", strerror(r));
    return 1;
}
