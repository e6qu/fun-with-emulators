// Probe: a process carries its private memory across its own exec (pid kept,
// POSIX_SPAWN_SETEXEC) as copy-on-write Mach memory entries held meanwhile by
// a keeper process. The keeper holds the receive right the new image reaches
// through its bootstrap special port; it hands back the entries and the real
// bootstrap port, which the new image puts back, then checks that bootstrap
// lookups work (what Metal's compiler service needs) and the contents.
#include <bootstrap.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;
int posix_spawnattr_setspecialport_np(posix_spawnattr_t *, mach_port_t, int);
int posix_spawnattr_set_registered_ports_np(posix_spawnattr_t *, mach_port_t *, uint32_t);

#define N 2 // entries: two regions, so the message carries an array
static const size_t LEN = 4 << 20;
static const uint64_t AT[N] = {0x300000000ULL, 0x310000000ULL};

typedef struct {
    mach_msg_header_t h;
    mach_msg_body_t body;
    mach_msg_ool_ports_descriptor_t ports; // N entries + the real bootstrap port
} carry_t;
typedef struct {
    carry_t m;
    mach_msg_trailer_t t;
} carry_rcv_t;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

static void check(kern_return_t kr, const char *what) {
    if (kr != KERN_SUCCESS) {
        printf("%s: %s (%#x)\n", what, mach_error_string(kr), kr);
        exit(1);
    }
}

// The keeper: started with a send right to the mover's port as its bootstrap
// port; sends the mover a send right to its own port, receives the carried
// rights, then answers the new image's request with them.
static int keeper(void) {
    mach_port_t mover, mine;
    check(task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &mover), "keeper: bootstrap");
    check(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mine), "keeper: allocate");
    mach_msg_header_t hello = {0};
    hello.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND);
    hello.msgh_remote_port = mover;
    hello.msgh_local_port = mine;
    hello.msgh_size = sizeof hello;
    check(mach_msg(&hello, MACH_SEND_MSG, sizeof hello, 0, 0, 0, 0), "keeper: hello");
    carry_rcv_t got = {0};
    check(mach_msg(&got.m.h, MACH_RCV_MSG, 0, sizeof got, mine, 0, 0), "keeper: carried");
    // The new image's request: its reply port.
    struct {
        mach_msg_header_t h;
        mach_msg_trailer_t t;
    } req = {0};
    check(mach_msg(&req.h, MACH_RCV_MSG, 0, sizeof req, mine, 0, 0), "keeper: request");
    carry_t back = {0};
    back.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0) | MACH_MSGH_BITS_COMPLEX;
    back.h.msgh_remote_port = req.h.msgh_remote_port;
    back.h.msgh_size = sizeof back;
    back.body.msgh_descriptor_count = 1;
    back.ports = got.m.ports;
    back.ports.disposition = MACH_MSG_TYPE_MOVE_SEND;
    back.ports.deallocate = TRUE;
    check(mach_msg(&back.h, MACH_SEND_MSG, sizeof back, 0, 0, 0, 0), "keeper: answer");
    return 0;
}

static int stage2(double t0) {
    double t1 = now();
    mach_port_array_t reg;
    mach_msg_type_number_t nreg = 0;
    check(mach_ports_lookup(mach_task_self(), &reg, &nreg), "new: registered");
    mach_port_t keep = reg[0];
    printf("registered ports after exec: %u, first %#x\n", nreg, keep);
    mach_port_t reply;
    check(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &reply), "new: allocate");
    mach_msg_header_t req = {0};
    req.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
    req.msgh_remote_port = keep;
    req.msgh_local_port = reply;
    req.msgh_size = sizeof req;
    check(mach_msg(&req, MACH_SEND_MSG, sizeof req, 0, 0, 0, 0), "new: request");
    carry_rcv_t got = {0};
    check(mach_msg(&got.m.h, MACH_RCV_MSG, 0, sizeof got, reply, 0, 0), "new: carried");
    mach_port_t *ports = got.m.ports.address;
    mach_port_t none[1] = {MACH_PORT_NULL};
    check(mach_ports_register(mach_task_self(), none, 1), "new: registered cleared");
    mach_port_deallocate(mach_task_self(), ports[N]);
    double t2 = now();
    int ok = 1;
    for (int r = 0; r < N; r++) {
        mach_vm_address_t a = AT[r];
        check(mach_vm_map(mach_task_self(), &a, LEN, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, ports[r], 0, FALSE,
                          VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, VM_INHERIT_COPY),
              "new: map");
        unsigned char *p = (unsigned char *)a;
        for (size_t i = 0; i < LEN; i += 4096) ok &= p[i] == (unsigned char)((i >> 12) + r);
        p[0] = 0xee; // its own copy from here
        mach_port_deallocate(mach_task_self(), ports[r]);
    }
    double t3 = now();
    mach_port_t svc = MACH_PORT_NULL;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, "com.apple.system.notification_center", &svc);
    printf("pid %d after exec: contents %s; lookup %s; exec %.2f ms, hand-back %.2f ms, map+read %.2f ms\n",
           getpid(), ok ? "kept" : "LOST", kr == KERN_SUCCESS ? "works" : bootstrap_strerror(kr), t1 - t0, t2 - t1,
           t3 - t2);
    return ok && kr == KERN_SUCCESS ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "keeper")) return keeper();
    if (argc == 3 && !strcmp(argv[1], "new")) return stage2(strtod(argv[2], 0));
    pid_t me = getpid();
    for (int r = 0; r < N; r++) {
        unsigned char *p = mmap((void *)AT[r], LEN, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
        for (size_t i = 0; i < LEN; i += 4096) p[i] = (unsigned char)((i >> 12) + r);
    }
    double t0 = now();
    // The keeper, with a send right to our port as its bootstrap port.
    mach_port_t mine;
    check(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mine), "allocate");
    check(mach_port_insert_right(mach_task_self(), mine, mine, MACH_MSG_TYPE_MAKE_SEND), "insert");
    posix_spawnattr_t a;
    posix_spawnattr_init(&a);
    posix_spawnattr_setspecialport_np(&a, mine, TASK_BOOTSTRAP_PORT);
    pid_t kp;
    char *kargs[] = {argv[0], "keeper", 0};
    if (posix_spawn(&kp, argv[0], 0, &a, kargs, environ)) {
        perror("spawn keeper");
        return 1;
    }
    struct {
        mach_msg_header_t h;
        mach_msg_trailer_t t;
    } hello = {0};
    check(mach_msg(&hello.h, MACH_RCV_MSG, 0, sizeof hello, mine, 0, 0), "hello");
    mach_port_t keep = hello.h.msgh_remote_port;
    // The carried rights: copy-on-write entries, then the real bootstrap port.
    mach_port_t ports[N + 1];
    for (int r = 0; r < N; r++) {
        memory_object_size_t size = LEN;
        check(mach_make_memory_entry_64(mach_task_self(), &size, AT[r], MAP_MEM_VM_COPY | VM_PROT_READ | VM_PROT_WRITE,
                                        &ports[r], MACH_PORT_NULL),
              "entry");
    }
    ports[N] = bootstrap_port;
    carry_t m = {0};
    m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
    m.h.msgh_remote_port = keep;
    m.h.msgh_size = sizeof m;
    m.body.msgh_descriptor_count = 1;
    m.ports.address = ports;
    m.ports.count = N + 1;
    m.ports.copy = MACH_MSG_PHYSICAL_COPY;
    m.ports.disposition = MACH_MSG_TYPE_COPY_SEND;
    m.ports.type = MACH_MSG_OOL_PORTS_DESCRIPTOR;
    check(mach_msg(&m.h, MACH_SEND_MSG, sizeof m, 0, 0, 0, 0), "carry");
    // Exec ourselves, the pid kept, the keeper's port as bootstrap port.
    posix_spawnattr_t e;
    posix_spawnattr_init(&e);
    posix_spawnattr_setflags(&e, POSIX_SPAWN_SETEXEC);
    mach_port_t reg[1] = {keep};
    printf("set registered: %d\n", posix_spawnattr_set_registered_ports_np(&e, reg, 1));
    char t[32];
    snprintf(t, sizeof t, "%f", t0);
    char *nargs[] = {argv[0], "new", t, 0};
    printf("pid %d: moving (keeper %d)\n", me, kp);
    fflush(stdout);
    int r = posix_spawn(0, argv[0], 0, &e, nargs, environ);
    printf("setexec: %s\n", strerror(r));
    return 1;
}
