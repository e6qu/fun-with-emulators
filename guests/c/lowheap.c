/* The low part of the address space is the program's, as on Linux: a
 * JVM's heap below 32 GiB (compressed pointers without a base), taken at a
 * fixed address; its archive's heap region hinted there; a memory file
 * mapped over it, shared and fixed, as gVisor maps its memory file; and
 * the same in a fork child; and the whole of [16 GiB, 63 GiB), where
 * macOS's allocator places its ranges. fwe's own memory and the host
 * libraries' are elsewhere, though the file store is in use: eight tmpfs
 * filesystems are mounted first (in namespaces of the program's own), as
 * a container runtime mounts them, each with fwe's memory for its
 * metadata. The environment is the one the program was given, without
 * the entries fwe's process starts under (MallocZeroOnFree,
 * MallocNanoZone). */
typedef unsigned long size_t;
int printf(const char *format, ...);
int memfd_create(const char *name, unsigned flags);
int ftruncate(int fd, long len);
int open(const char *path, int flags, ...);
long write(int fd, const void *buf, size_t n);
int close(int fd);
int unlink(const char *path);
void *mmap(void *addr, size_t len, int prot, int flags, int fd, long off);
int munmap(void *addr, size_t len);
int fork(void);
int waitpid(int pid, int *status, int options);
void _exit(int status);
int unshare(int flags);
int mkdir(const char *path, int mode);
int mount(const char *source, const char *target, const char *type, unsigned long flags,
          const void *data);

#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define MAP_FIXED_NOREPLACE 0x100000
#define O_WRONLY 1
#define O_CREAT 0100
#define HEAP ((char *)0x790000000UL)
#define HEAP_LEN 0x70000000UL
#define ARCHIVED ((char *)0x7ffe00000UL)
#define BAND ((char *)(16UL << 30))
#define BAND_LEN (47UL << 30)

static int maps_low(void) {
    char *heap = mmap(HEAP, HEAP_LEN, PROT_NONE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (heap != HEAP) return 1;
    if (munmap(heap, HEAP_LEN) != 0) return 2;
    char *hinted = mmap(ARCHIVED, 1 << 20, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (hinted != ARCHIVED) return 3;
    hinted[16] = 7;
    int fd = memfd_create("memory-file", 0);
    if (fd < 0 || ftruncate(fd, 1 << 20) != 0) return 4;
    char *shared = mmap(ARCHIVED, 1 << 20, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_FIXED, fd, 0);
    if (shared != ARCHIVED || shared[16] != 0) return 5;
    shared[16] = 9;
    close(fd);
    if (munmap(shared, 1 << 20) != 0) return 6;
    char *band = mmap(BAND, BAND_LEN, PROT_NONE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (band != BAND) return 7;
    return munmap(band, BAND_LEN) == 0 ? 0 : 8;
}

static int starts(const char *s, const char *with) {
    while (*with)
        if (*s++ != *with++) return 0;
    return 1;
}

int main(int argc, char **argv, char **envp) {
    int entries = 0;
    for (char **e = envp; *e; e++)
        entries += starts(*e, "MallocZeroOnFree=") || starts(*e, "MallocNanoZone=");
    printf("host allocator entries: %d\n", entries);
    if (unshare(0x10000000 /* CLONE_NEWUSER */ | 0x20000 /* CLONE_NEWNS */) != 0) return 11;
    char dir[] = "/m0";
    for (int i = 0; i < 8; i++) {
        dir[2] = (char)('0' + i);
        mkdir(dir, 0700);
        if (mount("none", dir, "tmpfs", 0, 0) != 0) return 12;
    }
    int fd = open("/lowheap-file", O_WRONLY | O_CREAT, 0600);
    if (fd < 0 || write(fd, "x", 1) != 1) return 10;
    close(fd);
    unlink("/lowheap-file");
    printf("the program maps below 32 GiB: %d\n", maps_low());
    int pid = fork();
    if (pid == 0) _exit(maps_low());
    int status = -1;
    waitpid(pid, &status, 0);
    printf("so does its fork child: %d\n", status >> 8 & 0xff);
    return 0;
}
