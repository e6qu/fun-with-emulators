/* One file mapped again and again, shared, as gVisor maps parts of its
 * memory file: a memfd mapped whole, then its first sixteen 16 KiB pieces
 * mapped 200 times over at addresses of their own; a write through any
 * mapping shows through the others. */
typedef unsigned long size_t;
int printf(const char *format, ...);
int memfd_create(const char *name, unsigned flags);
int ftruncate(int fd, long len);
void *mmap(void *addr, size_t len, int prot, int flags, int fd, long off);

#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_SHARED 1
#define MAP_FAILED ((void *)-1)
#define PIECE (16 << 10)
#define MAPS 200

int main(void) {
    int fd = memfd_create("same", 0);
    if (fd < 0 || ftruncate(fd, 1 << 20) != 0) return 1;
    volatile char *whole = mmap(0, 1 << 20, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (whole == MAP_FAILED) return 2;
    volatile char *piece[MAPS];
    for (int i = 0; i < MAPS; i++) {
        piece[i] = mmap(0, PIECE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (long)(i % 16) * PIECE);
        if (piece[i] == MAP_FAILED) return 3;
    }
    int seen = 1;
    for (int i = 0; i < MAPS; i++) {
        piece[i][100] = (char)(i + 1);
        /* The last write to each piece of the file, through any mapping. */
        if (whole[(i % 16) * PIECE + 100] != (char)(i + 1)) seen = 0;
        if (piece[(i + 16) % MAPS][100] != (char)(i + 1) && i + 16 < MAPS) seen = 0;
    }
    printf("%d mappings of one file show its every write: %d\n", MAPS + 1, seen);
    return 0;
}
