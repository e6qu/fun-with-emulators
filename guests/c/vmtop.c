/* The top of the address space in fwe's VM: the guest's pages end where
 * fwe's own code page (its exception vectors, at 2^40 - 4 KiB) begins.
 * A munmap that reaches past the guest's last page takes that page and
 * leaves fwe's: the system calls after it, each taken through fwe's
 * vectors, still return.
 *
 * Prototypes and constants are declared locally so the guest builds with a
 * bare `clang --target=aarch64-linux-gnu` and no Linux/libc headers on the
 * host, as the other C guests do. */

int printf(const char *fmt, ...);
int fflush(void *stream);
void *memset(void *s, int c, unsigned long n);
void *mmap(void *addr, unsigned long len, int prot, int flags, int fd, long off);
int munmap(void *addr, unsigned long len);
int getpid(void);
char *strerror(int err);
int *__errno_location(void);

#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 0x02
#define MAP_ANONYMOUS 0x20
#define MAP_FIXED_NOREPLACE 0x100000

int main(void) {
    const unsigned long top = 1ul << 40, page = 4096;
    char *last = (char *)(top - 2 * page);
    void *p = mmap(last, page, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p != last) {
        printf("the guest's last page: not mapped (%s)\n", strerror(*__errno_location()));
        return 1;
    }
    memset(last, 7, page);
    printf("the guest's last page: mapped, holds %d\n", last[page - 1]);
    fflush(0);
    /* Its page and the one past it. */
    int r = munmap(last, 2 * page);
    printf("munmap past it: %d\n", r);
    printf("calls after it: pid %s\n", getpid() > 0 ? "read" : "lost");
    void *again = mmap(last, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    printf("the guest's last page: %s\n", again == last ? "free again" : "still taken");
    return 0;
}
