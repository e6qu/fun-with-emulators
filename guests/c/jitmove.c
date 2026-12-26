/* Code made at run time whose moves' immediates the program rewrites and
 * flushes before each call, as a JIT rewrites the object addresses its
 * code loads when the collector moves them (HotSpot's oops): `get()` loads
 * a 32-bit value into x0 with a movz and a movk; `get16()` does it through
 * x16. Each call returns the value just written. Every line printed is
 * what Linux prints. */
#include <stddef.h>
#include <stdint.h>

int printf(const char *fmt, ...);
void *mmap(void *addr, size_t len, int prot, int flags, int fd, long off);
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_PRIVATE 2
#define MAP_ANONYMOUS 0x20
#define MAP_FAILED ((void *)-1)

/* Make code just written visible to instruction fetch, by the lines
 * CTR_EL0 gives. */
static void flush(void *p, size_t n) {
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uint64_t dline = 4ull << ((ctr >> 16) & 15), iline = 4ull << (ctr & 15);
    uint64_t start = (uint64_t)p, end = start + n;
    for (uint64_t a = start & ~(dline - 1); a < end; a += dline) {
        __asm__ volatile("dc cvau, %0" ::"r"(a) : "memory");
    }
    __asm__ volatile("dsb ish" ::: "memory");
    for (uint64_t a = start & ~(iline - 1); a < end; a += iline) {
        __asm__ volatile("ic ivau, %0" ::"r"(a) : "memory");
    }
    __asm__ volatile("dsb ish\n isb" ::: "memory");
}

#define ROUNDS 2000
/* `get16()`, in a cache line of its own (lines are at most 2 KiB). */
#define FAR 512

/* movz xd, #lo; movk xd, #hi, lsl #16 */
static void set(uint32_t *at, uint32_t rd, uint32_t v) {
    at[0] = 0xd2800000u | (v & 0xffff) << 5 | rd;
    at[1] = 0xf2a00000u | (v >> 16) << 5 | rd;
}

int main(void) {
    uint32_t *code = mmap(0, 1 << 16, PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) {
        return 1;
    }
    set(&code[0], 0, 0);
    code[2] = 0xd65f03c0u; /* ret */
    set(&code[FAR], 16, 0);
    code[FAR + 2] = 0xaa1003e0u; /* mov x0, x16 */
    code[FAR + 3] = 0xd65f03c0u; /* ret */
    flush(code, 4 * (FAR + 4));
    uint64_t (*get)(void) = (uint64_t (*)(void))(void *)code;
    uint64_t (*get16)(void) = (uint64_t (*)(void))(void *)&code[FAR];
    uint64_t want = 0, sum = 0, sum16 = 0;
    for (uint32_t r = 0; r < ROUNDS; r++) {
        uint32_t v = r * 0x10003u + 1;
        set(&code[0], 0, v);
        flush(code, 8);
        set(&code[FAR], 16, v);
        flush(&code[FAR], 8);
        want += v;
        sum += get();
        sum16 += get16();
    }
    printf("get: %s\n", sum == want ? "each value as written" : "a value not as written");
    printf("get16: %s\n", sum16 == want ? "each value as written" : "a value not as written");
    return 0;
}
