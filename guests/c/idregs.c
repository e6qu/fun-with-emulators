/* The ID registers read with `mrs`, as Linux emulates the reads
 * (HWCAP_CPUID): the fields user space sees agree with the hwcaps; hidden
 * ones read their safe values (EL0 AArch64 only, 8-bit ASIDs); MIDR_EL1
 * names Apple, MPIDR_EL1 reads Linux's safe value, an untracked register 0;
 * a register outside the emulated space (an AArch32 one) is SIGILL. */
int printf(const char *fmt, ...);
unsigned long getauxval(unsigned long type);
int fork(void);
int waitpid(int pid, int *status, int options);
int fflush(void *f);
void _exit(int status);

#define AT_HWCAP 16
#define HWCAP_FP (1ul << 0)
#define HWCAP_AES (1ul << 3)
#define HWCAP_PMULL (1ul << 4)
#define HWCAP_SHA2 (1ul << 6)
#define HWCAP_ATOMICS (1ul << 8)
#define HWCAP_FPHP (1ul << 9)
#define HWCAP_CPUID (1ul << 11)
#define HWCAP_SHA512 (1ul << 21)

#define READ(name)                                                             \
    ({                                                                         \
        unsigned long v;                                                       \
        __asm__ volatile("mrs %0, " name : "=r"(v));                           \
        v;                                                                     \
    })
#define FIELD(v, at) (((v) >> (at)) & 0xf)

int main(void) {
    unsigned long hw = getauxval(AT_HWCAP);
    printf("HWCAP_CPUID: %d\n", !!(hw & HWCAP_CPUID));
    unsigned long isar0 = READ("S3_0_C0_C6_0"); /* ID_AA64ISAR0_EL1 */
    printf("ISAR0 as the hwcaps: AES %d, PMULL %d, SHA2 %d, SHA512 %d, atomics %d\n",
           (FIELD(isar0, 4) >= 1) == !!(hw & HWCAP_AES),
           (FIELD(isar0, 4) >= 2) == !!(hw & HWCAP_PMULL),
           (FIELD(isar0, 12) >= 1) == !!(hw & HWCAP_SHA2),
           (FIELD(isar0, 12) >= 2) == !!(hw & HWCAP_SHA512),
           (FIELD(isar0, 20) >= 2) == !!(hw & HWCAP_ATOMICS));
    unsigned long pfr0 = READ("S3_0_C0_C4_0"); /* ID_AA64PFR0_EL1 */
    printf("PFR0: FP %d, half precision %d, EL0 %lu, EL1 %lu, EL2 %lu\n",
           FIELD(pfr0, 16) != 0xf && !!(hw & HWCAP_FP),
           (FIELD(pfr0, 16) == 1) == !!(hw & HWCAP_FPHP), FIELD(pfr0, 0), FIELD(pfr0, 4),
           FIELD(pfr0, 8));
    unsigned long mmfr0 = READ("S3_0_C0_C7_0"); /* ID_AA64MMFR0_EL1 */
    printf("MMFR0: ASID bits field %lu\n", FIELD(mmfr0, 4));
    unsigned long midr = READ("S3_0_C0_C0_0"), mpidr = READ("S3_0_C0_C0_5");
    printf("MIDR implementer %#lx, architecture %#lx; MPIDR %#lx\n", midr >> 24 & 0xff,
           midr >> 16 & 0xf, mpidr);
    printf("ID_AA64AFR0_EL1: %#lx\n", READ("S3_0_C0_C5_4"));
    fflush(0);
    int pid = fork();
    if (pid == 0) {
        (void)READ("S3_0_C0_C1_0"); /* ID_PFR0_EL1 */
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    printf("ID_PFR0_EL1: signal %d\n", status & 0x7f);
    return 0;
}
