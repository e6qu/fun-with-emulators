/* A jump to an address nothing is mapped at, with a return address of 0,
 * as a gVisor stub thread has: the program dies of SIGSEGV, and fwe's
 * trace reports the fetch fault, reading no code where the return
 * address's would wrap below 0. */
int main(void) {
    __asm__ volatile("mov x30, xzr\n"
                     "mov x9, #0x10\n"
                     "br x9\n" ::: "x9", "x30");
    return 0;
}
