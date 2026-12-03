/* A read of an address nothing is mapped at, with no handler for the
 * fault: the process dies of SIGSEGV.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

int main(void) {
    volatile int *p = (volatile int *)8;
    return *p;
}
