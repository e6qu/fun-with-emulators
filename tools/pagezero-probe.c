/* PROBE (removed once read): what an arm64 process can map below 4 GiB,
 * built plain, with Xcode 26.4's -x86_64_layout_emulation, and with that
 * and a 16 KiB __PAGEZERO. Prints its __PAGEZERO, the lowest region, and
 * whether 0x7ffe0000 (Windows' shared user data) and 0x10000 can be
 * mapped, written and read, by mmap and by Mach, before and after the
 * __PAGEZERO region is given back. */

#include <errno.h>
#include <mach-o/getsect.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sysctl.h>

static void lowest(const char *when) {
    mach_vm_address_t a = 0;
    mach_vm_size_t size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object = MACH_PORT_NULL;
    kern_return_t kr = mach_vm_region(mach_task_self(), &a, &size, VM_REGION_BASIC_INFO_64,
                                      (vm_region_info_t)&info, &count, &object);
    printf("%s: lowest region kr %d at %#llx size %#llx prot %d max %d\n", when, kr,
           (unsigned long long)a, (unsigned long long)size, info.protection,
           info.max_protection);
}

static void try_mmap(unsigned long at) {
    errno = 0;
    void *p = mmap((void *)at, 0x4000, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_ANON | MAP_PRIVATE,
                   -1, 0);
    int e = errno;
    printf("mmap fixed %#lx: %p errno %d", at, p, e);
    if (p == (void *)at) {
        *(volatile int *)p = 42;
        printf(", wrote and read %d", *(volatile int *)p);
        munmap(p, 0x4000);
    }
    printf("\n");
    errno = 0;
    p = mmap((void *)at, 0x4000, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    printf("mmap hint %#lx: %p\n", at, p);
    if (p != MAP_FAILED) munmap(p, 0x4000);
}

static void try_mach(unsigned long at) {
    mach_vm_address_t a = at;
    kern_return_t kr = mach_vm_allocate(mach_task_self(), &a, 0x4000, VM_FLAGS_FIXED);
    printf("mach_vm_allocate fixed %#lx: kr %d at %#llx", at, kr, (unsigned long long)a);
    if (kr == KERN_SUCCESS) {
        *(volatile int *)a = 7;
        printf(", wrote and read %d", *(volatile int *)a);
        mach_vm_deallocate(mach_task_self(), a, 0x4000);
    }
    printf("\n");
}

int main(int argc, char **argv) {
    char version[64] = "";
    size_t len = sizeof version;
    sysctlbyname("kern.osproductversion", version, &len, NULL, 0);
    const struct segment_command_64 *zero = getsegbyname("__PAGEZERO");
    printf("== %s on macOS %s: __PAGEZERO %#llx..%#llx\n", argc > 0 ? argv[0] : "?", version,
           zero ? (unsigned long long)zero->vmaddr : 0ull,
           zero ? (unsigned long long)(zero->vmaddr + zero->vmsize) : 0ull);
    lowest("start");
    try_mmap(0x7ffe0000);
    try_mmap(0x10000);
    try_mach(0x7ffe0000);
    try_mach(0x10000);
    if (zero && zero->vmsize) {
        kern_return_t kr = mach_vm_deallocate(mach_task_self(), zero->vmaddr, zero->vmsize);
        printf("__PAGEZERO deallocated: kr %d\n", kr);
        lowest("after");
        try_mmap(0x7ffe0000);
        try_mach(0x7ffe0000);
        try_mach(0x10000);
        mach_vm_address_t a = 0x7ffe0000;
        kr = mach_vm_protect(mach_task_self(), a, 0x4000, FALSE, VM_PROT_READ | VM_PROT_WRITE);
        printf("mach_vm_protect %#llx: kr %d\n", (unsigned long long)a, kr);
    }
    return 0;
}
