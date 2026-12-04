// Probe: the band a fresh process's host mappings fall in at main (its
// image, dyld, malloc's first regions, the main stack), below the shared
// cache, over many starts: the lowest and highest address seen.
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc == 3) {
        mach_vm_address_t a = 0, lo = ~0ULL, hi = 0;
        for (;;) {
            mach_vm_size_t sz;
            vm_region_basic_info_data_64_t info;
            mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
            mach_port_t obj;
            if (mach_vm_region(mach_task_self(), &a, &sz, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj)) break;
            if (a < 0x180000000ULL) { if (a < lo) lo = a; if (a + sz > hi) hi = a + sz; }
            a += sz;
        }
        printf("%llx %llx\n", lo, hi);
        return 0;
    }
    int n = atoi(argv[1] ? argv[1] : "300");
    unsigned long long lo = ~0ULL, hi = 0;
    for (int i = 0; i < n; i++) {
        char cmd[4096];
        snprintf(cmd, sizeof cmd, "%s x x", argv[0]);
        FILE *f = popen(cmd, "r");
        unsigned long long l, h;
        if (fscanf(f, "%llx %llx", &l, &h) == 2) { if (l < lo) lo = l; if (h > hi) hi = h; }
        pclose(f);
    }
    printf("band over %d starts: %#llx-%#llx (%.2f GiB)\n", n, lo, hi, (hi - lo) / 1073741824.0);
    return 0;
}
