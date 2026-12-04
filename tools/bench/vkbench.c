/* Vulkan on the first device's first graphics queue, timed:
 *
 *     vkbench submit N [LIBVULKAN]
 *         an empty command buffer submitted with a fence, the fence
 *         waited for and reset, N times: a submission's round trip;
 *     vkbench frame N [LIBVULKAN]
 *         a frame's work, N times: a 300x300 image cleared, copied to
 *         host-visible memory, the fence waited for, and the frame read
 *         there (as a window system that takes frames as copies, Mesa's
 *         software WSI, does with each), its first pixel checked.
 *     vkbench draws|draws-last|draws-xfb N [LIBVULKAN]
 *         a render pass instance of DRAWS draws of a triangle with a flat
 *         output, recorded, submitted and waited for, N times: as it is
 *         (draws), with its flat value from each triangle's last vertex
 *         (draws-last, VK_EXT_provoking_vertex), or its vertices' flat
 *         values captured by transform feedback (draws-xfb,
 *         VK_EXT_transform_feedback), the last checked. Where the driver
 *         lacks the feature (MoltenVK natively), it says so and ends
 *         with 3.
 *     vkbench fork-open N
 *         under fwe only: N fork children that end at once, then N that
 *         first open fwe's GPU device (/dev/fwe-gpu), each waited for; a
 *         child's first open moves it into a fresh fwe, and the
 *         difference of the two, each child's, is what that move costs.
 *
 * The microseconds each took, as the last word printed.
 *
 * The same source is built for Linux (run under fwe, on fwe's Vulkan
 * driver, MoltenVK in fwe's process) and for macOS (run natively on MoltenVK),
 * the loader opened by name (LIBVULKAN; Linux's soname by default), so
 * neither build links it. */
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <vulkan/vulkan.h>

#ifndef VK_KHR_portability_enumeration
#define VK_KHR_PORTABILITY_ENUMERATION_EXTENSION_NAME "VK_KHR_portability_enumeration"
#define VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR 0x00000001
#endif

static void check(VkResult r, const char *what) {
    if (r != VK_SUCCESS) {
        fprintf(stderr, "vkbench: %s: %d\n", what, r);
        exit(1);
    }
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* Whether `name` is among the `n` extensions in `ext`. */
static int has(const VkExtensionProperties *ext, uint32_t n, const char *name) {
    for (uint32_t i = 0; i < n; i++)
        if (!strcmp(ext[i].extensionName, name)) return 1;
    return 0;
}

#define SIDE 300
/* The draws of a pass, and its image's side. */
#define DRAWS 100
#define PASS_SIDE 64

/* The draws' shaders (glslangValidator -V --target-env vulkan1.1,
 * spirv-opt -Os --strip-debug):
 *
 *   PLAIN_VERT, XFB_VERT:
 *     layout(location = 0) flat out uint tag;
 *     (XFB_VERT's with xfb_buffer = 0, xfb_offset = 0, xfb_stride = 4)
 *     uint v = uint(gl_VertexIndex);
 *     gl_Position = vec4(float(v & 1u) - 0.5, float(v >> 1) - 0.5, 0, 1);
 *     tag = v;
 *   FLAT_FRAG:
 *     layout(location = 0) flat in uint tag;
 *     layout(location = 0) out vec4 color;
 *     color = vec4(float(tag & 3u) / 3.0, 0, 1, 1); */
static const uint32_t PLAIN_VERT[] = {
    0x07230203, 0x00010300, 0x0008000b, 0x00000027, 0x00000000, 0x00020011,
    0x00000001, 0x0006000b, 0x00000001, 0x4c534c47, 0x6474732e, 0x3035342e,
    0x00000000, 0x0003000e, 0x00000000, 0x00000001, 0x0008000f, 0x00000000,
    0x00000004, 0x6e69616d, 0x00000000, 0x0000000b, 0x00000014, 0x00000026,
    0x00040047, 0x0000000b, 0x0000000b, 0x0000002a, 0x00030047, 0x00000012,
    0x00000002, 0x00050048, 0x00000012, 0x00000000, 0x0000000b, 0x00000000,
    0x00050048, 0x00000012, 0x00000001, 0x0000000b, 0x00000001, 0x00050048,
    0x00000012, 0x00000002, 0x0000000b, 0x00000003, 0x00050048, 0x00000012,
    0x00000003, 0x0000000b, 0x00000004, 0x00030047, 0x00000026, 0x0000000e,
    0x00040047, 0x00000026, 0x0000001e, 0x00000000, 0x00020013, 0x00000002,
    0x00030021, 0x00000003, 0x00000002, 0x00040015, 0x00000006, 0x00000020,
    0x00000000, 0x00040015, 0x00000009, 0x00000020, 0x00000001, 0x00040020,
    0x0000000a, 0x00000001, 0x00000009, 0x0004003b, 0x0000000a, 0x0000000b,
    0x00000001, 0x00030016, 0x0000000e, 0x00000020, 0x00040017, 0x0000000f,
    0x0000000e, 0x00000004, 0x0004002b, 0x00000006, 0x00000010, 0x00000001,
    0x0004001c, 0x00000011, 0x0000000e, 0x00000010, 0x0006001e, 0x00000012,
    0x0000000f, 0x0000000e, 0x00000011, 0x00000011, 0x00040020, 0x00000013,
    0x00000003, 0x00000012, 0x0004003b, 0x00000013, 0x00000014, 0x00000003,
    0x0004002b, 0x00000009, 0x00000015, 0x00000000, 0x0004002b, 0x0000000e,
    0x00000019, 0x3f000000, 0x0004002b, 0x00000009, 0x0000001c, 0x00000001,
    0x0004002b, 0x0000000e, 0x00000020, 0x00000000, 0x0004002b, 0x0000000e,
    0x00000021, 0x3f800000, 0x00040020, 0x00000023, 0x00000003, 0x0000000f,
    0x00040020, 0x00000025, 0x00000003, 0x00000006, 0x0004003b, 0x00000025,
    0x00000026, 0x00000003, 0x00050036, 0x00000002, 0x00000004, 0x00000000,
    0x00000003, 0x000200f8, 0x00000005, 0x0004003d, 0x00000009, 0x0000000c,
    0x0000000b, 0x0004007c, 0x00000006, 0x0000000d, 0x0000000c, 0x000500c7,
    0x00000006, 0x00000017, 0x0000000d, 0x00000010, 0x00040070, 0x0000000e,
    0x00000018, 0x00000017, 0x00050083, 0x0000000e, 0x0000001a, 0x00000018,
    0x00000019, 0x000500c2, 0x00000006, 0x0000001d, 0x0000000d, 0x0000001c,
    0x00040070, 0x0000000e, 0x0000001e, 0x0000001d, 0x00050083, 0x0000000e,
    0x0000001f, 0x0000001e, 0x00000019, 0x00070050, 0x0000000f, 0x00000022,
    0x0000001a, 0x0000001f, 0x00000020, 0x00000021, 0x00050041, 0x00000023,
    0x00000024, 0x00000014, 0x00000015, 0x0003003e, 0x00000024, 0x00000022,
    0x0003003e, 0x00000026, 0x0000000d, 0x000100fd, 0x00010038,
};
static const uint32_t XFB_VERT[] = {
    0x07230203, 0x00010300, 0x0008000b, 0x00000027, 0x00000000, 0x00020011,
    0x00000001, 0x00020011, 0x00000035, 0x0006000b, 0x00000001, 0x4c534c47,
    0x6474732e, 0x3035342e, 0x00000000, 0x0003000e, 0x00000000, 0x00000001,
    0x0008000f, 0x00000000, 0x00000004, 0x6e69616d, 0x00000000, 0x0000000b,
    0x00000014, 0x00000026, 0x00030010, 0x00000004, 0x0000000b, 0x00040047,
    0x0000000b, 0x0000000b, 0x0000002a, 0x00030047, 0x00000012, 0x00000002,
    0x00050048, 0x00000012, 0x00000000, 0x0000000b, 0x00000000, 0x00050048,
    0x00000012, 0x00000001, 0x0000000b, 0x00000001, 0x00050048, 0x00000012,
    0x00000002, 0x0000000b, 0x00000003, 0x00050048, 0x00000012, 0x00000003,
    0x0000000b, 0x00000004, 0x00040047, 0x00000014, 0x00000024, 0x00000000,
    0x00040047, 0x00000014, 0x00000025, 0x00000004, 0x00030047, 0x00000026,
    0x0000000e, 0x00040047, 0x00000026, 0x0000001e, 0x00000000, 0x00040047,
    0x00000026, 0x00000023, 0x00000000, 0x00040047, 0x00000026, 0x00000024,
    0x00000000, 0x00040047, 0x00000026, 0x00000025, 0x00000004, 0x00020013,
    0x00000002, 0x00030021, 0x00000003, 0x00000002, 0x00040015, 0x00000006,
    0x00000020, 0x00000000, 0x00040015, 0x00000009, 0x00000020, 0x00000001,
    0x00040020, 0x0000000a, 0x00000001, 0x00000009, 0x0004003b, 0x0000000a,
    0x0000000b, 0x00000001, 0x00030016, 0x0000000e, 0x00000020, 0x00040017,
    0x0000000f, 0x0000000e, 0x00000004, 0x0004002b, 0x00000006, 0x00000010,
    0x00000001, 0x0004001c, 0x00000011, 0x0000000e, 0x00000010, 0x0006001e,
    0x00000012, 0x0000000f, 0x0000000e, 0x00000011, 0x00000011, 0x00040020,
    0x00000013, 0x00000003, 0x00000012, 0x0004003b, 0x00000013, 0x00000014,
    0x00000003, 0x0004002b, 0x00000009, 0x00000015, 0x00000000, 0x0004002b,
    0x0000000e, 0x00000019, 0x3f000000, 0x0004002b, 0x00000009, 0x0000001c,
    0x00000001, 0x0004002b, 0x0000000e, 0x00000020, 0x00000000, 0x0004002b,
    0x0000000e, 0x00000021, 0x3f800000, 0x00040020, 0x00000023, 0x00000003,
    0x0000000f, 0x00040020, 0x00000025, 0x00000003, 0x00000006, 0x0004003b,
    0x00000025, 0x00000026, 0x00000003, 0x00050036, 0x00000002, 0x00000004,
    0x00000000, 0x00000003, 0x000200f8, 0x00000005, 0x0004003d, 0x00000009,
    0x0000000c, 0x0000000b, 0x0004007c, 0x00000006, 0x0000000d, 0x0000000c,
    0x000500c7, 0x00000006, 0x00000017, 0x0000000d, 0x00000010, 0x00040070,
    0x0000000e, 0x00000018, 0x00000017, 0x00050083, 0x0000000e, 0x0000001a,
    0x00000018, 0x00000019, 0x000500c2, 0x00000006, 0x0000001d, 0x0000000d,
    0x0000001c, 0x00040070, 0x0000000e, 0x0000001e, 0x0000001d, 0x00050083,
    0x0000000e, 0x0000001f, 0x0000001e, 0x00000019, 0x00070050, 0x0000000f,
    0x00000022, 0x0000001a, 0x0000001f, 0x00000020, 0x00000021, 0x00050041,
    0x00000023, 0x00000024, 0x00000014, 0x00000015, 0x0003003e, 0x00000024,
    0x00000022, 0x0003003e, 0x00000026, 0x0000000d, 0x000100fd, 0x00010038,
};
static const uint32_t FLAT_FRAG[] = {
    0x07230203, 0x00010300, 0x0008000b, 0x00000017, 0x00000000, 0x00020011,
    0x00000001, 0x0006000b, 0x00000001, 0x4c534c47, 0x6474732e, 0x3035342e,
    0x00000000, 0x0003000e, 0x00000000, 0x00000001, 0x0007000f, 0x00000004,
    0x00000004, 0x6e69616d, 0x00000000, 0x00000009, 0x0000000c, 0x00030010,
    0x00000004, 0x00000007, 0x00040047, 0x00000009, 0x0000001e, 0x00000000,
    0x00030047, 0x0000000c, 0x0000000e, 0x00040047, 0x0000000c, 0x0000001e,
    0x00000000, 0x00020013, 0x00000002, 0x00030021, 0x00000003, 0x00000002,
    0x00030016, 0x00000006, 0x00000020, 0x00040017, 0x00000007, 0x00000006,
    0x00000004, 0x00040020, 0x00000008, 0x00000003, 0x00000007, 0x0004003b,
    0x00000008, 0x00000009, 0x00000003, 0x00040015, 0x0000000a, 0x00000020,
    0x00000000, 0x00040020, 0x0000000b, 0x00000001, 0x0000000a, 0x0004003b,
    0x0000000b, 0x0000000c, 0x00000001, 0x0004002b, 0x0000000a, 0x0000000e,
    0x00000003, 0x0004002b, 0x00000006, 0x00000013, 0x00000000, 0x0004002b,
    0x00000006, 0x00000014, 0x3f800000, 0x0004002b, 0x00000006, 0x00000016,
    0x3eaaaaab, 0x00050036, 0x00000002, 0x00000004, 0x00000000, 0x00000003,
    0x000200f8, 0x00000005, 0x0004003d, 0x0000000a, 0x0000000d, 0x0000000c,
    0x000500c7, 0x0000000a, 0x0000000f, 0x0000000d, 0x0000000e, 0x00040070,
    0x00000006, 0x00000010, 0x0000000f, 0x00050085, 0x00000006, 0x00000012,
    0x00000010, 0x00000016, 0x00070050, 0x00000007, 0x00000015, 0x00000012,
    0x00000013, 0x00000014, 0x00000014, 0x0003003e, 0x00000009, 0x00000015,
    0x000100fd, 0x00010038,
};

/* N fork children, each waited for, that open the GPU device first or
 * not: their time, in microseconds, or -1 where one failed. */
static double forks(int n, int open_gpu) {
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (int k = 0; k < n; k++) {
        pid_t pid = fork();
        if (pid == 0) {
            if (open_gpu && open("/dev/fwe-gpu", O_RDWR | O_CLOEXEC) < 0) _exit(1);
            _exit(0);
        }
        int status;
        if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "vkbench: a fork child%s failed\n", open_gpu ? " opening the GPU" : "");
            return -1;
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &b);
    return (b.tv_sec - a.tv_sec) * 1e6 + (b.tv_nsec - a.tv_nsec) / 1e3;
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "fork-open")) {
        int n = atoi(argv[2]);
        double plain = forks(n, 0), opened = forks(n, 1);
        if (plain < 0 || opened < 0) return 1;
        printf("fork child %.1f us, with its first GPU open %.1f us; the move %.1f\n", plain / n, opened / n,
               (opened - plain) / n);
        return 0;
    }
    if (argc < 3 || (strcmp(argv[1], "submit") && strcmp(argv[1], "frame") && strcmp(argv[1], "draws") &&
                     strcmp(argv[1], "draws-last") && strcmp(argv[1], "draws-xfb"))) {
        fprintf(stderr, "usage: vkbench submit|frame|draws|draws-last|draws-xfb N [LIBVULKAN] | fork-open N\n");
        return 2;
    }
    int frame = !strcmp(argv[1], "frame");
    int draws = !strncmp(argv[1], "draws", 5);
    int last = !strcmp(argv[1], "draws-last");
    int xfb = !strcmp(argv[1], "draws-xfb");
    int n = atoi(argv[2]);
    const char *libname = argc > 3 ? argv[3] : "libvulkan.so.1";
    void *lib = dlopen(libname, RTLD_NOW);
    if (!lib) {
        fprintf(stderr, "vkbench: %s\n", dlerror());
        return 1;
    }
    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)dlsym(lib, "vkGetInstanceProcAddr");
#define GLOBAL(name) PFN_##name name = (PFN_##name)gipa(NULL, #name)
#define INSTANCE(name) PFN_##name name = (PFN_##name)gipa(inst, #name)
    GLOBAL(vkCreateInstance);
    GLOBAL(vkEnumerateInstanceExtensionProperties);

    /* MoltenVK is a portability implementation: listed only when asked. */
    uint32_t next = 0;
    vkEnumerateInstanceExtensionProperties(NULL, &next, NULL);
    VkExtensionProperties *iext = calloc(next ? next : 1, sizeof *iext);
    vkEnumerateInstanceExtensionProperties(NULL, &next, iext);
    int portable = has(iext, next, VK_KHR_PORTABILITY_ENUMERATION_EXTENSION_NAME);
    const char *portability = VK_KHR_PORTABILITY_ENUMERATION_EXTENSION_NAME;
    VkApplicationInfo app = {.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
                             .pApplicationName = "vkbench",
                             .apiVersion = VK_API_VERSION_1_1};
    VkInstanceCreateInfo ici = {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
                                .pApplicationInfo = &app,
                                .flags = portable ? VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR : 0,
                                .enabledExtensionCount = portable ? 1 : 0,
                                .ppEnabledExtensionNames = &portability};
    VkInstance inst;
    check(vkCreateInstance(&ici, NULL, &inst), "vkCreateInstance");
    INSTANCE(vkEnumeratePhysicalDevices);
    INSTANCE(vkGetPhysicalDeviceProperties);
    INSTANCE(vkGetPhysicalDeviceQueueFamilyProperties);
    INSTANCE(vkGetPhysicalDeviceMemoryProperties);
    INSTANCE(vkEnumerateDeviceExtensionProperties);
    INSTANCE(vkCreateDevice);
    INSTANCE(vkGetDeviceProcAddr);
    INSTANCE(vkGetPhysicalDeviceFeatures2);

    uint32_t count = 1;
    VkPhysicalDevice phys;
    VkResult r = vkEnumeratePhysicalDevices(inst, &count, &phys);
    if ((r != VK_SUCCESS && r != VK_INCOMPLETE) || count == 0) {
        fprintf(stderr, "vkbench: no Vulkan device (%d)\n", r);
        return 1;
    }
    VkPhysicalDeviceProperties props;
    vkGetPhysicalDeviceProperties(phys, &props);
    fprintf(stderr, "vkbench: %s\n", props.deviceName);

    uint32_t families = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(phys, &families, NULL);
    VkQueueFamilyProperties *fam = calloc(families, sizeof *fam);
    vkGetPhysicalDeviceQueueFamilyProperties(phys, &families, fam);
    uint32_t family = 0;
    while (family < families && !(fam[family].queueFlags & VK_QUEUE_GRAPHICS_BIT)) family++;
    if (family == families) {
        fprintf(stderr, "vkbench: no graphics queue\n");
        return 1;
    }

    /* A portability device needs its subset enabled. */
    uint32_t dnext = 0;
    vkEnumerateDeviceExtensionProperties(phys, NULL, &dnext, NULL);
    VkExtensionProperties *dext = calloc(dnext ? dnext : 1, sizeof *dext);
    vkEnumerateDeviceExtensionProperties(phys, NULL, &dnext, dext);
    const char *subset = "VK_KHR_portability_subset";
    int needs_subset = has(dext, dnext, subset);
    /* The draws' extensions and features. */
    const char *names[4];
    uint32_t enabled = 0;
    if (needs_subset) names[enabled++] = subset;
    VkPhysicalDeviceDynamicRenderingFeatures rendering = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES};
    VkPhysicalDeviceProvokingVertexFeaturesEXT provoking = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROVOKING_VERTEX_FEATURES_EXT, .pNext = &rendering};
    VkPhysicalDeviceTransformFeedbackFeaturesEXT feedback = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TRANSFORM_FEEDBACK_FEATURES_EXT, .pNext = &provoking};
    VkPhysicalDeviceFeatures2 features = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2,
                                          .pNext = &feedback};
    if (draws) {
        const char *wanted = xfb ? VK_EXT_TRANSFORM_FEEDBACK_EXTENSION_NAME
                             : last ? VK_EXT_PROVOKING_VERTEX_EXTENSION_NAME
                                    : NULL;
        if (!has(dext, dnext, VK_KHR_DYNAMIC_RENDERING_EXTENSION_NAME) || (wanted && !has(dext, dnext, wanted))) {
            fprintf(stderr, "vkbench: the driver has no %s\n", wanted ? wanted : "dynamic rendering");
            return 3;
        }
        names[enabled++] = VK_KHR_DYNAMIC_RENDERING_EXTENSION_NAME;
        if (wanted) names[enabled++] = wanted;
        vkGetPhysicalDeviceFeatures2(phys, &features);
        if (!rendering.dynamicRendering || (last && !provoking.provokingVertexLast) ||
            (xfb && !feedback.transformFeedback)) {
            fprintf(stderr, "vkbench: the driver has not the feature\n");
            return 3;
        }
        /* Only what the mode takes. */
        features.features = (VkPhysicalDeviceFeatures){0};
        provoking.provokingVertexLast = (VkBool32)last;
        provoking.transformFeedbackPreservesProvokingVertex = VK_FALSE;
        feedback.transformFeedback = (VkBool32)xfb;
        feedback.geometryStreams = VK_FALSE;
    }
    float priority = 1;
    VkDeviceQueueCreateInfo qci = {.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
                                   .queueFamilyIndex = family,
                                   .queueCount = 1,
                                   .pQueuePriorities = &priority};
    VkDeviceCreateInfo dci = {.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
                              .queueCreateInfoCount = 1,
                              .pQueueCreateInfos = &qci,
                              .pNext = draws ? &features : NULL,
                              .enabledExtensionCount = enabled,
                              .ppEnabledExtensionNames = names};
    VkDevice dev;
    check(vkCreateDevice(phys, &dci, NULL, &dev), "vkCreateDevice");
#define DEVICE(name) PFN_##name name = (PFN_##name)vkGetDeviceProcAddr(dev, #name)
    DEVICE(vkGetDeviceQueue);
    DEVICE(vkCreateCommandPool);
    DEVICE(vkAllocateCommandBuffers);
    DEVICE(vkBeginCommandBuffer);
    DEVICE(vkEndCommandBuffer);
    DEVICE(vkCreateFence);
    DEVICE(vkQueueSubmit);
    DEVICE(vkWaitForFences);
    DEVICE(vkResetFences);
    DEVICE(vkCreateImage);
    DEVICE(vkCreateBuffer);
    DEVICE(vkGetImageMemoryRequirements);
    DEVICE(vkGetBufferMemoryRequirements);
    DEVICE(vkAllocateMemory);
    DEVICE(vkBindImageMemory);
    DEVICE(vkBindBufferMemory);
    DEVICE(vkMapMemory);
    DEVICE(vkCmdPipelineBarrier);
    DEVICE(vkCmdClearColorImage);
    DEVICE(vkCmdCopyImageToBuffer);
    DEVICE(vkResetCommandBuffer);
    DEVICE(vkCreateImageView);
    DEVICE(vkCreateShaderModule);
    DEVICE(vkCreatePipelineLayout);
    DEVICE(vkCreateGraphicsPipelines);
    DEVICE(vkCmdBindPipeline);
    DEVICE(vkCmdDraw);
    PFN_vkCmdBeginRenderingKHR vkCmdBeginRendering =
        (PFN_vkCmdBeginRenderingKHR)vkGetDeviceProcAddr(dev, "vkCmdBeginRenderingKHR");
    PFN_vkCmdEndRenderingKHR vkCmdEndRendering =
        (PFN_vkCmdEndRenderingKHR)vkGetDeviceProcAddr(dev, "vkCmdEndRenderingKHR");
    DEVICE(vkCmdBindTransformFeedbackBuffersEXT);
    DEVICE(vkCmdBeginTransformFeedbackEXT);
    DEVICE(vkCmdEndTransformFeedbackEXT);

    VkQueue queue;
    vkGetDeviceQueue(dev, family, 0, &queue);
    VkCommandPoolCreateInfo pci = {.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
                                   .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
                                   .queueFamilyIndex = family};
    VkCommandPool pool;
    check(vkCreateCommandPool(dev, &pci, NULL, &pool), "vkCreateCommandPool");
    VkCommandBufferAllocateInfo cai = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
                                       .commandPool = pool,
                                       .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
                                       .commandBufferCount = 1};
    VkCommandBuffer cmd;
    check(vkAllocateCommandBuffers(dev, &cai, &cmd), "vkAllocateCommandBuffers");
    VkCommandBufferBeginInfo bi = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
    if (draws) {
        VkPhysicalDeviceMemoryProperties mem;
        vkGetPhysicalDeviceMemoryProperties(phys, &mem);
        VkImageCreateInfo ii = {.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
                                .imageType = VK_IMAGE_TYPE_2D,
                                .format = VK_FORMAT_B8G8R8A8_UNORM,
                                .extent = {PASS_SIDE, PASS_SIDE, 1},
                                .mipLevels = 1,
                                .arrayLayers = 1,
                                .samples = VK_SAMPLE_COUNT_1_BIT,
                                .tiling = VK_IMAGE_TILING_OPTIMAL,
                                .usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT};
        VkImage image;
        check(vkCreateImage(dev, &ii, NULL, &image), "vkCreateImage");
        /* The capture's buffer: each draw's three vertices' tags. */
        VkBufferCreateInfo bci = {.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
                                  .size = DRAWS * 3 * 4,
                                  .usage = VK_BUFFER_USAGE_TRANSFORM_FEEDBACK_BUFFER_BIT_EXT};
        VkBuffer captured = VK_NULL_HANDLE;
        if (xfb) check(vkCreateBuffer(dev, &bci, NULL, &captured), "vkCreateBuffer");
        VkMemoryRequirements ireq, breq = {0};
        vkGetImageMemoryRequirements(dev, image, &ireq);
        if (xfb) vkGetBufferMemoryRequirements(dev, captured, &breq);
        VkMemoryPropertyFlags host = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
        uint32_t itype = mem.memoryTypeCount, btype = mem.memoryTypeCount;
        for (uint32_t t = mem.memoryTypeCount; t-- > 0;) {
            VkMemoryPropertyFlags f = mem.memoryTypes[t].propertyFlags;
            if ((ireq.memoryTypeBits >> t & 1) && (f & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT)) itype = t;
            if ((breq.memoryTypeBits >> t & 1) && (f & host) == host) btype = t;
        }
        if (itype == mem.memoryTypeCount || (xfb && btype == mem.memoryTypeCount)) {
            fprintf(stderr, "vkbench: no memory for the pass\n");
            return 1;
        }
        VkMemoryAllocateInfo ia = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                                   .allocationSize = ireq.size,
                                   .memoryTypeIndex = itype};
        VkDeviceMemory imem, bmem;
        check(vkAllocateMemory(dev, &ia, NULL, &imem), "vkAllocateMemory");
        check(vkBindImageMemory(dev, image, imem, 0), "vkBindImageMemory");
        const uint32_t *tags = NULL;
        if (xfb) {
            VkMemoryAllocateInfo ba = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                                       .allocationSize = breq.size,
                                       .memoryTypeIndex = btype};
            check(vkAllocateMemory(dev, &ba, NULL, &bmem), "vkAllocateMemory");
            check(vkBindBufferMemory(dev, captured, bmem, 0), "vkBindBufferMemory");
            void *mapped;
            check(vkMapMemory(dev, bmem, 0, VK_WHOLE_SIZE, 0, &mapped), "vkMapMemory");
            tags = mapped;
        }
        VkImageViewCreateInfo vi = {.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
                                    .image = image,
                                    .viewType = VK_IMAGE_VIEW_TYPE_2D,
                                    .format = VK_FORMAT_B8G8R8A8_UNORM,
                                    .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
        VkImageView view;
        check(vkCreateImageView(dev, &vi, NULL, &view), "vkCreateImageView");
        VkShaderModuleCreateInfo vm = {.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
                                       .codeSize = xfb ? sizeof XFB_VERT : sizeof PLAIN_VERT,
                                       .pCode = xfb ? XFB_VERT : PLAIN_VERT};
        VkShaderModuleCreateInfo fm = {.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
                                       .codeSize = sizeof FLAT_FRAG,
                                       .pCode = FLAT_FRAG};
        VkShaderModule vmod, fmod;
        check(vkCreateShaderModule(dev, &vm, NULL, &vmod), "vkCreateShaderModule");
        check(vkCreateShaderModule(dev, &fm, NULL, &fmod), "vkCreateShaderModule");
        VkPipelineLayoutCreateInfo li = {.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO};
        VkPipelineLayout layout;
        check(vkCreatePipelineLayout(dev, &li, NULL, &layout), "vkCreatePipelineLayout");
        VkPipelineShaderStageCreateInfo stages[2] = {
            {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
             .stage = VK_SHADER_STAGE_VERTEX_BIT,
             .module = vmod,
             .pName = "main"},
            {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
             .stage = VK_SHADER_STAGE_FRAGMENT_BIT,
             .module = fmod,
             .pName = "main"}};
        VkPipelineVertexInputStateCreateInfo input = {
            .sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO};
        VkPipelineInputAssemblyStateCreateInfo assembly = {
            .sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO,
            .topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST};
        VkViewport viewport = {0, 0, PASS_SIDE, PASS_SIDE, 0, 1};
        VkRect2D scissor = {{0, 0}, {PASS_SIDE, PASS_SIDE}};
        VkPipelineViewportStateCreateInfo viewports = {
            .sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO,
            .viewportCount = 1,
            .pViewports = &viewport,
            .scissorCount = 1,
            .pScissors = &scissor};
        VkPipelineRasterizationProvokingVertexStateCreateInfoEXT provoke = {
            .sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_PROVOKING_VERTEX_STATE_CREATE_INFO_EXT,
            .provokingVertexMode = VK_PROVOKING_VERTEX_MODE_LAST_VERTEX_EXT};
        VkPipelineRasterizationStateCreateInfo raster = {
            .sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO,
            .pNext = last ? &provoke : NULL,
            .polygonMode = VK_POLYGON_MODE_FILL,
            .cullMode = VK_CULL_MODE_NONE,
            .lineWidth = 1};
        VkPipelineMultisampleStateCreateInfo multisample = {
            .sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO,
            .rasterizationSamples = VK_SAMPLE_COUNT_1_BIT};
        VkPipelineColorBlendAttachmentState blend = {.colorWriteMask = 0xf};
        VkPipelineColorBlendStateCreateInfo blending = {
            .sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO,
            .attachmentCount = 1,
            .pAttachments = &blend};
        VkFormat format = VK_FORMAT_B8G8R8A8_UNORM;
        VkPipelineRenderingCreateInfo target = {.sType = VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO,
                                                .colorAttachmentCount = 1,
                                                .pColorAttachmentFormats = &format};
        VkGraphicsPipelineCreateInfo gpi = {.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO,
                                            .pNext = &target,
                                            .stageCount = 2,
                                            .pStages = stages,
                                            .pVertexInputState = &input,
                                            .pInputAssemblyState = &assembly,
                                            .pViewportState = &viewports,
                                            .pRasterizationState = &raster,
                                            .pMultisampleState = &multisample,
                                            .pColorBlendState = &blending,
                                            .layout = layout};
        VkPipeline pipeline;
        check(vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &gpi, NULL, &pipeline), "vkCreateGraphicsPipelines");
        VkFenceCreateInfo fci = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
        VkFence fence;
        check(vkCreateFence(dev, &fci, NULL, &fence), "vkCreateFence");
        VkSubmitInfo si = {.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &cmd};
        VkImageMemoryBarrier to_draw = {.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
                                        .dstAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,
                                        .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
                                        .newLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,
                                        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                                        .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                                        .image = image,
                                        .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
        VkRenderingAttachmentInfo color = {.sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO,
                                           .imageView = view,
                                           .imageLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,
                                           .loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR,
                                           .storeOp = VK_ATTACHMENT_STORE_OP_STORE};
        VkRenderingInfo ri = {.sType = VK_STRUCTURE_TYPE_RENDERING_INFO,
                              .renderArea = scissor,
                              .layerCount = 1,
                              .colorAttachmentCount = 1,
                              .pColorAttachments = &color};
        VkDeviceSize zero = 0, size = bci.size;
        VkMemoryBarrier to_host = {.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
                                   .srcAccessMask = VK_ACCESS_TRANSFORM_FEEDBACK_WRITE_BIT_EXT,
                                   .dstAccessMask = VK_ACCESS_HOST_READ_BIT};
        double start = 0;
        for (int i = -10; i < n; i++) {
            if (i == 0) start = now();
            check(vkResetCommandBuffer(cmd, 0), "vkResetCommandBuffer");
            check(vkBeginCommandBuffer(cmd, &bi), "vkBeginCommandBuffer");
            vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
                                 VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT, 0, 0, NULL, 0, NULL, 1, &to_draw);
            vkCmdBeginRendering(cmd, &ri);
            vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, pipeline);
            if (xfb) {
                vkCmdBindTransformFeedbackBuffersEXT(cmd, 0, 1, &captured, &zero, &size);
                vkCmdBeginTransformFeedbackEXT(cmd, 0, 0, NULL, NULL);
            }
            for (uint32_t d = 0; d < DRAWS; d++) vkCmdDraw(cmd, 3, 1, 3 * d, 0);
            if (xfb) vkCmdEndTransformFeedbackEXT(cmd, 0, 0, NULL, NULL);
            vkCmdEndRendering(cmd);
            if (xfb)
                vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFORM_FEEDBACK_BIT_EXT, VK_PIPELINE_STAGE_HOST_BIT,
                                     0, 1, &to_host, 0, NULL, 0, NULL);
            check(vkEndCommandBuffer(cmd), "vkEndCommandBuffer");
            check(vkQueueSubmit(queue, 1, &si, fence), "vkQueueSubmit");
            check(vkWaitForFences(dev, 1, &fence, VK_TRUE, 10ull * 1000 * 1000 * 1000), "vkWaitForFences");
            check(vkResetFences(dev, 1, &fence), "vkResetFences");
            if (xfb && tags[DRAWS * 3 - 1] != DRAWS * 3 - 1) {
                fprintf(stderr, "vkbench: the last captured tag is %u\n", tags[DRAWS * 3 - 1]);
                return 1;
            }
        }
        printf("pass of %d draws (us): %.2f\n", DRAWS, (now() - start) * 1e6 / n);
        return 0;
    }
    check(vkBeginCommandBuffer(cmd, &bi), "vkBeginCommandBuffer");
    const uint32_t *pixels = NULL;
    static uint32_t copy[SIDE * SIDE];
    if (frame) {
        VkPhysicalDeviceMemoryProperties mem;
        vkGetPhysicalDeviceMemoryProperties(phys, &mem);
        VkImageCreateInfo ii = {.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
                                .imageType = VK_IMAGE_TYPE_2D,
                                .format = VK_FORMAT_B8G8R8A8_UNORM,
                                .extent = {SIDE, SIDE, 1},
                                .mipLevels = 1,
                                .arrayLayers = 1,
                                .samples = VK_SAMPLE_COUNT_1_BIT,
                                .tiling = VK_IMAGE_TILING_OPTIMAL,
                                .usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT |
                                         VK_IMAGE_USAGE_TRANSFER_SRC_BIT |
                                         VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT};
        VkImage image;
        check(vkCreateImage(dev, &ii, NULL, &image), "vkCreateImage");
        VkBufferCreateInfo bci = {.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
                                  .size = sizeof copy,
                                  .usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT};
        VkBuffer buffer;
        check(vkCreateBuffer(dev, &bci, NULL, &buffer), "vkCreateBuffer");
        /* The image in the device's memory, the buffer in memory the host
         * sees as the device writes it. */
        VkMemoryRequirements ireq, breq;
        vkGetImageMemoryRequirements(dev, image, &ireq);
        vkGetBufferMemoryRequirements(dev, buffer, &breq);
        VkMemoryPropertyFlags host = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                     VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
        uint32_t itype = mem.memoryTypeCount, btype = mem.memoryTypeCount;
        for (uint32_t t = mem.memoryTypeCount; t-- > 0;) {
            VkMemoryPropertyFlags f = mem.memoryTypes[t].propertyFlags;
            if ((ireq.memoryTypeBits >> t & 1) && (f & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT))
                itype = t;
            if ((breq.memoryTypeBits >> t & 1) && (f & host) == host) btype = t;
        }
        if (itype == mem.memoryTypeCount || btype == mem.memoryTypeCount) {
            fprintf(stderr, "vkbench: no memory for the frame\n");
            return 1;
        }
        VkMemoryAllocateInfo ia = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                                   .allocationSize = ireq.size,
                                   .memoryTypeIndex = itype};
        VkMemoryAllocateInfo ba = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                                   .allocationSize = breq.size,
                                   .memoryTypeIndex = btype};
        VkDeviceMemory imem, bmem;
        check(vkAllocateMemory(dev, &ia, NULL, &imem), "vkAllocateMemory");
        check(vkAllocateMemory(dev, &ba, NULL, &bmem), "vkAllocateMemory");
        check(vkBindImageMemory(dev, image, imem, 0), "vkBindImageMemory");
        check(vkBindBufferMemory(dev, buffer, bmem, 0), "vkBindBufferMemory");
        void *mapped;
        check(vkMapMemory(dev, bmem, 0, VK_WHOLE_SIZE, 0, &mapped), "vkMapMemory");
        pixels = mapped;

        VkImageSubresourceRange whole = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
        VkImageMemoryBarrier to_clear = {.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
                                         .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
                                         .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
                                         .newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                                         .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                                         .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                                         .image = image,
                                         .subresourceRange = whole};
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
                             VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &to_clear);
        /* Blue, opaque: 0xff0000ff as B8G8R8A8 read as a word. */
        VkClearColorValue blue = {.float32 = {0, 0, 1, 1}};
        vkCmdClearColorImage(cmd, image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &blue, 1, &whole);
        VkImageMemoryBarrier to_copy = to_clear;
        to_copy.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
        to_copy.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
        to_copy.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
        to_copy.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                             VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &to_copy);
        VkBufferImageCopy region = {.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1},
                                    .imageExtent = {SIDE, SIDE, 1}};
        vkCmdCopyImageToBuffer(cmd, image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, buffer, 1,
                               &region);
        VkBufferMemoryBarrier to_host = {.sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER,
                                         .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
                                         .dstAccessMask = VK_ACCESS_HOST_READ_BIT,
                                         .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                                         .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                                         .buffer = buffer,
                                         .size = VK_WHOLE_SIZE};
        vkCmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT, 0,
                             0, NULL, 1, &to_host, 0, NULL);
    }
    check(vkEndCommandBuffer(cmd), "vkEndCommandBuffer");
    VkFenceCreateInfo fci = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
    VkFence fence;
    check(vkCreateFence(dev, &fci, NULL, &fence), "vkCreateFence");
    VkSubmitInfo si = {.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
                       .commandBufferCount = 1,
                       .pCommandBuffers = &cmd};

    double start = 0;
    for (int i = -10; i < n; i++) {
        if (i == 0) start = now();
        check(vkQueueSubmit(queue, 1, &si, fence), "vkQueueSubmit");
        check(vkWaitForFences(dev, 1, &fence, VK_TRUE, 10ull * 1000 * 1000 * 1000), "vkWaitForFences");
        check(vkResetFences(dev, 1, &fence), "vkResetFences");
        if (frame) {
            memcpy(copy, pixels, sizeof copy);
            if (copy[0] != 0xff0000ffu) {
                fprintf(stderr, "vkbench: the frame's first pixel is %08x\n", copy[0]);
                return 1;
            }
        }
    }
    printf("%s (us): %.2f\n", frame ? "frame" : "submission round trip",
           (now() - start) * 1e6 / n);
    return 0;
}
