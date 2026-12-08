/* dma-bufs of fwe's Vulkan driver (VK_EXT_external_memory_dma_buf and
 * VK_EXT_image_drm_format_modifier), as Mesa's GBM, Xwayland's glamor and
 * a Wayland program's buffers use them: the device offers the
 * extensions and DRM_FORMAT_MOD_LINEAR for B8G8R8A8; an image of that
 * modifier, cleared on the GPU, is exported as a dma-buf, which
 * /proc/self/fd names and DMA_BUF_SET_NAME renames;
 *   - a fork child that never uses Vulkan reads the GPU's pixels through
 *     its own mmap of the descriptor, after DMA_BUF_IOCTL_SYNC (which waits
 *     for the GPU's writes);
 *   - an import of it into a second image of the same process, of the
 *     layout the export reported, holds the same pixels, read on the GPU
 *     by a copy;
 *   - another process (this program exec'd, the descriptor inherited)
 *     imports it and clears it on the GPU to a second color, which the
 *     first process then reads by its own mapping of the memory, by the
 *     descriptor's, and on the GPU;
 *   - the render node's handle of it (PRIME), as Zink and GBM take one: the
 *     same handle for each import, exported as a descriptor of the same
 *     buffer, closed;
 *   - sync files (VK_KHR_external_semaphore_fd, DMA_BUF_IOCTL_EXPORT_SYNC_FILE
 *     and IMPORT_SYNC_FILE), as Zink keeps a dma-buf's implicit sync: the
 *     dma-buf's sync file, imported into a semaphore, is waited for by a
 *     clear to a third color, whose signal semaphore's sync file is
 *     imported into the dma-buf; a fork child polls that sync file and
 *     then finds the third color by its mapping, with no sync of its own.
 * Each case prints "NAME: ok", or what it found, and the last line counts
 * them.
 *
 * Built freestanding and linked against the target libc's shared library
 * (no system headers), as the other dynamic guests. */

#include "kapi.h"

void *dlopen(const char *path, int flags);
void *dlsym(void *lib, const char *name);
char *dlerror(void);
int execv(const char *path, char *const argv[]);
struct pollfd { int fd; short events, revents; };
int poll(struct pollfd *fds, unsigned long n, int timeout);
int dup(int fd);
ssize_t readlink(const char *path, char *buf, size_t n);

#define RTLD_NOW 2
#define W 40
#define H 24
#define FORMAT 44 /* VK_FORMAT_B8G8R8A8_UNORM */
#define DMA_BUF 0x200
#define MOD_LINEAR 0ul
#define BY_MODIFIER 1000158000
#define PLANE_0 0x80
#define DMA_BUF_IOCTL_SYNC 0x40086200ul
#define DMA_BUF_SET_NAME 0x40086201ul
#define SYNC_READ 1ul
#define SYNC_END 4ul
#define DMA_BUF_IOCTL_EXPORT_SYNC_FILE 0xc0086202ul
#define DMA_BUF_IOCTL_IMPORT_SYNC_FILE 0x40086203ul
#define SYNC_RW 3u
#define SYNC_FD 0x10
#define DRM_IOCTL_GEM_CLOSE 0x40086409ul
#define DRM_IOCTL_PRIME_HANDLE_TO_FD 0xc00c642dul
#define DRM_IOCTL_PRIME_FD_TO_HANDLE 0xc00c642eul
#define DRM_CLOEXEC 02000000u

typedef unsigned long u64;
typedef void (*vk_fn)(void);
static vk_fn (*gipa)(void *, const char *);
static void *instance, *gpu, *device, *queue, *cb;
#define FN(T, name) ((T)gipa(instance, name))

struct app_info { int type; const void *next; const char *name; unsigned version; const char *engine; unsigned engine_version, api; };
struct instance_info { int type; const void *next; unsigned flags; const struct app_info *app; unsigned layers; const char *const *layer_names; unsigned extensions; const char *const *extension_names; };
struct queue_info { int type; const void *next; unsigned flags, family, count; const float *priorities; };
struct device_info { int type; const void *next; unsigned flags, queues; const struct queue_info *queue_infos; unsigned layers; const char *const *layer_names; unsigned extensions; const char *const *extension_names; const void *features; };
struct extension { char name[256]; unsigned version; };
struct modifier { u64 modifier; unsigned planes, features; };
struct modifier_list { int type; void *next; unsigned count; struct modifier *entries; };
struct format_properties2 { int type; void *next; unsigned linear, optimal, buffer; };
struct image_format_info { int type; const void *next; unsigned format, image_type, tiling, usage, flags; };
struct external_format_info { int type; const void *next; unsigned handle; };
struct modifier_info { int type; const void *next; u64 modifier; unsigned sharing, families; const unsigned *family_list; };
struct image_format_properties { int type; void *next; unsigned extent[3], mips, layers, samples; u64 max_size; };
struct external_format_properties { int type; void *next; unsigned features, export_from, compatible; };
struct image_info { int type; const void *next; unsigned flags, image_type, format, extent[3], mips, layers, samples, tiling, usage, sharing, families; const unsigned *family_list; unsigned layout; };
struct external_image_info { int type; const void *next; unsigned handles; };
struct modifier_list_info { int type; const void *next; unsigned count; const u64 *modifiers; };
struct subresource_layout { u64 offset, size, row_pitch, array_pitch, depth_pitch; };
struct modifier_explicit_info { int type; const void *next; u64 modifier; unsigned planes; const struct subresource_layout *layouts; };
struct modifier_properties { int type; void *next; u64 modifier; };
struct requirements { u64 size, alignment; unsigned bits; };
struct requirements_info { int type; const void *next; u64 image; };
struct dedicated_requirements { int type; void *next; unsigned prefers, requires; };
struct requirements2 { int type; void *next; struct requirements r; };
struct allocate_info { int type; const void *next; u64 size; unsigned index; };
struct export_info { int type; const void *next; unsigned handles; };
struct import_info { int type; const void *next; unsigned handle; int fd; };
struct dedicated_info { int type; const void *next; u64 image, buffer; };
struct fd_info { int type; const void *next; u64 memory; unsigned handle; };
struct fd_properties { int type; void *next; unsigned bits; };
struct memory_properties { unsigned count; struct { unsigned flags, heap; } types[32]; unsigned heaps; struct { u64 size; unsigned flags; } heap[16]; };
struct buffer_info { int type; const void *next; unsigned flags; u64 size; unsigned usage, sharing, families; const unsigned *family_list; };
struct pool_info { int type; const void *next; unsigned flags, family; };
struct cb_info { int type; const void *next; u64 pool; unsigned level, count; };
struct begin_info { int type; const void *next; unsigned flags; const void *inheritance; };
struct image_barrier { int type; const void *next; unsigned src, dst, old_layout, new_layout, src_queue, dst_queue; u64 image; unsigned range[5]; };
struct submit_info { int type; const void *next; unsigned waits; const void *wait_list, *stages; unsigned cbs; void *const *cb_list; unsigned signals; const void *signal_list; };
struct copy_region { u64 offset; unsigned row_length, image_height; unsigned subresource[4]; int image_offset[3]; unsigned extent[3]; };
struct semaphore_info { int type; const void *next; unsigned flags; };
struct export_semaphore_info { int type; const void *next; unsigned handles; };
struct external_semaphore_info { int type; const void *next; unsigned handle; };
struct external_semaphore_properties { int type; void *next; unsigned export_from, compatible, features; };
struct import_semaphore_fd { int type; const void *next; u64 semaphore; unsigned flags, handle; int fd; };
struct semaphore_get_fd { int type; const void *next; u64 semaphore; unsigned handle; };
struct sync_file_arg { unsigned flags; int fd; };
struct prime_handle { unsigned handle, flags; int fd; };

static int passed, cases;

static void check(const char *name, int ok, const char *detail, u64 value) {
    cases++;
    if (ok) {
        passed++;
        printf("%s: ok\n", name);
    } else {
        printf("%s: %s %#lx\n", name, detail, value);
    }
}

/* A pixel of a clear to (r, g, b, 1), in B8G8R8A8: each byte within one
 * of the color's. */
static unsigned bgra(float r, float g, float b) {
    return 0xff000000u | (unsigned)(r * 255 + 0.5f) << 16 | (unsigned)(g * 255 + 0.5f) << 8 | (unsigned)(b * 255 + 0.5f);
}

static int near(unsigned have, unsigned want) {
    for (int k = 0; k < 32; k += 8) {
        int d = (int)(have >> k & 0xff) - (int)(want >> k & 0xff);
        if (d > 1 || d < -1)
            return 0;
    }
    return 1;
}

/* Whether all of the image's pixels, `pitch` bytes a row from `at`, are
 * `want`; the first that is not, in `found`. */
static int all_are(const unsigned char *at, u64 pitch, unsigned want, unsigned *found) {
    for (int y = 0; y < H; y++)
        for (int x = 0; x < W; x++) {
            unsigned p = *(const unsigned *)(at + y * pitch + x * 4);
            if (!near(p, want)) {
                *found = p;
                return 0;
            }
        }
    *found = want;
    return 1;
}

static unsigned memory_type(unsigned bits, unsigned want) {
    struct memory_properties mp;
    FN(void (*)(void *, struct memory_properties *), "vkGetPhysicalDeviceMemoryProperties")(gpu, &mp);
    for (unsigned k = 0; k < mp.count; k++)
        if ((bits & 1u << k) && (mp.types[k].flags & want) == want)
            return k;
    for (unsigned k = 0; k < mp.count; k++)
        if (bits & 1u << k)
            return k;
    return 0;
}

static int setup(const char *name) {
    void *lib = dlopen("libvulkan.so.1", RTLD_NOW);
    if (!lib) {
        printf("loader: %s\n", dlerror());
        return 0;
    }
    gipa = (vk_fn (*)(void *, const char *))dlsym(lib, "vkGetInstanceProcAddr");
    struct app_info app = {0, 0, name, 1, 0, 0, (1u << 22) | (3u << 12)};
    struct instance_info ii = {1, 0, 0, &app, 0, 0, 0, 0};
    if (FN(int (*)(const struct instance_info *, const void *, void **), "vkCreateInstance")(&ii, 0, &instance) != 0) {
        printf("no instance\n");
        return 0;
    }
    unsigned n = 1;
    FN(int (*)(void *, unsigned *, void **), "vkEnumeratePhysicalDevices")(instance, &n, &gpu);
    float priority = 1;
    const char *extensions[] = {"VK_KHR_external_memory_fd", "VK_EXT_external_memory_dma_buf", "VK_EXT_image_drm_format_modifier",
                                "VK_KHR_external_semaphore_fd"};
    struct queue_info qi = {2, 0, 0, 0, 1, &priority};
    struct device_info di = {3, 0, 0, 1, &qi, 0, 0, 4, extensions, 0};
    int r = FN(int (*)(void *, const struct device_info *, const void *, void **), "vkCreateDevice")(gpu, &di, 0, &device);
    if (r != 0) {
        printf("device: %d\n", r);
        return 0;
    }
    FN(void (*)(void *, unsigned, unsigned, void **), "vkGetDeviceQueue")(device, 0, 0, &queue);
    struct pool_info pool_info = {39, 0, 0x2, 0};
    u64 pool = 0;
    FN(int (*)(void *, const struct pool_info *, const void *, u64 *), "vkCreateCommandPool")(device, &pool_info, 0, &pool);
    struct cb_info cbi = {40, 0, pool, 0, 1};
    FN(int (*)(void *, const struct cb_info *, void **), "vkAllocateCommandBuffers")(device, &cbi, &cb);
    return 1;
}

/* An image of the linear modifier, of the layout `explicit` gives (an
 * import's) or the driver's. */
static u64 make_image(const struct subresource_layout *explicit) {
    u64 linear = MOD_LINEAR;
    struct modifier_list_info list = {1000158003, 0, 1, &linear};
    struct modifier_explicit_info exact = {1000158004, 0, MOD_LINEAR, 1, explicit};
    struct external_image_info external = {1000072001, explicit ? (const void *)&exact : (const void *)&list, DMA_BUF};
    /* Drawn into by clears and copies, read by copies. */
    struct image_info info = {14, &external, 0, 1, FORMAT, {W, H, 1}, 1, 1, 1, BY_MODIFIER, 0x1 | 0x2 | 0x10, 0, 0, 0, 0};
    u64 image = 0;
    int r = FN(int (*)(void *, const struct image_info *, const void *, u64 *), "vkCreateImage")(device, &info, 0, &image);
    return r == 0 ? image : 0;
}

/* The memory of `image`: exported as a dma-buf (`fd` < 0), or imported
 * from descriptor `fd`; bound to it. */
static u64 bind_memory(u64 image, int fd, unsigned *dedicated) {
    struct dedicated_requirements dr = {1000127000, 0, 0, 0};
    struct requirements2 req = {1000146003, &dr, {0, 0, 0}};
    struct requirements_info ri = {1000146001, 0, image};
    FN(void (*)(void *, const struct requirements_info *, struct requirements2 *), "vkGetImageMemoryRequirements2")(device, &ri, &req);
    *dedicated = dr.requires;
    unsigned bits = req.r.bits;
    struct dedicated_info di = {1000127001, 0, image, 0};
    struct export_info ex = {1000072002, &di, DMA_BUF};
    struct import_info im = {1000074000, &di, DMA_BUF, fd};
    if (fd >= 0) {
        struct fd_properties fp = {1000074001, 0, 0};
        FN(int (*)(void *, unsigned, int, struct fd_properties *), "vkGetMemoryFdPropertiesKHR")(device, DMA_BUF, fd, &fp);
        bits &= fp.bits;
    }
    struct allocate_info ai = {5, fd < 0 ? (const void *)&ex : (const void *)&im, req.r.size, memory_type(bits, 0x1)};
    u64 memory = 0;
    int r = FN(int (*)(void *, const struct allocate_info *, const void *, u64 *), "vkAllocateMemory")(device, &ai, 0, &memory);
    if (r != 0) {
        printf("allocate: %d\n", r);
        return 0;
    }
    FN(int (*)(void *, u64, u64, u64), "vkBindImageMemory")(device, image, memory, 0);
    return memory;
}

static void begin(void) {
    struct begin_info bi = {42, 0, 0x1, 0};
    FN(int (*)(void *, const struct begin_info *), "vkBeginCommandBuffer")(cb, &bi);
}

static void barrier(u64 image, unsigned old_layout) {
    struct image_barrier b = {45, 0, 0x1000 | 0x800, 0x1000 | 0x800, old_layout, 1, ~0u, ~0u, image, {1, 0, 1, 0, 1}};
    FN(void (*)(void *, unsigned, unsigned, unsigned, unsigned, const void *, unsigned, const void *, unsigned, const void *), "vkCmdPipelineBarrier")(
        cb, 0x10000, 0x10000, 0, 0, 0, 0, 0, 1, &b);
}

/* Submitted, waited for with `wait`. */
static void submit(int wait) {
    FN(int (*)(void *), "vkEndCommandBuffer")(cb);
    struct submit_info si = {4, 0, 0, 0, 0, 1, &cb, 0, 0};
    FN(int (*)(void *, unsigned, const struct submit_info *, u64), "vkQueueSubmit")(queue, 1, &si, 0);
    if (wait)
        FN(int (*)(void *), "vkQueueWaitIdle")(queue);
}

/* Clear `image` to (r, g, b, 1) on the GPU, from layout `old`. */
static void clear(u64 image, unsigned old, float r, float g, float b, int wait) {
    begin();
    barrier(image, old);
    float color[4] = {r, g, b, 1};
    unsigned range[5] = {1, 0, 1, 0, 1};
    FN(void (*)(void *, u64, unsigned, const float *, unsigned, const unsigned *), "vkCmdClearColorImage")(cb, image, 1, color, 1, range);
    submit(wait);
}

/* `image`'s pixels as the GPU reads them (a copy into a buffer), into
 * `out` (W * H * 4 bytes). */
static int read_on_gpu(u64 image, unsigned *out) {
    struct buffer_info bi = {12, 0, 0, W * H * 4, 0x2, 0, 0, 0};
    u64 buffer = 0, memory = 0;
    FN(int (*)(void *, const struct buffer_info *, const void *, u64 *), "vkCreateBuffer")(device, &bi, 0, &buffer);
    struct requirements req;
    FN(void (*)(void *, u64, struct requirements *), "vkGetBufferMemoryRequirements")(device, buffer, &req);
    struct allocate_info ai = {5, 0, req.size, memory_type(req.bits, 0x2 | 0x4)};
    FN(int (*)(void *, const struct allocate_info *, const void *, u64 *), "vkAllocateMemory")(device, &ai, 0, &memory);
    FN(int (*)(void *, u64, u64, u64), "vkBindBufferMemory")(device, buffer, memory, 0);
    begin();
    barrier(image, 1);
    struct copy_region region = {0, 0, 0, {1, 0, 0, 1}, {0, 0, 0}, {W, H, 1}};
    FN(void (*)(void *, u64, unsigned, u64, unsigned, const struct copy_region *), "vkCmdCopyImageToBuffer")(cb, image, 1, buffer, 1, &region);
    submit(1);
    void *mapped = 0;
    if (FN(int (*)(void *, u64, u64, u64, unsigned, void **), "vkMapMemory")(device, memory, 0, ~0ul, 0, &mapped) != 0)
        return 0;
    memcpy(out, mapped, W * H * 4);
    return 1;
}

/* The descriptor's own mapping: its pixels, after a sync for reading. */
static int read_by_descriptor(int fd, const struct subresource_layout *l, unsigned want, unsigned *found) {
    u64 sync = SYNC_READ;
    if (ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync) != 0)
        return 0;
    unsigned char *at = mmap(0, l->offset + l->size, 1 /* PROT_READ */, 1 /* MAP_SHARED */, fd, 0);
    if (at == (void *)-1)
        return 0;
    int ok = all_are(at + l->offset, l->row_pitch, want, found);
    sync = SYNC_READ | SYNC_END;
    ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync);
    munmap(at, l->offset + l->size);
    return ok;
}

/* The exec'd process: import descriptor `fd` of layout (offset, pitch)
 * and clear it to the second color. */
static int other_process(int fd, u64 offset, u64 pitch) {
    if (!setup("vkdmabuf-other"))
        return 1;
    struct subresource_layout l = {offset, 0, pitch, 0, 0};
    u64 image = make_image(&l);
    unsigned dedicated;
    if (!image || !bind_memory(image, fd, &dedicated))
        return 2;
    clear(image, 0, 0.0f, 1.0f, 0.4f, 1);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 5 && !strcmp(argv[1], "other"))
        return other_process((int)strtol(argv[2], 0, 10), (u64)strtol(argv[3], 0, 10), (u64)strtol(argv[4], 0, 10));
    if (!setup("vkdmabuf"))
        return 1;

    /* The extensions, and the modifiers of the format. */
    unsigned n = 0;
    struct extension extensions[512];
    n = 512;
    FN(int (*)(void *, const char *, unsigned *, struct extension *), "vkEnumerateDeviceExtensionProperties")(gpu, 0, &n, extensions);
    int found = 0;
    for (unsigned k = 0; k < n; k++)
        found += !strcmp(extensions[k].name, "VK_EXT_external_memory_dma_buf") + !strcmp(extensions[k].name, "VK_EXT_image_drm_format_modifier") +
                 !strcmp(extensions[k].name, "VK_KHR_external_semaphore_fd");
    check("extensions", found == 3, "found", (u64)found);
    struct modifier entries[4];
    memset(entries, 0xff, sizeof entries);
    struct modifier_list list = {1000158000, 0, 4, entries};
    struct format_properties2 fp = {1000059002, &list, 0, 0, 0};
    FN(void (*)(void *, unsigned, struct format_properties2 *), "vkGetPhysicalDeviceFormatProperties2")(gpu, FORMAT, &fp);
    check("modifiers", list.count == 1 && entries[0].modifier == MOD_LINEAR && entries[0].planes == 1 && (entries[0].features & 0x80) /* color attachment */,
          "count", list.count);
    struct modifier_info mi = {1000158002, 0, MOD_LINEAR, 0, 0, 0};
    struct external_format_info efi = {1000071000, &mi, DMA_BUF};
    struct image_format_info ifi = {1000059004, &efi, FORMAT, 1, BY_MODIFIER, 0x1 | 0x2 | 0x10, 0};
    struct external_format_properties efp = {1000071001, 0, 0, 0, 0};
    struct image_format_properties ifp = {1000059003, &efp, {0}, 0, 0, 0, 0};
    int r = FN(int (*)(void *, const struct image_format_info *, struct image_format_properties *), "vkGetPhysicalDeviceImageFormatProperties2")(gpu, &ifi, &ifp);
    check("image format", r == 0 && (efp.features & 0x6) == 0x6 && (efp.compatible & DMA_BUF) && ifp.extent[0] >= W, "result", (u64)(unsigned)r);

    /* The image, cleared on the GPU and exported. */
    u64 image = make_image(0);
    unsigned dedicated = 0;
    u64 memory = image ? bind_memory(image, -1, &dedicated) : 0;
    check("exported memory", image && memory && dedicated, "memory", memory);
    if (!memory)
        goto done;
    struct modifier_properties mp = {1000158005, 0, ~0ul};
    FN(int (*)(void *, u64, struct modifier_properties *), "vkGetImageDrmFormatModifierPropertiesEXT")(device, image, &mp);
    unsigned subresource[3] = {PLANE_0, 0, 0};
    struct subresource_layout layout = {0};
    FN(void (*)(void *, u64, const unsigned *, struct subresource_layout *), "vkGetImageSubresourceLayout")(device, image, subresource, &layout);
    check("layout", mp.modifier == MOD_LINEAR && layout.row_pitch >= W * 4 && layout.size >= layout.row_pitch * H, "pitch", layout.row_pitch);
    unsigned first = bgra(1.0f, 0.2f, 0.6f);
    /* Not waited for: the fork child's sync waits. */
    clear(image, 0, 1.0f, 0.2f, 0.6f, 0);
    struct fd_info gfi = {1000074002, 0, memory, DMA_BUF};
    int fd = -1;
    r = FN(int (*)(void *, const struct fd_info *, int *), "vkGetMemoryFdKHR")(device, &gfi, &fd);
    char path[64], link[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    ssize_t len = readlink(path, link, sizeof link - 1);
    link[len > 0 ? len : 0] = 0;
    check("exported", r == 0 && fd >= 0 && !strcmp(link, "/dmabuf:"), link, (u64)fd);
    if (fd < 0)
        goto done;
    ioctl(fd, DMA_BUF_SET_NAME, "vkdmabuf");
    len = readlink(path, link, sizeof link - 1);
    link[len > 0 ? len : 0] = 0;
    check("named", !strcmp(link, "/dmabuf:vkdmabuf"), link, 0);

    /* The render node's handle of it. */
    int node = open("/dev/dri/renderD128", 2 /* O_RDWR */);
    struct prime_handle first_import = {0, 0, fd}, second_import = {0, 0, dup(fd)};
    int imports = ioctl(node, DRM_IOCTL_PRIME_FD_TO_HANDLE, &first_import) | ioctl(node, DRM_IOCTL_PRIME_FD_TO_HANDLE, &second_import);
    close(second_import.fd);
    struct prime_handle back = {first_import.handle, DRM_CLOEXEC, -1};
    int exported_back = ioctl(node, DRM_IOCTL_PRIME_HANDLE_TO_FD, &back);
    snprintf(path, sizeof path, "/proc/self/fd/%d", back.fd);
    len = readlink(path, link, sizeof link - 1);
    link[len > 0 ? len : 0] = 0;
    unsigned gem_close[2] = {first_import.handle, 0};
    int closed = ioctl(node, DRM_IOCTL_GEM_CLOSE, gem_close);
    int closed_again = ioctl(node, DRM_IOCTL_GEM_CLOSE, gem_close);
    check("a handle of the render node", node >= 0 && imports == 0 && first_import.handle && first_import.handle == second_import.handle &&
          exported_back == 0 && !strcmp(link, "/dmabuf:vkdmabuf") && closed == 0 && closed_again != 0,
          link, first_import.handle);
    close(back.fd);
    close(node);

    /* A process that never uses Vulkan reads it by its descriptor. */
    fflush(0);
    pid_t pid = fork();
    if (pid == 0) {
        unsigned seen;
        _exit(read_by_descriptor(fd, &layout, first, &seen) ? 0 : 1);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    check("read by a fork child", status == 0, "status", (u64)status);

    /* An import of it in this process. */
    int again = dup(fd);
    u64 imported = make_image(&layout);
    u64 imported_memory = imported ? bind_memory(imported, again, &dedicated) : 0;
    static unsigned pixels[W * H];
    unsigned seen = 0;
    int ok = imported_memory && read_on_gpu(imported, pixels) && all_are((unsigned char *)pixels, W * 4, first, &seen);
    check("imported", ok, "pixel", seen);

    /* Another process imports it and draws into it. */
    int inherited = dup(fd);
    char fd_arg[16], offset_arg[24], pitch_arg[24];
    snprintf(fd_arg, sizeof fd_arg, "%d", inherited);
    snprintf(offset_arg, sizeof offset_arg, "%lu", layout.offset);
    snprintf(pitch_arg, sizeof pitch_arg, "%lu", layout.row_pitch);
    char *const args[] = {argv[0], "other", fd_arg, offset_arg, pitch_arg, 0};
    fflush(0);
    pid = fork();
    if (pid == 0) {
        execv(argv[0], args);
        _exit(127);
    }
    close(inherited);
    waitpid(pid, &status, 0);
    check("drawn by another process", status == 0, "status", (u64)status);
    unsigned second = bgra(0.0f, 1.0f, 0.4f);
    ok = read_by_descriptor(fd, &layout, second, &seen);
    check("its pixels by the descriptor", ok, "pixel", seen);
    unsigned char *mapped = 0;
    r = FN(int (*)(void *, u64, u64, u64, unsigned, void **), "vkMapMemory")(device, memory, 0, ~0ul, 0, (void **)&mapped);
    ok = r == 0 && all_are(mapped + layout.offset, layout.row_pitch, second, &seen);
    check("its pixels by a mapping", ok, "pixel", seen);
    ok = read_on_gpu(image, pixels) && all_are((unsigned char *)pixels, W * 4, second, &seen);
    check("its pixels on the GPU", ok, "pixel", seen);

    /* Sync files, as Zink keeps the dma-buf's implicit sync. */
    struct external_semaphore_info esi = {1000076000, 0, SYNC_FD};
    struct external_semaphore_properties esp = {1000076001, 0, 0, 0, 0};
    FN(void (*)(void *, const struct external_semaphore_info *, struct external_semaphore_properties *),
       "vkGetPhysicalDeviceExternalSemaphoreProperties")(gpu, &esi, &esp);
    check("semaphores as sync files", (esp.features & 0x3) == 0x3 && (esp.compatible & SYNC_FD), "features", esp.features);
    struct sync_file_arg exported = {SYNC_RW, -1};
    r = ioctl(fd, DMA_BUF_IOCTL_EXPORT_SYNC_FILE, &exported);
    snprintf(path, sizeof path, "/proc/self/fd/%d", exported.fd);
    len = readlink(path, link, sizeof link - 1);
    link[len > 0 ? len : 0] = 0;
    check("the dma-buf's sync file", r == 0 && exported.fd >= 0 && !strcmp(link, "anon_inode:sync_file"), link, (u64)exported.fd);
    struct export_semaphore_info esem = {1000077000, 0, SYNC_FD};
    struct semaphore_info sem_info = {9, &esem, 0};
    u64 waited = 0, signaled = 0;
    FN(int (*)(void *, const struct semaphore_info *, const void *, u64 *), "vkCreateSemaphore")(device, &sem_info, 0, &waited);
    FN(int (*)(void *, const struct semaphore_info *, const void *, u64 *), "vkCreateSemaphore")(device, &sem_info, 0, &signaled);
    /* Temporary, as a sync file's import is. */
    struct import_semaphore_fd import = {1000079000, 0, waited, 0x1, SYNC_FD, exported.fd};
    r = FN(int (*)(void *, const struct import_semaphore_fd *), "vkImportSemaphoreFdKHR")(device, &import);
    check("imported into a semaphore", waited && signaled && r == 0, "result", (u64)(unsigned)r);
    begin();
    barrier(image, 1);
    float color[4] = {0.2f, 0.4f, 1.0f, 1};
    unsigned range[5] = {1, 0, 1, 0, 1};
    FN(void (*)(void *, u64, unsigned, const float *, unsigned, const unsigned *), "vkCmdClearColorImage")(cb, image, 1, color, 1, range);
    FN(int (*)(void *), "vkEndCommandBuffer")(cb);
    unsigned stage = 0x10000;
    struct submit_info si = {4, 0, 1, &waited, &stage, 1, &cb, 1, &signaled};
    FN(int (*)(void *, unsigned, const struct submit_info *, u64), "vkQueueSubmit")(queue, 1, &si, 0);
    struct semaphore_get_fd get = {1000079001, 0, signaled, SYNC_FD};
    int done_fd = -1;
    r = FN(int (*)(void *, const struct semaphore_get_fd *, int *), "vkGetSemaphoreFdKHR")(device, &get, &done_fd);
    struct sync_file_arg handed = {SYNC_RW, done_fd};
    int handed_r = ioctl(fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, &handed);
    check("the semaphore's sync file into the dma-buf", r == 0 && done_fd >= 0 && handed_r == 0, "result", (u64)(unsigned)handed_r);
    unsigned third = bgra(0.2f, 0.4f, 1.0f);
    fflush(0);
    pid = fork();
    if (pid == 0) {
        struct pollfd p = {done_fd, 1 /* POLLIN */, 0};
        if (poll(&p, 1, 30000) != 1 || !(p.revents & 1))
            _exit(2);
        unsigned char *at = mmap(0, layout.offset + layout.size, 1, 1, fd, 0);
        _exit(at != (void *)-1 && all_are(at + layout.offset, layout.row_pitch, third, &seen) ? 0 : 1);
    }
    waitpid(pid, &status, 0);
    check("the work done once its sync file is", status == 0, "status", (u64)status);
    ok = read_by_descriptor(fd, &layout, third, &seen);
    check("its pixels after the sync files", ok, "pixel", seen);

done:
    printf("%d of %d cases ok\n", passed, cases);
    return passed == cases ? 0 : 1;
}
