/* fwe's Linux Vulkan driver: the window systems (X11, through xcb or Xlib,
 * and Wayland).
 *
 * A program's surface is the library's, of an X window or a Wayland
 * surface, laid out as the loader's VkIcdSurfaceXcb, VkIcdSurfaceXlib or
 * VkIcdSurfaceWayland: the loader asks the driver for a surface of its own
 * and hands the driver that. Its swapchain is the Mac driver's, made on a
 * surface of no window (VK_EXT_headless_surface), so acquiring an image,
 * and the fences and semaphores of it, are the driver's own; the
 * swapchain's handle is the driver's, and every command of it but present
 * and its end is the driver's. The surface's queries ask the driver of a
 * surface of no window, and the X server of an X window's size (a Wayland
 * surface's is the swapchain's).
 *
 * Present copies the image to memory the process reads, on the queue the
 * program presents on (after the semaphores it gave), waits for the copy,
 * shows the pixels, and presents the image to the driver's swapchain,
 * which makes it acquirable again.
 * - An X window's: put in the window (xcb_put_image). The window's size,
 *   asked of the X server after each frame, paces frames to what the
 *   server takes, and says when the window has a size other than the
 *   swapchain's (VK_SUBOPTIMAL_KHR).
 * - A Wayland surface's: copied to a shared memory buffer (wl_shm, a
 *   memfd) the compositor has released, attached to the surface and
 *   committed, on an event queue of the library's own. In the FIFO modes
 *   a frame is committed once the compositor's frame callback for the
 *   last has come.
 *
 * xcb, Xlib and libwayland-client are the program's: the library finds
 * them with dlopen. */
#include "fwe_vk.h"

/* The C library's, where the process has them (glibc 2.34 on, musl). */
extern void *dlopen(const char *, int) __attribute__((weak, visibility("default")));
extern void *dlsym(void *, const char *) __attribute__((weak, visibility("default")));
#define RTLD_NOW 2
/* The global scope: the program, then the libraries it loaded. */
#define RTLD_DEFAULT ((void *)0)

#define SYS_sched_yield 124
#define SYS_close 57
#define SYS_ftruncate 46
#define SYS_mmap 222
#define SYS_munmap 215
#define SYS_memfd_create 279
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_SHARED 1
#define MFD_CLOEXEC 1

/* Vulkan's values used here. */
#define VK_SUCCESS 0
#define VK_INCOMPLETE 5
#define VK_SUBOPTIMAL_KHR 1000001003
#define VK_ERROR_OUT_OF_HOST_MEMORY (-1)
#define VK_ERROR_INITIALIZATION_FAILED (-3)
#define VK_ERROR_FORMAT_NOT_SUPPORTED (-11)
#define VK_ERROR_SURFACE_LOST_KHR (-1000000000)
#define VK_ERROR_OUT_OF_DATE_KHR (-1000001004)

#define VK_STRUCTURE_TYPE_SUBMIT_INFO 4
#define VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO 5
#define VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE 6
#define VK_STRUCTURE_TYPE_FENCE_CREATE_INFO 8
#define VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO 12
#define VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO 39
#define VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO 40
#define VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO 42
#define VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER 44
#define VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER 45
#define VK_STRUCTURE_TYPE_PRESENT_INFO_KHR 1000001001
#define VK_STRUCTURE_TYPE_HEADLESS_SURFACE_CREATE_INFO_EXT 1000256000

#define VK_FORMAT_B8G8R8A8_UNORM 44
#define VK_FORMAT_B8G8R8A8_SRGB 50
#define VK_COLOR_SPACE_SRGB_NONLINEAR_KHR 0
#define VK_PRESENT_MODE_FIFO_RELAXED_KHR 3
#define VK_IMAGE_USAGE_TRANSFER_SRC_BIT 0x1
#define VK_BUFFER_USAGE_TRANSFER_DST_BIT 0x2
#define VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT 0x2
#define VK_MEMORY_PROPERTY_HOST_COHERENT_BIT 0x4
#define VK_MEMORY_PROPERTY_HOST_CACHED_BIT 0x8
#define VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT 0x2
#define VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL 6
#define VK_IMAGE_LAYOUT_PRESENT_SRC_KHR 1000001002
#define VK_ACCESS_TRANSFER_READ_BIT 0x800
#define VK_ACCESS_TRANSFER_WRITE_BIT 0x1000
#define VK_ACCESS_HOST_READ_BIT 0x2000
#define VK_PIPELINE_STAGE_TRANSFER_BIT 0x1000
#define VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT 0x2000
#define VK_PIPELINE_STAGE_HOST_BIT 0x4000
#define VK_PIPELINE_STAGE_ALL_COMMANDS_BIT 0x10000
#define VK_IMAGE_ASPECT_COLOR_BIT 0x1
#define VK_QUEUE_FAMILY_IGNORED (~0u)
#define VK_DEVICE_GROUP_PRESENT_MODE_LOCAL_BIT_KHR 0x1

#define VK_ICD_WSI_PLATFORM_WAYLAND 1
#define VK_ICD_WSI_PLATFORM_XCB 3
#define VK_ICD_WSI_PLATFORM_XLIB 4
#define VK_PRESENT_MODE_FIFO_KHR 2
#define VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR 0x1
#define VK_COMPOSITE_ALPHA_PRE_MULTIPLIED_BIT_KHR 0x2

/* Vulkan's structures used here, as its headers lay them out. */
struct extent {
    uint32_t width, height;
};

struct surface_capabilities {
    uint32_t min_image_count, max_image_count;
    struct extent current_extent, min_image_extent, max_image_extent;
    uint32_t max_image_array_layers, supported_transforms, current_transform;
    uint32_t supported_composite_alpha, supported_usage_flags;
};
_Static_assert(sizeof(struct surface_capabilities) == 52, "VkSurfaceCapabilitiesKHR");

struct surface_format {
    uint32_t format, color_space;
};

struct surface_capabilities2 {
    uint32_t s_type;
    void *next;
    struct surface_capabilities caps;
};
_Static_assert(sizeof(struct surface_capabilities2) == 72, "VkSurfaceCapabilities2KHR");

struct surface_format2 {
    uint32_t s_type;
    void *next;
    struct surface_format format;
};
_Static_assert(sizeof(struct surface_format2) == 24, "VkSurfaceFormat2KHR");

struct surface_info2 {
    uint32_t s_type;
    const void *next;
    uint64_t surface;
};

struct headless_info {
    uint32_t s_type;
    const void *next;
    uint32_t flags;
};

struct swapchain_info {
    uint32_t s_type;
    const void *next;
    uint32_t flags;
    uint64_t surface;
    uint32_t min_image_count, image_format, image_color_space;
    struct extent image_extent;
    uint32_t image_array_layers, image_usage, image_sharing_mode;
    uint32_t queue_family_index_count;
    const uint32_t *queue_family_indices;
    uint32_t pre_transform, composite_alpha, present_mode, clipped;
    uint64_t old_swapchain;
};
_Static_assert(sizeof(struct swapchain_info) == 104, "VkSwapchainCreateInfoKHR");
_Static_assert(__builtin_offsetof(struct swapchain_info, surface) == 24, "surface");
_Static_assert(__builtin_offsetof(struct swapchain_info, image_extent) == 44, "imageExtent");
_Static_assert(__builtin_offsetof(struct swapchain_info, image_usage) == 56, "imageUsage");

struct present_info {
    uint32_t s_type;
    const void *next;
    uint32_t wait_count;
    const uint64_t *waits;
    uint32_t swapchain_count;
    const uint64_t *swapchains;
    const uint32_t *image_indices;
    int32_t *results;
};
_Static_assert(sizeof(struct present_info) == 64, "VkPresentInfoKHR");

struct submit_info {
    uint32_t s_type;
    const void *next;
    uint32_t wait_count;
    const uint64_t *waits;
    const uint32_t *wait_stages;
    uint32_t command_buffer_count;
    void *const *command_buffers;
    uint32_t signal_count;
    const uint64_t *signals;
};
_Static_assert(sizeof(struct submit_info) == 72, "VkSubmitInfo");

struct memory_properties {
    uint32_t type_count;
    struct {
        uint32_t flags, heap;
    } types[32];
    uint32_t heap_count;
    struct {
        uint64_t size;
        uint32_t flags;
    } heaps[16];
};
_Static_assert(sizeof(struct memory_properties) == 520, "VkPhysicalDeviceMemoryProperties");

struct memory_requirements {
    uint64_t size, alignment;
    uint32_t type_bits;
};

struct buffer_info {
    uint32_t s_type;
    const void *next;
    uint32_t flags;
    uint64_t size;
    uint32_t usage, sharing_mode, queue_family_index_count;
    const uint32_t *queue_family_indices;
};

struct allocate_info {
    uint32_t s_type;
    const void *next;
    uint64_t size;
    uint32_t type;
};

struct mapped_range {
    uint32_t s_type;
    const void *next;
    uint64_t memory, offset, size;
};

struct pool_info {
    uint32_t s_type;
    const void *next;
    uint32_t flags, family;
};

struct command_buffers_info {
    uint32_t s_type;
    const void *next;
    uint64_t pool;
    uint32_t level, count;
};

struct begin_info {
    uint32_t s_type;
    const void *next;
    uint32_t flags;
    const void *inheritance;
};

struct fence_info {
    uint32_t s_type;
    const void *next;
    uint32_t flags;
};

struct subresource_range {
    uint32_t aspect, base_level, levels, base_layer, layers;
};

struct image_barrier {
    uint32_t s_type;
    const void *next;
    uint32_t src_access, dst_access, old_layout, new_layout, src_family, dst_family;
    uint64_t image;
    struct subresource_range range;
};
_Static_assert(sizeof(struct image_barrier) == 72, "VkImageMemoryBarrier");

struct buffer_barrier {
    uint32_t s_type;
    const void *next;
    uint32_t src_access, dst_access, src_family, dst_family;
    uint64_t buffer, offset, size;
};
_Static_assert(sizeof(struct buffer_barrier) == 56, "VkBufferMemoryBarrier");

struct buffer_image_copy {
    uint64_t buffer_offset;
    uint32_t row_length, image_height;
    struct {
        uint32_t aspect, level, base_layer, layers;
    } subresource;
    int32_t offset[3];
    uint32_t extent[3];
};
_Static_assert(sizeof(struct buffer_image_copy) == 56, "VkBufferImageCopy");

struct rect2d {
    int32_t x, y;
    struct extent extent;
};

/* Surfaces of X windows, the library's, laid out as the loader's
 * (vk_icd.h): the loader asks the driver for a surface of its own of each
 * it makes, and hands the driver that. */
struct icd_surface_xcb {
    uint32_t platform;
    void *connection;
    uint32_t window;
};

struct icd_surface_xlib {
    uint32_t platform;
    void *display;
    unsigned long window;
};

struct icd_surface_wayland {
    uint32_t platform;
    void *display;
    void *surface;
};

union icd_surface {
    uint32_t platform;
    struct icd_surface_xcb xcb;
    struct icd_surface_xlib xlib;
    struct icd_surface_wayland wayland;
};

/* VkXcbSurfaceCreateInfoKHR, VkXlibSurfaceCreateInfoKHR. */
struct xcb_surface_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    void *connection;
    uint32_t window;
};
_Static_assert(sizeof(struct xcb_surface_info) == 40, "VkXcbSurfaceCreateInfoKHR");

struct xlib_surface_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    void *display;
    unsigned long window;
};
_Static_assert(sizeof(struct xlib_surface_info) == 40, "VkXlibSurfaceCreateInfoKHR");

struct wayland_surface_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    void *display;
    void *surface;
};
_Static_assert(sizeof(struct wayland_surface_info) == 40, "VkWaylandSurfaceCreateInfoKHR");

/* VkAllocationCallbacks: the program's, called in its own process. */
struct allocation_callbacks {
    void *user;
    void *(*allocate)(void *user, size_t size, size_t alignment, int scope);
    void *(*reallocate)(void *user, void *p, size_t size, size_t alignment, int scope);
    void (*free)(void *user, void *p);
    void (*internal_allocate)(void *user, size_t size, int type, int scope);
    void (*internal_free)(void *user, size_t size, int type, int scope);
};
#define VK_SYSTEM_ALLOCATION_SCOPE_OBJECT 1

/* xcb's and Xlib's functions, the program's own. */
typedef struct {
    unsigned int sequence;
} xcb_cookie;

struct xcb_geometry_reply {
    uint8_t response_type, depth;
    uint16_t sequence;
    uint32_t length, root;
    int16_t x, y;
    uint16_t width, height, border_width;
    uint8_t pad[2];
};

static struct {
    xcb_cookie (*get_geometry)(void *c, uint32_t drawable);
    struct xcb_geometry_reply *(*get_geometry_reply)(void *c, xcb_cookie cookie, void **error);
    uint32_t (*generate_id)(void *c);
    xcb_cookie (*create_gc)(void *c, uint32_t gc, uint32_t drawable, uint32_t mask, const void *values);
    xcb_cookie (*free_gc)(void *c, uint32_t gc);
    xcb_cookie (*put_image)(void *c, uint8_t format, uint32_t drawable, uint32_t gc, uint16_t width,
                            uint16_t height, int16_t x, int16_t y, uint8_t left_pad, uint8_t depth,
                            uint32_t length, const uint8_t *data);
    int (*flush)(void *c);
    uint32_t (*maximum_request_length)(void *c);
    int (*connection_has_error)(void *c);
    void (*free)(void *p);
    void *(*xlib_connection)(void *display); /* XGetXCBConnection */
} xcb;

/* 0: not looked for; 1: being looked for; 2: found; 3: not there. */
static int xcb_state;

static int load_xcb(void) {
    for (;;) {
        int s = __atomic_load_n(&xcb_state, __ATOMIC_ACQUIRE);
        if (s >= 2) return s == 2;
        int none = 0;
        if (s == 0 && __atomic_compare_exchange_n(&xcb_state, &none, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            break;
        fwe_syscall(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
    }
    int found = 0;
    void *lib = dlopen ? dlopen("libxcb.so.1", RTLD_NOW) : 0;
    if (lib && dlsym) {
#define FIND(field, name) *(void **)&xcb.field = dlsym(lib, name)
        FIND(get_geometry, "xcb_get_geometry");
        FIND(get_geometry_reply, "xcb_get_geometry_reply");
        FIND(generate_id, "xcb_generate_id");
        FIND(create_gc, "xcb_create_gc");
        FIND(free_gc, "xcb_free_gc");
        FIND(put_image, "xcb_put_image");
        FIND(flush, "xcb_flush");
        FIND(maximum_request_length, "xcb_get_maximum_request_length");
        FIND(connection_has_error, "xcb_connection_has_error");
        /* The free of libxcb's malloc, which frees its replies: the
         * program's where it has its own (Chromium's PartitionAlloc,
         * Firefox's jemalloc), found first in the global scope as libxcb's
         * own calls find it; libxcb's handle would find the C library's,
         * which stops the program at a chunk of another allocator. */
        *(void **)&xcb.free = dlsym(RTLD_DEFAULT, "free");
        found = xcb.get_geometry && xcb.get_geometry_reply && xcb.generate_id && xcb.create_gc &&
                xcb.free_gc && xcb.put_image && xcb.flush && xcb.maximum_request_length &&
                xcb.connection_has_error && xcb.free;
        /* Xlib's way to its connection, where the program has Xlib. */
        void *x11 = dlopen("libX11-xcb.so.1", RTLD_NOW);
        if (x11) FIND(xlib_connection, "XGetXCBConnection");
#undef FIND
    }
    __atomic_store_n(&xcb_state, found ? 2 : 3, __ATOMIC_RELEASE);
    return found;
}

/* The X window a surface is of. */
struct window {
    void *connection;
    uint32_t id;
};

static int window_of(uint64_t surface, struct window *w) {
    const uint32_t *platform = (const uint32_t *)(uintptr_t)surface;
    if (!platform || !load_xcb()) return 0;
    if (*platform == VK_ICD_WSI_PLATFORM_XCB) {
        const struct icd_surface_xcb *s = (const void *)platform;
        w->connection = s->connection;
        w->id = s->window;
        return w->connection != 0;
    }
    if (*platform == VK_ICD_WSI_PLATFORM_XLIB && xcb.xlib_connection) {
        const struct icd_surface_xlib *s = (const void *)platform;
        w->connection = xcb.xlib_connection(s->display);
        w->id = (uint32_t)s->window;
        return w->connection != 0;
    }
    return 0;
}

/* The window's size and depth, from the X server. */
struct geometry {
    uint32_t width, height, depth;
};

static int geometry_of(const struct window *w, struct geometry *g) {
    if (xcb.connection_has_error(w->connection)) return 0;
    void *error = 0;
    struct xcb_geometry_reply *r =
        xcb.get_geometry_reply(w->connection, xcb.get_geometry(w->connection, w->id), &error);
    if (error) xcb.free(error);
    if (!r) return 0;
    g->width = r->width;
    g->height = r->height;
    g->depth = r->depth;
    xcb.free(r);
    return 1;
}

/* libwayland-client's functions and interfaces, the program's own. Its
 * requests are made by their opcodes, as its headers' inline functions
 * make them. */
struct wl_interface {
    const char *name;
    int version;
};

static struct {
    void *(*marshal_flags)(void *proxy, uint32_t opcode, const void *interface, uint32_t version,
                           uint32_t flags, ...);
    int (*add_listener)(void *proxy, void (**implementation)(void), void *data);
    void *(*create_wrapper)(void *proxy);
    void (*wrapper_destroy)(void *wrapper);
    void (*set_queue)(void *proxy, void *queue);
    uint32_t (*get_version)(void *proxy);
    void (*destroy)(void *proxy);
    void *(*create_queue)(void *display);
    void (*queue_destroy)(void *queue);
    int (*roundtrip_queue)(void *display, void *queue);
    int (*dispatch_queue)(void *display, void *queue);
    int (*flush)(void *display);
    const struct wl_interface *registry, *shm, *shm_pool, *buffer, *callback;
} wl;

#define WL_MARSHAL_FLAG_DESTROY 1
#define WL_DISPLAY_GET_REGISTRY 1
#define WL_REGISTRY_BIND 0
#define WL_SHM_CREATE_POOL 0
#define WL_SHM_POOL_CREATE_BUFFER 0
#define WL_SHM_POOL_DESTROY 1
#define WL_BUFFER_DESTROY 0
#define WL_SURFACE_ATTACH 1
#define WL_SURFACE_DAMAGE 2
#define WL_SURFACE_FRAME 3
#define WL_SURFACE_COMMIT 6
#define WL_SURFACE_DAMAGE_BUFFER 9
#define WL_SHM_FORMAT_ARGB8888 0
#define WL_SHM_FORMAT_XRGB8888 1

/* 0: not looked for; 1: being looked for; 2: found; 3: not there. */
static int wl_state;

static int load_wayland(void) {
    for (;;) {
        int s = __atomic_load_n(&wl_state, __ATOMIC_ACQUIRE);
        if (s >= 2) return s == 2;
        int none = 0;
        if (s == 0 && __atomic_compare_exchange_n(&wl_state, &none, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            break;
        fwe_syscall(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
    }
    int found = 0;
    void *lib = dlopen ? dlopen("libwayland-client.so.0", RTLD_NOW) : 0;
    if (lib && dlsym) {
#define FIND(field, name) *(void **)&wl.field = dlsym(lib, name)
        FIND(marshal_flags, "wl_proxy_marshal_flags");
        FIND(add_listener, "wl_proxy_add_listener");
        FIND(create_wrapper, "wl_proxy_create_wrapper");
        FIND(wrapper_destroy, "wl_proxy_wrapper_destroy");
        FIND(set_queue, "wl_proxy_set_queue");
        FIND(get_version, "wl_proxy_get_version");
        FIND(destroy, "wl_proxy_destroy");
        FIND(create_queue, "wl_display_create_queue");
        FIND(queue_destroy, "wl_event_queue_destroy");
        FIND(roundtrip_queue, "wl_display_roundtrip_queue");
        FIND(dispatch_queue, "wl_display_dispatch_queue");
        FIND(flush, "wl_display_flush");
        FIND(registry, "wl_registry_interface");
        FIND(shm, "wl_shm_interface");
        FIND(shm_pool, "wl_shm_pool_interface");
        FIND(buffer, "wl_buffer_interface");
        FIND(callback, "wl_callback_interface");
#undef FIND
        found = wl.marshal_flags && wl.add_listener && wl.create_wrapper && wl.wrapper_destroy && wl.set_queue &&
                wl.get_version && wl.destroy && wl.create_queue && wl.queue_destroy && wl.roundtrip_queue &&
                wl.dispatch_queue && wl.flush && wl.registry && wl.shm && wl.shm_pool && wl.buffer && wl.callback;
    }
    __atomic_store_n(&wl_state, found ? 2 : 3, __ATOMIC_RELEASE);
    return found;
}

/* What a surface shows in: an X window, or a Wayland surface. */
struct target {
    int wayland;
    struct window x;
    void *display, *surface;
};

static int target_of(uint64_t surface, struct target *t) {
    const uint32_t *platform = (const uint32_t *)(uintptr_t)surface;
    if (platform && *platform == VK_ICD_WSI_PLATFORM_WAYLAND) {
        const struct icd_surface_wayland *s = (const void *)platform;
        t->wayland = 1;
        t->display = s->display;
        t->surface = s->surface;
        return t->display && t->surface && load_wayland();
    }
    t->wayland = 0;
    return window_of(surface, &t->x);
}

/* Depths whose pixels are 32 bits, as B8G8R8A8 images' are. */
static int depth_shown(uint32_t depth) { return depth == 24 || depth == 32; }

/* A surface of no window, on the instance of physical device `pd`, for the
 * driver to answer a surface's queries: 0 if it could not be made. */
static uint64_t headless(void *pd, void **instance) {
    *instance = fwe_vk_parent(pd);
    struct headless_info info = {VK_STRUCTURE_TYPE_HEADLESS_SURFACE_CREATE_INFO_EXT, 0, 0};
    uint64_t surface = 0;
    if (!*instance || fwe_host_vkCreateHeadlessSurfaceEXT(*instance, &info, 0, &surface) != VK_SUCCESS)
        return 0;
    return surface;
}

/* Write `n` items of `size` bytes from `items` to an enumeration's
 * `count` and `out`, as Vulkan's enumerations do. */
static int32_t enumerate(uint32_t *count, void *out, const void *items, uint32_t n, size_t size) {
    if (!out) {
        *count = n;
        return VK_SUCCESS;
    }
    uint32_t given = *count < n ? *count : n;
    memcpy(out, items, given * size);
    *count = given;
    return given < n ? VK_INCOMPLETE : VK_SUCCESS;
}

/* A surface of the library's, from `allocator` where the program gives one. */
static union icd_surface *new_surface(const struct allocation_callbacks *allocator) {
    if (allocator)
        return allocator->allocate(allocator->user, sizeof(union icd_surface), _Alignof(union icd_surface),
                                   VK_SYSTEM_ALLOCATION_SCOPE_OBJECT);
    return fwe_alloc(sizeof(union icd_surface));
}

static int32_t create_xcb_surface(void *instance, const void *info, const void *allocator, uint64_t *surface) {
    (void)instance;
    const struct xcb_surface_info *i = info;
    union icd_surface *s = new_surface(allocator);
    if (!s) return VK_ERROR_OUT_OF_HOST_MEMORY;
    s->xcb = (struct icd_surface_xcb){VK_ICD_WSI_PLATFORM_XCB, i->connection, i->window};
    *surface = (uint64_t)(uintptr_t)s;
    return VK_SUCCESS;
}

static int32_t create_xlib_surface(void *instance, const void *info, const void *allocator, uint64_t *surface) {
    (void)instance;
    const struct xlib_surface_info *i = info;
    union icd_surface *s = new_surface(allocator);
    if (!s) return VK_ERROR_OUT_OF_HOST_MEMORY;
    s->xlib = (struct icd_surface_xlib){VK_ICD_WSI_PLATFORM_XLIB, i->display, i->window};
    *surface = (uint64_t)(uintptr_t)s;
    return VK_SUCCESS;
}

static int32_t create_wayland_surface(void *instance, const void *info, const void *allocator, uint64_t *surface) {
    (void)instance;
    const struct wayland_surface_info *i = info;
    union icd_surface *s = new_surface(allocator);
    if (!s) return VK_ERROR_OUT_OF_HOST_MEMORY;
    s->wayland = (struct icd_surface_wayland){VK_ICD_WSI_PLATFORM_WAYLAND, i->display, i->surface};
    *surface = (uint64_t)(uintptr_t)s;
    return VK_SUCCESS;
}

void fwe_wsi_vkDestroySurfaceKHR(void *instance, uint64_t surface, void *allocator) {
    (void)instance;
    void *s = (void *)(uintptr_t)surface;
    const struct allocation_callbacks *a = allocator;
    if (!s) return;
    if (a)
        a->free(a->user, s);
    else
        fwe_free(s, sizeof(union icd_surface));
}

int32_t fwe_wsi_vkGetPhysicalDeviceSurfaceSupportKHR(void *pd, uint32_t family, uint64_t surface, void *supported) {
    (void)pd, (void)family;
    struct target t;
    struct geometry g;
    int ok = target_of(surface, &t);
    *(uint32_t *)supported = ok && (t.wayland || (geometry_of(&t.x, &g) && depth_shown(g.depth)));
    return VK_SUCCESS;
}

static int32_t capabilities(void *pd, uint64_t surface, struct surface_capabilities *caps) {
    struct target t;
    struct geometry g;
    if (!target_of(surface, &t) || (!t.wayland && !geometry_of(&t.x, &g))) return VK_ERROR_SURFACE_LOST_KHR;
    void *instance;
    uint64_t h = headless(pd, &instance);
    if (!h) return VK_ERROR_INITIALIZATION_FAILED;
    int32_t r = fwe_host_vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, h, caps);
    fwe_host_vkDestroySurfaceKHR(instance, h, 0);
    if (r != VK_SUCCESS) return r;
    if (t.wayland) {
        /* A Wayland surface's size is its swapchain's; the compositor
         * blends with premultiplied alpha. */
        caps->current_extent = (struct extent){~0u, ~0u};
        caps->min_image_extent = (struct extent){1, 1};
        caps->supported_composite_alpha =
            VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR | VK_COMPOSITE_ALPHA_PRE_MULTIPLIED_BIT_KHR;
        return VK_SUCCESS;
    }
    /* An X window's images are its size, as Linux's drivers have them. */
    struct extent e = {g.width, g.height};
    caps->current_extent = caps->min_image_extent = caps->max_image_extent = e;
    return VK_SUCCESS;
}

int32_t fwe_wsi_vkGetPhysicalDeviceSurfaceCapabilitiesKHR(void *pd, uint64_t surface, void *caps) {
    return capabilities(pd, surface, caps);
}

int32_t fwe_wsi_vkGetPhysicalDeviceSurfaceCapabilities2KHR(void *pd, void *info, void *caps) {
    const struct surface_info2 *i = info;
    return capabilities(pd, i->surface, &((struct surface_capabilities2 *)caps)->caps);
}

/* The formats the window shows (32-bit pixels, blue first: X's) that the
 * driver's swapchains have: up to 2. */
static int32_t formats(void *pd, uint64_t surface, struct surface_format *out, uint32_t *n) {
    struct target t;
    if (!target_of(surface, &t)) return VK_ERROR_SURFACE_LOST_KHR;
    void *instance;
    uint64_t h = headless(pd, &instance);
    if (!h) return VK_ERROR_INITIALIZATION_FAILED;
    struct surface_format host[64];
    uint32_t count = 64;
    int32_t r = fwe_host_vkGetPhysicalDeviceSurfaceFormatsKHR(pd, h, &count, host);
    fwe_host_vkDestroySurfaceKHR(instance, h, 0);
    if (r < 0) return r;
    *n = 0;
    for (uint32_t i = 0; i < count; i++) {
        int shown = host[i].format == VK_FORMAT_B8G8R8A8_UNORM || host[i].format == VK_FORMAT_B8G8R8A8_SRGB;
        if (shown && host[i].color_space == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR && *n < 2) out[(*n)++] = host[i];
    }
    return VK_SUCCESS;
}

int32_t fwe_wsi_vkGetPhysicalDeviceSurfaceFormatsKHR(void *pd, uint64_t surface, void *count, void *out) {
    struct surface_format list[2];
    uint32_t n;
    int32_t r = formats(pd, surface, list, &n);
    return r != VK_SUCCESS ? r : enumerate(count, out, list, n, sizeof list[0]);
}

int32_t fwe_wsi_vkGetPhysicalDeviceSurfaceFormats2KHR(void *pd, void *info, void *count, void *out) {
    struct surface_format list[2];
    uint32_t n;
    int32_t r = formats(pd, ((const struct surface_info2 *)info)->surface, list, &n);
    if (r != VK_SUCCESS) return r;
    if (!out) return enumerate(count, 0, 0, n, 0);
    uint32_t *c = count, given = *c < n ? *c : n;
    for (uint32_t i = 0; i < given; i++) ((struct surface_format2 *)out)[i].format = list[i];
    *c = given;
    return given < n ? VK_INCOMPLETE : VK_SUCCESS;
}

int32_t fwe_wsi_vkGetPhysicalDeviceSurfacePresentModesKHR(void *pd, uint64_t surface, void *count, void *out) {
    struct target t;
    if (!target_of(surface, &t)) return VK_ERROR_SURFACE_LOST_KHR;
    void *instance;
    uint64_t h = headless(pd, &instance);
    if (!h) return VK_ERROR_INITIALIZATION_FAILED;
    uint32_t host[16], n = 16, modes[16], given = 0;
    int32_t r = fwe_host_vkGetPhysicalDeviceSurfacePresentModesKHR(pd, h, &n, host);
    fwe_host_vkDestroySurfaceKHR(instance, h, 0);
    if (r < 0) return r;
    /* Immediate, mailbox, FIFO and relaxed FIFO: those of a window. */
    for (uint32_t i = 0; i < n; i++)
        if (host[i] <= VK_PRESENT_MODE_FIFO_RELAXED_KHR) modes[given++] = host[i];
    return enumerate(count, out, modes, given, sizeof modes[0]);
}

int32_t fwe_wsi_vkGetDeviceGroupSurfacePresentModesKHR(void *device, uint64_t surface, void *modes) {
    (void)device, (void)surface;
    *(uint32_t *)modes = VK_DEVICE_GROUP_PRESENT_MODE_LOCAL_BIT_KHR;
    return VK_SUCCESS;
}

int32_t fwe_wsi_vkGetPhysicalDevicePresentRectanglesKHR(void *pd, uint64_t surface, void *count, void *out) {
    (void)pd;
    struct target t;
    struct geometry g;
    if (!target_of(surface, &t)) return VK_ERROR_SURFACE_LOST_KHR;
    /* A Wayland surface's is whatever its swapchain's size is. */
    struct rect2d whole = {0, 0, {~0u, ~0u}};
    if (!t.wayland) {
        if (!geometry_of(&t.x, &g)) return VK_ERROR_SURFACE_LOST_KHR;
        whole.extent = (struct extent){g.width, g.height};
    }
    return enumerate(count, out, &whole, 1, sizeof whole);
}

/* A Wayland surface's buffer: its object, and whether the compositor
 * holds it (attached and not yet released). */
#define WAYLAND_BUFFERS 3
struct wayland_buffer {
    void *buffer;
    int busy;
};

/* A swapchain's own: the window it shows in, the memory its frames are
 * read to, and the commands that copy each image there. */
struct chain {
    struct chain *next;
    size_t size; /* of this allocation */
    uint64_t swapchain;
    void *device, *instance;
    uint64_t surface; /* of no window, the swapchain's */
    struct target target;
    struct window window;
    uint32_t gc, depth;
    /* A Wayland surface's: the library's event queue, its wrappers of the
     * display and the surface on it, wl_shm, and the buffers' pool and
     * memory; the frame callback awaited, in a FIFO mode. */
    void *queue, *display, *surface_on_queue, *registry, *shm, *shm_pool, *frame;
    uint8_t *shared;
    uint64_t shared_size;
    int memfd, fifo;
    uint32_t wl_format;
    struct wayland_buffer buffers[WAYLAND_BUFFERS];
    struct extent extent;
    /* The frame's memory, mapped. */
    uint64_t buffer, memory;
    uint8_t *pixels;
    int coherent;
    uint64_t fence;
    /* The copies, made for the family of the queue presenting. */
    uint64_t pool;
    uint32_t family;
    uint32_t image_count;
    uint64_t *images;
    void **copies;
};

static struct chain *chains;
static int chains_lock;

static void lock(void) {
    while (__atomic_exchange_n(&chains_lock, 1, __ATOMIC_ACQUIRE))
        fwe_syscall(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
}

static void unlock(void) { __atomic_store_n(&chains_lock, 0, __ATOMIC_RELEASE); }

static struct chain *find_chain(uint64_t swapchain, int take) {
    lock();
    struct chain **at = &chains;
    while (*at && (*at)->swapchain != swapchain) at = &(*at)->next;
    struct chain *c = *at;
    if (c && take) *at = c->next;
    unlock();
    return c;
}

/* A memory type of `bits` the process reads well: host-visible, coherent
 * and cached if there is one, then coherent, then any host-visible. */
static int read_memory_type(void *pd, uint32_t bits, int *coherent) {
    struct memory_properties props;
    fwe_host_vkGetPhysicalDeviceMemoryProperties(pd, &props);
    const uint32_t wants[3] = {
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT,
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT,
    };
    for (int w = 0; w < 3; w++)
        for (uint32_t i = 0; i < props.type_count && i < 32; i++)
            if ((bits >> i & 1) && (props.types[i].flags & wants[w]) == wants[w]) {
                *coherent = (props.types[i].flags & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT) != 0;
                return (int)i;
            }
    return -1;
}

static void destroy_wayland(struct chain *c);

static void destroy_chain(struct chain *c) {
    void *d = c->device;
    if (c->target.wayland) destroy_wayland(c);
    if (c->pool) fwe_host_vkDestroyCommandPool(d, c->pool, 0);
    if (c->fence) fwe_host_vkDestroyFence(d, c->fence, 0);
    if (c->pixels) fwe_host_vkUnmapMemory(d, c->memory);
    if (c->buffer) fwe_host_vkDestroyBuffer(d, c->buffer, 0);
    if (c->memory) fwe_host_vkFreeMemory(d, c->memory, 0);
    if (c->swapchain) fwe_host_vkDestroySwapchainKHR(d, c->swapchain, 0);
    if (c->surface) fwe_host_vkDestroySurfaceKHR(c->instance, c->surface, 0);
    if (c->gc) {
        xcb.free_gc(c->window.connection, c->gc);
        xcb.flush(c->window.connection);
    }
    fwe_free(c, c->size);
}

static int same(const char *a, const char *b);

static void registry_global(void *data, void *registry, uint32_t name, const char *interface, uint32_t version) {
    (void)version;
    struct chain *c = data;
    if (!c->shm && same(interface, "wl_shm"))
        c->shm = wl.marshal_flags(registry, WL_REGISTRY_BIND, wl.shm, 1, 0, name, wl.shm->name, 1u, (void *)0);
}

static void registry_global_remove(void *data, void *registry, uint32_t name) { (void)data, (void)registry, (void)name; }

static void (*registry_listener[2])(void) = {(void (*)(void))registry_global, (void (*)(void))registry_global_remove};

static void buffer_released(void *data, void *buffer) {
    (void)buffer;
    ((struct wayland_buffer *)data)->busy = 0;
}

static void (*buffer_listener[1])(void) = {(void (*)(void))buffer_released};

static void frame_done(void *data, void *callback, uint32_t time) {
    (void)time;
    struct chain *c = data;
    wl.destroy(callback);
    c->frame = 0;
}

static void (*frame_listener[1])(void) = {(void (*)(void))frame_done};

/* A Wayland surface's chain: its queue, wl_shm, and the buffers its frames
 * are copied to, in a memfd the compositor maps. */
static int32_t wayland_chain(struct chain *c, uint32_t composite_alpha, uint32_t present_mode) {
    void *display = c->target.display;
    c->memfd = -1;
    c->fifo = present_mode >= VK_PRESENT_MODE_FIFO_KHR;
    c->wl_format = composite_alpha == VK_COMPOSITE_ALPHA_PRE_MULTIPLIED_BIT_KHR ? WL_SHM_FORMAT_ARGB8888
                                                                                : WL_SHM_FORMAT_XRGB8888;
    if (!(c->queue = wl.create_queue(display))) return VK_ERROR_OUT_OF_HOST_MEMORY;
    if (!(c->display = wl.create_wrapper(display))) return VK_ERROR_OUT_OF_HOST_MEMORY;
    wl.set_queue(c->display, c->queue);
    c->registry = wl.marshal_flags(c->display, WL_DISPLAY_GET_REGISTRY, wl.registry, wl.get_version(c->display), 0,
                                   (void *)0);
    if (!c->registry) return VK_ERROR_OUT_OF_HOST_MEMORY;
    wl.add_listener(c->registry, registry_listener, c);
    if (wl.roundtrip_queue(display, c->queue) < 0 || !c->shm) return VK_ERROR_SURFACE_LOST_KHR;
    if (!(c->surface_on_queue = wl.create_wrapper(c->target.surface))) return VK_ERROR_OUT_OF_HOST_MEMORY;
    wl.set_queue(c->surface_on_queue, c->queue);
    uint64_t frame = (uint64_t)c->extent.width * c->extent.height * 4;
    c->shared_size = frame * WAYLAND_BUFFERS;
    if (c->shared_size > 0x7fffffff) return VK_ERROR_OUT_OF_HOST_MEMORY;
    long fd = fwe_syscall(SYS_memfd_create, (long)"fwe-vulkan-frames", MFD_CLOEXEC, 0, 0, 0, 0);
    if (fd < 0) return VK_ERROR_OUT_OF_HOST_MEMORY;
    c->memfd = (int)fd;
    if (fwe_syscall(SYS_ftruncate, fd, (long)c->shared_size, 0, 0, 0, 0) < 0) return VK_ERROR_OUT_OF_HOST_MEMORY;
    long at = fwe_syscall(SYS_mmap, 0, (long)c->shared_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (at < 0 && at > -4096) return VK_ERROR_OUT_OF_HOST_MEMORY;
    c->shared = (uint8_t *)at;
    c->shm_pool = wl.marshal_flags(c->shm, WL_SHM_CREATE_POOL, wl.shm_pool, wl.get_version(c->shm), 0, (void *)0,
                                   c->memfd, (int32_t)c->shared_size);
    if (!c->shm_pool) return VK_ERROR_OUT_OF_HOST_MEMORY;
    for (uint32_t i = 0; i < WAYLAND_BUFFERS; i++) {
        void *b = wl.marshal_flags(c->shm_pool, WL_SHM_POOL_CREATE_BUFFER, wl.buffer, wl.get_version(c->shm_pool), 0,
                                   (void *)0, (int32_t)(i * frame), (int32_t)c->extent.width,
                                   (int32_t)c->extent.height, (int32_t)(c->extent.width * 4), c->wl_format);
        if (!b) return VK_ERROR_OUT_OF_HOST_MEMORY;
        c->buffers[i].buffer = b;
        wl.add_listener(b, buffer_listener, &c->buffers[i]);
    }
    wl.flush(display);
    return VK_SUCCESS;
}

static void destroy_wayland(struct chain *c) {
    if (c->frame) wl.destroy(c->frame);
    for (uint32_t i = 0; i < WAYLAND_BUFFERS; i++)
        if (c->buffers[i].buffer)
            wl.marshal_flags(c->buffers[i].buffer, WL_BUFFER_DESTROY, (void *)0,
                             wl.get_version(c->buffers[i].buffer), WL_MARSHAL_FLAG_DESTROY);
    if (c->shm_pool)
        wl.marshal_flags(c->shm_pool, WL_SHM_POOL_DESTROY, (void *)0, wl.get_version(c->shm_pool),
                         WL_MARSHAL_FLAG_DESTROY);
    if (c->shm) wl.destroy(c->shm);
    if (c->registry) wl.destroy(c->registry);
    if (c->surface_on_queue) wl.wrapper_destroy(c->surface_on_queue);
    if (c->display) wl.wrapper_destroy(c->display);
    if (c->queue) {
        wl.flush(c->target.display);
        wl.queue_destroy(c->queue);
    }
    if (c->shared) fwe_syscall(SYS_munmap, (long)c->shared, (long)c->shared_size, 0, 0, 0, 0);
    if (c->memfd >= 0) fwe_syscall(SYS_close, c->memfd, 0, 0, 0, 0, 0);
}

/* Show the frame's pixels on a Wayland surface: in a buffer the
 * compositor has released, attached and committed; in a FIFO mode, once
 * the last frame's callback has come. */
static int32_t show_wayland(struct chain *c) {
    void *display = c->target.display;
    while (c->fifo && c->frame)
        if (wl.dispatch_queue(display, c->queue) < 0) return VK_ERROR_SURFACE_LOST_KHR;
    int b = -1;
    for (;;) {
        for (int i = 0; i < WAYLAND_BUFFERS && b < 0; i++)
            if (!c->buffers[i].busy) b = i;
        if (b >= 0) break;
        if (wl.dispatch_queue(display, c->queue) < 0) return VK_ERROR_SURFACE_LOST_KHR;
    }
    uint64_t frame = (uint64_t)c->extent.width * c->extent.height * 4;
    memcpy(c->shared + (uint64_t)b * frame, c->pixels, frame);
    c->buffers[b].busy = 1;
    void *surface = c->surface_on_queue;
    uint32_t version = wl.get_version(surface);
    wl.marshal_flags(surface, WL_SURFACE_ATTACH, (void *)0, version, 0, c->buffers[b].buffer, 0, 0);
    wl.marshal_flags(surface, version >= 4 ? WL_SURFACE_DAMAGE_BUFFER : WL_SURFACE_DAMAGE, (void *)0, version, 0, 0, 0,
                     0x7fffffff, 0x7fffffff);
    if (c->fifo) {
        c->frame = wl.marshal_flags(surface, WL_SURFACE_FRAME, wl.callback, version, 0, (void *)0);
        if (c->frame) wl.add_listener(c->frame, frame_listener, c);
    }
    wl.marshal_flags(surface, WL_SURFACE_COMMIT, (void *)0, version, 0);
    wl.flush(display);
    return VK_SUCCESS;
}

/* The memory a frame is read to, and the fence its copy signals. */
static int32_t frame_memory(struct chain *c, void *pd) {
    void *d = c->device;
    struct buffer_info bi = {VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, 0, 0, (uint64_t)c->extent.width * c->extent.height * 4,
                             VK_BUFFER_USAGE_TRANSFER_DST_BIT, 0, 0, 0};
    int32_t r = fwe_host_vkCreateBuffer(d, &bi, 0, &c->buffer);
    if (r != VK_SUCCESS) return r;
    struct memory_requirements req;
    fwe_host_vkGetBufferMemoryRequirements(d, c->buffer, &req);
    int type = read_memory_type(pd, req.type_bits, &c->coherent);
    if (type < 0) return VK_ERROR_INITIALIZATION_FAILED;
    struct allocate_info ai = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, 0, req.size, (uint32_t)type};
    if ((r = fwe_host_vkAllocateMemory(d, &ai, 0, &c->memory)) != VK_SUCCESS) return r;
    if ((r = fwe_host_vkBindBufferMemory(d, c->buffer, c->memory, 0)) != VK_SUCCESS) return r;
    void *at = 0;
    if ((r = fwe_host_vkMapMemory(d, c->memory, 0, ~0ull, 0, &at)) != VK_SUCCESS) return r;
    c->pixels = at;
    struct fence_info fi = {VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, 0, 0};
    return fwe_host_vkCreateFence(d, &fi, 0, &c->fence);
}

int32_t fwe_wsi_vkCreateSwapchainKHR(void *device, void *info, void *allocator, void *out) {
    (void)allocator;
    const struct swapchain_info *given = info;
    struct target t;
    struct geometry g = {0, 0, 0};
    if (!target_of(given->surface, &t)) return VK_ERROR_SURFACE_LOST_KHR;
    if (!t.wayland && !geometry_of(&t.x, &g)) return VK_ERROR_SURFACE_LOST_KHR;
    if (!t.wayland && !depth_shown(g.depth)) return VK_ERROR_INITIALIZATION_FAILED;
    if (given->image_format != VK_FORMAT_B8G8R8A8_UNORM && given->image_format != VK_FORMAT_B8G8R8A8_SRGB)
        return VK_ERROR_FORMAT_NOT_SUPPORTED;
    void *pd = fwe_vk_parent(device);
    if (!pd) return VK_ERROR_INITIALIZATION_FAILED;
    void *instance;
    uint64_t surface = headless(pd, &instance);
    if (!surface) return VK_ERROR_INITIALIZATION_FAILED;
    /* On its own surface, so no swapchain of the driver's is retired by
     * it: the program's old one stays the program's to destroy. */
    struct swapchain_info host = *given;
    host.surface = surface;
    host.old_swapchain = 0;
    host.image_usage |= VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
    uint64_t swapchain = 0;
    int32_t r = fwe_host_vkCreateSwapchainKHR(device, &host, 0, &swapchain);
    if (r != VK_SUCCESS) {
        fwe_host_vkDestroySurfaceKHR(instance, surface, 0);
        return r;
    }
    uint32_t n = 0;
    fwe_host_vkGetSwapchainImagesKHR(device, swapchain, &n, 0);
    size_t size = sizeof(struct chain) + n * (sizeof(uint64_t) + sizeof(void *));
    struct chain *c = fwe_alloc(size);
    if (!c) {
        fwe_host_vkDestroySwapchainKHR(device, swapchain, 0);
        fwe_host_vkDestroySurfaceKHR(instance, surface, 0);
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    c->size = size;
    c->memfd = -1;
    c->swapchain = swapchain;
    c->device = device;
    c->instance = instance;
    c->surface = surface;
    c->target = t;
    c->window = t.x;
    c->depth = g.depth;
    c->extent = given->image_extent;
    c->image_count = n;
    c->images = (uint64_t *)(c + 1);
    c->copies = (void **)(c->images + n);
    r = fwe_host_vkGetSwapchainImagesKHR(device, swapchain, &c->image_count, c->images);
    if (r == VK_SUCCESS) r = frame_memory(c, pd);
    if (r == VK_SUCCESS && t.wayland) r = wayland_chain(c, given->composite_alpha, given->present_mode);
    if (r != VK_SUCCESS) {
        destroy_chain(c);
        return r;
    }
    if (!t.wayland) {
        c->gc = xcb.generate_id(t.x.connection);
        xcb.create_gc(t.x.connection, c->gc, t.x.id, 0, 0);
    }
    lock();
    c->next = chains;
    chains = c;
    unlock();
    *(uint64_t *)out = swapchain;
    return VK_SUCCESS;
}

void fwe_wsi_vkDestroySwapchainKHR(void *device, uint64_t swapchain, void *allocator) {
    (void)allocator;
    if (!swapchain) return;
    struct chain *c = find_chain(swapchain, 1);
    if (c)
        destroy_chain(c);
    else
        fwe_host_vkDestroySwapchainKHR(device, swapchain, 0);
}

/* Record the copy of image `i` to the frame's memory. */
static int32_t record(struct chain *c, uint32_t i) {
    void *cb = c->copies[i];
    struct begin_info bi = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, 0, 0, 0};
    int32_t r = fwe_host_vkBeginCommandBuffer(cb, &bi);
    if (r != VK_SUCCESS) return r;
    struct subresource_range color = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
    struct image_barrier to_copy = {VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, 0, 0, VK_ACCESS_TRANSFER_READ_BIT,
                                    VK_IMAGE_LAYOUT_PRESENT_SRC_KHR, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                                    VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, c->images[i], color};
    fwe_host_vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, 0,
                                  0, 0, 1, &to_copy);
    struct buffer_image_copy region = {0, 0, 0, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {0, 0, 0},
                                       {c->extent.width, c->extent.height, 1}};
    fwe_host_vkCmdCopyImageToBuffer(cb, c->images[i], VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, c->buffer, 1, &region);
    struct image_barrier back = {VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, 0, VK_ACCESS_TRANSFER_READ_BIT, 0,
                                 VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR,
                                 VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED, c->images[i], color};
    struct buffer_barrier to_host = {VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER, 0, VK_ACCESS_TRANSFER_WRITE_BIT,
                                     VK_ACCESS_HOST_READ_BIT, VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                                     c->buffer, 0, ~0ull};
    fwe_host_vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                  VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT | VK_PIPELINE_STAGE_HOST_BIT, 0, 0, 0, 1,
                                  &to_host, 1, &back);
    return fwe_host_vkEndCommandBuffer(cb);
}

/* The copies, for queues of `family`: made (and recorded) the first time
 * a queue of it presents. */
static int32_t copies_for(struct chain *c, uint32_t family) {
    if (c->pool && c->family == family) return VK_SUCCESS;
    if (c->pool) fwe_host_vkDestroyCommandPool(c->device, c->pool, 0);
    c->pool = 0;
    struct pool_info pi = {VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, 0, 0, family};
    int32_t r = fwe_host_vkCreateCommandPool(c->device, &pi, 0, &c->pool);
    if (r != VK_SUCCESS) return r;
    c->family = family;
    struct command_buffers_info ai = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, 0, c->pool, 0, c->image_count};
    if ((r = fwe_host_vkAllocateCommandBuffers(c->device, &ai, c->copies)) != VK_SUCCESS) return r;
    for (uint32_t i = 0; i < c->image_count; i++)
        if ((r = record(c, i)) != VK_SUCCESS) return r;
    return VK_SUCCESS;
}

/* Put the frame's pixels in the window, in requests the server takes. */
static void show(struct chain *c) {
    void *x = c->window.connection;
    uint32_t stride = c->extent.width * 4;
    uint64_t most = (uint64_t)xcb.maximum_request_length(x) * 4;
    uint32_t rows = most > 24 + stride ? (uint32_t)((most - 24) / stride) : 1;
    for (uint32_t y = 0; y < c->extent.height; y += rows) {
        uint32_t n = c->extent.height - y < rows ? c->extent.height - y : rows;
        xcb.put_image(x, 2 /* ZPixmap */, c->window.id, c->gc, (uint16_t)c->extent.width, (uint16_t)n, 0,
                      (int16_t)y, 0, (uint8_t)c->depth, n * stride, c->pixels + (uint64_t)y * stride);
    }
    xcb.flush(x);
}

/* Present image `index` of `c` on `queue`, after `waits` (its semaphores). */
static int32_t present_one(void *queue, struct chain *c, uint32_t index, const struct present_info *p, int waits) {
    if (index >= c->image_count) return VK_ERROR_OUT_OF_DATE_KHR;
    int32_t r = copies_for(c, fwe_vk_queue_family(queue));
    if (r != VK_SUCCESS) return r;
    uint32_t count = waits ? p->wait_count : 0;
    uint32_t stages[count ? count : 1];
    for (uint32_t i = 0; i < count; i++) stages[i] = VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
    struct submit_info si = {VK_STRUCTURE_TYPE_SUBMIT_INFO, 0, count, count ? p->waits : 0, stages, 1,
                             &c->copies[index], 0, 0};
    if ((r = fwe_host_vkQueueSubmit(queue, 1, &si, c->fence)) != VK_SUCCESS) return r;
    r = fwe_host_vkWaitForFences(c->device, 1, &c->fence, 1, ~0ull);
    fwe_host_vkResetFences(c->device, 1, &c->fence);
    if (r != VK_SUCCESS) return r;
    if (!c->coherent) {
        struct mapped_range range = {VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE, 0, c->memory, 0, ~0ull};
        fwe_host_vkInvalidateMappedMemoryRanges(c->device, 1, &range);
    }
    if (c->target.wayland) {
        if ((r = show_wayland(c)) != VK_SUCCESS) return r;
    } else {
        show(c);
    }
    /* The image back to the driver's swapchain, to be acquired again. */
    int32_t presented = VK_SUCCESS;
    struct present_info hp = {VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, 0, 0, 0, 1, &c->swapchain, &index, &presented};
    r = fwe_host_vkQueuePresentKHR(queue, &hp);
    if (r < 0 || c->target.wayland) return r;
    struct geometry g;
    if (!geometry_of(&c->window, &g)) return VK_ERROR_SURFACE_LOST_KHR;
    if (g.width != c->extent.width || g.height != c->extent.height) return VK_SUBOPTIMAL_KHR;
    return r;
}

int32_t fwe_wsi_vkQueuePresentKHR(void *queue, void *info) {
    const struct present_info *p = info;
    int32_t all = VK_SUCCESS;
    for (uint32_t i = 0; i < p->swapchain_count; i++) {
        struct chain *c = find_chain(p->swapchains[i], 0);
        int32_t r = c ? present_one(queue, c, p->image_indices[i], p, i == 0) : VK_ERROR_SURFACE_LOST_KHR;
        if (p->results) p->results[i] = r;
        if (r < 0 && all >= 0)
            all = r;
        else if (r == VK_SUBOPTIMAL_KHR && all == VK_SUCCESS)
            all = r;
    }
    return all;
}

/* Presentation support of an X connection's visual: the window systems'
 * queries of no surface. */
static uint32_t xcb_presentation_support(void *pd, uint32_t family, void *connection, uint32_t visual) {
    (void)pd, (void)family, (void)connection, (void)visual;
    return 1;
}

static uint32_t xlib_presentation_support(void *pd, uint32_t family, void *display, unsigned long visual) {
    (void)pd, (void)family, (void)display, (void)visual;
    return 1;
}

static uint32_t wayland_presentation_support(void *pd, uint32_t family, void *display) {
    (void)pd, (void)family, (void)display;
    return load_wayland();
}

static int same(const char *a, const char *b) {
    while (*a && *a == *b) a++, b++;
    return *a == *b;
}

fwe_vk_fn fwe_wsi_physical_device_proc(const char *name) {
    if (same(name, "vkGetPhysicalDeviceXcbPresentationSupportKHR")) return (fwe_vk_fn)xcb_presentation_support;
    if (same(name, "vkGetPhysicalDeviceXlibPresentationSupportKHR")) return (fwe_vk_fn)xlib_presentation_support;
    if (same(name, "vkGetPhysicalDeviceWaylandPresentationSupportKHR"))
        return (fwe_vk_fn)wayland_presentation_support;
    return 0;
}

fwe_vk_fn fwe_wsi_instance_proc(const char *name) {
    if (same(name, "vkCreateXcbSurfaceKHR")) return (fwe_vk_fn)create_xcb_surface;
    if (same(name, "vkCreateXlibSurfaceKHR")) return (fwe_vk_fn)create_xlib_surface;
    if (same(name, "vkCreateWaylandSurfaceKHR")) return (fwe_vk_fn)create_wayland_surface;
    return fwe_wsi_physical_device_proc(name);
}
