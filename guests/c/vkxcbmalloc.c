/* fwe's Vulkan driver in a program with its own malloc (as Chromium's
 * PartitionAlloc and Firefox's jemalloc are): the replies libxcb makes
 * with the program's malloc, for the X window of a Vulkan surface, are
 * freed with the program's free, never the C library's (musl's free
 * stops a program at a chunk not its own). The program's allocator gives
 * chunks whose header musl's free refuses, counts what it frees, and the
 * program prints what the surface's queries found.
 *
 * Built freestanding against musl's shared library, run in an Alpine root
 * with its loader and libxcb on an X display. */
int printf(const char *fmt, ...);
void *dlopen(const char *path, int flags);
void *dlsym(void *lib, const char *name);
char *dlerror(void);
void *memcpy(void *d, const void *s, unsigned long n);
void *memset(void *d, int c, unsigned long n);

#define RTLD_NOW 2

typedef unsigned long size_t;
typedef unsigned long u64;
typedef unsigned u32;

/* The program's allocator: chunks from an arena, never reused, each
 * after a header of its size, a mark, and bytes musl's free takes for a
 * chunk of another allocator's. */
#define ARENA (64ul << 20)
#define MARK 0x6677656du
static _Alignas(16) unsigned char arena[ARENA];
static size_t used;
static size_t freed_ours, freed_foreign;

struct header {
    size_t size;
    u32 mark;
    unsigned char refused[4];
};

static void *take(size_t size, size_t align) {
    if (align < 16) align = 16;
    for (;;) {
        size_t at = __atomic_load_n(&used, __ATOMIC_RELAXED);
        size_t p = (at + sizeof(struct header) + align - 1) & ~(align - 1);
        size_t end = p + size;
        if (end > ARENA) return 0;
        if (__atomic_compare_exchange_n(&used, &at, end, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            struct header *h = (struct header *)(arena + p) - 1;
            h->size = size;
            h->mark = MARK;
            memset(h->refused, 0xff, sizeof h->refused);
            return arena + p;
        }
    }
}

static struct header *ours(void *p) {
    unsigned char *c = p;
    if (c < arena + sizeof(struct header) || c >= arena + ARENA) return 0;
    struct header *h = (struct header *)c - 1;
    return h->mark == MARK ? h : 0;
}

void *malloc(size_t n) { return take(n, 16); }

void *calloc(size_t k, size_t n) {
    if (n && k > (size_t)-1 / n) return 0;
    void *p = take(k * n, 16);
    if (p) memset(p, 0, k * n);
    return p;
}

void free(void *p) {
    if (!p) return;
    if (ours(p))
        __atomic_add_fetch(&freed_ours, 1, __ATOMIC_RELAXED);
    else
        __atomic_add_fetch(&freed_foreign, 1, __ATOMIC_RELAXED);
}

void *realloc(void *p, size_t n) {
    void *q = take(n, 16);
    struct header *h = p ? ours(p) : 0;
    if (q && h) memcpy(q, p, h->size < n ? h->size : n);
    if (p) free(p);
    return q;
}

void *aligned_alloc(size_t align, size_t n) { return take(n, align); }
void *memalign(size_t align, size_t n) { return take(n, align); }

int posix_memalign(void **out, size_t align, size_t n) {
    void *p = take(n, align);
    if (!p) return 12;
    *out = p;
    return 0;
}

size_t malloc_usable_size(void *p) {
    struct header *h = ours(p);
    return h ? h->size : 0;
}

typedef void (*vk_fn)(void);
static vk_fn (*gipa)(void *, const char *);
static void *instance;
#define FN(type, name) ((type)gipa(instance, name))

struct app_info {
    u32 type;
    const void *next;
    const char *name;
    u32 version;
    const char *engine;
    u32 engine_version, api;
};
struct instance_info {
    u32 type;
    const void *next;
    u32 flags;
    const struct app_info *app;
    u32 layers;
    const char *const *layer_names;
    u32 extensions;
    const char *const *extension_names;
};
struct xcb_surface_info {
    u32 type;
    const void *next;
    u32 flags;
    void *connection;
    u32 window;
};
struct capabilities {
    u32 min_images, max_images, width, height, f[9];
};

/* libxcb's screen, as far as the window needs it. */
struct xcb_screen {
    u32 root, colormap, white, black, masks;
    unsigned short width, height, mm_width, mm_height, min_maps, max_maps;
    u32 visual;
    unsigned char backing, save_unders, depth, depths;
};
struct xcb_screen_iterator {
    struct xcb_screen *data;
    int rem, index;
};

int main(void) {
    void *xcb = dlopen("libxcb.so.1", RTLD_NOW);
    void *lib = dlopen("libvulkan.so.1", RTLD_NOW);
    if (!xcb || !lib) {
        printf("libraries: %s\n", dlerror());
        return 1;
    }
    void *(*xconnect)(const char *, int *) = (void *(*)(const char *, int *))dlsym(xcb, "xcb_connect");
    int (*has_error)(void *) = (int (*)(void *))dlsym(xcb, "xcb_connection_has_error");
    const void *(*setup)(void *) = (const void *(*)(void *))dlsym(xcb, "xcb_get_setup");
    struct xcb_screen_iterator (*roots)(const void *) =
        (struct xcb_screen_iterator(*)(const void *))dlsym(xcb, "xcb_setup_roots_iterator");
    u32 (*generate_id)(void *) = (u32(*)(void *))dlsym(xcb, "xcb_generate_id");
    u32 (*create_window)(void *, unsigned char, u32, u32, short, short, unsigned short, unsigned short,
                         unsigned short, unsigned short, u32, u32, const void *) =
        (u32(*)(void *, unsigned char, u32, u32, short, short, unsigned short, unsigned short, unsigned short,
                unsigned short, u32, u32, const void *))dlsym(xcb, "xcb_create_window");
    u32 (*map_window)(void *, u32) = (u32(*)(void *, u32))dlsym(xcb, "xcb_map_window");
    int (*flush)(void *) = (int (*)(void *))dlsym(xcb, "xcb_flush");
    void *c = xconnect(0, 0);
    if (!c || has_error(c)) {
        printf("no X display\n");
        return 1;
    }
    struct xcb_screen *screen = roots(setup(c)).data;
    u32 window = generate_id(c);
    /* InputOutput, its visual the screen's. */
    create_window(c, 0, window, screen->root, 0, 0, 64, 48, 0, 1, screen->visual, 0, 0);
    map_window(c, window);
    flush(c);

    gipa = (vk_fn(*)(void *, const char *))dlsym(lib, "vkGetInstanceProcAddr");
    const char *extensions[] = {"VK_KHR_surface", "VK_KHR_xcb_surface"};
    struct app_info app = {0, 0, "vkxcbmalloc", 1, 0, 0, (1u << 22) | (1u << 12)};
    struct instance_info ii = {1, 0, 0, &app, 0, 0, 2, extensions};
    if (FN(int (*)(const struct instance_info *, const void *, void **), "vkCreateInstance")(&ii, 0, &instance) != 0) {
        printf("no instance\n");
        return 1;
    }
    u32 n = 1;
    void *gpu = 0;
    FN(int (*)(void *, u32 *, void **), "vkEnumeratePhysicalDevices")(instance, &n, &gpu);
    struct xcb_surface_info si = {1000005000, 0, 0, c, window};
    u64 surface = 0;
    if (FN(int (*)(void *, const struct xcb_surface_info *, const void *, u64 *), "vkCreateXcbSurfaceKHR")(
            instance, &si, 0, &surface) != 0) {
        printf("no surface\n");
        return 1;
    }
    size_t before = freed_ours;
    u32 supported = 0;
    FN(int (*)(void *, u32, u64, u32 *), "vkGetPhysicalDeviceSurfaceSupportKHR")(gpu, 0, surface, &supported);
    struct capabilities caps;
    memset(&caps, 0, sizeof caps);
    int r = FN(int (*)(void *, u64, struct capabilities *), "vkGetPhysicalDeviceSurfaceCapabilitiesKHR")(
        gpu, surface, &caps);
    printf("supported: %u\n", supported);
    printf("capabilities: %d, extent %ux%u\n", r, caps.width, caps.height);
    printf("the window's replies freed by the program's free: %s\n", freed_ours > before ? "yes" : "no");
    FN(void (*)(void *, u64, const void *), "vkDestroySurfaceKHR")(instance, surface, 0);
    FN(void (*)(void *, const void *), "vkDestroyInstance")(instance, 0);
    return 0;
}
