/* Vulkan's last-vertex provoking mode (VK_EXT_provoking_vertex) on fwe's
 * driver: the extension is in the device's list and enabled by name, its
 * feature reported; each topology fwe rotates (triangle lists, strips and
 * fans, line lists and strips), drawn by each kind of draw (vkCmdDraw,
 * vkCmdDrawIndexed of 16- and 32-bit indices, a strip's restart,
 * vkCmdDrawIndirect, vkCmdDrawIndexedIndirect of one draw and of two, and
 * vkCmdDrawIndexedIndirectCount where the device has it), into an image
 * of 32-bit integers: the fragment shader writes its flat input, the
 * vertex index of the vertex that gave it, and each primitive's is read
 * back where it is drawn. A
 * pipeline in the first-vertex mode draws its first vertex's. Each case
 * prints "NAME: ok", or what it found.
 *
 *   vertex:   layout(location = 0) in vec2 pos;
 *             layout(location = 0) flat out uint id;
 *             gl_Position = vec4(pos, 0, 1); id = uint(gl_VertexIndex);
 *   fragment: layout(location = 0) flat in uint id;
 *             layout(location = 0) out uint o; o = id + 1u;
 *
 * (glslangValidator --target-env vulkan1.0, spirv-opt -Os --strip-debug.)
 * Built freestanding against musl's shared library, run in an Alpine root
 * with its loader. */
int printf(const char *fmt, ...);
void *dlopen(const char *path, int flags);
void *dlsym(void *lib, const char *name);
char *dlerror(void);
void *memcpy(void *d, const void *s, unsigned long n);
void *memset(void *d, int c, unsigned long n);
int strcmp(const char *a, const char *b);

#define RTLD_NOW 2
#define W 32

static const unsigned VERT[] = {
    0x07230203, 0x00010000, 0x0008000b, 0x00000021, 0x00000000, 0x00020011,
    0x00000001, 0x0006000b, 0x00000001, 0x4c534c47, 0x6474732e, 0x3035342e,
    0x00000000, 0x0003000e, 0x00000000, 0x00000001, 0x0009000f, 0x00000000,
    0x00000004, 0x6e69616d, 0x00000000, 0x0000000d, 0x00000012, 0x0000001c,
    0x0000001e, 0x00030047, 0x0000000b, 0x00000002, 0x00050048, 0x0000000b,
    0x00000000, 0x0000000b, 0x00000000, 0x00050048, 0x0000000b, 0x00000001,
    0x0000000b, 0x00000001, 0x00050048, 0x0000000b, 0x00000002, 0x0000000b,
    0x00000003, 0x00050048, 0x0000000b, 0x00000003, 0x0000000b, 0x00000004,
    0x00040047, 0x00000012, 0x0000001e, 0x00000000, 0x00030047, 0x0000001c,
    0x0000000e, 0x00040047, 0x0000001c, 0x0000001e, 0x00000000, 0x00040047,
    0x0000001e, 0x0000000b, 0x0000002a, 0x00020013, 0x00000002, 0x00030021,
    0x00000003, 0x00000002, 0x00030016, 0x00000006, 0x00000020, 0x00040017,
    0x00000007, 0x00000006, 0x00000004, 0x00040015, 0x00000008, 0x00000020,
    0x00000000, 0x0004002b, 0x00000008, 0x00000009, 0x00000001, 0x0004001c,
    0x0000000a, 0x00000006, 0x00000009, 0x0006001e, 0x0000000b, 0x00000007,
    0x00000006, 0x0000000a, 0x0000000a, 0x00040020, 0x0000000c, 0x00000003,
    0x0000000b, 0x0004003b, 0x0000000c, 0x0000000d, 0x00000003, 0x00040015,
    0x0000000e, 0x00000020, 0x00000001, 0x0004002b, 0x0000000e, 0x0000000f,
    0x00000000, 0x00040017, 0x00000010, 0x00000006, 0x00000002, 0x00040020,
    0x00000011, 0x00000001, 0x00000010, 0x0004003b, 0x00000011, 0x00000012,
    0x00000001, 0x0004002b, 0x00000006, 0x00000014, 0x00000000, 0x0004002b,
    0x00000006, 0x00000015, 0x3f800000, 0x00040020, 0x00000019, 0x00000003,
    0x00000007, 0x00040020, 0x0000001b, 0x00000003, 0x00000008, 0x0004003b,
    0x0000001b, 0x0000001c, 0x00000003, 0x00040020, 0x0000001d, 0x00000001,
    0x0000000e, 0x0004003b, 0x0000001d, 0x0000001e, 0x00000001, 0x00050036,
    0x00000002, 0x00000004, 0x00000000, 0x00000003, 0x000200f8, 0x00000005,
    0x0004003d, 0x00000010, 0x00000013, 0x00000012, 0x00050051, 0x00000006,
    0x00000016, 0x00000013, 0x00000000, 0x00050051, 0x00000006, 0x00000017,
    0x00000013, 0x00000001, 0x00070050, 0x00000007, 0x00000018, 0x00000016,
    0x00000017, 0x00000014, 0x00000015, 0x00050041, 0x00000019, 0x0000001a,
    0x0000000d, 0x0000000f, 0x0003003e, 0x0000001a, 0x00000018, 0x0004003d,
    0x0000000e, 0x0000001f, 0x0000001e, 0x0004007c, 0x00000008, 0x00000020,
    0x0000001f, 0x0003003e, 0x0000001c, 0x00000020, 0x000100fd, 0x00010038
};
static const unsigned FRAG[] = {
    0x07230203, 0x00010000, 0x0008000b, 0x0000000e, 0x00000000, 0x00020011,
    0x00000001, 0x0006000b, 0x00000001, 0x4c534c47, 0x6474732e, 0x3035342e,
    0x00000000, 0x0003000e, 0x00000000, 0x00000001, 0x0007000f, 0x00000004,
    0x00000004, 0x6e69616d, 0x00000000, 0x00000008, 0x0000000a, 0x00030010,
    0x00000004, 0x00000007, 0x00040047, 0x00000008, 0x0000001e, 0x00000000,
    0x00030047, 0x0000000a, 0x0000000e, 0x00040047, 0x0000000a, 0x0000001e,
    0x00000000, 0x00020013, 0x00000002, 0x00030021, 0x00000003, 0x00000002,
    0x00040015, 0x00000006, 0x00000020, 0x00000000, 0x00040020, 0x00000007,
    0x00000003, 0x00000006, 0x0004003b, 0x00000007, 0x00000008, 0x00000003,
    0x00040020, 0x00000009, 0x00000001, 0x00000006, 0x0004003b, 0x00000009,
    0x0000000a, 0x00000001, 0x0004002b, 0x00000006, 0x0000000c, 0x00000001,
    0x00050036, 0x00000002, 0x00000004, 0x00000000, 0x00000003, 0x000200f8,
    0x00000005, 0x0004003d, 0x00000006, 0x0000000b, 0x0000000a, 0x00050080,
    0x00000006, 0x0000000d, 0x0000000b, 0x0000000c, 0x0003003e, 0x00000008,
    0x0000000d, 0x000100fd, 0x00010038
};

typedef unsigned long u64;
typedef void (*vk_fn)(void);
static vk_fn (*gipa)(void *, const char *);
static void *instance;
#define FN(T, name) ((T)gipa(instance, name))

struct app_info { int type; const void *next; const char *name; unsigned version; const char *engine; unsigned engine_version, api; };
struct instance_info { int type; const void *next; unsigned flags; const struct app_info *app; unsigned layers; const char *const *layer_names; unsigned extensions; const char *const *extension_names; };
struct queue_info { int type; const void *next; unsigned flags, family, count; const float *priorities; };
struct device_info { int type; const void *next; unsigned flags, queues; const struct queue_info *queue_infos; unsigned layers; const char *const *layer_names; unsigned extensions; const char *const *extension_names; const void *features; };
struct header { int type; void *next; };
struct features2 { int type; void *next; unsigned f[55]; };
struct provoking_features { int type; void *next; unsigned last, xfb; };
struct v12_features { int type; void *next; unsigned f[47]; };
struct v13_features { int type; void *next; unsigned f[15]; };
struct memory_properties { unsigned count; struct { unsigned flags, heap; } types[32]; unsigned heaps; struct { u64 size; unsigned flags; } heap[16]; };
struct requirements { u64 size, alignment; unsigned bits; };
struct allocate_info { int type; const void *next; u64 size; unsigned index; };
struct buffer_info { int type; const void *next; unsigned flags; u64 size; unsigned usage, sharing, families; const unsigned *family_list; };
struct image_info { int type; const void *next; unsigned flags, image_type, format, extent[3], mips, layers, samples, tiling, usage, sharing, families; const unsigned *family_list; unsigned layout; };
struct view_info { int type; const void *next; unsigned flags; u64 image; unsigned view_type, format, components[4], range[5]; };
struct module_info { int type; const void *next; unsigned flags; u64 size; const unsigned *code; };
struct layout_info { int type; const void *next; unsigned flags, set_layouts; const void *set_layout_list; unsigned ranges; const void *range_list; };
struct stage_info { int type; const void *next; unsigned flags, stage; u64 module; const char *name; const void *spec; };
struct vertex_binding { unsigned binding, stride, rate; };
struct vertex_attribute { unsigned location, binding, format, offset; };
struct vertex_state { int type; const void *next; unsigned flags, bindings; const struct vertex_binding *binding_list; unsigned attributes; const struct vertex_attribute *attribute_list; };
struct assembly_state { int type; const void *next; unsigned flags, topology, restart; };
struct viewport { float x, y, w, h, min, max; };
struct rect { int x, y; unsigned w, h; };
struct viewport_state { int type; const void *next; unsigned flags, viewports; const struct viewport *viewport_list; unsigned scissors; const struct rect *scissor_list; };
struct provoking_state { int type; const void *next; unsigned mode; };
struct raster_state { int type; const void *next; unsigned flags, clamp, discard, polygon, cull, front, bias; float bias_constant, bias_clamp, bias_slope, line_width; };
struct multisample_state { int type; const void *next; unsigned flags, samples, shading; float min_shading; const void *mask; unsigned to_coverage, to_one; };
struct blend_attachment { unsigned enable, src, dst, op, src_alpha, dst_alpha, alpha_op, mask; };
struct blend_state { int type; const void *next; unsigned flags, logic, logic_op, attachments; const struct blend_attachment *attachment_list; float constants[4]; };
struct rendering_create { int type; const void *next; unsigned view_mask, colors; const unsigned *formats; unsigned depth, stencil; };
struct pipeline_info { int type; const void *next; unsigned flags, stages; const struct stage_info *stage_list; const struct vertex_state *vertex; const struct assembly_state *assembly; const void *tessellation; const struct viewport_state *viewport; const struct raster_state *raster; const struct multisample_state *multisample; const void *depth; const struct blend_state *blend; const void *dynamic; u64 layout, render_pass; unsigned subpass; u64 base; int base_index; };
struct pool_info { int type; const void *next; unsigned flags, family; };
struct cb_info { int type; const void *next; u64 pool; unsigned level, count; };
struct begin_info { int type; const void *next; unsigned flags; const void *inheritance; };
struct image_barrier { int type; const void *next; unsigned src, dst, old_layout, new_layout, src_queue, dst_queue; u64 image; unsigned range[5]; };
struct memory_barrier { int type; const void *next; unsigned src, dst; };
struct attachment_info { int type; const void *next; u64 view; unsigned layout, resolve_mode; u64 resolve_view; unsigned resolve_layout, load, store; unsigned clear[4]; };
struct rendering_info { int type; const void *next; unsigned flags; struct rect area; unsigned layers, view_mask, colors; const struct attachment_info *color_list; const void *depth, *stencil; };
struct copy_region { u64 offset; unsigned row, height, aspect, mip, base, layers; int x, y, z; unsigned w, h, d; };
struct submit_info { int type; const void *next; unsigned waits; const void *wait_list, *stages; unsigned cbs; void *const *cb_list; unsigned signals; const void *signal_list; };

/* The topologies: Vulkan's number, their vertices (NDC), where each
 * primitive is sampled, and which vertex (of the topology's order) is its
 * last, then its first. */
struct topology {
    const char *name;
    unsigned vk, n;
    float v[8][2];
    unsigned samples;
    float at[3][2];
    unsigned last[3], first[3];
};
static const struct topology TOPOLOGIES[] = {
    {"triangle list", 3, 6, {{-1, -1}, {-0.1f, -1}, {-1, 1}, {0.1f, -1}, {1, -1}, {1, 1}}, 2,
     {{-0.7f, -0.333f}, {0.7f, -0.333f}}, {2, 5}, {0, 3}},
    {"triangle strip", 4, 5, {{-1, -1}, {-1, 1}, {0, -1}, {0, 1}, {1, -1}}, 3,
     {{-0.667f, -0.333f}, {-0.333f, 0.333f}, {0.333f, -0.333f}}, {2, 3, 4}, {0, 1, 2}},
    {"triangle fan", 5, 5, {{0, -1}, {-1, 0}, {-0.33f, 1}, {0.33f, 1}, {1, 0}}, 3,
     {{-0.443f, 0}, {0, 0.333f}, {0.443f, 0}}, {2, 3, 4}, {1, 2, 3}},
    {"line list", 1, 4, {{-1, -0.47f}, {1, -0.47f}, {-1, 0.47f}, {1, 0.47f}}, 2,
     {{0, -0.47f}, {0, 0.47f}}, {1, 3}, {0, 2}},
    {"line strip", 2, 3, {{-1, -0.47f}, {0, -0.47f}, {1, -0.47f}}, 2,
     {{-0.5f, -0.47f}, {0.5f, -0.47f}}, {1, 2}, {0, 1}},
};
#define TOPOLOGY_COUNT 5
/* Two strips, a restart between them. */
static const struct topology RESTART = {
    "strips restarted", 4, 7,
    {{-1, -1}, {-1, 1}, {-0.55f, -1}, {-0.55f, 1}, {0.1f, -1}, {0.1f, 1}, {1, -1}}, 3,
    {{-0.85f, -0.333f}, {-0.7f, 0.333f}, {0.4f, -0.333f}}, {2, 3, 6}, {0, 1, 4}};

/* The buffer's parts. */
#define VERTICES 0
#define INDICES 16384
#define COMMANDS 24576
#define COUNT 28672
#define READBACK 32768
#define BUFFER_SIZE 40960

static void *device, *queue, *cb;
static u64 image, view, buffer, layout;
static char *mapped;
static unsigned failures, cases;

static int (*begin_cb)(void *, const struct begin_info *);
static int (*end_cb)(void *);
static void (*barrier)(void *, unsigned, unsigned, unsigned, unsigned, const void *, unsigned, const void *, unsigned, const void *);
static void (*begin_rendering)(void *, const struct rendering_info *);
static void (*end_rendering)(void *);
static void (*bind_pipeline)(void *, unsigned, u64);
static void (*bind_vertex)(void *, unsigned, unsigned, const u64 *, const u64 *);
static void (*bind_index)(void *, u64, u64, unsigned);
static void (*draw)(void *, unsigned, unsigned, unsigned, unsigned);
static void (*draw_indexed)(void *, unsigned, unsigned, unsigned, int, unsigned);
static void (*draw_indirect)(void *, u64, u64, unsigned, unsigned);
static void (*draw_indexed_indirect)(void *, u64, u64, unsigned, unsigned);
static void (*draw_indexed_indirect_count)(void *, u64, u64, u64, u64, unsigned, unsigned);
static void (*copy)(void *, u64, unsigned, u64, unsigned, const struct copy_region *);
static int (*submit)(void *, unsigned, const struct submit_info *, u64);
static int (*wait_idle)(void *);

enum kind { DRAW, INDEXED16, INDEXED32, INDIRECT, INDEXED_INDIRECT, INDEXED_INDIRECT_TWO, INDEXED_INDIRECT_COUNT };
static const char *KINDS[] = {"draw", "indexed 16-bit", "indexed 32-bit", "indirect", "indexed indirect", "indexed indirect, two draws", "indexed indirect count"};

/* Draw topology `t` with pipeline `pipeline` by `kind`, and check each
 * primitive's flat value is its `last` (or `first`) vertex's. */
static void run(const char *mode, const struct topology *t, u64 pipeline, enum kind kind, int last) {
    const unsigned n = t->n;
    /* Its vertices, in order at FORWARD and backwards at BACKWARD, which
     * the indexed draws read by indices n-1-k. */
    const unsigned forward = 0, backward = 16;
    float *v = (float *)(mapped + VERTICES);
    for (unsigned k = 0; k < n; k++) {
        v[(forward + k) * 2] = t->v[k][0];
        v[(forward + k) * 2 + 1] = t->v[k][1];
        v[(backward + n - 1 - k) * 2] = t->v[k][0];
        v[(backward + n - 1 - k) * 2 + 1] = t->v[k][1];
    }
    int restarted = t == &RESTART;
    unsigned count = n;
    unsigned short *i16 = (unsigned short *)(mapped + INDICES);
    unsigned *i32 = (unsigned *)(mapped + INDICES);
    if (restarted) {
        /* 0 1 2 3, restart, 4 5 6 (backwards: n-1-k). */
        unsigned list[8] = {0, 1, 2, 3, ~0u, 4, 5, 6};
        /* Of the width drawn with: the two share the memory. */
        for (unsigned k = 0; k < 8; k++) {
            unsigned x = list[k] == ~0u ? ~0u : n - 1 - list[k];
            if (kind == INDEXED16)
                i16[k] = (unsigned short)x;
            else
                i32[k] = x;
        }
        count = 8;
    } else if (kind == INDEXED16) {
        for (unsigned k = 0; k < n; k++)
            i16[k] = (unsigned short)(n - 1 - k);
    } else {
        for (unsigned k = 0; k < n; k++)
            i32[k] = n - 1 - k;
    }
    unsigned *c = (unsigned *)(mapped + COMMANDS);
    memset(c, 0xee, 64);
    int indexed = kind != DRAW && kind != INDIRECT;
    unsigned base = indexed ? backward : forward;
    if (kind == INDIRECT) {
        c[0] = n, c[1] = 1, c[2] = forward, c[3] = 0;
    } else if (kind == INDEXED_INDIRECT || kind == INDEXED_INDIRECT_COUNT) {
        c[0] = count, c[1] = 1, c[2] = 0, c[3] = backward, c[4] = 0;
    } else if (kind == INDEXED_INDIRECT_TWO) {
        /* The list's two triangles, a draw each. */
        c[0] = 3, c[1] = 1, c[2] = 0, c[3] = backward, c[4] = 0;
        c[5] = 3, c[6] = 1, c[7] = 3, c[8] = backward, c[9] = 0;
    }
    *(unsigned *)(mapped + COUNT) = 1;

    struct begin_info bi = {42, 0, 1, 0};
    begin_cb(cb, &bi);
    struct image_barrier to_draw = {45, 0, 0, 0x100, 0, 2, ~0u, ~0u, image, {1, 0, 1, 0, 1}};
    barrier(cb, 0x1, 0x400, 0, 0, 0, 0, 0, 1, &to_draw);
    struct attachment_info color = {1000044001, 0, view, 2, 0, 0, 0, 1, 0, {0, 0, 0, 0}};
    struct rendering_info ri = {1000044000, 0, 0, {0, 0, W, W}, 1, 0, 1, &color, 0, 0};
    begin_rendering(cb, &ri);
    bind_pipeline(cb, 0, pipeline);
    u64 offset = VERTICES;
    bind_vertex(cb, 0, 1, &buffer, &offset);
    unsigned index_type = kind == INDEXED16 ? 0 : 1;
    if (indexed)
        bind_index(cb, buffer, INDICES, index_type);
    switch (kind) {
    case DRAW: draw(cb, n, 1, forward, 0); break;
    case INDEXED16:
    case INDEXED32: draw_indexed(cb, count, 1, 0, (int)backward, 0); break;
    case INDIRECT: draw_indirect(cb, buffer, COMMANDS, 1, 16); break;
    case INDEXED_INDIRECT: draw_indexed_indirect(cb, buffer, COMMANDS, 1, 20); break;
    case INDEXED_INDIRECT_TWO: draw_indexed_indirect(cb, buffer, COMMANDS, 2, 20); break;
    case INDEXED_INDIRECT_COUNT: draw_indexed_indirect_count(cb, buffer, COMMANDS, buffer, COUNT, 2, 20); break;
    }
    end_rendering(cb);
    struct image_barrier to_copy = {45, 0, 0x100, 0x800, 2, 6, ~0u, ~0u, image, {1, 0, 1, 0, 1}};
    barrier(cb, 0x400, 0x1000, 0, 0, 0, 0, 0, 1, &to_copy);
    struct copy_region region = {READBACK, 0, 0, 1, 0, 0, 1, 0, 0, 0, W, W, 1};
    copy(cb, image, 6, buffer, 1, &region);
    struct memory_barrier to_host = {46, 0, 0x1000, 0x2000};
    barrier(cb, 0x1000, 0x4000, 0, 1, &to_host, 0, 0, 0, 0);
    end_cb(cb);
    struct submit_info si = {4, 0, 0, 0, 0, 1, &cb, 0, 0};
    submit(queue, 1, &si, 0);
    wait_idle(queue);

    cases++;
    const unsigned *pixels = (const unsigned *)(mapped + READBACK);
    int ok = 1;
    for (unsigned s = 0; s < t->samples; s++) {
        int x = (int)((t->at[s][0] + 1) * (W / 2)), y = (int)((t->at[s][1] + 1) * (W / 2));
        unsigned k = last ? t->last[s] : t->first[s];
        unsigned want = (indexed ? base + n - 1 - k : base + k) + 1;
        unsigned got = pixels[y * W + x];
        if (got != want) {
            printf("%s %s, %s: primitive %u drew vertex %d, not %u\n", mode, t->name, KINDS[kind], s,
                   (int)got - 1, want - 1);
            ok = 0;
        }
    }
    if (ok)
        printf("%s %s, %s: ok\n", mode, t->name, KINDS[kind]);
    else
        failures++;
}

static u64 make_pipeline(u64 vert, u64 frag, unsigned topology, unsigned restart, unsigned mode) {
    struct stage_info stages[2] = {{18, 0, 0, 0x1, vert, "main", 0}, {18, 0, 0, 0x10, frag, "main", 0}};
    struct vertex_binding vb = {0, 8, 0};
    struct vertex_attribute va = {0, 0, 103, 0};
    struct vertex_state vs = {19, 0, 0, 1, &vb, 1, &va};
    struct assembly_state as = {20, 0, 0, topology, restart};
    struct viewport vp = {0, 0, W, W, 0, 1};
    struct rect sc = {0, 0, W, W};
    struct viewport_state vps = {22, 0, 0, 1, &vp, 1, &sc};
    struct provoking_state ps = {1000254001, 0, mode};
    struct raster_state rs = {23, &ps, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    struct multisample_state ms = {24, 0, 0, 1, 0, 0, 0, 0, 0};
    struct blend_attachment ba = {0, 0, 0, 0, 0, 0, 0, 0xf};
    struct blend_state bs = {26, 0, 0, 0, 0, 1, &ba, {0, 0, 0, 0}};
    unsigned format = 98;
    struct rendering_create rc = {1000044002, 0, 0, 1, &format, 0, 0};
    struct pipeline_info pi = {28, &rc, 0, 2, stages, &vs, &as, 0, &vps, &rs, &ms, 0, &bs, 0, layout, 0, 0, 0, -1};
    u64 pipeline = 0;
    int r = FN(int (*)(void *, u64, unsigned, const struct pipeline_info *, const void *, u64 *),
               "vkCreateGraphicsPipelines")(device, 0, 1, &pi, 0, &pipeline);
    if (r != 0)
        printf("pipeline of topology %u, mode %u: %d\n", topology, mode, r);
    return pipeline;
}

static unsigned memory_type(void *gpu, unsigned bits, unsigned want) {
    struct memory_properties mp;
    FN(void (*)(void *, struct memory_properties *), "vkGetPhysicalDeviceMemoryProperties")(gpu, &mp);
    for (unsigned i = 0; i < mp.count; i++)
        if ((bits >> i & 1) && (mp.types[i].flags & want) == want)
            return i;
    return 0;
}

int main(void) {
    void *lib = dlopen("libvulkan.so.1", RTLD_NOW);
    if (!lib) {
        printf("loader: %s\n", dlerror());
        return 1;
    }
    gipa = (vk_fn (*)(void *, const char *))dlsym(lib, "vkGetInstanceProcAddr");
    struct app_info app = {0, 0, "vkprovoking", 1, 0, 0, (1u << 22) | (3u << 12)};
    struct instance_info ii = {1, 0, 0, &app, 0, 0, 0, 0};
    if (FN(int (*)(const struct instance_info *, const void *, void **), "vkCreateInstance")(&ii, 0, &instance) != 0) {
        printf("no instance\n");
        return 1;
    }
    unsigned n = 1;
    void *gpu = 0;
    FN(int (*)(void *, unsigned *, void **), "vkEnumeratePhysicalDevices")(instance, &n, &gpu);
    struct provoking_features pf = {1000254000, 0, 0, 0};
    struct v13_features f13 = {53, &pf, {0}};
    struct v12_features f12 = {51, &f13, {0}};
    struct features2 f2 = {1000059000, &f12, {0}};
    void (*features)(void *, struct features2 *) = FN(void (*)(void *, struct features2 *), "vkGetPhysicalDeviceFeatures2");
    features(gpu, &f2);
    /* The extension, found in the device's list and enabled by name, as
     * programs (Zink, ANGLE) look for it before its feature. */
    static struct { char name[256]; unsigned version; } ext[512];
    unsigned exts = 512, listed = 0;
    FN(int (*)(void *, const char *, unsigned *, void *), "vkEnumerateDeviceExtensionProperties")(gpu, 0, &exts, ext);
    for (unsigned k = 0; k < exts; k++) listed |= !strcmp(ext[k].name, "VK_EXT_provoking_vertex");
    printf("last-vertex provoking: %u, its extension %s\n", pf.last, listed ? "listed" : "not listed");
    printf("indirect count: %u, multiple indirect draws: %u, dynamic rendering: %u\n", f12.f[1], f2.f[9], f13.f[12]);
    if (!pf.last || !listed || !f2.f[9] || !f13.f[12])
        return 1;
    /* Only what the test uses: draws with a count where the device has
     * them (a Mac's virtual GPU has not). */
    unsigned indirect_count = f12.f[1];
    memset(f2.f, 0, sizeof f2.f);
    f2.f[9] = 1;
    memset(f12.f, 0, sizeof f12.f);
    f12.f[1] = indirect_count;
    memset(f13.f, 0, sizeof f13.f);
    f13.f[12] = 1;
    pf.last = 1, pf.xfb = 0;
    float priority = 1;
    struct queue_info qi = {2, 0, 0, 0, 1, &priority};
    const char *names[] = {"VK_EXT_provoking_vertex"};
    struct device_info di = {3, &f2, 0, 1, &qi, 0, 0, 1, names, 0};
    int r = FN(int (*)(void *, const struct device_info *, const void *, void **), "vkCreateDevice")(gpu, &di, 0, &device);
    if (r != 0) {
        printf("device: %d\n", r);
        return 1;
    }
    FN(void (*)(void *, unsigned, unsigned, void **), "vkGetDeviceQueue")(device, 0, 0, &queue);
    begin_cb = FN(int (*)(void *, const struct begin_info *), "vkBeginCommandBuffer");
    end_cb = FN(int (*)(void *), "vkEndCommandBuffer");
    barrier = FN(void (*)(void *, unsigned, unsigned, unsigned, unsigned, const void *, unsigned, const void *, unsigned, const void *), "vkCmdPipelineBarrier");
    begin_rendering = FN(void (*)(void *, const struct rendering_info *), "vkCmdBeginRendering");
    end_rendering = FN(void (*)(void *), "vkCmdEndRendering");
    bind_pipeline = FN(void (*)(void *, unsigned, u64), "vkCmdBindPipeline");
    bind_vertex = FN(void (*)(void *, unsigned, unsigned, const u64 *, const u64 *), "vkCmdBindVertexBuffers");
    bind_index = FN(void (*)(void *, u64, u64, unsigned), "vkCmdBindIndexBuffer");
    draw = FN(void (*)(void *, unsigned, unsigned, unsigned, unsigned), "vkCmdDraw");
    draw_indexed = FN(void (*)(void *, unsigned, unsigned, unsigned, int, unsigned), "vkCmdDrawIndexed");
    draw_indirect = FN(void (*)(void *, u64, u64, unsigned, unsigned), "vkCmdDrawIndirect");
    draw_indexed_indirect = FN(void (*)(void *, u64, u64, unsigned, unsigned), "vkCmdDrawIndexedIndirect");
    draw_indexed_indirect_count = FN(void (*)(void *, u64, u64, u64, u64, unsigned, unsigned), "vkCmdDrawIndexedIndirectCount");
    copy = FN(void (*)(void *, u64, unsigned, u64, unsigned, const struct copy_region *), "vkCmdCopyImageToBuffer");
    submit = FN(int (*)(void *, unsigned, const struct submit_info *, u64), "vkQueueSubmit");
    wait_idle = FN(int (*)(void *), "vkQueueWaitIdle");

    struct pool_info pool_info = {39, 0, 0x2, 0};
    u64 pool = 0;
    FN(int (*)(void *, const struct pool_info *, const void *, u64 *), "vkCreateCommandPool")(device, &pool_info, 0, &pool);
    struct cb_info cbi = {40, 0, pool, 0, 1};
    FN(int (*)(void *, const struct cb_info *, void **), "vkAllocateCommandBuffers")(device, &cbi, &cb);

    int (*allocate)(void *, const struct allocate_info *, const void *, u64 *) =
        FN(int (*)(void *, const struct allocate_info *, const void *, u64 *), "vkAllocateMemory");
    struct image_info imi = {14, 0, 0, 1, 98, {W, W, 1}, 1, 1, 1, 0, 0x10 | 0x1, 0, 0, 0, 0};
    FN(int (*)(void *, const struct image_info *, const void *, u64 *), "vkCreateImage")(device, &imi, 0, &image);
    struct requirements req;
    FN(void (*)(void *, u64, struct requirements *), "vkGetImageMemoryRequirements")(device, image, &req);
    struct allocate_info ai = {5, 0, req.size, memory_type(gpu, req.bits, 0x1)};
    u64 image_memory = 0;
    allocate(device, &ai, 0, &image_memory);
    FN(int (*)(void *, u64, u64, u64), "vkBindImageMemory")(device, image, image_memory, 0);
    struct view_info vi = {15, 0, 0, image, 1, 98, {0, 0, 0, 0}, {1, 0, 1, 0, 1}};
    FN(int (*)(void *, const struct view_info *, const void *, u64 *), "vkCreateImageView")(device, &vi, 0, &view);
    struct buffer_info bfi = {12, 0, 0, BUFFER_SIZE, 0x80 | 0x40 | 0x100 | 0x2, 0, 0, 0};
    FN(int (*)(void *, const struct buffer_info *, const void *, u64 *), "vkCreateBuffer")(device, &bfi, 0, &buffer);
    FN(void (*)(void *, u64, struct requirements *), "vkGetBufferMemoryRequirements")(device, buffer, &req);
    struct allocate_info bai = {5, 0, req.size, memory_type(gpu, req.bits, 0x2 | 0x4)};
    u64 buffer_memory = 0;
    allocate(device, &bai, 0, &buffer_memory);
    FN(int (*)(void *, u64, u64, u64), "vkBindBufferMemory")(device, buffer, buffer_memory, 0);
    FN(int (*)(void *, u64, u64, u64, unsigned, void **), "vkMapMemory")(device, buffer_memory, 0, ~0ul, 0, (void **)&mapped);

    int (*module)(void *, const struct module_info *, const void *, u64 *) =
        FN(int (*)(void *, const struct module_info *, const void *, u64 *), "vkCreateShaderModule");
    struct module_info vmi = {16, 0, 0, sizeof VERT, VERT}, fmi = {16, 0, 0, sizeof FRAG, FRAG};
    u64 vert = 0, frag = 0;
    module(device, &vmi, 0, &vert);
    module(device, &fmi, 0, &frag);
    struct layout_info li = {30, 0, 0, 0, 0, 0, 0};
    FN(int (*)(void *, const struct layout_info *, const void *, u64 *), "vkCreatePipelineLayout")(device, &li, 0, &layout);

    for (unsigned i = 0; i < TOPOLOGY_COUNT; i++) {
        const struct topology *t = &TOPOLOGIES[i];
        u64 p = make_pipeline(vert, frag, t->vk, 0, 1);
        for (enum kind k = DRAW; k <= INDEXED_INDIRECT; k++)
            run("last", t, p, k, 1);
    }
    u64 list = make_pipeline(vert, frag, 3, 0, 1);
    run("last", &TOPOLOGIES[0], list, INDEXED_INDIRECT_TWO, 1);
    if (indirect_count)
        run("last", &TOPOLOGIES[0], list, INDEXED_INDIRECT_COUNT, 1);
    u64 restart = make_pipeline(vert, frag, 4, 1, 1);
    run("last", &RESTART, restart, INDEXED16, 1);
    run("last", &RESTART, restart, INDEXED32, 1);
    u64 first = make_pipeline(vert, frag, 4, 0, 0);
    run("first", &TOPOLOGIES[1], first, DRAW, 0);
    run("first", &TOPOLOGIES[1], first, INDEXED32, 0);
    printf("%u of %u cases ok\n", cases - failures, cases);
    return failures != 0;
}
