/* Vulkan's transform feedback (VK_EXT_transform_feedback) on fwe's driver,
 * whose host (MoltenVK) has none: a vertex shader's outputs captured into
 * two buffers for each topology (points, line lists and strips, triangle
 * lists, strips and fans), drawn by each kind of draw (vkCmdDraw,
 * vkCmdDrawIndexed of 16- and 32-bit indices, a strip's restart,
 * vkCmdDrawIndirect, vkCmdDrawIndexedIndirect, and vkCmdDrawIndirectCount
 * where the device has it), with instances; then a buffer too small for
 * the draw (whole primitives only, and a query's primitives written and
 * needed), counter buffers resuming a capture in a second render pass,
 * and a draw rasterized while captured. Each case checks the buffers
 * against the records Vulkan's order gives, and prints "NAME: ok", or
 * what it found.
 *
 *   layout(location = 0) in vec2 pos;
 *   layout(location = 1) in uint tag;    (per vertex)
 *   layout(location = 2) in uint itag;   (per instance)
 *   layout(location = 0, xfb_buffer = 0, xfb_offset = 0, xfb_stride = 8) out uint o_tag;
 *   layout(location = 1, xfb_buffer = 0, xfb_offset = 4) out uint o_vertex;
 *   layout(location = 2, xfb_buffer = 1, xfb_offset = 0, xfb_stride = 4) out uint o_instance;
 *   out gl_PerVertex { vec4 gl_Position; };
 *   gl_Position = vec4(pos, 0, 1); o_tag = tag; o_vertex = uint(gl_VertexIndex);
 *   o_instance = itag ^ (uint(gl_InstanceIndex) << 16);
 *
 * (glslangValidator --target-env vulkan1.0, spirv-opt -Os --strip-debug.)
 * Built freestanding against musl's shared library, run in an Alpine root
 * with its loader. */
int printf(const char *fmt, ...);
void *dlopen(const char *path, int flags);
void *dlsym(void *lib, const char *name);
char *dlerror(void);
void *memset(void *d, int c, unsigned long n);

#define RTLD_NOW 2
#define W 32

static const unsigned VERT[] = {
    0x07230203, 0x00010000, 0x0008000b, 0x0000002c, 0x00000000, 0x00020011,
    0x00000001, 0x00020011, 0x00000035, 0x0006000b, 0x00000001, 0x4c534c47,
    0x6474732e, 0x3035342e, 0x00000000, 0x0003000e, 0x00000000, 0x00000001,
    0x000e000f, 0x00000000, 0x00000004, 0x6e69616d, 0x00000000, 0x0000000a,
    0x0000000f, 0x0000001a, 0x0000001c, 0x0000001e, 0x00000020, 0x00000023,
    0x00000024, 0x00000026, 0x00030010, 0x00000004, 0x0000000b, 0x00030047,
    0x00000008, 0x00000002, 0x00050048, 0x00000008, 0x00000000, 0x0000000b,
    0x00000000, 0x00040047, 0x0000000a, 0x00000024, 0x00000000, 0x00040047,
    0x0000000a, 0x00000025, 0x00000008, 0x00040047, 0x0000000f, 0x0000001e,
    0x00000000, 0x00040047, 0x0000001a, 0x0000001e, 0x00000000, 0x00040047,
    0x0000001a, 0x00000023, 0x00000000, 0x00040047, 0x0000001a, 0x00000024,
    0x00000000, 0x00040047, 0x0000001a, 0x00000025, 0x00000008, 0x00040047,
    0x0000001c, 0x0000001e, 0x00000001, 0x00040047, 0x0000001e, 0x0000001e,
    0x00000001, 0x00040047, 0x0000001e, 0x00000023, 0x00000004, 0x00040047,
    0x0000001e, 0x00000024, 0x00000000, 0x00040047, 0x0000001e, 0x00000025,
    0x00000008, 0x00040047, 0x00000020, 0x0000000b, 0x0000002a, 0x00040047,
    0x00000023, 0x0000001e, 0x00000002, 0x00040047, 0x00000023, 0x00000023,
    0x00000000, 0x00040047, 0x00000023, 0x00000024, 0x00000001, 0x00040047,
    0x00000023, 0x00000025, 0x00000004, 0x00040047, 0x00000024, 0x0000001e,
    0x00000002, 0x00040047, 0x00000026, 0x0000000b, 0x0000002b, 0x00020013,
    0x00000002, 0x00030021, 0x00000003, 0x00000002, 0x00030016, 0x00000006,
    0x00000020, 0x00040017, 0x00000007, 0x00000006, 0x00000004, 0x0003001e,
    0x00000008, 0x00000007, 0x00040020, 0x00000009, 0x00000003, 0x00000008,
    0x0004003b, 0x00000009, 0x0000000a, 0x00000003, 0x00040015, 0x0000000b,
    0x00000020, 0x00000001, 0x0004002b, 0x0000000b, 0x0000000c, 0x00000000,
    0x00040017, 0x0000000d, 0x00000006, 0x00000002, 0x00040020, 0x0000000e,
    0x00000001, 0x0000000d, 0x0004003b, 0x0000000e, 0x0000000f, 0x00000001,
    0x0004002b, 0x00000006, 0x00000011, 0x00000000, 0x0004002b, 0x00000006,
    0x00000012, 0x3f800000, 0x00040020, 0x00000016, 0x00000003, 0x00000007,
    0x00040015, 0x00000018, 0x00000020, 0x00000000, 0x00040020, 0x00000019,
    0x00000003, 0x00000018, 0x0004003b, 0x00000019, 0x0000001a, 0x00000003,
    0x00040020, 0x0000001b, 0x00000001, 0x00000018, 0x0004003b, 0x0000001b,
    0x0000001c, 0x00000001, 0x0004003b, 0x00000019, 0x0000001e, 0x00000003,
    0x00040020, 0x0000001f, 0x00000001, 0x0000000b, 0x0004003b, 0x0000001f,
    0x00000020, 0x00000001, 0x0004003b, 0x00000019, 0x00000023, 0x00000003,
    0x0004003b, 0x0000001b, 0x00000024, 0x00000001, 0x0004003b, 0x0000001f,
    0x00000026, 0x00000001, 0x0004002b, 0x0000000b, 0x00000029, 0x00000010,
    0x00050036, 0x00000002, 0x00000004, 0x00000000, 0x00000003, 0x000200f8,
    0x00000005, 0x0004003d, 0x0000000d, 0x00000010, 0x0000000f, 0x00050051,
    0x00000006, 0x00000013, 0x00000010, 0x00000000, 0x00050051, 0x00000006,
    0x00000014, 0x00000010, 0x00000001, 0x00070050, 0x00000007, 0x00000015,
    0x00000013, 0x00000014, 0x00000011, 0x00000012, 0x00050041, 0x00000016,
    0x00000017, 0x0000000a, 0x0000000c, 0x0003003e, 0x00000017, 0x00000015,
    0x0004003d, 0x00000018, 0x0000001d, 0x0000001c, 0x0003003e, 0x0000001a,
    0x0000001d, 0x0004003d, 0x0000000b, 0x00000021, 0x00000020, 0x0004007c,
    0x00000018, 0x00000022, 0x00000021, 0x0003003e, 0x0000001e, 0x00000022,
    0x0004003d, 0x00000018, 0x00000025, 0x00000024, 0x0004003d, 0x0000000b,
    0x00000027, 0x00000026, 0x0004007c, 0x00000018, 0x00000028, 0x00000027,
    0x000500c4, 0x00000018, 0x0000002a, 0x00000028, 0x00000029, 0x000500c6,
    0x00000018, 0x0000002b, 0x00000025, 0x0000002a, 0x0003003e, 0x00000023,
    0x0000002b, 0x000100fd, 0x00010038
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
struct features2 { int type; void *next; unsigned f[55]; };
struct xfb_features { int type; void *next; unsigned xfb, streams; };
struct xfb_properties { int type; void *next; unsigned streams, buffers; u64 buffer_size; unsigned stream_data, buffer_data, stride, queries, lines_triangles, select, draw; };
struct properties2 { int type; void *next; unsigned char p[824]; };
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
struct submit_info { int type; const void *next; unsigned waits; const void *wait_list, *stages; unsigned cbs; void *const *cb_list; unsigned signals; const void *signal_list; };
struct query_pool_info { int type; const void *next; unsigned flags, query_type, count, statistics; };

/* The buffer's parts. */
#define POSITIONS 0
#define TAGS 1024
#define ITAGS 2048
#define INDICES 3072
#define COMMANDS 4096
#define COUNT 4352
#define COUNTERS 4608
#define XFB0 8192
#define XFB1 16384
#define BUFFER_SIZE 24576
#define XFB_SIZE 8192
#define VERTICES 64

static void *device, *queue, *cb;
static u64 image, view, buffer, layout, pool;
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
static void (*draw_indirect_count)(void *, u64, u64, u64, u64, unsigned, unsigned);
static void (*bind_xfb)(void *, unsigned, unsigned, const u64 *, const u64 *, const u64 *);
static void (*begin_xfb)(void *, unsigned, unsigned, const u64 *, const u64 *);
static void (*end_xfb)(void *, unsigned, unsigned, const u64 *, const u64 *);
static void (*begin_query)(void *, u64, unsigned, unsigned, unsigned);
static void (*end_query)(void *, u64, unsigned, unsigned);
static void (*reset_query)(void *, u64, unsigned, unsigned);
static int (*query_results)(void *, u64, unsigned, unsigned, u64, void *, u64, unsigned);
static int (*submit)(void *, unsigned, const struct submit_info *, u64);
static int (*wait_idle)(void *);

/* A topology: Vulkan's number and its name. */
struct topology { unsigned vk; const char *name; };
static const struct topology TOPOLOGIES[] = {
    {0, "point list"}, {1, "line list"}, {2, "line strip"},
    {3, "triangle list"}, {4, "triangle strip"}, {5, "triangle fan"},
};
#define TOPOLOGY_COUNT 6
#define RESTART_INDEX 0xffffffffu

/* The vertices of the primitives `topology` makes of `v` (restarts at
 * RESTART_INDEX), in Vulkan's order, into `out`: how many. */
static unsigned unroll(unsigned topology, const unsigned *v, unsigned n, unsigned *out) {
    unsigned k = 0;
    for (unsigned s = 0; s < n;) {
        unsigned e = s;
        while (e < n && v[e] != RESTART_INDEX)
            e++;
        const unsigned *p = v + s;
        unsigned m = e - s;
        switch (topology) {
        case 0:
            for (unsigned i = 0; i < m; i++) out[k++] = p[i];
            break;
        case 1:
            for (unsigned i = 0; i + 1 < m; i += 2) out[k++] = p[i], out[k++] = p[i + 1];
            break;
        case 2:
            for (unsigned i = 0; i + 1 < m; i++) out[k++] = p[i], out[k++] = p[i + 1];
            break;
        case 3:
            for (unsigned i = 0; i + 2 < m; i += 3) out[k++] = p[i], out[k++] = p[i + 1], out[k++] = p[i + 2];
            break;
        case 4:
            for (unsigned i = 0; i + 2 < m; i++)
                out[k++] = p[i], out[k++] = p[i + 1 + i % 2], out[k++] = p[i + 2 - i % 2];
            break;
        default:
            for (unsigned i = 0; i + 2 < m; i++) out[k++] = p[i + 1], out[k++] = p[i + 2], out[k++] = p[0];
            break;
        }
        s = e + 1;
    }
    return k;
}

enum kind { DRAW, INDEXED16, INDEXED32, RESTARTED, INDIRECT, INDEXED_INDIRECT, INDIRECT_COUNT };
static const char *KINDS[] = {"draw", "indexed 16-bit", "indexed 32-bit", "indexed restarted", "indirect", "indexed indirect", "indirect count"};

/* What a case expects: the vertices captured, each instance's in turn. */
struct expected { unsigned count, first_instance, instances, v[256]; };

/* Fill the expected records of `e` from the vertex list `list` of `n`. */
static void expect(struct expected *e, unsigned topology, const unsigned *list, unsigned n, unsigned instances, unsigned first_instance) {
    e->count = unroll(topology, list, n, e->v);
    e->instances = instances;
    e->first_instance = first_instance;
}

/* Whether the buffers hold the first `most` of `e`'s records, and nothing
 * after them. */
static int check(const char *name, const struct expected *e, unsigned most) {
    const unsigned *b0 = (const unsigned *)(mapped + XFB0), *b1 = (const unsigned *)(mapped + XFB1);
    const unsigned *tags = (const unsigned *)(mapped + TAGS), *itags = (const unsigned *)(mapped + ITAGS);
    unsigned r = 0;
    for (unsigned i = 0; i < e->instances; i++) {
        unsigned instance = e->first_instance + i;
        for (unsigned j = 0; j < e->count; j++) {
            if (r >= most)
                goto done;
            unsigned v = e->v[j];
            unsigned want[3] = {tags[v], v, itags[instance] ^ (instance << 16)};
            unsigned got[3] = {b0[2 * r], b0[2 * r + 1], b1[r]};
            if (got[0] != want[0] || got[1] != want[1] || got[2] != want[2]) {
                printf("%s: record %u is (%x, %u, %x), not (%x, %u, %x)\n", name, r, got[0], got[1], got[2], want[0], want[1], want[2]);
                return 0;
            }
            r++;
        }
    }
done:
    if (b0[2 * r] != 0xeeeeeeeeu || b1[r] != 0xeeeeeeeeu) {
        printf("%s: record %u written, after the %u expected\n", name, r, r);
        return 0;
    }
    return 1;
}

static void report(const char *name, int ok) {
    cases++;
    if (ok)
        printf("%s: ok\n", name);
    else
        failures++;
}

static void begin(void) {
    struct begin_info bi = {42, 0, 1, 0};
    begin_cb(cb, &bi);
}

static void begin_pass(void) {
    struct attachment_info color = {1000044001, 0, view, 2, 0, 0, 0, 1, 0, {0, 0, 0, 0}};
    struct rendering_info ri = {1000044000, 0, 0, {0, 0, W, W}, 1, 0, 1, &color, 0, 0};
    begin_rendering(cb, &ri);
}

static void bind_inputs(u64 pipeline) {
    bind_pipeline(cb, 0, pipeline);
    u64 buffers[3] = {buffer, buffer, buffer}, offsets[3] = {POSITIONS, TAGS, ITAGS};
    bind_vertex(cb, 0, 3, buffers, offsets);
}

static void bind_outputs(u64 size0) {
    u64 buffers[2] = {buffer, buffer}, offsets[2] = {XFB0, XFB1}, sizes[2] = {size0, XFB_SIZE};
    bind_xfb(cb, 0, 2, buffers, offsets, sizes);
}

static void finish(void) {
    /* The captures, read by the host. */
    struct memory_barrier to_host = {46, 0, 0x02000000 | 0x08000000, 0x2000};
    barrier(cb, 0x01000000, 0x4000, 0, 1, &to_host, 0, 0, 0, 0);
    end_cb(cb);
    struct submit_info si = {4, 0, 0, 0, 0, 1, &cb, 0, 0};
    submit(queue, 1, &si, 0);
    wait_idle(queue);
}

static void clear_outputs(void) {
    memset(mapped + XFB0, 0xee, XFB_SIZE);
    memset(mapped + XFB1, 0xee, XFB_SIZE);
}

/* Draw `t` with pipeline `pipeline` by `kind`, two instances from 1, and
 * check what is captured. */
static void run(const struct topology *t, u64 pipeline, enum kind kind) {
    char name[96];
    unsigned len = 0;
    for (const char *s = t->name; *s; s++) name[len++] = *s;
    name[len++] = ',', name[len++] = ' ';
    for (const char *s = KINDS[kind]; *s; s++) name[len++] = *s;
    name[len] = 0;

    const unsigned n = 7, first = 2, offset = 3, instances = 2, first_instance = 1;
    unsigned list[16], count = n;
    unsigned short *i16 = (unsigned short *)(mapped + INDICES);
    unsigned *i32 = (unsigned *)(mapped + INDICES);
    int indexed = kind == INDEXED16 || kind == INDEXED32 || kind == RESTARTED || kind == INDEXED_INDIRECT;
    if (kind == RESTARTED) {
        /* 0 1 2 3, restart, 4 5 6 7, backwards from 10. */
        unsigned raw[9] = {10, 9, 8, 7, RESTART_INDEX, 6, 5, 4, 3};
        count = 9;
        for (unsigned k = 0; k < count; k++) {
            i32[k] = raw[k];
            list[k] = raw[k] == RESTART_INDEX ? RESTART_INDEX : raw[k] + offset;
        }
    } else if (indexed) {
        for (unsigned k = 0; k < n; k++) {
            unsigned x = 12 - 2 * k;
            if (kind == INDEXED16)
                i16[k] = (unsigned short)x;
            else
                i32[k] = x;
            list[k] = x + offset;
        }
    } else {
        for (unsigned k = 0; k < n; k++)
            list[k] = first + k;
    }
    struct expected e;
    expect(&e, t->vk, list, count, instances, first_instance);

    unsigned *c = (unsigned *)(mapped + COMMANDS);
    if (kind == INDIRECT || kind == INDIRECT_COUNT) {
        c[0] = n, c[1] = instances, c[2] = first, c[3] = first_instance;
        /* A second draw, which the count leaves out. */
        c[4] = n, c[5] = 1, c[6] = 0, c[7] = 0;
    } else if (kind == INDEXED_INDIRECT) {
        c[0] = count, c[1] = instances, c[2] = 0, c[3] = offset, c[4] = first_instance;
    }
    *(unsigned *)(mapped + COUNT) = 1;
    clear_outputs();

    begin();
    begin_pass();
    bind_inputs(pipeline);
    if (indexed)
        bind_index(cb, buffer, INDICES, kind == INDEXED16 ? 0 : 1);
    bind_outputs(XFB_SIZE);
    begin_xfb(cb, 0, 0, 0, 0);
    switch (kind) {
    case DRAW: draw(cb, n, instances, first, first_instance); break;
    case INDEXED16:
    case INDEXED32:
    case RESTARTED: draw_indexed(cb, count, instances, 0, (int)offset, first_instance); break;
    case INDIRECT: draw_indirect(cb, buffer, COMMANDS, 1, 16); break;
    case INDEXED_INDIRECT: draw_indexed_indirect(cb, buffer, COMMANDS, 1, 20); break;
    case INDIRECT_COUNT: draw_indirect_count(cb, buffer, COMMANDS, buffer, COUNT, 2, 16); break;
    }
    end_xfb(cb, 0, 0, 0, 0);
    end_rendering(cb);
    finish();
    report(name, check(name, &e, ~0u));
}

/* A first buffer with room for two of six triangles and part of a third:
 * two are captured, in both buffers, and the query counts two written of
 * six needed. */
static void overflow(u64 pipeline) {
    unsigned list[18];
    for (unsigned k = 0; k < 18; k++)
        list[k] = k;
    struct expected e;
    expect(&e, 3, list, 18, 1, 0);
    clear_outputs();
    begin();
    reset_query(cb, pool, 0, 1);
    begin_query(cb, pool, 0, 0, 0);
    begin_pass();
    bind_inputs(pipeline);
    bind_outputs(2 * 3 * 8 + 20);
    begin_xfb(cb, 0, 0, 0, 0);
    draw(cb, 18, 1, 0, 0);
    end_xfb(cb, 0, 0, 0, 0);
    end_rendering(cb);
    end_query(cb, pool, 0, 0);
    finish();
    int ok = check("a buffer too small", &e, 6);
    u64 results[3] = {0, 0, 0};
    int r = query_results(device, pool, 0, 1, sizeof results, results, sizeof results, 0x1 | 0x2 | 0x4);
    if (r != 0 || results[0] != 2 || results[1] != 6 || results[2] != 1) {
        printf("a buffer too small: query %d gives %lu written, %lu needed, available %lu\n", r, results[0], results[1], results[2]);
        ok = 0;
    }
    report("a buffer too small", ok);
}

/* A capture ended into counter buffers, resumed from them in a second
 * render pass: the second draw's records follow the first's, and the
 * counters hold the bytes written. */
static void resumed(u64 pipeline) {
    unsigned list[8];
    for (unsigned k = 0; k < 8; k++)
        list[k] = k;
    struct expected e;
    expect(&e, 0, list, 5, 1, 0);
    clear_outputs();
    u64 *counters = (u64 *)(mapped + COUNTERS);
    counters[0] = counters[1] = 0x1234;
    u64 counter_buffers[2] = {buffer, buffer}, counter_offsets[2] = {COUNTERS, COUNTERS + 8};
    begin();
    begin_pass();
    bind_inputs(pipeline);
    bind_outputs(XFB_SIZE);
    begin_xfb(cb, 0, 0, 0, 0);
    draw(cb, 2, 1, 0, 0);
    end_xfb(cb, 0, 2, counter_buffers, counter_offsets);
    end_rendering(cb);
    /* The counters, written by one capture and read by the next. */
    struct memory_barrier counted = {46, 0, 0x08000000, 0x04000000};
    barrier(cb, 0x01000000, 0x01000000, 0, 1, &counted, 0, 0, 0, 0);
    begin_pass();
    bind_inputs(pipeline);
    bind_outputs(XFB_SIZE);
    begin_xfb(cb, 0, 2, counter_buffers, counter_offsets);
    draw(cb, 3, 1, 2, 0);
    end_xfb(cb, 0, 2, counter_buffers, counter_offsets);
    end_rendering(cb);
    finish();
    int ok = check("resumed from counters", &e, ~0u);
    unsigned *words = (unsigned *)(mapped + COUNTERS);
    if (words[0] != 5 * 8 || words[2] != 5 * 4) {
        printf("resumed from counters: counters %u and %u, not %u and %u\n", words[0], words[2], 5 * 8, 5 * 4);
        ok = 0;
    }
    report("resumed from counters", ok);
}

static u64 make_pipeline(u64 vert, unsigned topology, unsigned restart, unsigned discard) {
    struct stage_info stage = {18, 0, 0, 0x1, vert, "main", 0};
    struct vertex_binding vb[3] = {{0, 8, 0}, {1, 4, 0}, {2, 4, 1}};
    struct vertex_attribute va[3] = {{0, 0, 103, 0}, {1, 1, 98, 0}, {2, 2, 98, 0}};
    struct vertex_state vs = {19, 0, 0, 3, vb, 3, va};
    struct assembly_state as = {20, 0, 0, topology, restart};
    struct viewport vp = {0, 0, W, W, 0, 1};
    struct rect sc = {0, 0, W, W};
    struct viewport_state vps = {22, 0, 0, 1, &vp, 1, &sc};
    struct raster_state rs = {23, 0, 0, 0, discard, 0, 0, 0, 0, 0, 0, 0, 1};
    struct multisample_state ms = {24, 0, 0, 1, 0, 0, 0, 0, 0};
    struct blend_attachment ba = {0, 0, 0, 0, 0, 0, 0, 0xf};
    struct blend_state bs = {26, 0, 0, 0, 0, 1, &ba, {0, 0, 0, 0}};
    unsigned format = 98;
    struct rendering_create rc = {1000044002, 0, 0, 1, &format, 0, 0};
    struct pipeline_info pi = {28, &rc, 0, 1, &stage, &vs, &as, 0, &vps, &rs, &ms, 0, &bs, 0, layout, 0, 0, 0, -1};
    u64 pipeline = 0;
    int r = FN(int (*)(void *, u64, unsigned, const struct pipeline_info *, const void *, u64 *),
               "vkCreateGraphicsPipelines")(device, 0, 1, &pi, 0, &pipeline);
    if (r != 0)
        printf("pipeline of topology %u: %d\n", topology, r);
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
    struct app_info app = {0, 0, "vkxfb", 1, 0, 0, (1u << 22) | (3u << 12)};
    struct instance_info ii = {1, 0, 0, &app, 0, 0, 0, 0};
    if (FN(int (*)(const struct instance_info *, const void *, void **), "vkCreateInstance")(&ii, 0, &instance) != 0) {
        printf("no instance\n");
        return 1;
    }
    unsigned n = 1;
    void *gpu = 0;
    FN(int (*)(void *, unsigned *, void **), "vkEnumeratePhysicalDevices")(instance, &n, &gpu);
    struct xfb_features xf = {1000028000, 0, 0, 0};
    struct v13_features f13 = {53, &xf, {0}};
    struct v12_features f12 = {51, &f13, {0}};
    struct features2 f2 = {1000059000, &f12, {0}};
    FN(void (*)(void *, struct features2 *), "vkGetPhysicalDeviceFeatures2")(gpu, &f2);
    struct xfb_properties xp = {1000028001, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    struct properties2 p2 = {1000059001, &xp, {0}};
    FN(void (*)(void *, struct properties2 *), "vkGetPhysicalDeviceProperties2")(gpu, &p2);
    printf("transform feedback: %u\n", xf.xfb);
    printf("buffers: %u, queries: %u, indirect count: %u, dynamic rendering: %u\n", xp.buffers, xp.queries, f12.f[1], f13.f[12]);
    if (!xf.xfb || xp.buffers < 2 || !xp.queries || !f13.f[12])
        return 1;
    /* Only what the test uses: draws with a count where the device has
     * them (a Mac's virtual GPU has not). */
    unsigned indirect_count = f12.f[1];
    memset(f2.f, 0, sizeof f2.f);
    memset(f12.f, 0, sizeof f12.f);
    f12.f[1] = indirect_count;
    memset(f13.f, 0, sizeof f13.f);
    f13.f[12] = 1;
    xf.streams = 0;
    float priority = 1;
    const char *extensions[] = {"VK_EXT_transform_feedback"};
    struct queue_info qi = {2, 0, 0, 0, 1, &priority};
    struct device_info di = {3, &f2, 0, 1, &qi, 0, 0, 1, extensions, 0};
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
    draw_indirect_count = FN(void (*)(void *, u64, u64, u64, u64, unsigned, unsigned), "vkCmdDrawIndirectCount");
    bind_xfb = FN(void (*)(void *, unsigned, unsigned, const u64 *, const u64 *, const u64 *), "vkCmdBindTransformFeedbackBuffersEXT");
    begin_xfb = FN(void (*)(void *, unsigned, unsigned, const u64 *, const u64 *), "vkCmdBeginTransformFeedbackEXT");
    end_xfb = FN(void (*)(void *, unsigned, unsigned, const u64 *, const u64 *), "vkCmdEndTransformFeedbackEXT");
    begin_query = FN(void (*)(void *, u64, unsigned, unsigned, unsigned), "vkCmdBeginQueryIndexedEXT");
    end_query = FN(void (*)(void *, u64, unsigned, unsigned), "vkCmdEndQueryIndexedEXT");
    reset_query = FN(void (*)(void *, u64, unsigned, unsigned), "vkCmdResetQueryPool");
    query_results = FN(int (*)(void *, u64, unsigned, unsigned, u64, void *, u64, unsigned), "vkGetQueryPoolResults");
    submit = FN(int (*)(void *, unsigned, const struct submit_info *, u64), "vkQueueSubmit");
    wait_idle = FN(int (*)(void *), "vkQueueWaitIdle");
    if (!bind_xfb || !begin_xfb || !end_xfb || !begin_query || !end_query) {
        printf("no transform feedback commands\n");
        return 1;
    }

    struct pool_info pool_info = {39, 0, 0x2, 0};
    u64 cb_pool = 0;
    FN(int (*)(void *, const struct pool_info *, const void *, u64 *), "vkCreateCommandPool")(device, &pool_info, 0, &cb_pool);
    struct cb_info cbi = {40, 0, cb_pool, 0, 1};
    FN(int (*)(void *, const struct cb_info *, void **), "vkAllocateCommandBuffers")(device, &cbi, &cb);
    struct query_pool_info qpi = {11, 0, 0, 1000028004, 1, 0};
    if (FN(int (*)(void *, const struct query_pool_info *, const void *, u64 *), "vkCreateQueryPool")(device, &qpi, 0, &pool) != 0) {
        printf("no query pool\n");
        return 1;
    }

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
    /* Vertices, indices, commands, captures and counters. */
    struct buffer_info bfi = {12, 0, 0, BUFFER_SIZE, 0x80 | 0x40 | 0x100 | 0x2 | 0x800 | 0x1000, 0, 0, 0};
    FN(int (*)(void *, const struct buffer_info *, const void *, u64 *), "vkCreateBuffer")(device, &bfi, 0, &buffer);
    FN(void (*)(void *, u64, struct requirements *), "vkGetBufferMemoryRequirements")(device, buffer, &req);
    struct allocate_info bai = {5, 0, req.size, memory_type(gpu, req.bits, 0x2 | 0x4)};
    u64 buffer_memory = 0;
    allocate(device, &bai, 0, &buffer_memory);
    FN(int (*)(void *, u64, u64, u64), "vkBindBufferMemory")(device, buffer, buffer_memory, 0);
    FN(int (*)(void *, u64, u64, u64, unsigned, void **), "vkMapMemory")(device, buffer_memory, 0, ~0ul, 0, (void **)&mapped);
    float *positions = (float *)(mapped + POSITIONS);
    unsigned *tags = (unsigned *)(mapped + TAGS), *itags = (unsigned *)(mapped + ITAGS);
    for (unsigned k = 0; k < VERTICES; k++) {
        positions[2 * k] = -1 + (float)k / VERTICES * 2;
        positions[2 * k + 1] = (k % 2) ? 0.9f : -0.9f;
        tags[k] = 0xa000 + k * 7;
        itags[k] = 0xb00 + k * 3;
    }

    struct module_info vmi = {16, 0, 0, sizeof VERT, VERT};
    u64 vert = 0;
    FN(int (*)(void *, const struct module_info *, const void *, u64 *), "vkCreateShaderModule")(device, &vmi, 0, &vert);
    struct layout_info li = {30, 0, 0, 0, 0, 0, 0};
    FN(int (*)(void *, const struct layout_info *, const void *, u64 *), "vkCreatePipelineLayout")(device, &li, 0, &layout);

    for (unsigned i = 0; i < TOPOLOGY_COUNT; i++) {
        const struct topology *t = &TOPOLOGIES[i];
        u64 p = make_pipeline(vert, t->vk, 0, 1);
        for (enum kind k = DRAW; k <= INDIRECT_COUNT; k++)
            if (k != RESTARTED && (k != INDIRECT_COUNT || indirect_count))
                run(t, p, k);
    }
    u64 strip = make_pipeline(vert, 4, 1, 1);
    run(&TOPOLOGIES[4], strip, RESTARTED);
    u64 list = make_pipeline(vert, 3, 0, 1);
    overflow(list);
    u64 points = make_pipeline(vert, 0, 0, 1);
    resumed(points);
    /* Captured while it is drawn. */
    u64 drawn = make_pipeline(vert, 3, 0, 0);
    struct topology rasterized = {3, "triangle list rasterized"};
    run(&rasterized, drawn, DRAW);
    printf("%u of %u cases ok\n", cases - failures, cases);
    return failures != 0;
}
