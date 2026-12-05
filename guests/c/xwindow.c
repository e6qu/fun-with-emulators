/* An X client of its own (the protocol written by hand, no libraries)
 * with a window: it connects to display argv[1] (":<n>") by its Unix
 * socket (/tmp/.X11-unix/X<n>), makes a 64x48 window whose background is
 * one colour (0x40c020), titled argv[2], of class "xwindow", taking
 * WM_DELETE_WINDOW, and maps it. It says "mapped" once the server maps
 * it, "key <code> <1|0>" for each key pressed and released (by Linux's
 * evdev code, the X keycode less 8), and "closed" when its window manager
 * asks it to close, and ends. The clipboard: C takes CLIPBOARD, its text
 * COPIED as UTF8_STRING (it says "owned"), which it gives whoever asks;
 * V asks for CLIPBOARD as UTF8_STRING and says "pasted TEXT" (or "pasted
 * nothing"). */
#include <stddef.h>
#include <stdint.h>

int dprintf(int fd, const char *fmt, ...);
int socket(int domain, int type, int protocol);
int connect(int fd, const void *addr, unsigned len);
long write(int fd, const void *buf, unsigned long n);
long read(int fd, void *buf, unsigned long n);
void *memcpy(void *d, const void *s, unsigned long n);
unsigned long strlen(const char *s);

#define W 64
#define H 48
#define COPIED "copied in an X window"

static int fd;
static uint8_t buf[1 << 16];

static int put(const void *p, unsigned long n) {
    const uint8_t *b = p;
    while (n > 0) {
        long r = write(fd, b, n);
        if (r <= 0) return -1;
        b += r;
        n -= (unsigned long)r;
    }
    return 0;
}

static int get(void *p, unsigned long n) {
    uint8_t *b = p;
    while (n > 0) {
        long r = read(fd, b, n);
        if (r <= 0) return -1;
        b += r;
        n -= (unsigned long)r;
    }
    return 0;
}

static uint16_t u16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t u32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

struct req {
    uint8_t b[512];
    unsigned n;
};
static void r8(struct req *r, uint8_t v) { r->b[r->n++] = v; }
static void r16(struct req *r, uint16_t v) { r8(r, v & 0xff); r8(r, v >> 8); }
static void r32(struct req *r, uint32_t v) { r16(r, v & 0xffff); r16(r, v >> 16); }
static void bytes(struct req *r, const void *p, unsigned n) {
    memcpy(r->b + r->n, p, n);
    r->n += n;
    while (r->n % 4) r8(r, 0);
}
static int send_req(struct req *r) {
    r->b[2] = (uint8_t)(r->n / 4);
    r->b[3] = (uint8_t)((r->n / 4) >> 8);
    return put(r->b, r->n);
}
static struct req start(uint8_t major, uint8_t data) {
    struct req r = {{0}, 0};
    r8(&r, major);
    r8(&r, data);
    r16(&r, 0);
    return r;
}

/* The next reply's 32 bytes (and its extra data after them), events
 * passed over; -1 for an error or a closed connection. */
static int reply(void) {
    for (;;) {
        if (get(buf, 32) < 0) return -1;
        if (buf[0] == 0) {
            dprintf(1, "X error %u (request %u)\n", buf[1], buf[10]);
            return -1;
        }
        if (buf[0] == 1) {
            uint32_t more = 4 * u32(buf + 4);
            if (more > sizeof buf - 32 || get(buf + 32, more) < 0) return -1;
            return 0;
        }
    }
}

static uint32_t intern(const char *name) {
    struct req r = start(16, 0); /* InternAtom */
    r16(&r, (uint16_t)strlen(name));
    r16(&r, 0);
    bytes(&r, name, (unsigned)strlen(name));
    if (send_req(&r) < 0 || reply() < 0) return 0;
    return u32(buf + 8);
}

static int property(uint32_t window, uint32_t prop, uint32_t type, uint8_t format, const void *data,
                    uint32_t units) {
    struct req r = start(18, 0); /* ChangeProperty, Replace */
    r32(&r, window);
    r32(&r, prop);
    r32(&r, type);
    r8(&r, format);
    r8(&r, 0);
    r16(&r, 0);
    r32(&r, units);
    bytes(&r, data, units * format / 8);
    return send_req(&r);
}

int main(int argc, char **argv) {
    if (argc < 3 || argv[1][0] != ':') {
        dprintf(1, "usage: xwindow :<n> TITLE\n");
        return 2;
    }
    struct {
        uint16_t family;
        char path[108];
    } addr = {1, {0}};
    const char *dir = "/tmp/.X11-unix/X";
    unsigned long d = strlen(dir), i = 0;
    memcpy(addr.path, dir, d);
    for (const char *p = argv[1] + 1; *p && *p != '.' && i < 8; p++) addr.path[d + i++] = *p;
    fd = socket(1, 1, 0);
    if (connect(fd, &addr, sizeof addr) != 0) {
        dprintf(1, "cannot connect to %s\n", addr.path);
        return 1;
    }
    /* The setup, with no authorization. */
    uint8_t setup[12] = {'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    if (put(setup, 12) < 0 || get(buf, 8) < 0 || buf[0] != 1) {
        dprintf(1, "setup refused\n");
        return 1;
    }
    uint32_t more = 4 * u16(buf + 6);
    if (more > sizeof buf - 8 || get(buf + 8, more) < 0) return 1;
    uint32_t id_base = u32(buf + 12);
    uint16_t vendor = u16(buf + 24);
    uint8_t formats = buf[29];
    const uint8_t *screen = buf + 40 + ((vendor + 3) & ~3u) + 8 * formats;
    uint32_t root = u32(screen);

    uint32_t window = id_base;
    struct req r = start(1, 0); /* CreateWindow, the parent's depth */
    r32(&r, window);
    r32(&r, root);
    r16(&r, 0);
    r16(&r, 0);
    r16(&r, W);
    r16(&r, H);
    r16(&r, 0); /* no border */
    r16(&r, 1); /* InputOutput */
    r32(&r, 0); /* the parent's visual */
    r32(&r, 0x2 | 0x800); /* BackPixel, EventMask */
    r32(&r, 0x40c020);
    r32(&r, 0x1 | 0x2 | 0x20000); /* KeyPress, KeyRelease, StructureNotify */
    if (send_req(&r) < 0) return 1;

    uint32_t protocols = intern("WM_PROTOCOLS"), delete = intern("WM_DELETE_WINDOW");
    uint32_t clipboard = intern("CLIPBOARD"), utf8 = intern("UTF8_STRING");
    uint32_t targets = intern("TARGETS"), pasted = intern("XWINDOW_PASTED");
    if (!protocols || !delete || !clipboard || !utf8 || !targets || !pasted) return 1;
    const char *title = argv[2];
    static const char class[] = "xwindow\0xwindow";
    if (property(window, 39 /* WM_NAME */, 31 /* STRING */, 8, title, (uint32_t)strlen(title)) < 0 ||
        property(window, 67 /* WM_CLASS */, 31, 8, class, sizeof class) < 0 ||
        property(window, protocols, 4 /* ATOM */, 32, &delete, 1) < 0)
        return 1;
    r = start(8, 0); /* MapWindow */
    r32(&r, window);
    if (send_req(&r) < 0) return 1;

    for (;;) {
        if (get(buf, 32) < 0) {
            dprintf(1, "connection closed\n");
            return 1;
        }
        switch (buf[0] & 0x7f) {
        case 0:
            dprintf(1, "X error %u (request %u)\n", buf[1], buf[10]);
            return 1;
        case 2: /* KeyPress */
        case 3: /* KeyRelease */ {
            unsigned code = buf[1] - 8u;
            int press = (buf[0] & 0x7f) == 2;
            uint32_t time = u32(buf + 4);
            dprintf(1, "key %u %u\n", code, press);
            if (press && code == 46) { /* C */
                r = start(22, 0); /* SetSelectionOwner */
                r32(&r, window);
                r32(&r, clipboard);
                r32(&r, time);
                if (send_req(&r) < 0) return 1;
                dprintf(1, "owned\n");
            } else if (press && code == 47) { /* V */
                r = start(24, 0); /* ConvertSelection */
                r32(&r, window);
                r32(&r, clipboard);
                r32(&r, utf8);
                r32(&r, pasted);
                r32(&r, time);
                if (send_req(&r) < 0) return 1;
            }
            break;
        }
        case 30: { /* SelectionRequest: CLIPBOARD's text, or its targets */
            uint32_t time = u32(buf + 4), requestor = u32(buf + 12);
            uint32_t selection = u32(buf + 16), target = u32(buf + 20), prop = u32(buf + 24);
            if (prop == 0) prop = target;
            int given = 1;
            if (selection == clipboard && target == targets) {
                uint32_t list[2] = {targets, utf8};
                if (property(requestor, prop, 4 /* ATOM */, 32, list, 2) < 0) return 1;
            } else if (selection == clipboard && target == utf8) {
                if (property(requestor, prop, utf8, 8, COPIED, (uint32_t)strlen(COPIED)) < 0) return 1;
            } else {
                given = 0;
            }
            r = start(25, 0); /* SendEvent, no propagation */
            r32(&r, requestor);
            r32(&r, 0);
            uint8_t ev[32] = {31}; /* SelectionNotify */
            memcpy(ev + 4, &time, 4);
            memcpy(ev + 8, &requestor, 4);
            memcpy(ev + 12, &selection, 4);
            memcpy(ev + 16, &target, 4);
            uint32_t answered = given ? prop : 0;
            memcpy(ev + 20, &answered, 4);
            memcpy(r.b + r.n, ev, 32);
            r.n += 32;
            if (send_req(&r) < 0) return 1;
            break;
        }
        case 31: /* SelectionNotify: the clipboard's text, or none */
            if (u32(buf + 20) == 0) {
                dprintf(1, "pasted nothing\n");
                break;
            }
            r = start(20, 1); /* GetProperty, deleting it */
            r32(&r, window);
            r32(&r, pasted);
            r32(&r, 0); /* any type */
            r32(&r, 0);
            r32(&r, 1024);
            if (send_req(&r) < 0 || reply() < 0) return 1;
            dprintf(1, "pasted %.*s\n", (int)u32(buf + 16), (const char *)buf + 32);
            break;
        case 19: /* MapNotify */
            if (u32(buf + 8) == window) dprintf(1, "mapped\n");
            break;
        case 33: /* ClientMessage */
            if (buf[1] == 32 && u32(buf + 8) == protocols && u32(buf + 12) == delete) {
                dprintf(1, "closed\n");
                return 0;
            }
            break;
        }
    }
}
