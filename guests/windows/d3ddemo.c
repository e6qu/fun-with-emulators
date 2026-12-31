/* A Direct3D program for Windows on Arm (ARM64), run through Wine under fwe:
 *
 *   d3ddemo          a window, "fwe Direct3D demo", in which Direct3D 9
 *                    draws a turning triangle on a plain background, frame
 *                    after frame, until the window is closed; it prints
 *                    the adapter Direct3D names and, after the first
 *                    frame, the colours read back from it
 *   d3ddemo probe    what each way to the GPU gives here, a line each: the
 *                    renderer and version of Wine's OpenGL (what Direct3D 9
 *                    to 11 draw through), the adapter DXGI names, Direct3D
 *                    9's adapter, the feature level Direct3D 11 makes a
 *                    device at, and the highest Direct3D 12 gives
 *
 * Built by the tests with `zig cc -target aarch64-windows-gnu` (mingw-w64's
 * headers and import libraries, which zig carries).
 */
#define COBJMACROS
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <d3d9.h>
#include <d3d11.h>
#include <d3d12.h>
#include <dxgi.h>
#include <GL/gl.h>

#define WIDTH 320
#define HEIGHT 240
/* The background, and the triangle's corners. */
#define BACKGROUND D3DCOLOR_XRGB(0x20, 0x40, 0x60)

struct vertex {
    float x, y, z, rhw;
    DWORD colour;
};

static LRESULT CALLBACK on_message(HWND w, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_DESTROY) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(w, msg, wp, lp);
}

/* Wine's OpenGL, as a program gets it through WGL: its renderer and
 * version. */
static void probe_opengl(void) {
    HWND w = CreateWindowA("STATIC", "fwe OpenGL probe", WS_POPUP, 0, 0, 16, 16, NULL, NULL,
                           GetModuleHandleA(NULL), NULL);
    HDC dc = w ? GetDC(w) : NULL;
    PIXELFORMATDESCRIPTOR pfd = {0};
    pfd.nSize = sizeof pfd;
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    int format = dc ? ChoosePixelFormat(dc, &pfd) : 0;
    HGLRC rc = format && SetPixelFormat(dc, format, &pfd) ? wglCreateContext(dc) : NULL;
    if (rc && wglMakeCurrent(dc, rc)) {
        printf("opengl: %s, %s\n", (const char *)glGetString(GL_RENDERER),
               (const char *)glGetString(GL_VERSION));
        wglMakeCurrent(NULL, NULL);
    } else {
        printf("opengl: none (%lu)\n", (unsigned long)GetLastError());
    }
    if (rc) {
        wglDeleteContext(rc);
    }
    if (dc) {
        ReleaseDC(w, dc);
    }
    if (w) {
        DestroyWindow(w);
    }
}

static void probe(void) {
    probe_opengl();
    IDXGIFactory *factory = NULL;
    IDXGIAdapter *adapter = NULL;
    DXGI_ADAPTER_DESC desc;
    if (SUCCEEDED(CreateDXGIFactory(&IID_IDXGIFactory, (void **)&factory)) &&
        SUCCEEDED(IDXGIFactory_EnumAdapters(factory, 0, &adapter)) &&
        SUCCEEDED(IDXGIAdapter_GetDesc(adapter, &desc))) {
        char name[256];
        WideCharToMultiByte(CP_UTF8, 0, desc.Description, -1, name, sizeof name, NULL, NULL);
        printf("dxgi: adapter %s\n", name);
    } else {
        printf("dxgi: none\n");
    }
    if (adapter) {
        IDXGIAdapter_Release(adapter);
    }
    if (factory) {
        IDXGIFactory_Release(factory);
    }
    IDirect3D9 *d3d9 = Direct3DCreate9(D3D_SDK_VERSION);
    D3DADAPTER_IDENTIFIER9 id;
    if (d3d9 && SUCCEEDED(IDirect3D9_GetAdapterIdentifier(d3d9, D3DADAPTER_DEFAULT, 0, &id))) {
        printf("d3d9: adapter %s\n", id.Description);
    } else {
        printf("d3d9: none\n");
    }
    if (d3d9) {
        IDirect3D9_Release(d3d9);
    }
    ID3D11Device *d11 = NULL;
    D3D_FEATURE_LEVEL level = 0;
    HRESULT hr = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0,
                                   D3D11_SDK_VERSION, &d11, &level, NULL);
    if (SUCCEEDED(hr)) {
        printf("d3d11: feature level %x_%x\n", level >> 12, (level >> 8) & 0xf);
        ID3D11Device_Release(d11);
    } else {
        printf("d3d11: failed %#lx\n", (unsigned long)hr);
    }
    ID3D12Device *d12 = NULL;
    hr = D3D12CreateDevice(NULL, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&d12);
    if (SUCCEEDED(hr)) {
        static const D3D_FEATURE_LEVEL levels[] = {D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1,
                                                   D3D_FEATURE_LEVEL_12_0, D3D_FEATURE_LEVEL_12_1};
        D3D12_FEATURE_DATA_FEATURE_LEVELS have = {4, levels, 0};
        if (SUCCEEDED(ID3D12Device_CheckFeatureSupport(d12, D3D12_FEATURE_FEATURE_LEVELS, &have,
                                                       sizeof have))) {
            level = have.MaxSupportedFeatureLevel;
            printf("d3d12: feature level %x_%x\n", level >> 12, (level >> 8) & 0xf);
        } else {
            printf("d3d12: device made, its feature levels not told\n");
        }
        ID3D12Device_Release(d12);
    } else {
        printf("d3d12: failed %#lx\n", (unsigned long)hr);
    }
}

/* The colours of the first frame, read back: how many pixels are the
 * background, and the colour at the triangle's middle. */
static void read_back(IDirect3DDevice9 *dev) {
    IDirect3DSurface9 *target = NULL, *copy = NULL;
    D3DLOCKED_RECT locked;
    if (FAILED(IDirect3DDevice9_GetRenderTarget(dev, 0, &target)) ||
        FAILED(IDirect3DDevice9_CreateOffscreenPlainSurface(dev, WIDTH, HEIGHT, D3DFMT_X8R8G8B8,
                                                            D3DPOOL_SYSTEMMEM, &copy, NULL)) ||
        FAILED(IDirect3DDevice9_GetRenderTargetData(dev, target, copy)) ||
        FAILED(IDirect3DSurface9_LockRect(copy, &locked, NULL, D3DLOCK_READONLY))) {
        printf("read back: failed\n");
    } else {
        int background = 0;
        for (int y = 0; y < HEIGHT; y++) {
            const DWORD *row = (const DWORD *)((const BYTE *)locked.pBits + y * locked.Pitch);
            for (int x = 0; x < WIDTH; x++) {
                background += (row[x] & 0xffffff) == (BACKGROUND & 0xffffff);
            }
        }
        const DWORD *middle =
            (const DWORD *)((const BYTE *)locked.pBits + HEIGHT / 2 * locked.Pitch);
        printf("read back: background %d of %d, middle %06lx\n", background, WIDTH * HEIGHT,
               (unsigned long)(middle[WIDTH / 2] & 0xffffff));
        IDirect3DSurface9_UnlockRect(copy);
    }
    if (copy) {
        IDirect3DSurface9_Release(copy);
    }
    if (target) {
        IDirect3DSurface9_Release(target);
    }
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && strcmp(argv[1], "probe") == 0) {
        probe();
        return 0;
    }
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = on_message;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "fwe-d3d";
    wc.hCursor = LoadCursorA(NULL, (LPCSTR)IDC_ARROW);
    RegisterClassA(&wc);
    RECT r = {0, 0, WIDTH, HEIGHT};
    AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, FALSE);
    HWND w = CreateWindowA("fwe-d3d", "fwe Direct3D demo", WS_OVERLAPPEDWINDOW, 0, 0,
                           r.right - r.left, r.bottom - r.top, NULL, NULL, wc.hInstance, NULL);
    ShowWindow(w, SW_SHOW);
    IDirect3D9 *d3d = Direct3DCreate9(D3D_SDK_VERSION);
    if (!d3d) {
        printf("Direct3DCreate9: failed\n");
        return 1;
    }
    D3DADAPTER_IDENTIFIER9 id;
    if (SUCCEEDED(IDirect3D9_GetAdapterIdentifier(d3d, D3DADAPTER_DEFAULT, 0, &id))) {
        printf("adapter: %s\n", id.Description);
    }
    D3DPRESENT_PARAMETERS pp = {0};
    pp.Windowed = TRUE;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.BackBufferFormat = D3DFMT_X8R8G8B8;
    pp.BackBufferWidth = WIDTH;
    pp.BackBufferHeight = HEIGHT;
    pp.hDeviceWindow = w;
    pp.PresentationInterval = D3DPRESENT_INTERVAL_ONE;
    IDirect3DDevice9 *dev = NULL;
    HRESULT hr = IDirect3D9_CreateDevice(d3d, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, w,
                                         D3DCREATE_HARDWARE_VERTEXPROCESSING, &pp, &dev);
    if (FAILED(hr)) {
        printf("CreateDevice: failed %#lx\n", (unsigned long)hr);
        return 1;
    }
    IDirect3DDevice9_SetFVF(dev, D3DFVF_XYZRHW | D3DFVF_DIFFUSE);
    IDirect3DDevice9_SetRenderState(dev, D3DRS_CULLMODE, D3DCULL_NONE);
    IDirect3DDevice9_SetRenderState(dev, D3DRS_LIGHTING, FALSE);
    static const DWORD colours[3] = {D3DCOLOR_XRGB(0xff, 0x30, 0x30),
                                     D3DCOLOR_XRGB(0x30, 0xff, 0x30),
                                     D3DCOLOR_XRGB(0x30, 0x30, 0xff)};
    for (unsigned frame = 0;; frame++) {
        MSG msg;
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) {
                printf("frames: %u\n", frame);
                return 0;
            }
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
        struct vertex v[3];
        float turn = frame * 0.05f;
        for (int i = 0; i < 3; i++) {
            float a = turn + i * 2.0943951f;
            v[i] = (struct vertex){WIDTH / 2 + 100 * cosf(a), HEIGHT / 2 + 100 * sinf(a), 0.5f,
                                   1.0f, colours[i]};
        }
        IDirect3DDevice9_Clear(dev, 0, NULL, D3DCLEAR_TARGET, BACKGROUND, 1.0f, 0);
        IDirect3DDevice9_BeginScene(dev);
        IDirect3DDevice9_DrawPrimitiveUP(dev, D3DPT_TRIANGLELIST, 1, v, sizeof v[0]);
        IDirect3DDevice9_EndScene(dev);
        if (frame == 0) {
            read_back(dev);
        }
        hr = IDirect3DDevice9_Present(dev, NULL, NULL, NULL, NULL);
        if (FAILED(hr)) {
            printf("Present: failed %#lx at frame %u\n", (unsigned long)hr, frame);
            return 1;
        }
        if (frame % 300 == 0) {
            printf("frame %u\n", frame);
        }
    }
}
