#include "tray.h"
#include <shellapi.h>
#include <cstdio>
#include <cwchar>

static constexpr UINT WM_TRAY_CB = WM_USER + 42;
static constexpr UINT_PTR TIMER_CLICK_ID = 1;
static constexpr UINT_PTR TIMER_ICON_ID  = 2;
static constexpr UINT16 MENU_MAIN = 1001;
static constexpr UINT16 MENU_EXIT = 1002;
static constexpr UINT16 MENU_BAR  = 1003;
static constexpr UINT16 MENU_MINI = 1004;
static constexpr UINT16 MENU_DOCK = 1005;

static HWND g_trayHwnd = nullptr;
static HICON g_baseIcon = nullptr;
static HICON g_dynIcon = nullptr;
static bool g_trayReady = false;
static bool g_suppressUp = false;
static UINT g_taskbarCreatedMsg = 0;
static int g_lastBucket = -1;
static TrayCallbacks g_cb;

static HICON createDynamicTrayIcon(uint64_t util) {
    int sz = GetSystemMetrics(SM_CXSMICON);
    if (sz < 16) sz = 16;

    static const uint8_t digits[10][5] = {
        {0b111, 0b101, 0b101, 0b101, 0b111}, // 0
        {0b010, 0b110, 0b010, 0b010, 0b111}, // 1
        {0b111, 0b001, 0b111, 0b100, 0b111}, // 2
        {0b111, 0b001, 0b111, 0b001, 0b111}, // 3
        {0b101, 0b101, 0b111, 0b001, 0b001}, // 4
        {0b111, 0b100, 0b111, 0b001, 0b111}, // 5
        {0b111, 0b100, 0b111, 0b101, 0b111}, // 6
        {0b111, 0b001, 0b001, 0b010, 0b010}, // 7
        {0b111, 0b101, 0b111, 0b101, 0b111}, // 8
        {0b111, 0b101, 0b111, 0b001, 0b111}, // 9
    };

    const uint32_t bg    = 0xFF0D1321; // (13, 19, 33)
    const uint32_t track = 0xFF2C3C62; // (44, 60, 98)
    uint32_t fg = 0xFF4FF0FF;          // <60 cyan
    if (util >= 85) fg = 0xFFFF4D6A;   // >=85 red
    else if (util >= 60) fg = 0xFFFFC861; // 60-84 amber

    uint32_t grid[16][16]{};
    auto setPx = [&](int x, int y, uint32_t c) {
        if (x >= 0 && x < 16 && y >= 0 && y < 16) grid[y][x] = c;
    };

    // Rounded background (skip 4 corners)
    for (int y = 0; y < 16; ++y) {
        for (int x = 0; x < 16; ++x) {
            if ((x == 0 || x == 15) && (y == 0 || y == 15)) continue;
            setPx(x, y, bg);
        }
    }

    // 2-digit pixel number
    int shown = (int)(util > 99 ? 99 : util);
    int dList[2] = {shown / 10, shown % 10};
    int count = (shown < 10) ? 1 : 2;
    int x0 = (shown < 10) ? 5 : 1;
    int startIdx = (shown < 10) ? 1 : 0;
    for (int i = 0; i < count; ++i) {
        int d = dList[startIdx + i];
        int ox = x0 + i * 8;
        for (int row = 0; row < 5; ++row) {
            for (int col = 0; col < 3; ++col) {
                if ((digits[d][row] >> (2 - col)) & 1) {
                    for (int dy = 0; dy < 2; ++dy) {
                        for (int dx = 0; dx < 2; ++dx) {
                            setPx(ox + col * 2 + dx, 2 + row * 2 + dy, fg);
                        }
                    }
                }
            }
        }
    }

    // Bottom 14x2 progress bar
    int fill = (int)(util * 14 / 100);
    if (fill > 14) fill = 14;
    if (util > 0 && fill == 0) fill = 1;
    for (int x = 0; x < 14; ++x) {
        uint32_t c = (x < fill) ? fg : track;
        setPx(1 + x, 13, c);
        setPx(1 + x, 14, c);
    }

    BITMAPV5HEADER bi{};
    bi.bV5Size = sizeof(bi);
    bi.bV5Width = sz;
    bi.bV5Height = -sz;
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask   = 0x00FF0000;
    bi.bV5GreenMask = 0x0000FF00;
    bi.bV5BlueMask  = 0x000000FF;
    bi.bV5AlphaMask = 0xFF000000;

    HDC hdcScreen = GetDC(nullptr);
    void* bits = nullptr;
    HBITMAP hColor = CreateDIBSection(hdcScreen, reinterpret_cast<BITMAPINFO*>(&bi), DIB_RGB_COLORS, &bits, nullptr, 0);
    ReleaseDC(nullptr, hdcScreen);
    if (!hColor || !bits) return nullptr;

    uint32_t* px = static_cast<uint32_t*>(bits);
    for (int y = 0; y < sz; ++y) {
        for (int x = 0; x < sz; ++x) {
            px[y * sz + x] = grid[y * 16 / sz][x * 16 / sz];
        }
    }

    HBITMAP hMask = CreateBitmap(sz, sz, 1, 1, nullptr);
    ICONINFO ii{};
    ii.fIcon = TRUE;
    ii.hbmMask = hMask;
    ii.hbmColor = hColor;
    HICON hIcon = CreateIconIndirect(&ii);
    DeleteObject(hColor);
    DeleteObject(hMask);
    return hIcon;
}

static bool addTrayIcon() {
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = g_trayHwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY_CB;
    nid.hIcon = g_dynIcon ? g_dynIcon : g_baseIcon;
    wcsncpy(nid.szTip, L"GPU Monitor - 实时显卡监控", 127);
    g_trayReady = Shell_NotifyIconW(NIM_ADD, &nid) != FALSE;
    return g_trayReady;
}

void showTrayMenu() {
    HMENU menu = CreatePopupMenu();
    if (!menu) return;

    bool vis = false, exp = false, mini = false;
    if (g_cb.queryState) g_cb.queryState(vis, exp, mini);
    bool dock = g_cb.queryDock ? g_cb.queryDock() : true;

    AppendMenuW(menu, MF_STRING | ((vis && mini) ? MF_CHECKED : 0),            MENU_MINI, L"迷你卡片");
    AppendMenuW(menu, MF_STRING | ((vis && !mini && !exp) ? MF_CHECKED : 0),   MENU_BAR,  L"悬浮条");
    AppendMenuW(menu, MF_STRING | ((vis && !mini && exp) ? MF_CHECKED : 0),    MENU_MAIN, L"主界面");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING | (dock ? MF_CHECKED : 0), MENU_DOCK, L"贴边自动隐藏");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, MENU_EXIT, L"退出");

    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(g_trayHwnd);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_trayHwnd, nullptr);
    PostMessageW(g_trayHwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

static LRESULT CALLBACK trayWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (g_taskbarCreatedMsg != 0 && msg == g_taskbarCreatedMsg) {
        addTrayIcon();
        return 0;
    }
    switch (msg) {
        case WM_TRAY_CB:
            switch (LOWORD(lp)) {
                case WM_LBUTTONUP:
                    if (g_suppressUp) {
                        g_suppressUp = false;
                    } else {
                        SetTimer(hwnd, TIMER_CLICK_ID, GetDoubleClickTime(), nullptr);
                    }
                    break;
                case WM_LBUTTONDBLCLK:
                    KillTimer(hwnd, TIMER_CLICK_ID);
                    g_suppressUp = true;
                    if (g_cb.onShowMain) g_cb.onShowMain();
                    break;
                case WM_RBUTTONUP:
                    KillTimer(hwnd, TIMER_CLICK_ID);
                    showTrayMenu();
                    break;
            }
            return 0;
        case WM_TIMER:
            if (wp == TIMER_CLICK_ID) {
                KillTimer(hwnd, TIMER_CLICK_ID);
                if (g_cb.onToggleMini) g_cb.onToggleMini();
            } else if (wp == TIMER_ICON_ID) {
                if (g_cb.queryUtil) updateTrayTooltipAndIcon(g_cb.queryUtil());
            }
            return 0;
        case WM_COMMAND:
            switch (LOWORD(wp)) {
                case MENU_MAIN:
                    if (g_cb.onShowMain) g_cb.onShowMain();
                    break;
                case MENU_BAR:
                    if (g_cb.onShowBar) g_cb.onShowBar();
                    break;
                case MENU_MINI:
                    if (g_cb.onShowMini) g_cb.onShowMini();
                    break;
                case MENU_DOCK:
                    if (g_cb.onToggleDock) g_cb.onToggleDock();
                    break;
                case MENU_EXIT:
                    removeTray();
                    if (g_cb.onQuit) g_cb.onQuit();
                    break;
            }
            return 0;
        case WM_DESTROY:
            removeTray();
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

bool initTray(HWND mainHwnd, HINSTANCE hInst, TrayCallbacks cb) {
    (void)mainHwnd;
    g_cb = std::move(cb);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = trayWndProc;
    wc.hInstance = hInst;
    wc.lpszClassName = L"GpuMonCppTrayWnd";
    RegisterClassExW(&wc);

    g_trayHwnd = CreateWindowExW(WS_EX_TOOLWINDOW, wc.lpszClassName, L"", WS_POPUP,
                                 0, 0, 0, 0, nullptr, nullptr, hInst, nullptr);
    if (!g_trayHwnd) return false;

    g_taskbarCreatedMsg = RegisterWindowMessageW(L"TaskbarCreated");
    g_baseIcon = LoadIconW(hInst, MAKEINTRESOURCEW(101));
    if (!g_baseIcon) g_baseIcon = LoadIconW(nullptr, MAKEINTRESOURCEW(32512));
    g_dynIcon = createDynamicTrayIcon(0);

    if (!addTrayIcon()) return false;
    SetTimer(g_trayHwnd, TIMER_ICON_ID, 1000, nullptr);
    return true;
}

void updateTrayTooltipAndIcon(uint64_t util) {
    if (!g_trayReady || !g_trayHwnd) return;
    int bucket = (int)util;
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = g_trayHwnd;
    nid.uID = 1;
    nid.uFlags = NIF_TIP;
    swprintf(nid.szTip, 127, L"GPU Monitor - GPU 使用率 %llu%%", (unsigned long long)util);

    if (bucket != g_lastBucket) {
        HICON nextIcon = createDynamicTrayIcon(util);
        if (nextIcon) {
            if (g_dynIcon) DestroyIcon(g_dynIcon);
            g_dynIcon = nextIcon;
            nid.uFlags |= NIF_ICON;
            nid.hIcon = g_dynIcon;
            g_lastBucket = bucket;
        }
    }
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

void removeTray() {
    if (g_trayHwnd) {
        KillTimer(g_trayHwnd, TIMER_ICON_ID);
        KillTimer(g_trayHwnd, TIMER_CLICK_ID);
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = g_trayHwnd;
        nid.uID = 1;
        Shell_NotifyIconW(NIM_DELETE, &nid);
    }
    if (g_dynIcon) {
        DestroyIcon(g_dynIcon);
        g_dynIcon = nullptr;
    }
    g_trayReady = false;
}
