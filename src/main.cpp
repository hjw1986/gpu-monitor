#include "webview2_min.h"
#include "gpu_collector.h"
#include "tray.h"
#include "wv2_install.h"
#include "speedtest.h"
#include "net_diag.h"
#include "net_tools.h"

std::string setAdapterStateJson(const std::string& adapter, bool enable);
std::string renewAdapterIpJson(const std::string& adapter);
std::string listListeningPortsJson(const std::string& filter);
std::string scanTcpPortsJson(const std::string& host, const std::string& portsSpec);
std::string listArpTableJson();
std::string clearArpCacheJson();
std::string sendWolMagicPacketJson(const std::string& mac, const std::string& broadcastIp, int port);
std::string resetNetworkStackJson(const std::string& mode);
std::string listWifiProfilesJson();

#include <dwmapi.h>
#include <shlobj.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <algorithm>
#include <unordered_map>
#include <unordered_set>
#include <atomic>
#include <cstdio>
#include <cwchar>
#include <fstream>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#define IDI_RADAR_ICON 101
#define IDR_INDEX_HTML 201
#define IDR_WV2_LOADER 202

// ---- Window geometry (logical px, scaled by DPI) ----
static constexpr int32_t BAR_W   = 1200; // 拉宽悬浮条，放得下 4 个卡片
static constexpr int32_t BAR_H   = 84;
static constexpr int32_t PANEL_W = 1200;
static constexpr int32_t PANEL_H = 616;
static constexpr int32_t MINI_W  = 158;  // 胶囊悬浮吸附球宽度
static constexpr int32_t MINI_H  = 52;   // 胶囊悬浮吸附球高度
static constexpr int32_t EDGE_X  = 20;
static constexpr int32_t EDGE_Y  = 40;

// ---- Global UI state ----
static HINSTANCE g_hInst = nullptr;
static HWND g_hwnd = nullptr;
static ICoreWebView2Controller* g_controller = nullptr;
static ICoreWebView2* g_webview = nullptr;
static GpuCollector* g_collector = nullptr;
static SpeedTester* g_speedTester = nullptr;
static NetDiag* g_netDiag = nullptr;
static std::atomic<bool> g_running{true};

static std::mutex g_uiMu;
static bool g_expanded = true;
static bool g_mini = false;
static bool g_vramAlert = true;
static int  g_sortKey = -1;
static bool g_sortAsc = false;
static std::string g_selLuid;
static int32_t g_anchorX = 0;
static int32_t g_anchorBottom = 0;
static bool g_anchorOK = false;
static bool g_maximized = false;
static bool g_autoMiniOnBlur = false;
static constexpr UINT WM_APP_CHECK_AUTOMINI = WM_APP + 1;
static constexpr UINT WM_APP_RPC_DONE = WM_APP + 2;
struct PendingRpcResult { long long id; std::string json; };
static RECT g_restoreRect{};
static bool g_hasRestoreRect = false;

// ---- 贴边挂件状态 ----
enum class DockSide { None, Left, Right, Top };
static DockSide g_dockSide = DockSide::None;
static bool g_dockEnabled = true;
static bool g_menuOpen = false;
static bool g_dragging = false;
static bool g_tabShown = false;
static DWORD g_leaveTick = 0;
static UINT g_dockTimerMs = 0;
static constexpr UINT_PTR TIMER_DOCK = 77;
static constexpr int32_t DOCK_SNAP = 24;
static constexpr int32_t DOCK_PEEK = 54;
static constexpr DWORD   DOCK_HIDE_DELAY = 500;

static void logWv2Diag(const wchar_t* tag, HRESULT hr) {
    wchar_t tmpDir[MAX_PATH]{};
    std::wstring path = (GetTempPathW(MAX_PATH, tmpDir) > 0)
        ? (std::wstring(tmpDir) + L"wv2_install.log")
        : L"wv2_install.log";
    FILE* fp = nullptr;
    if (_wfopen_s(&fp, path.c_str(), L"a, ccs=UTF-8") == 0 && fp) {
        SYSTEMTIME st{};
        GetLocalTime(&st);
        std::fwprintf(fp, L"[%04d-%02d-%02d %02d:%02d:%02d] %ls hr=0x%08X\n",
                      st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
                      tag, static_cast<unsigned>(hr));
        std::fclose(fp);
    }
}

#ifndef DWMWA_WINDOW_CORNER_PREFERENCE
#define DWMWA_WINDOW_CORNER_PREFERENCE 33
#endif
#ifndef DWMWA_BORDER_COLOR
#define DWMWA_BORDER_COLOR 34
#endif

static void applyDwmWindowShape(HWND hwnd, bool rounded) {
    if (!hwnd) return;
    // 2 = DWMWCP_ROUND, 1 = DWMWCP_DONOTROUND (Windows 11; ignored harmlessly on Win10)
    DWORD pref = rounded ? 2u : 1u;
    DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &pref, sizeof(pref));
    // 0xFFFFFFFE = DWMWA_COLOR_NONE (suppress thin light/gray border ring around corners)
    DWORD noBorder = 0xFFFFFFFEu;
    DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, &noBorder, sizeof(noBorder));
}

static int sc(int32_t px) {
    UINT dpi = 96;
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (u32) {
        typedef UINT (WINAPI *fn_GetDpiForWindow)(HWND);
        auto pGetDpi = (fn_GetDpiForWindow)GetProcAddress(u32, "GetDpiForWindow");
        if (pGetDpi && g_hwnd) dpi = pGetDpi(g_hwnd);
    }
    if (dpi < 96) dpi = 96;
    return (int)((int64_t)px * dpi / 96);
}

static bool isSystemLightTheme() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD val = 0, sz = sizeof(val);
    LONG r = RegQueryValueExW(hKey, L"AppsUseLightTheme", nullptr, nullptr, reinterpret_cast<LPBYTE>(&val), &sz);
    RegCloseKey(hKey);
    return (r == ERROR_SUCCESS && val != 0);
}

static std::string buildCurrentPayload() {
    bool exp, mini, alert, asc;
    int sk;
    std::string luid;
    {
        std::lock_guard<std::mutex> lk(g_uiMu);
        exp = g_expanded;
        mini = g_mini;
        alert = g_vramAlert;
        sk = g_sortKey;
        asc = g_sortAsc;
        luid = g_selLuid;
    }
    return g_collector->buildPayloadJson(exp, mini, isSystemLightTheme(), alert, sk, asc, luid);
}

static void setDockTab(bool on) {
    if (!g_webview) return;
    if (on == g_tabShown) return;
    g_tabShown = on;
    const wchar_t* side = L"right";
    if (g_dockSide == DockSide::Left) side = L"left";
    else if (g_dockSide == DockSide::Top) side = L"top";
    std::wstring js = L"window.__setDock&&window.__setDock(";
    js += on ? L"true,'" : L"false,'";
    js += side;
    js += L"')";
    g_webview->ExecuteScript(js.c_str(), nullptr);
}

static void setPagePaused(bool paused) {
    if (!g_webview) return;
    std::wstring js = L"window.__setPaused&&window.__setPaused(";
    js += paused ? L"true)" : L"false)";
    g_webview->ExecuteScript(js.c_str(), nullptr);
}

static bool getMonitorAreas(RECT& wa, RECT& mon) {
    HMONITOR hm = g_hwnd ? MonitorFromWindow(g_hwnd, MONITOR_DEFAULTTONEAREST)
                         : MonitorFromPoint(POINT{0, 0}, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (hm && GetMonitorInfoW(hm, &mi)) {
        wa = mi.rcWork;
        mon = mi.rcMonitor;
        return true;
    }
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    mon = wa;
    return false;
}

static void layoutWindow(int32_t logicalW, int32_t logicalH) {
    if (!g_hwnd) return;
    int W = sc(logicalW);
    int H = sc(logicalH);

    RECT wa{}, mon{};
    getMonitorAreas(wa, mon);

    int x, y;
    {
        std::lock_guard<std::mutex> lk(g_uiMu);
        if (!g_anchorOK) {
            g_anchorX = wa.left + (wa.right - wa.left - W) / 2;
            g_anchorBottom = wa.top + (wa.bottom - wa.top - H) / 2 + H;
            g_anchorOK = true;
        }
        x = g_anchorX;
        y = g_anchorBottom - H;
    }

    if (y < wa.top) y = wa.top;
    if (y + H > wa.bottom) y = wa.bottom - H;
    if (x + W > wa.right) x = wa.right - W;
    if (x < wa.left) x = wa.left;

    if (g_dockEnabled && g_dockSide != DockSide::None) {
        if (g_dockSide == DockSide::Left) x = wa.left;
        else if (g_dockSide == DockSide::Right) x = wa.right - W;
        else if (g_dockSide == DockSide::Top) y = wa.top;
        std::lock_guard<std::mutex> lk(g_uiMu);
        g_anchorX = x;
        g_anchorBottom = y + H;
    }

    if (g_tabShown) setDockTab(false);
    applyDwmWindowShape(g_hwnd, !g_mini && !g_maximized);
    SetWindowPos(g_hwnd, g_mini ? HWND_TOPMOST : HWND_NOTOPMOST, x, y, W, H, SWP_NOACTIVATE | SWP_SHOWWINDOW);
    if (g_controller) {
        RECT rc{0, 0, W, H};
        g_controller->put_Bounds(rc);
    }
}

static bool dockEdgeIsOuter(DockSide side, const RECT& mon) {
    int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    switch (side) {
        case DockSide::Left:  return mon.left <= vx;
        case DockSide::Right: return mon.right >= vx + vw;
        case DockSide::Top:   return mon.top <= vy;
        default: return false;
    }
}

static void dockTargetPos(DockSide side, bool hidden, const RECT& rc, const RECT& wa, int& x, int& y) {
    int W = rc.right - rc.left, H = rc.bottom - rc.top;
    int peek = sc(DOCK_PEEK);
    x = rc.left;
    y = rc.top;
    switch (side) {
        case DockSide::Left:  x = hidden ? wa.left - W + peek : wa.left; break;
        case DockSide::Right: x = hidden ? wa.right - peek : wa.right - W; break;
        case DockSide::Top:   y = hidden ? wa.top - H + peek : wa.top; break;
        default: break;
    }
    if (side == DockSide::Top) {
        if (x + W > wa.right) x = wa.right - W;
        if (x < wa.left) x = wa.left;
    } else {
        if (y + H > wa.bottom) y = wa.bottom - H;
        if (y < wa.top) y = wa.top;
    }
}

static void setDockTimer(UINT ms) {
    if (!g_hwnd || g_dockTimerMs == ms) return;
    SetTimer(g_hwnd, TIMER_DOCK, ms, nullptr);
    g_dockTimerMs = ms;
}

static void evaluateDock() {
    if (!g_hwnd) return;
    if (g_maximized) { g_dockSide = DockSide::None; return; }
    if (!g_dockEnabled) { g_dockSide = DockSide::None; return; }

    RECT rc{}, wa{}, mon{};
    if (!GetWindowRect(g_hwnd, &rc)) return;
    getMonitorAreas(wa, mon);

    int snap = sc(DOCK_SNAP);
    DockSide best = DockSide::None;
    int bestDist = snap + 1;
    auto consider = [&](DockSide side, int dist) {
        if (dist <= snap && dist < bestDist && dockEdgeIsOuter(side, mon)) {
            best = side;
            bestDist = dist;
        }
    };
    consider(DockSide::Left,  rc.left - wa.left);
    consider(DockSide::Right, wa.right - rc.right);
    consider(DockSide::Top,   rc.top - wa.top);

    g_dockSide = best;
    g_leaveTick = 0;
    if (best == DockSide::None) { setDockTab(false); return; }

    int x, y;
    dockTargetPos(best, false, rc, wa, x, y);
    SetWindowPos(g_hwnd, nullptr, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    std::lock_guard<std::mutex> lk(g_uiMu);
    g_anchorX = x;
    g_anchorBottom = y + (rc.bottom - rc.top);
    g_anchorOK = true;
}

static void relayoutCurrent() {
    bool exp, mini;
    {
        std::lock_guard<std::mutex> lk(g_uiMu);
        exp = g_expanded;
        mini = g_mini;
    }
    if (mini) layoutWindow(MINI_W, MINI_H);
    else if (exp) layoutWindow(PANEL_W, PANEL_H);
    else layoutWindow(BAR_W, BAR_H);
}

static void toggleDockEnabled() {
    g_dockEnabled = !g_dockEnabled;
    if (!g_dockEnabled) {
        g_dockSide = DockSide::None;
        relayoutCurrent();
    } else {
        evaluateDock();
    }
}

static void dockTick() {
    if (!g_hwnd) return;
    if (g_maximized || !g_dockEnabled || g_dockSide == DockSide::None || g_dragging || !IsWindowVisible(g_hwnd)) {
        setDockTimer(200);
        return;
    }

    bool autoHideMode;
    {
        std::lock_guard<std::mutex> lk(g_uiMu);
        autoHideMode = g_mini || !g_expanded;
    }

    RECT rc{}, wa{}, mon{};
    GetWindowRect(g_hwnd, &rc);
    getMonitorAreas(wa, mon);
    POINT pt{};
    GetCursorPos(&pt);

    bool inside = PtInRect(&rc, pt) != FALSE;
    bool wantHidden = false;
    if (autoHideMode && !g_menuOpen) {
        if (inside) {
            g_leaveTick = 0;
        } else {
            if (g_leaveTick == 0) g_leaveTick = GetTickCount();
            wantHidden = (GetTickCount() - g_leaveTick >= DOCK_HIDE_DELAY);
            if (!wantHidden) { setDockTimer(100); return; }
        }
    } else {
        g_leaveTick = 0;
    }

    int tx, ty;
    dockTargetPos(g_dockSide, wantHidden, rc, wa, tx, ty);

    auto step = [](int cur, int tgt) {
        int d = tgt - cur;
        if (d > -3 && d < 3) return tgt;
        int n = cur + d * 2 / 5 + (d > 0 ? 1 : -1);
        if ((d > 0 && n > tgt) || (d < 0 && n < tgt)) n = tgt;
        return n;
    };
    int nx = step(rc.left, tx), ny = step(rc.top, ty);
    if (nx != rc.left || ny != rc.top) {
        SetWindowPos(g_hwnd, nullptr, nx, ny, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    }
    bool arrived = (nx == tx && ny == ty);

    if (!wantHidden && g_tabShown) {
        setDockTab(false);
        setPagePaused(false);
    }
    if (wantHidden && arrived && !g_tabShown) {
        setDockTab(true);
        setPagePaused(true);
    }

    setDockTimer(arrived ? 100 : 16);
}

static void pushModeToPage(bool exp, bool mini) {
    if (!g_webview) return;
    std::wstring js = L"window.__setExpanded&&window.__setExpanded(";
    js += (exp ? L"true," : L"false,");
    js += (mini ? L"true)" : L"false)");
    g_webview->ExecuteScript(js.c_str(), nullptr);
}

static void applyExpanded(bool expand) {
    {
        std::lock_guard<std::mutex> lk(g_uiMu);
        g_expanded = expand;
        g_mini = false;
        g_maximized = false;
    }
    if (g_webview) g_webview->ExecuteScript(L"window.__setMaximized&&window.__setMaximized(false)", nullptr);
    if (expand) layoutWindow(PANEL_W, PANEL_H);
    else layoutWindow(BAR_W, BAR_H);
}

static void toggleMaximizeWindow() {
    if (!g_hwnd) return;
    bool nextMax = !g_maximized;
    if (nextMax) {
        if (GetWindowRect(g_hwnd, &g_restoreRect)) {
            g_hasRestoreRect = true;
        }
        {
            std::lock_guard<std::mutex> lk(g_uiMu);
            g_expanded = true;
            g_mini = false;
        }
        g_maximized = true;
        g_dockSide = DockSide::None;
        if (g_tabShown) setDockTab(false);
        pushModeToPage(true, false);
        RECT wa{}, mon{};
        getMonitorAreas(wa, mon);
        int W = wa.right - wa.left;
        int H = wa.bottom - wa.top;
        applyDwmWindowShape(g_hwnd, false);
        SetWindowPos(g_hwnd, HWND_NOTOPMOST, wa.left, wa.top, W, H, SWP_NOACTIVATE | SWP_SHOWWINDOW);
        if (g_controller) {
            RECT rc{0, 0, W, H};
            g_controller->put_Bounds(rc);
        }
        if (g_webview) g_webview->ExecuteScript(L"window.__setMaximized&&window.__setMaximized(true)", nullptr);
    } else {
        g_maximized = false;
        if (g_hasRestoreRect) {
            std::lock_guard<std::mutex> lk(g_uiMu);
            g_anchorX = g_restoreRect.left;
            g_anchorBottom = g_restoreRect.bottom;
            g_anchorOK = true;
        }
        layoutWindow(PANEL_W, PANEL_H);
        if (g_webview) g_webview->ExecuteScript(L"window.__setMaximized&&window.__setMaximized(false)", nullptr);
    }
}

static void showFullDashboard() {
    if (!g_hwnd) return;
    g_dockSide = DockSide::None;
    if (g_tabShown) setDockTab(false);
    pushModeToPage(true, false);
    ShowWindow(g_hwnd, SW_SHOW);
    applyExpanded(true);
    SetForegroundWindow(g_hwnd);
}

static void showFloatingBar() {
    if (!g_hwnd) return;
    pushModeToPage(false, false);
    ShowWindow(g_hwnd, SW_SHOW);
    applyExpanded(false);
    SetForegroundWindow(g_hwnd);
}

static void showMiniCard() {
    if (!g_hwnd) return;
    {
        std::lock_guard<std::mutex> lk(g_uiMu);
        g_expanded = false;
        g_mini = true;
        g_maximized = false;
    }
    if (g_webview) g_webview->ExecuteScript(L"window.__setMaximized&&window.__setMaximized(false)", nullptr);
    pushModeToPage(false, true);

    int W = sc(MINI_W);
    int H = sc(MINI_H);
    RECT wa{}, mon{};
    getMonitorAreas(wa, mon);
    int x = wa.right - W;
    int y = wa.bottom - H - sc(24);
    if (y < wa.top) y = wa.top;
    if (x < wa.left) x = wa.left;
    if (g_tabShown) setDockTab(false);
    applyDwmWindowShape(g_hwnd, false);
    SetWindowPos(g_hwnd, HWND_TOPMOST, x, y, W, H, SWP_NOACTIVATE | SWP_SHOWWINDOW);
    if (g_controller) {
        RECT rc{0, 0, W, H};
        g_controller->put_Bounds(rc);
    }
    evaluateDock();
    ShowWindow(g_hwnd, SW_SHOWNA);
}

static void toggleMiniCard() {
    if (!g_hwnd) return;
    if (IsWindowVisible(g_hwnd)) {
        bool mini = false;
        {
            std::lock_guard<std::mutex> lk(g_uiMu);
            mini = g_mini;
        }
        if (!mini) showMiniCard();
        else ShowWindow(g_hwnd, SW_HIDE);
    } else {
        showMiniCard();
    }
}

static bool copyToClipboard(const std::string& utf8) {
    std::wstring w = utf8ToWide(utf8);
    if (!OpenClipboard(g_hwnd)) return false;
    EmptyClipboard();
    size_t bytes = (w.size() + 1) * sizeof(wchar_t);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!hg) {
        CloseClipboard();
        return false;
    }
    void* dst = GlobalLock(hg);
    std::memcpy(dst, w.c_str(), bytes);
    GlobalUnlock(hg);
    SetClipboardData(CF_UNICODETEXT, hg);
    CloseClipboard();
    return true;
}

static std::string extractJsonString(const std::string& json, const std::string& key) {
    std::string pat = "\"" + key + "\":\"";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return {};
    pos += pat.size();
    std::string out;
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '\\' && pos < json.size()) {
            char n = json[pos++];
            if (n == '"' || n == '\\' || n == '/') out += n;
            else if (n == 'n') out += '\n';
            else if (n == 'r') out += '\r';
            else if (n == 't') out += '\t';
            else out += n;
        } else if (c == '"') {
            break;
        } else {
            out += c;
        }
    }
    return out;
}

static long long extractJsonInt(const std::string& json, const std::string& key, long long def = 0) {
    std::string pat = "\"" + key + "\":";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return def;
    pos += pat.size();
    return std::strtoll(json.c_str() + pos, nullptr, 10);
}

static std::string extractArgsSlice(const std::string& json) {
    size_t pos = json.find("\"args\":[");
    if (pos == std::string::npos) return {};
    pos += 8;
    int depth = 1;
    size_t end = pos;
    bool inStr = false;
    while (end < json.size() && depth > 0) {
        char c = json[end];
        if (c == '\\' && inStr) { end += 2; continue; }
        if (c == '"') inStr = !inStr;
        else if (!inStr) {
            if (c == '[') ++depth;
            else if (c == ']') --depth;
        }
        ++end;
    }
    if (end > pos) return json.substr(pos, end - pos - 1);
    return {};
}

static std::string extractRpcArgString(const std::string& args) {
    if (args.size() >= 2 && args.front() == '"') {
        return extractJsonString("{\"v\":" + args + "}", "v");
    }
    return {};
}

static std::vector<std::string> parseArgsJsonArray(const std::string& args) {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < args.size()) {
        while (i < args.size() && (args[i] == ' ' || args[i] == '\t' || args[i] == '\r' ||
                                   args[i] == '\n' || args[i] == ',')) {
            ++i;
        }
        if (i >= args.size()) break;
        if (args[i] == '"') {
            ++i;
            std::string cur;
            while (i < args.size()) {
                char c = args[i++];
                if (c == '\\' && i < args.size()) {
                    char n = args[i++];
                    if (n == '"' || n == '\\' || n == '/') cur += n;
                    else if (n == 'n') cur += '\n';
                    else if (n == 'r') cur += '\r';
                    else if (n == 't') cur += '\t';
                    else cur += n;
                } else if (c == '"') {
                    break;
                } else {
                    cur += c;
                }
            }
            out.push_back(cur);
        } else {
            size_t e = args.find(',', i);
            size_t end = (e == std::string::npos) ? args.size() : e;
            std::string tok = args.substr(i, end - i);
            size_t a = tok.find_first_not_of(" \t\r\n");
            size_t b = tok.find_last_not_of(" \t\r\n");
            if (a == std::string::npos) tok.clear();
            else tok = tok.substr(a, b - a + 1);
            if (!tok.empty()) out.push_back(tok);
            i = end;
        }
    }
    return out;
}

static std::string urlEncodeLite(const std::string& s) {
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() * 2);
    for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(hex[(c >> 4) & 0x0F]);
            out.push_back(hex[c & 0x0F]);
        }
    }
    return out;
}

static std::string buildScanSpecWithAdapter(const std::string& args, const std::string& defaultSpec) {
    std::vector<std::string> v = parseArgsJsonArray(args);
    std::string spec = (!v.empty() && !v[0].empty()) ? v[0] : defaultSpec;
    std::string adapter = (v.size() >= 2) ? v[1] : std::string();
    std::string sourceIp = (v.size() >= 3) ? v[2] : std::string();

    if (spec.find('{') == 0) {
        std::string targets = extractJsonString(spec, "targets");
        std::string jAdapter = extractJsonString(spec, "adapter");
        std::string jSourceIp = extractJsonString(spec, "source_ip");
        if (!targets.empty()) spec = targets;
        else spec = defaultSpec;
        if (!jAdapter.empty()) adapter = jAdapter;
        if (!jSourceIp.empty()) sourceIp = jSourceIp;
    }

    if (adapter.empty() && sourceIp.empty()) return spec;
    char sep = (spec.find('?') == std::string::npos) ? '?' : '&';
    if (!adapter.empty() && spec.find("adapter=") == std::string::npos) {
        spec += sep;
        spec += "adapter=" + urlEncodeLite(adapter);
        sep = '&';
    }
    if (!sourceIp.empty() && spec.find("source_ip=") == std::string::npos) {
        spec += sep;
        spec += "source_ip=" + urlEncodeLite(sourceIp);
    }
    return spec;
}

static void resolveRpc(long long id, const std::string& resultJson) {
    if (!g_webview) return;
    std::string js = "window.__rpcResolve(" + std::to_string(id) + ",true," + resultJson + ")";
    g_webview->ExecuteScript(utf8ToWide(js).c_str(), nullptr);
}

static void handleRpcMessage(const std::string& msg) {
    long long id = extractJsonInt(msg, "id", 0);
    std::string fn = extractJsonString(msg, "fn");
    std::string args = extractArgsSlice(msg);

    if (fn == "pull") {
        resolveRpc(id, buildCurrentPayload());
    } else if (fn == "toggleExpand") {
        bool exp = (args.find("true") != std::string::npos);
        applyExpanded(exp);
        resolveRpc(id, buildCurrentPayload());
    } else if (fn == "toggleVramAlert") {
        {
            std::lock_guard<std::mutex> lk(g_uiMu);
            g_vramAlert = !g_vramAlert;
        }
        resolveRpc(id, buildCurrentPayload());
    } else if (fn == "setSort") {
        int key = (int)std::strtol(args.c_str(), nullptr, 10);
        bool asc = (args.find("true") != std::string::npos);
        {
            std::lock_guard<std::mutex> lk(g_uiMu);
            g_sortKey = key;
            g_sortAsc = asc;
        }
        resolveRpc(id, buildCurrentPayload());
    } else if (fn == "setAdapter") {
        std::string luid = extractRpcArgString(args);
        {
            std::lock_guard<std::mutex> lk(g_uiMu);
            g_selLuid = luid;
        }
        resolveRpc(id, buildCurrentPayload());
    } else if (fn == "copyText") {
        std::string text = extractRpcArgString(args);
        bool ok = copyToClipboard(text);
        resolveRpc(id, ok ? "true" : "false");
    } else if (fn == "toggleMaximize") {
        toggleMaximizeWindow();
        resolveRpc(id, std::string("{\"ok\":true,\"maximized\":") + (g_maximized ? "true" : "false") + "}");
    } else if (fn == "startDrag") {
        if (g_maximized) {
            resolveRpc(id, "null");
            return;
        }
        g_dragging = true;
        ReleaseCapture();
        SendMessageW(g_hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
        g_dragging = false;
        RECT rc{};
        if (GetWindowRect(g_hwnd, &rc)) {
            {
                std::lock_guard<std::mutex> lk(g_uiMu);
                g_anchorX = rc.left;
                g_anchorBottom = rc.bottom;
                g_anchorOK = true;
            }
            evaluateDock();
        }
        resolveRpc(id, "null");
    } else if (fn == "showMenu") {
        g_menuOpen = true;
        showTrayMenu();
        g_menuOpen = false;
        g_leaveTick = 0;
        resolveRpc(id, "null");
    } else if (fn == "showMini") {
        showMiniCard();
        resolveRpc(id, "true");
    } else if (fn == "toggleAutoMini") {
        g_autoMiniOnBlur = !g_autoMiniOnBlur;
        resolveRpc(id, std::string("{\"ok\":true,\"auto_mini\":") + (g_autoMiniOnBlur ? "true" : "false") + "}");
    } else if (fn == "minimizeToTray") {
        ShowWindow(g_hwnd, SW_HIDE);
        resolveRpc(id, "true");
    } else if (fn == "startSpeedtest") {
        std::string nodeId = extractRpcArgString(args);
        if (nodeId.empty()) nodeId = "cf";
        if (g_speedTester) {
            g_speedTester->start(nodeId);
            resolveRpc(id, g_speedTester->getSnapshotJson());
        } else {
            resolveRpc(id, "null");
        }
    } else if (fn == "stopSpeedtest") {
        if (g_speedTester) {
            g_speedTester->stop();
            resolveRpc(id, g_speedTester->getSnapshotJson());
        } else {
            resolveRpc(id, "null");
        }
    } else if (fn == "getSpeedtestState") {
        if (g_speedTester) {
            resolveRpc(id, g_speedTester->getSnapshotJson());
        } else {
            resolveRpc(id, "null");
        }
    } else if (fn == "refreshSpeedtestNodes") {
        if (g_speedTester) {
            g_speedTester->refreshNodesAsync();
            resolveRpc(id, g_speedTester->getSnapshotJson());
        } else {
            resolveRpc(id, "null");
        }
    } else if (fn == "startNetDiag") {
        std::string target = extractRpcArgString(args);
        if (target.empty()) target = "www.baidu.com";
        if (g_netDiag) {
            g_netDiag->start(target);
            resolveRpc(id, g_netDiag->getSnapshotJson());
        } else {
            resolveRpc(id, "null");
        }
    } else if (fn == "stopNetDiag") {
        if (g_netDiag) {
            g_netDiag->stop();
            resolveRpc(id, g_netDiag->getSnapshotJson());
        } else {
            resolveRpc(id, "null");
        }
    } else if (fn == "flushDnsCache") {
        resolveRpc(id, flushDnsCacheJson());
    } else if (fn == "scanSubnet") {
        std::string spec = buildScanSpecWithAdapter(args, "auto");
        std::thread([id, spec]() {
            std::string json = scanLanIpsJson(spec);
            if (g_hwnd && IsWindow(g_hwnd)) {
                auto* res = new PendingRpcResult{id, std::move(json)};
                if (!PostMessageW(g_hwnd, WM_APP_RPC_DONE, 0, reinterpret_cast<LPARAM>(res))) delete res;
            }
        }).detach();
    } else if (fn == "scanTargets") {
        std::string targetSpec = buildScanSpecWithAdapter(args, "auto");
        std::thread([id, targetSpec]() {
            std::string json = scanLanIpsJson(targetSpec);
            if (g_hwnd && IsWindow(g_hwnd)) {
                auto* res = new PendingRpcResult{id, std::move(json)};
                if (!PostMessageW(g_hwnd, WM_APP_RPC_DONE, 0, reinterpret_cast<LPARAM>(res))) delete res;
            }
        }).detach();
    } else if (fn == "networkScanStatus") {
        resolveRpc(id, networkScanStatusJson());
    } else if (fn == "scanLanFreeIps") {
        std::string targetSpec = buildScanSpecWithAdapter(args, "auto");
        std::thread([id, targetSpec]() {
            std::string json = scanLanIpsJson(targetSpec);
            if (g_hwnd && IsWindow(g_hwnd)) {
                auto* res = new PendingRpcResult{id, std::move(json)};
                if (!PostMessageW(g_hwnd, WM_APP_RPC_DONE, 0, reinterpret_cast<LPARAM>(res))) delete res;
            }
        }).detach();
    } else if (fn == "cancelLanScan") {
        resolveRpc(id, cancelLanScanJson());
    } else if (fn == "hostsList") {
        resolveRpc(id, hostsListJson());
    } else if (fn == "hostsAdd") {
        std::vector<std::string> v = parseArgsJsonArray(args);
        resolveRpc(id, v.size()>=2 ? hostsAddJson(v[0],v[1]) : "{\"ok\":false,\"err\":\"参数不足\"}");
    } else if (fn == "hostsRemove") {
        resolveRpc(id, hostsRemoveJson(extractRpcArgString(args)));
    } else if (fn == "networkInfo") {
        resolveRpc(id, networkInfoJson());
    } else if (fn == "setDnsServers") {
        std::vector<std::string> v = parseArgsJsonArray(args);
        resolveRpc(id, v.size()>=2 ? setDnsServersJson(v[0],v[1],v.size()>2?v[2]:"") : "{\"ok\":false,\"err\":\"参数不足\"}");
    } else if (fn == "setDnsDhcp") {
        resolveRpc(id, setDnsDhcpJson(extractRpcArgString(args)));
    } else if (fn == "setAdapterState") {
        std::vector<std::string> v = parseArgsJsonArray(args);
        if (v.size() < 2) {
            resolveRpc(id, "{\"ok\":false,\"err\":\"参数不足\"}");
        } else {
            std::string adapter = v[0];
            bool enable = (v[1] == "1" || v[1] == "true");
            std::thread([id, adapter, enable]() {
                std::string json = setAdapterStateJson(adapter, enable);
                if (g_hwnd && IsWindow(g_hwnd)) {
                    auto* res = new PendingRpcResult{id, std::move(json)};
                    if (!PostMessageW(g_hwnd, WM_APP_RPC_DONE, 0, reinterpret_cast<LPARAM>(res))) delete res;
                }
            }).detach();
        }
    } else if (fn == "renewAdapterIp") {
        std::string adapter = extractRpcArgString(args);
        std::thread([id, adapter]() {
            std::string json = renewAdapterIpJson(adapter);
            if (g_hwnd && IsWindow(g_hwnd)) {
                auto* res = new PendingRpcResult{id, std::move(json)};
                if (!PostMessageW(g_hwnd, WM_APP_RPC_DONE, 0, reinterpret_cast<LPARAM>(res))) delete res;
            }
        }).detach();
    } else if (fn == "listListeningPorts") {
        std::string filter = extractRpcArgString(args);
        std::thread([id, filter]() {
            std::string json = listListeningPortsJson(filter);
            if (g_hwnd && IsWindow(g_hwnd)) {
                auto* res = new PendingRpcResult{id, std::move(json)};
                if (!PostMessageW(g_hwnd, WM_APP_RPC_DONE, 0, reinterpret_cast<LPARAM>(res))) delete res;
            }
        }).detach();
    } else if (fn == "scanTcpPorts") {
        std::vector<std::string> v = parseArgsJsonArray(args);
        std::string host = v.size() >= 1 ? v[0] : "";
        std::string portsSpec = v.size() >= 2 ? v[1] : "";
        if (host.empty()) {
            resolveRpc(id, "{\"ok\":false,\"error\":\"请输入目标主机或 IP\"}");
        } else {
            std::thread([id, host, portsSpec]() {
                std::string json = scanTcpPortsJson(host, portsSpec);
                if (g_hwnd && IsWindow(g_hwnd)) {
                    auto* res = new PendingRpcResult{id, std::move(json)};
                    if (!PostMessageW(g_hwnd, WM_APP_RPC_DONE, 0, reinterpret_cast<LPARAM>(res))) delete res;
                }
            }).detach();
        }
    } else if (fn == "listArpTable") {
        std::thread([id]() {
            std::string json = listArpTableJson();
            if (g_hwnd && IsWindow(g_hwnd)) {
                auto* res = new PendingRpcResult{id, std::move(json)};
                if (!PostMessageW(g_hwnd, WM_APP_RPC_DONE, 0, reinterpret_cast<LPARAM>(res))) delete res;
            }
        }).detach();
    } else if (fn == "clearArpCache") {
        std::thread([id]() {
            std::string json = clearArpCacheJson();
            if (g_hwnd && IsWindow(g_hwnd)) {
                auto* res = new PendingRpcResult{id, std::move(json)};
                if (!PostMessageW(g_hwnd, WM_APP_RPC_DONE, 0, reinterpret_cast<LPARAM>(res))) delete res;
            }
        }).detach();
    } else if (fn == "sendWolMagicPacket") {
        std::vector<std::string> v = parseArgsJsonArray(args);
        std::string mac = v.size() >= 1 ? v[0] : "";
        std::string bcast = (v.size() >= 2 && !v[1].empty()) ? v[1] : "255.255.255.255";
        int port = (v.size() >= 3 && !v[2].empty()) ? std::atoi(v[2].c_str()) : 9;
        if (port <= 0 || port > 65535) port = 9;
        if (mac.empty()) {
            resolveRpc(id, "{\"ok\":false,\"error\":\"请输入有效的 MAC 地址\"}");
        } else {
            std::thread([id, mac, bcast, port]() {
                std::string json = sendWolMagicPacketJson(mac, bcast, port);
                if (g_hwnd && IsWindow(g_hwnd)) {
                    auto* res = new PendingRpcResult{id, std::move(json)};
                    if (!PostMessageW(g_hwnd, WM_APP_RPC_DONE, 0, reinterpret_cast<LPARAM>(res))) delete res;
                }
            }).detach();
        }
    } else if (fn == "resetNetworkStack") {
        std::string mode = extractRpcArgString(args);
        std::thread([id, mode]() {
            std::string json = resetNetworkStackJson(mode);
            if (g_hwnd && IsWindow(g_hwnd)) {
                auto* res = new PendingRpcResult{id, std::move(json)};
                if (!PostMessageW(g_hwnd, WM_APP_RPC_DONE, 0, reinterpret_cast<LPARAM>(res))) delete res;
            }
        }).detach();
    } else if (fn == "listWifiProfiles") {
        std::thread([id]() {
            std::string json = listWifiProfilesJson();
            if (g_hwnd && IsWindow(g_hwnd)) {
                auto* res = new PendingRpcResult{id, std::move(json)};
                if (!PostMessageW(g_hwnd, WM_APP_RPC_DONE, 0, reinterpret_cast<LPARAM>(res))) delete res;
            }
        }).detach();
    } else if (fn == "resetHostsDefault") {
        resolveRpc(id, resetHostsDefaultJson());
    } else if (fn == "startupList") {
        resolveRpc(id, startupListJson());
    } else if (fn == "startupAdd") {
        std::vector<std::string> v = parseArgsJsonArray(args);
        resolveRpc(id, v.size()>=2 ? startupAddJson(v[0],v[1]) : "{\"ok\":false,\"err\":\"参数不足\"}");
    } else if (fn == "startupRemove") {
        std::vector<std::string> v = parseArgsJsonArray(args);
        resolveRpc(id, v.size()>=3 ? startupRemoveJson(v[0],v[1],v[2]) : "{\"ok\":false,\"err\":\"参数不足\"}");
    } else if (fn == "startupSetState") {
        std::vector<std::string> v = parseArgsJsonArray(args);
        resolveRpc(id, v.size()>=4 ? startupSetStateJson(v[0],v[1],v[2],v[3]=="1"||v[3]=="true") : "{\"ok\":false,\"err\":\"参数不足\"}");
    } else if (fn == "getProcessConnections") {
        uint32_t targetPid = (uint32_t)std::strtoul(args.c_str(), nullptr, 10);
        resolveRpc(id, queryProcessConnectionsJson(targetPid));
    } else if (fn == "getNetDiagState") {
        if (g_netDiag) {
            resolveRpc(id, g_netDiag->getSnapshotJson());
        } else {
            resolveRpc(id, "null");
        }
    } else if (fn == "openPingLogLocation") {
        std::wstring logW = getPingLogPathW();
        if (GetFileAttributesW(logW.c_str()) == INVALID_FILE_ATTRIBUTES) {
            std::ofstream ofs(logW.c_str(), std::ios::binary | std::ios::app);
        }
        std::wstring param = L"/select,\"" + logW + L"\"";
        HINSTANCE res = ShellExecuteW(nullptr, L"open", L"explorer.exe", param.c_str(), nullptr, SW_SHOWNORMAL);
        if ((INT_PTR)res > 32) {
            resolveRpc(id, "{\"ok\":true,\"path\":\"" + jsonEscape(wideToUtf8(logW)) + "\"}");
        } else {
            resolveRpc(id, "{\"ok\":false,\"err\":\"打开日志所在目录失败\"}");
        }
    } else if (fn == "clearPingLogFile") {
        bool ok = clearPingLogFile();
        resolveRpc(id, ok ? "{\"ok\":true}" : "{\"ok\":false,\"err\":\"清空 ping_history.log 失败\"}");
    } else if (fn == "pingHostOnce") {
        std::string target = extractRpcArgString(args);
        if (target.empty()) target = "www.baidu.com";
        std::thread([id, target]() {
            std::string json = pingHostOnceJson(target);
            if (g_hwnd && IsWindow(g_hwnd)) {
                auto* res = new PendingRpcResult{id, std::move(json)};
                if (!PostMessageW(g_hwnd, WM_APP_RPC_DONE, 0, reinterpret_cast<LPARAM>(res))) {
                    delete res;
                }
            }
        }).detach();
    } else if (fn == "testConnectivity") {
        if (g_speedTester) {
            g_speedTester->testConnectivityAsync();
            resolveRpc(id, g_speedTester->getSnapshotJson());
        } else {
            resolveRpc(id, "null");
        }
    } else if (fn == "killProcess") {
        uint32_t targetPid = (uint32_t)std::strtoul(args.c_str(), nullptr, 10);
        if (targetPid <= 4 || targetPid == GetCurrentProcessId()) {
            resolveRpc(id, "{\"ok\":false,\"err\":\"不允许结束系统关键进程或本程序\"}");
        } else {
            HANDLE hp = OpenProcess(PROCESS_TERMINATE, FALSE, targetPid);
            if (!hp) {
                DWORD err = GetLastError();
                std::string msg = (err == ERROR_ACCESS_DENIED)
                    ? "权限不足（请尝试以管理员身份运行本程序）"
                    : ("无法打开进程 (错误码 " + std::to_string(err) + ")");
                resolveRpc(id, "{\"ok\":false,\"err\":\"" + jsonEscape(msg) + "\"}");
            } else {
                BOOL ok = TerminateProcess(hp, 1);
                DWORD err = ok ? 0 : GetLastError();
                CloseHandle(hp);
                if (ok) {
                    resolveRpc(id, "{\"ok\":true}");
                } else {
                    resolveRpc(id, "{\"ok\":false,\"err\":\"结束进程失败 (错误码 " + std::to_string(err) + ")\"}");
                }
            }
        }
    } else if (fn == "killProcessTree") {
        uint32_t targetPid = (uint32_t)std::strtoul(args.c_str(), nullptr, 10);
        uint32_t selfPid = GetCurrentProcessId();
        if (targetPid <= 4 || targetPid == selfPid) {
            resolveRpc(id, "{\"ok\":false,\"err\":\"不允许结束系统关键进程或本程序\"}");
        } else {
            std::unordered_map<uint32_t, std::vector<uint32_t>> childrenMap;
            HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnap != INVALID_HANDLE_VALUE) {
                PROCESSENTRY32W pe{};
                pe.dwSize = sizeof(pe);
                if (Process32FirstW(hSnap, &pe)) {
                    do {
                        if (pe.th32ProcessID > 0 && pe.th32ParentProcessID != pe.th32ProcessID) {
                            childrenMap[pe.th32ParentProcessID].push_back(pe.th32ProcessID);
                        }
                    } while (Process32NextW(hSnap, &pe));
                }
                CloseHandle(hSnap);
            }
            std::vector<uint32_t> order;
            std::unordered_set<uint32_t> visited;
            bool touchesSelf = false;
            std::vector<uint32_t> stack{targetPid};
            while (!stack.empty()) {
                uint32_t cur = stack.back();
                stack.pop_back();
                if (!visited.insert(cur).second) continue;
                if (cur == selfPid || cur <= 4) touchesSelf = true;
                order.push_back(cur);
                if (auto it = childrenMap.find(cur); it != childrenMap.end()) {
                    for (uint32_t ch : it->second) stack.push_back(ch);
                }
            }
            if (touchesSelf) {
                resolveRpc(id, "{\"ok\":false,\"err\":\"进程树包含系统关键进程或本程序，已阻止结束\"}");
            } else {
                int killed = 0, failed = 0;
                DWORD lastErr = 0;
                for (auto it = order.rbegin(); it != order.rend(); ++it) {
                    HANDLE hp = OpenProcess(PROCESS_TERMINATE, FALSE, *it);
                    if (hp) {
                        if (TerminateProcess(hp, 1)) ++killed;
                        else { ++failed; lastErr = GetLastError(); }
                        CloseHandle(hp);
                    } else {
                        ++failed;
                        lastErr = GetLastError();
                    }
                }
                if (killed > 0) {
                    resolveRpc(id, "{\"ok\":true,\"killed\":" + std::to_string(killed) + ",\"failed\":" + std::to_string(failed) + "}");
                } else {
                    std::string msg = (lastErr == ERROR_ACCESS_DENIED)
                        ? "权限不足（请尝试以管理员身份运行本程序）"
                        : ("结束进程树失败 (错误码 " + std::to_string(lastErr) + ")");
                    resolveRpc(id, "{\"ok\":false,\"err\":\"" + jsonEscape(msg) + "\"}");
                }
            }
        }
    } else if (fn == "openFileLocation") {
        std::string path = extractRpcArgString(args);
        std::wstring wpath = utf8ToWide(path);
        if (wpath.empty() || wpath.front() == L'(' || GetFileAttributesW(wpath.c_str()) == INVALID_FILE_ATTRIBUTES) {
            resolveRpc(id, "{\"ok\":false,\"err\":\"无法定位该进程的可执行文件路径\"}");
        } else {
            std::wstring param = L"/select,\"" + wpath + L"\"";
            HINSTANCE res = ShellExecuteW(nullptr, L"open", L"explorer.exe", param.c_str(), nullptr, SW_SHOWNORMAL);
            if ((INT_PTR)res > 32) {
                resolveRpc(id, "{\"ok\":true}");
            } else {
                resolveRpc(id, "{\"ok\":false,\"err\":\"打开资源管理器失败\"}");
            }
        }
    } else if (fn == "elevateSelf") {
        wchar_t exePath[MAX_PATH]{};
        DWORD len = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
        if (len == 0 || len >= MAX_PATH) {
            resolveRpc(id, "{\"ok\":false,\"err\":\"无法获取当前程序路径\"}");
        } else {
            HINSTANCE res = ShellExecuteW(g_hwnd, L"runas", exePath, nullptr, nullptr, SW_SHOWNORMAL);
            if ((INT_PTR)res > 32) {
                resolveRpc(id, "{\"ok\":true}");
                removeTray();
                g_running = false;
                PostQuitMessage(0);
            } else {
                resolveRpc(id, "{\"ok\":false,\"err\":\"用户取消 UAC 提权或启动失败\"}");
            }
        }
    } else if (fn == "getAnomalyLog") {
        std::wstring logW = getAnomalyLogPathW();
        std::string logPathUtf8 = wideToUtf8(logW);
        std::vector<std::string> lines;
        std::ifstream ifs(logW.c_str());
        if (ifs.is_open()) {
            std::string ln;
            while (std::getline(ifs, ln)) {
                while (!ln.empty() && (ln.back() == '\r' || ln.back() == '\n')) ln.pop_back();
                if (!ln.empty()) lines.push_back(ln);
            }
        }
        const size_t maxLines = 200;
        size_t start = (lines.size() > maxLines) ? (lines.size() - maxLines) : 0;
        std::string out = "{\"ok\":true,\"path\":\"" + jsonEscape(logPathUtf8) + "\",\"lines\":[";
        bool first = true;
        for (size_t idx = lines.size(); idx > start; --idx) {
            if (!first) out += ",";
            first = false;
            out += "\"" + jsonEscape(lines[idx - 1]) + "\"";
        }
        out += "]}";
        resolveRpc(id, out);
    } else if (fn == "clearAnomalyLog") {
        std::wstring logW = getAnomalyLogPathW();
        std::ofstream ofs(logW.c_str(), std::ios::trunc);
        if (ofs.is_open()) {
            ofs.close();
            resolveRpc(id, "{\"ok\":true}");
        } else {
            resolveRpc(id, "{\"ok\":false,\"err\":\"无法清空日志文件\"}");
        }
    } else if (fn == "toggleAutostart") {
        bool next = !isAutostartEnabled();
        bool ok = setAutostartEnabled(next);
        if (ok) {
            resolveRpc(id, std::string("{\"ok\":true,\"autostart\":") + (next ? "true" : "false") + "}");
        } else {
            resolveRpc(id, "{\"ok\":false,\"err\":\"写入开机自启注册表失败\"}");
        }
    } else if (fn == "savePerfCsv") {
        std::string csv = extractRpcArgString(args);
        if (csv.empty()) {
            resolveRpc(id, "{\"ok\":false,\"err\":\"暂无可导出的性能数据\"}");
        } else {
            wchar_t exePath[MAX_PATH]{};
            DWORD len = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
            std::wstring dirW = L".";
            if (len > 0 && len < MAX_PATH) {
                std::wstring ep(exePath, len);
                size_t pos = ep.find_last_of(L"\\/");
                if (pos != std::wstring::npos) dirW = ep.substr(0, pos);
            }
            SYSTEMTIME st{};
            GetLocalTime(&st);
            wchar_t fname[64];
            std::swprintf(fname, 64, L"gpumon_perf_%04d%02d%02d_%02d%02d%02d.csv",
                          st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
            std::wstring fullW = dirW + L"\\" + fname;
            std::ofstream ofs(fullW.c_str(), std::ios::binary | std::ios::trunc);
            if (!ofs.is_open()) {
                resolveRpc(id, "{\"ok\":false,\"err\":\"无法创建 CSV 文件（请检查目录写入权限）\"}");
            } else {
                const char bom[3] = {'\xEF', '\xBB', '\xBF'};
                ofs.write(bom, 3);
                ofs.write(csv.data(), (std::streamsize)csv.size());
                ofs.close();
                std::wstring param = L"/select,\"" + fullW + L"\"";
                ShellExecuteW(nullptr, L"open", L"explorer.exe", param.c_str(), nullptr, SW_SHOWNORMAL);
                resolveRpc(id, "{\"ok\":true,\"path\":\"" + jsonEscape(wideToUtf8(fullW)) + "\"}");
            }
        }
    } else if (fn == "setProcessPriority") {
        uint32_t targetPid = (uint32_t)std::strtoul(args.c_str(), nullptr, 10);
        DWORD prio = NORMAL_PRIORITY_CLASS;
        if (args.find("idle") != std::string::npos) prio = IDLE_PRIORITY_CLASS;
        else if (args.find("below") != std::string::npos) prio = BELOW_NORMAL_PRIORITY_CLASS;
        else if (args.find("above") != std::string::npos) prio = ABOVE_NORMAL_PRIORITY_CLASS;
        else if (args.find("high") != std::string::npos) prio = HIGH_PRIORITY_CLASS;
        if (targetPid <= 4 || targetPid == GetCurrentProcessId()) {
            resolveRpc(id, "{\"ok\":false,\"err\":\"不允许修改系统关键进程或本程序优先级\"}");
        } else {
            HANDLE hp = OpenProcess(PROCESS_SET_INFORMATION, FALSE, targetPid);
            if (!hp) {
                DWORD err = GetLastError();
                std::string msg = (err == ERROR_ACCESS_DENIED)
                    ? "权限不足（请尝试提权运行）"
                    : ("无法打开进程 (错误码 " + std::to_string(err) + ")");
                resolveRpc(id, "{\"ok\":false,\"err\":\"" + jsonEscape(msg) + "\"}");
            } else {
                BOOL ok = SetPriorityClass(hp, prio);
                DWORD err = ok ? 0 : GetLastError();
                CloseHandle(hp);
                if (ok) resolveRpc(id, "{\"ok\":true}");
                else resolveRpc(id, "{\"ok\":false,\"err\":\"设置优先级失败 (错误码 " + std::to_string(err) + ")\"}");
            }
        }
    } else if (fn == "quit") {
        resolveRpc(id, "null");
        removeTray();
        g_running = false;
        PostQuitMessage(0);
    }
}

static bool loadEmbeddedResource(int resId, std::string& out) {
    HRSRC hr = FindResourceW(g_hInst, MAKEINTRESOURCEW(resId), MAKEINTRESOURCEW(10));
    if (!hr) return false;
    HGLOBAL hg = LoadResource(g_hInst, hr);
    if (!hg) return false;
    DWORD sz = SizeofResource(g_hInst, hr);
    const void* ptr = LockResource(hg);
    if (!ptr || sz == 0) return false;
    out.assign(static_cast<const char*>(ptr), sz);
    return true;
}

static std::wstring getAppDataDir() {
    wchar_t path[MAX_PATH]{};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, path))) {
        std::wstring dir = std::wstring(path) + L"\\gpumon";
        CreateDirectoryW(dir.c_str(), nullptr);
        return dir;
    }
    return L".";
}

static bool writeFileExact(const std::wstring& path, const std::string& bytes) {
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    size_t off = 0;
    while (off < bytes.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(bytes.size() - off, 1u << 20));
        DWORD written = 0;
        if (!WriteFile(hf, bytes.data() + off, chunk, &written, nullptr) || written == 0) {
            CloseHandle(hf);
            return false;
        }
        off += written;
    }
    CloseHandle(hf);
    return true;
}

static HMODULE loadWebView2Loader() {
    std::wstring dst = getAppDataDir() + L"\\WebView2Loader.dll";
    std::string dllBytes;
    if (loadEmbeddedResource(IDR_WV2_LOADER, dllBytes) && !dllBytes.empty()) {
        if (!writeFileExact(dst, dllBytes)) {
            logWv2Diag(L"loader_overwrite_busy", HRESULT_FROM_WIN32(GetLastError()));
        }
    }
    HMODULE h = LoadLibraryW(dst.c_str());
    if (h) return h;
    return LoadLibraryW(L"WebView2Loader.dll");
}

class WebMsgHandler : public ICoreWebView2WebMessageReceivedEventHandler {
    std::atomic<ULONG> ref_{1};
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID, void** ppv) override {
        *ppv = this; AddRef(); return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG r = --ref_; if (r == 0) delete this; return r; }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) override {
        LPWSTR wmsg = nullptr;
        if (SUCCEEDED(args->TryGetWebMessageAsString(&wmsg)) && wmsg) {
            handleRpcMessage(wideToUtf8(wmsg));
            CoTaskMemFree(wmsg);
        }
        return S_OK;
    }
};

class ControllerHandler : public ICoreWebView2CreateCoreWebView2ControllerCompletedHandler {
    std::atomic<ULONG> ref_{1};
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID, void** ppv) override {
        *ppv = this; AddRef(); return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG r = --ref_; if (r == 0) delete this; return r; }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT res, ICoreWebView2Controller* ctrl) override {
        if (FAILED(res) || !ctrl) {
            logWv2Diag(L"CreateController_callback_failed", res);
            return res;
        }
        g_controller = ctrl;
        g_controller->AddRef();

        ICoreWebView2Controller2* c2 = nullptr;
        if (SUCCEEDED(g_controller->QueryInterface(IID_ICoreWebView2Controller2_Min, (void**)&c2)) && c2) {
            c2->put_DefaultBackgroundColor(COREWEBVIEW2_COLOR{0, 0, 0, 0});
            c2->Release();
        }

        g_controller->get_CoreWebView2(&g_webview);
        RECT rc{};
        GetClientRect(g_hwnd, &rc);
        g_controller->put_Bounds(rc);
        g_controller->put_IsVisible(TRUE);

        if (g_webview) {
            const wchar_t* bridge =
                L"(function(){"
                L"if(window.pull)return;"
                L"var seq=0,pend={};"
                L"window.__rpcResolve=function(id,ok,res){var p=pend[id];if(!p)return;delete pend[id];ok?p.resolve(res):p.reject(res);};"
                L"function call(fn,args){return new Promise(function(resolve,reject){"
                L"var id=++seq;pend[id]={resolve:resolve,reject:reject};"
                L"window.chrome.webview.postMessage(JSON.stringify({id:id,fn:fn,args:args||[]}));"
                L"});}"
                L"['pull','toggleExpand','toggleMaximize','toggleVramAlert','setSort','setAdapter','copyText','startDrag','showMenu','minimizeToTray','showMini','toggleAutoMini','startSpeedtest','stopSpeedtest','getSpeedtestState','refreshSpeedtestNodes','testConnectivity','startNetDiag','stopNetDiag','getNetDiagState','flushDnsCache','scanLanFreeIps','cancelLanScan','scanSubnet','scanTargets','networkScanStatus','hostsList','hostsAdd','hostsRemove','networkInfo','setDnsServers','setDnsDhcp','setAdapterState','renewAdapterIp','listListeningPorts','scanTcpPorts','listArpTable','clearArpCache','sendWolMagicPacket','resetNetworkStack','listWifiProfiles','resetHostsDefault','startupList','startupAdd','startupRemove','startupSetState','pingHostOnce','openPingLogLocation','clearPingLogFile','getProcessConnections','killProcess','killProcessTree','openFileLocation','elevateSelf','getAnomalyLog','clearAnomalyLog','toggleAutostart','savePerfCsv','setProcessPriority','quit']"
                L".forEach(function(fn){window[fn]=function(){return call(fn,Array.prototype.slice.call(arguments));};});"
                L"window.startupListJson=window.startupList;"
                L"window.startupAddJson=window.startupAdd;"
                L"window.startupRemoveJson=window.startupRemove;"
                L"window.startupSetStateJson=function(id,src,en){return window.startupSetState(id,src,'',!!en);};"
                L"window.listStartupItems=window.startupList;"
                L"window.addStartupItem=window.startupAdd;"
                L"window.removeStartupItem=window.startupRemove;"
                L"window.toggleStartupItem=function(id,src,scope,en){return window.startupSetState(id,src,scope,!!en);};"
                L"window.networkInfoJson=window.networkInfo;"
                L"window.getNetworkAdapters=window.networkInfo;"
                L"window.getLanScanStatus=window.networkScanStatus;"
                L"window.listHostsEntries=window.hostsList;"
                L"window.addHostsEntry=window.hostsAdd;"
                L"window.removeHostsEntry=window.hostsRemove;"
                L"window.setAdapterDns=window.setDnsServers;"
                L"window.setAdapterDnsDhcp=window.setDnsDhcp;"
                L"window.setAdapterStateJson=window.setAdapterState;"
                L"window.renewAdapterIpJson=window.renewAdapterIp;"
                L"window.setNetworkDnsJson=function(a,p,s){return window.setDnsServers(a,p,s||'');};"
                L"window.setNetworkDnsDhcpJson=window.setDnsDhcp;"
                L"window.hostsListJson=window.hostsList;"
                L"window.hostsAddJson=window.hostsAdd;"
                L"window.hostsRemoveJson=window.hostsRemove;"
                L"window.resetHostsDefaultJson=window.resetHostsDefault;"
                L"window.flushDnsJson=window.flushDnsCache;"
                L"window.openPingLogFile=window.openPingLogLocation;"
                L"window.openPingLog=window.openPingLogLocation;"
                L"window.scanSubnetJson=function(adapter,sourceIp){return window.scanLanFreeIps('auto',adapter||'',sourceIp||'');};"
                L"window.scanTargetsJson=function(t,adapter,sourceIp){return window.scanLanFreeIps(t||'auto',adapter||'',sourceIp||'');};"
                L"window.networkScanStatusJson=window.networkScanStatus;"
                L"})();";
            g_webview->AddScriptToExecuteOnDocumentCreated(bridge, nullptr);

            EventRegistrationToken tok{};
            g_webview->add_WebMessageReceived(new WebMsgHandler(), &tok);

            std::string html;
            if (loadEmbeddedResource(IDR_INDEX_HTML, html)) {
                g_webview->NavigateToString(utf8ToWide(html).c_str());
            }
        }
        return S_OK;
    }
};

class EnvHandler : public ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler {
    std::atomic<ULONG> ref_{1};
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID, void** ppv) override {
        *ppv = this; AddRef(); return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG r = --ref_; if (r == 0) delete this; return r; }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT res, ICoreWebView2Environment* env) override {
        if (FAILED(res) || !env) {
            logWv2Diag(L"CreateEnv_callback_failed", res);
            wchar_t buf[160]{};
            std::swprintf(buf, 159, L"WebView2 环境创建失败（hr=0x%08X）。", static_cast<unsigned>(res));
            MessageBoxW(g_hwnd, buf, L"GPU 仪表盘", MB_ICONERROR);
            return res;
        }
        env->CreateCoreWebView2Controller(g_hwnd, new ControllerHandler());
        return S_OK;
    }
};

static LRESULT CALLBACK mainWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_ERASEBKGND:
            return 1;
        case WM_SIZE:
            if (g_controller) {
                RECT rc{};
                GetClientRect(hwnd, &rc);
                g_controller->put_Bounds(rc);
            }
            return 0;
        case WM_MOVE:
            if (g_controller) g_controller->NotifyParentWindowPositionChanged();
            return 0;
        case WM_ACTIVATE:
            if (LOWORD(wp) == WA_INACTIVE && g_autoMiniOnBlur && !g_mini && !g_menuOpen && !g_dragging && IsWindowVisible(hwnd)) {
                PostMessageW(hwnd, WM_APP_CHECK_AUTOMINI, 0, 0);
            }
            return 0;
        case WM_APP_RPC_DONE: {
            auto* res = reinterpret_cast<PendingRpcResult*>(lp);
            if (res) {
                resolveRpc(res->id, res->json);
                delete res;
            }
            return 0;
        }
        case WM_APP_CHECK_AUTOMINI: {
            if (g_autoMiniOnBlur && !g_mini && !g_menuOpen && !g_dragging && IsWindowVisible(hwnd)) {
                HWND fg = GetForegroundWindow();
                DWORD fgPid = 0;
                if (fg) GetWindowThreadProcessId(fg, &fgPid);
                if (fgPid != GetCurrentProcessId()) {
                    showMiniCard();
                }
            }
            return 0;
        }
        case WM_TIMER:
            if (wp == TIMER_DOCK) dockTick();
            return 0;
        case WM_CLOSE: {
            {
                std::lock_guard<std::mutex> lk(g_uiMu);
                g_mini = false;
            }
            g_dockSide = DockSide::None;
            if (g_tabShown) setDockTab(false);
            ShowWindow(hwnd, SW_HIDE);
            return 0;
        }
        case WM_DESTROY:
            removeTray();
            g_running = false;
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE, LPSTR, int) {
    g_hInst = hInst;
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    if (!ensureWebView2Runtime(hInst)) {
        CoUninitialize();
        return 0;
    }

    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (u32) {
        typedef BOOL (WINAPI *fn_SetDpiCtx)(HANDLE);
        auto pSetDpi = (fn_SetDpiCtx)GetProcAddress(u32, "SetProcessDpiAwarenessContext");
        if (pSetDpi) pSetDpi((HANDLE)-4);
    }

    g_collector = new GpuCollector();
    g_speedTester = new SpeedTester();
    g_netDiag = new NetDiag();
    g_collector->sampleOnce();

    std::thread sampler([]() {
        while (g_running) {
            int ticks = (g_hwnd && !IsWindowVisible(g_hwnd)) ? 45 : 15;
            for (int i = 0; i < ticks && g_running; ++i) Sleep(100);
            if (!g_running) break;
            g_collector->sampleOnce();
        }
    });

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = mainWndProc;
    wc.hInstance = hInst;
    wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(IDI_RADAR_ICON));
    wc.hIconSm = wc.hIcon;
    wc.lpszClassName = L"GpuMonCppHostWnd";
    RegisterClassExW(&wc);

    g_hwnd = CreateWindowExW(
        WS_EX_APPWINDOW,
        wc.lpszClassName, L"GPU 仪表盘",
        WS_POPUP | WS_MINIMIZEBOX | WS_SYSMENU,
        0, 0, 900, 616,
        nullptr, nullptr, hInst, nullptr);

    if (!g_hwnd) {
        g_running = false;
        if (sampler.joinable()) sampler.join();
        delete g_netDiag;
        delete g_speedTester;
        delete g_collector;
        CoUninitialize();
        return 1;
    }

    MARGINS m{-1, -1, -1, -1};
    DwmExtendFrameIntoClientArea(g_hwnd, &m);
    applyDwmWindowShape(g_hwnd, true);
    layoutWindow(PANEL_W, PANEL_H);

    TrayCallbacks tcb;
    tcb.onToggleMini = []() { toggleMiniCard(); };
    tcb.onShowMain   = []() { showFullDashboard(); };
    tcb.onShowBar    = []() { showFloatingBar(); };
    tcb.onShowMini   = []() { showMiniCard(); };
    tcb.onToggleDock = []() { toggleDockEnabled(); };
    tcb.queryDock    = []() -> bool { return g_dockEnabled; };
    tcb.onQuit       = []() { g_running = false; PostQuitMessage(0); };
    tcb.queryUtil    = []() -> uint64_t { return g_collector->latestUtil(); };
    tcb.queryState   = [](bool& vis, bool& exp, bool& mini) {
        vis = (g_hwnd && IsWindowVisible(g_hwnd) != FALSE);
        std::lock_guard<std::mutex> lk(g_uiMu);
        exp = g_expanded;
        mini = g_mini;
    };
    initTray(g_hwnd, hInst, std::move(tcb));
    setDockTimer(100);

    HMODULE wv2 = loadWebView2Loader();
    if (!wv2) {
        DWORD gle = GetLastError();
        logWv2Diag(L"loadWebView2Loader_failed", HRESULT_FROM_WIN32(gle));
        wchar_t buf[160]{};
        std::swprintf(buf, 159, L"无法加载 WebView2Loader.dll（错误码 %lu）。", static_cast<unsigned long>(gle));
        MessageBoxW(g_hwnd, buf, L"GPU 仪表盘", MB_ICONERROR);
        g_running = false;
        if (sampler.joinable()) sampler.join();
        delete g_netDiag;
        delete g_speedTester;
        delete g_collector;
        CoUninitialize();
        return 1;
    }
    typedef HRESULT (STDAPICALLTYPE *fn_CreateEnv)(LPCWSTR, LPCWSTR, void*, ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler*);
    auto pCreateEnv = (fn_CreateEnv)GetProcAddress(wv2, "CreateCoreWebView2EnvironmentWithOptions");
    if (!pCreateEnv) {
        logWv2Diag(L"GetProcAddress_CreateEnv_failed", E_NOINTERFACE);
        MessageBoxW(g_hwnd, L"未找到 CreateCoreWebView2EnvironmentWithOptions。", L"GPU 仪表盘", MB_ICONERROR);
        g_running = false;
        if (sampler.joinable()) sampler.join();
        delete g_netDiag;
        delete g_speedTester;
        delete g_collector;
        CoUninitialize();
        return 1;
    }
    std::wstring dataDir = getAppDataDir() + L"\\ebwebview";
    HRESULT hr = pCreateEnv(nullptr, dataDir.c_str(), nullptr, new EnvHandler());
    if (FAILED(hr)) {
        logWv2Diag(L"CreateCoreWebView2EnvironmentWithOptions_failed", hr);
        wchar_t buf[256]{};
        std::swprintf(buf, 255,
                      L"无法初始化 Microsoft Edge WebView2 环境（hr=0x%08X）。\n请确认运行时完整或查看 %%TEMP%%\\wv2_install.log。",
                      static_cast<unsigned>(hr));
        MessageBoxW(g_hwnd, buf, L"GPU 仪表盘", MB_ICONERROR);
        g_running = false;
        if (sampler.joinable()) sampler.join();
        delete g_netDiag;
        delete g_speedTester;
        delete g_collector;
        CoUninitialize();
        return 1;
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    g_running = false;
    if (sampler.joinable()) sampler.join();
    if (g_webview) g_webview->Release();
    if (g_controller) g_controller->Release();
    delete g_netDiag;
    delete g_speedTester;
    delete g_collector;
    CoUninitialize();
    return (int)msg.wParam;
}