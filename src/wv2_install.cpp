#include "wv2_install.h"
#include <gdiplus.h>
#include <shellapi.h>
#include <urlmon.h>
#include <wininet.h>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cwchar>
#include <string>
#include <thread>
#include <shlobj.h>
namespace {

static std::wstring getInstallLogPath() {
    wchar_t tmpDir[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, tmpDir) == 0) return L"wv2_install.log";
    return std::wstring(tmpDir) + L"wv2_install.log";
}

static void appendInstallLog(const std::wstring& line) {
    FILE* fp = nullptr;
    if (_wfopen_s(&fp, getInstallLogPath().c_str(), L"a, ccs=UTF-8") == 0 && fp) {
        SYSTEMTIME st{};
        GetLocalTime(&st);
        std::fwprintf(fp, L"[%04d-%02d-%02d %02d:%02d:%02d] %ls\n",
                      st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
                      line.c_str());
        std::fclose(fp);
    }
}

static bool fileExistsW(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

static bool hasValidPeHeader(const std::wstring& path, uint64_t minBytes) {
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(hf, &sz) || static_cast<uint64_t>(sz.QuadPart) < minBytes) {
        CloseHandle(hf);
        return false;
    }
    unsigned char mz[2]{};
    DWORD read = 0;
    BOOL ok = ReadFile(hf, mz, 2, &read, nullptr);
    CloseHandle(hf);
    return ok && read == 2 && mz[0] == 'M' && mz[1] == 'Z';
}

static bool checkRuntimeFilesForVersion(const std::wstring& ver) {
    if (ver.empty() || ver == L"0.0.0.0") return false;
    const wchar_t* roots[] = {
        L"C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application",
        L"C:\\Program Files\\Microsoft\\EdgeWebView\\Application",
    };
    for (const wchar_t* root : roots) {
        std::wstring exePath = std::wstring(root) + L"\\" + ver + L"\\msedgewebview2.exe";
        if (fileExistsW(exePath)) return true;
    }
   wchar_t localApp[MAX_PATH]{};
    DWORD len = GetEnvironmentVariableW(L"LOCALAPPDATA", localApp, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::wstring userExe = std::wstring(localApp) +
                               L"\\Microsoft\\EdgeWebView\\Application\\" +
                               ver + L"\\msedgewebview2.exe";
        if (fileExistsW(userExe)) return true;
    }
    return false;
}

static bool checkEdgeUpdateKey(HKEY root, const wchar_t* subKey, REGSAM extraSam = 0) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ | extraSam, &hKey) != ERROR_SUCCESS) return false;
    wchar_t buf[128]{};
    DWORD sz = sizeof(buf);
    DWORD type = 0;
    LONG r = RegQueryValueExW(hKey, L"pv", nullptr, &type, reinterpret_cast<LPBYTE>(buf), &sz);
    RegCloseKey(hKey);
    if (r != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) return false;
    std::wstring ver(buf);
    if (ver.empty() || ver == L"0.0.0.0") return false;
    return checkRuntimeFilesForVersion(ver);
}

} // namespace

bool isWebView2Installed() {
    const wchar_t* kClient = L"SOFTWARE\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
    return checkEdgeUpdateKey(HKEY_LOCAL_MACHINE, kClient, KEY_WOW64_32KEY) ||
           checkEdgeUpdateKey(HKEY_LOCAL_MACHINE, kClient, KEY_WOW64_64KEY) ||
           checkEdgeUpdateKey(HKEY_CURRENT_USER,  kClient, 0);
}

static bool isLightTheme() {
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

namespace {

constexpr UINT WM_DL_PROGRESS  = WM_USER + 101;
constexpr UINT WM_DL_DONE      = WM_USER + 102;
constexpr UINT_PTR TIMER_ANIM  = 1;

struct InstallDlgState {
    HWND hwnd = nullptr;
    std::atomic<bool> cancelled{false};
    std::atomic<uint64_t> dlBytes{0};
    std::atomic<uint64_t> totalBytes{0};
    std::atomic<LONG> lastProgressTick{0};
    bool ok = false;
    bool light = false;
    int pct = -1;
    float radarAngle = 0.0f;
    float marqueePos = 0.0f;
    bool hoverCancel = false;
    bool canCancel = true;
    RECT cancelRect{376, 134, 456, 164};
    std::wstring status = L"正在连接镜像服务器...";
    std::wstring errText;
};

class DownloadBindStatus : public IBindStatusCallback {
    std::atomic<ULONG> ref_{1};
    InstallDlgState* st_;
public:
    explicit DownloadBindStatus(InstallDlgState* st) : st_(st) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (riid == IID_IUnknown || riid == IID_IBindStatusCallback) {
            *ppv = this; AddRef(); return S_OK;
        }
        *ppv = nullptr; return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG r = --ref_; if (r == 0) delete this; return r; }
    HRESULT STDMETHODCALLTYPE OnStartBinding(DWORD, IBinding*) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE GetPriority(LONG*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE OnLowResource(DWORD) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE OnProgress(ULONG ulProgress, ULONG ulProgressMax, ULONG, LPCWSTR) override {
        if (st_->cancelled.load()) return E_ABORT;
        st_->dlBytes.store(ulProgress);
        st_->totalBytes.store(ulProgressMax);
        LONG now = static_cast<LONG>(GetTickCount());
        LONG prev = st_->lastProgressTick.load();
        if (now - prev >= 80 && st_->lastProgressTick.compare_exchange_strong(prev, now)) {
            int pct = -1;
            if (ulProgressMax > 0) pct = static_cast<int>((static_cast<uint64_t>(ulProgress) * 100) / ulProgressMax);
            PostMessageW(st_->hwnd, WM_DL_PROGRESS, static_cast<WPARAM>(pct), 0);
        }
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE OnStopBinding(HRESULT, LPCWSTR) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE GetBindInfo(DWORD*, BINDINFO*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE OnDataAvailable(DWORD, DWORD, FORMATETC*, STGMEDIUM*) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE OnObjectAvailable(REFIID, IUnknown*) override { return S_OK; }
};

void addRoundedRect(Gdiplus::GraphicsPath& path, Gdiplus::RectF r, float rad) {
    float d = rad * 2.0f;
    path.AddArc(r.X, r.Y, d, d, 180, 90);
    path.AddArc(r.X + r.Width - d, r.Y, d, d, 270, 90);
    path.AddArc(r.X + r.Width - d, r.Y + r.Height - d, d, d, 0, 90);
    path.AddArc(r.X, r.Y + r.Height - d, d, d, 90, 90);
    path.CloseFigure();
}

void paintInstallDlg(HWND hwnd, InstallDlgState* st) {
    PAINTSTRUCT ps{};
    HDC hdc = BeginPaint(hwnd, &ps);
    RECT rc{};
    GetClientRect(hwnd, &rc);
    int W = rc.right - rc.left;
    int H = rc.bottom - rc.top;

    HDC memDC = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, W, H);
    HGDIOBJ oldBmp = SelectObject(memDC, bmp);

    {
        Gdiplus::Graphics g(memDC);
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

        bool light = st->light;
        Gdiplus::Color cA = light ? Gdiplus::Color(255, 248, 250, 255) : Gdiplus::Color(255, 38, 54, 92);
        Gdiplus::Color cB = light ? Gdiplus::Color(255, 235, 241, 252) : Gdiplus::Color(255, 13, 19, 33);
        Gdiplus::Color cLine = light ? Gdiplus::Color(90, 92, 126, 196) : Gdiplus::Color(90, 125, 170, 255);
        Gdiplus::Color cTxt = light ? Gdiplus::Color(255, 22, 34, 56) : Gdiplus::Color(255, 233, 242, 255);
        Gdiplus::Color cMuted = light ? Gdiplus::Color(255, 81, 98, 128) : Gdiplus::Color(255, 147, 166, 200);
        Gdiplus::Color cCyan = light ? Gdiplus::Color(255, 2, 132, 199) : Gdiplus::Color(255, 79, 240, 255);
        Gdiplus::Color cIndigo = light ? Gdiplus::Color(255, 79, 70, 229) : Gdiplus::Color(255, 123, 140, 255);
        Gdiplus::Color cTrack = light ? Gdiplus::Color(28, 15, 23, 42) : Gdiplus::Color(28, 255, 255, 255);

        Gdiplus::LinearGradientBrush bgBrush(
            Gdiplus::PointF(0, 0), Gdiplus::PointF(static_cast<float>(W), static_cast<float>(H)), cA, cB);
        g.FillRectangle(&bgBrush, 0, 0, W, H);

        Gdiplus::LinearGradientBrush neonBrush(
            Gdiplus::PointF(0, 0), Gdiplus::PointF(static_cast<float>(W), 0),
            Gdiplus::Color(255, 79, 240, 255), Gdiplus::Color(255, 176, 107, 255));
        g.FillRectangle(&neonBrush, 0, 0, W, 2);

        Gdiplus::Pen borderPen(cLine, 1.0f);
        g.DrawRectangle(&borderPen, 0.5f, 0.5f, static_cast<float>(W) - 1.0f, static_cast<float>(H) - 1.0f);

        float rx = 24.0f, ry = 24.0f, rSz = 38.0f;
        float cx = rx + rSz / 2.0f, cy = ry + rSz / 2.0f;
        Gdiplus::SolidBrush dialBrush(light ? Gdiplus::Color(255, 230, 244, 253) : Gdiplus::Color(255, 13, 34, 48));
        g.FillEllipse(&dialBrush, rx, ry, rSz, rSz);
        Gdiplus::Pen ringPen(cCyan, 1.6f);
        g.DrawEllipse(&ringPen, rx, ry, rSz, rSz);
        Gdiplus::Pen innerRing(Gdiplus::Color(110, cCyan.GetR(), cCyan.GetG(), cCyan.GetB()), 1.0f);
        g.DrawEllipse(&innerRing, cx - 10.5f, cy - 10.5f, 21.0f, 21.0f);
        g.DrawLine(&innerRing, cx, ry + 2, cx, ry + rSz - 2);
        g.DrawLine(&innerRing, rx + 2, cy, rx + rSz - 2, cy);

        Gdiplus::SolidBrush sweepBrush(Gdiplus::Color(65, cCyan.GetR(), cCyan.GetG(), cCyan.GetB()));
        g.FillPie(&sweepBrush, rx + 1, ry + 1, rSz - 2, rSz - 2, st->radarAngle, 42.0f);
        float rad = st->radarAngle * 3.1415926f / 180.0f;
        g.DrawLine(&ringPen, cx, cy, cx + std::cos(rad) * 17.5f, cy + std::sin(rad) * 17.5f);
        Gdiplus::SolidBrush dotBrush(cCyan);
        g.FillEllipse(&dotBrush, cx - 2.3f, cy - 2.3f, 4.6f, 4.6f);

        Gdiplus::Font titleFont(L"Microsoft YaHei UI", 12.5f, Gdiplus::FontStyleBold, Gdiplus::UnitPoint);
        Gdiplus::Font subFont(L"Microsoft YaHei UI", 8.8f, Gdiplus::FontStyleRegular, Gdiplus::UnitPoint);
        Gdiplus::Font btnFont(L"Microsoft YaHei UI", 9.0f, Gdiplus::FontStyleRegular, Gdiplus::UnitPoint);

        Gdiplus::SolidBrush txtBrush(cTxt);
        Gdiplus::SolidBrush mutedBrush(cMuted);
        Gdiplus::SolidBrush cyanBrush(cCyan);

        g.DrawString(L"GPU 仪表盘", -1, &titleFont, Gdiplus::PointF(76.0f, 21.0f), &txtBrush);
        g.DrawString(L"正在自动部署 Microsoft Edge WebView2 运行时", -1, &subFont, Gdiplus::PointF(76.0f, 46.0f), &mutedBrush);
        g.DrawString(st->status.c_str(), -1, &subFont, Gdiplus::PointF(24.0f, 80.0f), &txtBrush);

        uint64_t dl = st->dlBytes.load();
        uint64_t tot = st->totalBytes.load();
        std::wstring rightTxt;
        if (st->pct >= 0 && st->pct <= 100) {
            wchar_t rb[64];
            if (tot > 0) {
                std::swprintf(rb, 63, L"%.1f / %.1f MB  (%d%%)",
                              static_cast<double>(dl) / (1024.0 * 1024.0),
                              static_cast<double>(tot) / (1024.0 * 1024.0),
                              st->pct);
            } else {
                std::swprintf(rb, 63, L"%d%%", st->pct);
            }
            rightTxt = rb;
        } else if (st->pct == 200) {
            rightTxt = L"安装中";
        }
        if (!rightTxt.empty()) {
            Gdiplus::StringFormat sf;
            sf.SetAlignment(Gdiplus::StringAlignmentFar);
            g.DrawString(rightTxt.c_str(), -1, &subFont,
                         Gdiplus::RectF(220.0f, 80.0f, static_cast<float>(W) - 244.0f, 20.0f),
                         &sf, &cyanBrush);
        }

        Gdiplus::RectF trackRect(24.0f, 106.0f, static_cast<float>(W) - 48.0f, 10.0f);
        Gdiplus::GraphicsPath trackPath;
        addRoundedRect(trackPath, trackRect, 5.0f);
        Gdiplus::SolidBrush trackBrush(cTrack);
        g.FillPath(&trackBrush, &trackPath);

        if (st->pct >= 0 && st->pct <= 100) {
            float fw = trackRect.Width * static_cast<float>(st->pct) / 100.0f;
            if (st->pct > 0 && fw < 10.0f) fw = 10.0f;
            if (fw > 0.0f) {
                Gdiplus::GraphicsPath fillPath;
                addRoundedRect(fillPath, Gdiplus::RectF(trackRect.X, trackRect.Y, fw, trackRect.Height), 5.0f);
                Gdiplus::LinearGradientBrush fillBrush(
                    Gdiplus::PointF(trackRect.X, 0), Gdiplus::PointF(trackRect.X + trackRect.Width, 0), cCyan, cIndigo);
                g.FillPath(&fillBrush, &fillPath);
            }
        } else {
            float mw = 110.0f;
            float mx = trackRect.X + st->marqueePos * (trackRect.Width - mw);
            Gdiplus::GraphicsPath mPath;
            addRoundedRect(mPath, Gdiplus::RectF(mx, trackRect.Y, mw, trackRect.Height), 5.0f);
            Gdiplus::LinearGradientBrush fillBrush(
                Gdiplus::PointF(mx, 0), Gdiplus::PointF(mx + mw, 0), cCyan, cIndigo);
            g.FillPath(&fillBrush, &mPath);
        }

        Gdiplus::RectF btnR(
            static_cast<float>(st->cancelRect.left), static_cast<float>(st->cancelRect.top),
            static_cast<float>(st->cancelRect.right - st->cancelRect.left),
            static_cast<float>(st->cancelRect.bottom - st->cancelRect.top));
        Gdiplus::GraphicsPath btnPath;
        addRoundedRect(btnPath, btnR, 8.0f);
        Gdiplus::Color btnBg = light
            ? (st->hoverCancel ? Gdiplus::Color(255, 255, 255, 255) : Gdiplus::Color(220, 255, 255, 255))
            : (st->hoverCancel ? Gdiplus::Color(65, 123, 140, 255) : Gdiplus::Color(36, 123, 140, 255));
        Gdiplus::SolidBrush btnBrush(btnBg);
        g.FillPath(&btnBrush, &btnPath);
        Gdiplus::Pen btnPen(st->hoverCancel ? cCyan : cLine, 1.0f);
        g.DrawPath(&btnPen, &btnPath);

        Gdiplus::StringFormat btnSf;
        btnSf.SetAlignment(Gdiplus::StringAlignmentCenter);
        btnSf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
        g.DrawString(st->canCancel ? L"取消" : L"请稍候", -1, &btnFont, btnR, &btnSf,
                     st->canCancel ? &txtBrush : &mutedBrush);
    }

    BitBlt(hdc, 0, 0, W, H, memDC, 0, 0, SRCCOPY);
    SelectObject(memDC, oldBmp);
    DeleteObject(bmp);
    DeleteDC(memDC);
    EndPaint(hwnd, &ps);
}

LRESULT CALLBACK installDlgProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* st = reinterpret_cast<InstallDlgState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            st = reinterpret_cast<InstallDlgState*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
            SetTimer(hwnd, TIMER_ANIM, 30, nullptr);
            return 0;
        }
        case WM_TIMER:
            if (wp == TIMER_ANIM && st) {
                st->radarAngle += 4.2f;
                if (st->radarAngle >= 360.0f) st->radarAngle -= 360.0f;
                st->marqueePos += 0.025f;
                if (st->marqueePos > 1.0f) st->marqueePos = 0.0f;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_MOUSEMOVE:
            if (st) {
                POINT pt{ static_cast<int>(static_cast<short>(LOWORD(lp))),
                          static_cast<int>(static_cast<short>(HIWORD(lp))) };
                bool hov = st->canCancel && PtInRect(&st->cancelRect, pt);
                if (hov != st->hoverCancel) {
                    st->hoverCancel = hov;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            }
            return 0;
        case WM_LBUTTONDOWN:
            if (st) {
                POINT pt{ static_cast<int>(static_cast<short>(LOWORD(lp))),
                          static_cast<int>(static_cast<short>(HIWORD(lp))) };
                if (st->canCancel && PtInRect(&st->cancelRect, pt)) {
                    st->cancelled.store(true);
                    st->canCancel = false;
                    st->status = L"正在取消...";
                    InvalidateRect(hwnd, nullptr, FALSE);
                } else {
                    ReleaseCapture();
                    SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
                }
            }
            return 0;
        case WM_PAINT:
            if (st) paintInstallDlg(hwnd, st);
            return 0;
        case WM_ERASEBKGND:
            return 1;
        case WM_DL_PROGRESS:
            if (st) {
                int pct = static_cast<int>(wp);
                st->pct = pct;
                if (pct >= 0 && pct <= 100) {
                    st->status = L"正在下载 WebView2 运行时...";
                } else if (pct == 200) {
                    st->canCancel = false;
                    st->status = L"正在静默安装 WebView2 运行时...";
                }
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_DL_DONE:
            KillTimer(hwnd, TIMER_ANIM);
            DestroyWindow(hwnd);
            PostQuitMessage(0);
            return 0;
        case WM_CLOSE:
            if (st && st->canCancel) st->cancelled.store(true);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

bool ensureWebView2Runtime(HINSTANCE hInst) {
    if (isWebView2Installed()) return true;

    Gdiplus::GdiplusStartupInput gsi;
    ULONG_PTR gdipToken = 0;
    Gdiplus::GdiplusStartup(&gdipToken, &gsi, nullptr);

    const wchar_t* kCls = L"GpuMonWv2InstallDlg";
    WNDCLASSEXW wc{};
    if (!GetClassInfoExW(hInst, kCls, &wc)) {
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = installDlgProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        wc.lpszClassName = kCls;
        RegisterClassExW(&wc);
    }

    InstallDlgState st;
    st.light = isLightTheme();
    int W = 480, H = 180;
    int sx = (GetSystemMetrics(SM_CXSCREEN) - W) / 2;
    int sy = (GetSystemMetrics(SM_CYSCREEN) - H) / 2;

    st.hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
        kCls, L"GPU 仪表盘 - 安装运行环境",
        WS_POPUP,
        sx, sy, W, H, nullptr, nullptr, hInst, &st);
    if (!st.hwnd) {
        Gdiplus::GdiplusShutdown(gdipToken);
        return false;
    }

    HRGN rgn = CreateRoundRectRgn(0, 0, W + 1, H + 1, 20, 20);
    if (rgn) SetWindowRgn(st.hwnd, rgn, TRUE);

    ShowWindow(st.hwnd, SW_SHOW);
    UpdateWindow(st.hwnd);

    std::thread worker([&st]() {
#if defined(_M_ARM64) || defined(__aarch64__)
        const wchar_t* kMirrorName = L"MicrosoftEdgeWebView2RuntimeInstallerARM64.exe";
        const wchar_t* kMirrorUrl  = L"http://www.2875008.cn:8087/MicrosoftEdgeWebView2RuntimeInstallerARM64.exe";
        const uint64_t kMinMirrorBytes = 20ULL * 1024 * 1024;
#elif defined(_M_IX86) || defined(__i386__)
        const wchar_t* kMirrorName = L"MicrosoftEdgeWebView2RuntimeInstallerX86.exe";
        const wchar_t* kMirrorUrl  = L"http://www.2875008.cn:8087/MicrosoftEdgeWebView2RuntimeInstallerX86.exe";
        const uint64_t kMinMirrorBytes = 20ULL * 1024 * 1024;
#else
        const wchar_t* kMirrorName = L"MicrosoftEdgeWebView2RuntimeInstallerX64.exe";
        const wchar_t* kMirrorUrl  = L"http://www.2875008.cn:8087/MicrosoftEdgeWebView2RuntimeInstallerX64.exe";
        const uint64_t kMinMirrorBytes = 20ULL * 1024 * 1024;
#endif
        wchar_t tmpDir[MAX_PATH]{};
        GetTempPathW(MAX_PATH, tmpDir);
        std::wstring baseTmp = tmpDir;

        struct Candidate {
            const wchar_t* url;
            const wchar_t* file;
            uint64_t minBytes;
        };
        Candidate candidates[2] = {
            { kMirrorUrl, kMirrorName, kMinMirrorBytes },
            { L"https://go.microsoft.com/fwlink/p/?LinkId=2124703", L"MicrosoftEdgeWebView2Setup.exe", 512ULL * 1024 },
        };

        std::wstring installerPath;
        HRESULT lastHr = E_FAIL;
        bool downloadedOk = false;

for (const auto& c : candidates) {
            if (st.cancelled.load()) break;
            if (HMODULE hInet = LoadLibraryW(L"wininet.dll")) {
                using fn_DelCache = BOOL (WINAPI *)(LPCWSTR);
                if (auto pDel = reinterpret_cast<fn_DelCache>(GetProcAddress(hInet, "DeleteUrlCacheEntryW"))) {
                    pDel(c.url);
                }
                FreeLibrary(hInet);
            }
            installerPath = baseTmp + c.file;
            DeleteFileW(installerPath.c_str());

            st.dlBytes.store(0);
            st.totalBytes.store(0);
            auto* cb = new DownloadBindStatus(&st);
            HRESULT hr = URLDownloadToFileW(nullptr, c.url, installerPath.c_str(), 0, cb);
            cb->Release();
            lastHr = hr;

            wchar_t logBuf[512]{};
            std::swprintf(logBuf, 511, L"download url=%ls hr=0x%08X", c.url, static_cast<unsigned>(hr));
            appendInstallLog(logBuf);

            if (SUCCEEDED(hr) && hasValidPeHeader(installerPath, c.minBytes)) {
                downloadedOk = true;
                break;
            }
            DeleteFileW(installerPath.c_str());
        }

        if (st.cancelled.load()) {
            st.errText = L"已取消下载。";
        } else if (!downloadedOk) {
            wchar_t eb[256]{};
            std::swprintf(eb, 255, L"下载 WebView2 运行时失败（hr=0x%08X），请检查网络或代理设置。",
                          static_cast<unsigned>(lastHr));
            st.errText = eb;
        } else {
            PostMessageW(st.hwnd, WM_DL_PROGRESS, 200, 0);
            SHELLEXECUTEINFOW sei{};
            sei.cbSize = sizeof(sei);
            sei.fMask = SEE_MASK_NOCLOSEPROCESS;
            sei.lpVerb = L"runas";
            sei.lpFile = installerPath.c_str();
            sei.lpParameters = L"/silent /install";
            sei.nShow = SW_HIDE;
            if (ShellExecuteExW(&sei) && sei.hProcess) {
                WaitForSingleObject(sei.hProcess, INFINITE);
                DWORD code = 1;
                GetExitCodeProcess(sei.hProcess, &code);
                CloseHandle(sei.hProcess);
                DeleteFileW(installerPath.c_str());

                wchar_t logBuf[256]{};
                std::swprintf(logBuf, 255, L"installer exit=%lu installed=%d",
                              static_cast<unsigned long>(code), isWebView2Installed() ? 1 : 0);
                appendInstallLog(logBuf);

                if (code == 0 && isWebView2Installed()) {
                    st.ok = true;
                } else {
                    wchar_t eb[256]{};
                    std::swprintf(eb, 255, L"WebView2 安装程序返回失败（退出码 %lu / 0x%08X），请手动安装。",
                                  static_cast<unsigned long>(code), static_cast<unsigned>(code));
                    st.errText = eb;
                }
            } else {
                DWORD gle = GetLastError();
                DeleteFileW(installerPath.c_str());
                wchar_t eb[256]{};
                std::swprintf(eb, 255, L"未能启动 WebView2 安装程序（错误码 %lu），可能取消了权限授权或被拦截。",
                              static_cast<unsigned long>(gle));
                st.errText = eb;
            }
        }
        PostMessageW(st.hwnd, WM_DL_DONE, 0, 0);
    });

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (worker.joinable()) worker.join();
    Gdiplus::GdiplusShutdown(gdipToken);

    if (!st.ok && !st.cancelled.load() && !st.errText.empty()) {
        std::wstring body = st.errText + L"\n\n日志文件：" + getInstallLogPath() + L"\n是否打开微软官网手动下载页面？";
        int openPage = MessageBoxW(
            nullptr,
            body.c_str(),
            L"GPU 仪表盘",
            MB_YESNO | MB_ICONWARNING);
        if (openPage == IDYES) {
            ShellExecuteW(nullptr, L"open", L"https://developer.microsoft.com/microsoft-edge/webview2/", nullptr, nullptr, SW_SHOWNORMAL);
        }
    }
    return st.ok && isWebView2Installed();
}
