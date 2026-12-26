#include "wv2_install.h"
#include <gdiplus.h>
#include <shellapi.h>
#include <urlmon.h>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <string>
#include <thread>

static bool checkEdgeUpdateKey(HKEY root, const wchar_t* subKey) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) return false;
    wchar_t buf[128]{};
    DWORD sz = sizeof(buf);
    DWORD type = 0;
    LONG r = RegQueryValueExW(hKey, L"pv", nullptr, &type, reinterpret_cast<LPBYTE>(buf), &sz);
    RegCloseKey(hKey);
    if (r != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) return false;
    std::wstring ver(buf);
    return !ver.empty() && ver != L"0.0.0.0";
}

bool isWebView2Installed() {
    const wchar_t* kWow64 = L"SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
    const wchar_t* kNat   = L"SOFTWARE\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
    return checkEdgeUpdateKey(HKEY_LOCAL_MACHINE, kWow64) ||
           checkEdgeUpdateKey(HKEY_LOCAL_MACHINE, kNat) ||
           checkEdgeUpdateKey(HKEY_CURRENT_USER,  kNat);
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
    bool ok = false;
    bool light = false;
    int pct = -1;            // -1 = connecting, 0..100 = downloading, 200 = installing
    uint64_t dlBytes = 0;
    uint64_t totalBytes = 0;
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
        if (st_->cancelled) return E_ABORT;
        st_->dlBytes = ulProgress;
        st_->totalBytes = ulProgressMax;
        int pct = -1;
        if (ulProgressMax > 0) pct = (int)((uint64_t)ulProgress * 100 / ulProgressMax);
        PostMessageW(st_->hwnd, WM_DL_PROGRESS, (WPARAM)pct, 0);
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

        // Background gradient
        Gdiplus::LinearGradientBrush bgBrush(
            Gdiplus::PointF(0, 0), Gdiplus::PointF((float)W, (float)H), cA, cB);
        g.FillRectangle(&bgBrush, 0, 0, W, H);

        // Top 2px neon bar
        Gdiplus::LinearGradientBrush neonBrush(
            Gdiplus::PointF(0, 0), Gdiplus::PointF((float)W, 0),
            Gdiplus::Color(255, 79, 240, 255), Gdiplus::Color(255, 176, 107, 255));
        g.FillRectangle(&neonBrush, 0, 0, W, 2);

        // Outer border
        Gdiplus::Pen borderPen(cLine, 1.0f);
        g.DrawRectangle(&borderPen, 0.5f, 0.5f, (float)W - 1.0f, (float)H - 1.0f);

        // Animated radar icon (left top)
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

        // Sweep wedge & needle
        Gdiplus::SolidBrush sweepBrush(Gdiplus::Color(65, cCyan.GetR(), cCyan.GetG(), cCyan.GetB()));
        g.FillPie(&sweepBrush, rx + 1, ry + 1, rSz - 2, rSz - 2, st->radarAngle, 42.0f);
        float rad = st->radarAngle * 3.1415926f / 180.0f;
        g.DrawLine(&ringPen, cx, cy, cx + std::cos(rad) * 17.5f, cy + std::sin(rad) * 17.5f);
        Gdiplus::SolidBrush dotBrush(cCyan);
        g.FillEllipse(&dotBrush, cx - 2.3f, cy - 2.3f, 4.6f, 4.6f);

        // Fonts
        Gdiplus::Font titleFont(L"Microsoft YaHei UI", 12.5f, Gdiplus::FontStyleBold, Gdiplus::UnitPoint);
        Gdiplus::Font subFont(L"Microsoft YaHei UI", 8.8f, Gdiplus::FontStyleRegular, Gdiplus::UnitPoint);
        Gdiplus::Font btnFont(L"Microsoft YaHei UI", 9.0f, Gdiplus::FontStyleRegular, Gdiplus::UnitPoint);

        Gdiplus::SolidBrush txtBrush(cTxt);
        Gdiplus::SolidBrush mutedBrush(cMuted);
        Gdiplus::SolidBrush cyanBrush(cCyan);

        g.DrawString(L"GPU 仪表盘", -1, &titleFont, Gdiplus::PointF(76.0f, 21.0f), &txtBrush);
        g.DrawString(L"正在自动部署 Microsoft Edge WebView2 运行时", -1, &subFont, Gdiplus::PointF(76.0f, 46.0f), &mutedBrush);

        // Status + percentage row
        g.DrawString(st->status.c_str(), -1, &subFont, Gdiplus::PointF(24.0f, 80.0f), &txtBrush);

        std::wstring rightTxt;
        if (st->pct >= 0 && st->pct <= 100) {
            wchar_t rb[64];
            if (st->totalBytes > 0) {
                double mb1 = (double)st->dlBytes / (1024.0 * 1024.0);
                double mb2 = (double)st->totalBytes / (1024.0 * 1024.0);
                std::swprintf(rb, 63, L"%.1f / %.1f MB  (%d%%)", mb1, mb2, st->pct);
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
            g.DrawString(rightTxt.c_str(), -1, &subFont, Gdiplus::RectF(220.0f, 80.0f, (float)W - 244.0f, 20.0f), &sf, &cyanBrush);
        }

        // Progress bar track
        Gdiplus::RectF trackRect(24.0f, 106.0f, (float)W - 48.0f, 10.0f);
        Gdiplus::GraphicsPath trackPath;
        addRoundedRect(trackPath, trackRect, 5.0f);
        Gdiplus::SolidBrush trackBrush(cTrack);
        g.FillPath(&trackBrush, &trackPath);

        // Progress bar fill
        if (st->pct >= 0 && st->pct <= 100) {
            float fw = trackRect.Width * (float)st->pct / 100.0f;
            if (st->pct > 0 && fw < 10.0f) fw = 10.0f;
            if (fw > 0.0f) {
                Gdiplus::GraphicsPath fillPath;
                addRoundedRect(fillPath, Gdiplus::RectF(trackRect.X, trackRect.Y, fw, trackRect.Height), 5.0f);
                Gdiplus::LinearGradientBrush fillBrush(
                    Gdiplus::PointF(trackRect.X, 0), Gdiplus::PointF(trackRect.X + trackRect.Width, 0), cCyan, cIndigo);
                g.FillPath(&fillBrush, &fillPath);
            }
        } else {
            // Smooth marquee pill
            float mw = 110.0f;
            float mx = trackRect.X + st->marqueePos * (trackRect.Width - mw);
            Gdiplus::GraphicsPath mPath;
            addRoundedRect(mPath, Gdiplus::RectF(mx, trackRect.Y, mw, trackRect.Height), 5.0f);
            Gdiplus::LinearGradientBrush fillBrush(
                Gdiplus::PointF(mx, 0), Gdiplus::PointF(mx + mw, 0), cCyan, cIndigo);
            g.FillPath(&fillBrush, &mPath);
        }

        // Cancel button
        Gdiplus::RectF btnR(
            (float)st->cancelRect.left, (float)st->cancelRect.top,
            (float)(st->cancelRect.right - st->cancelRect.left),
            (float)(st->cancelRect.bottom - st->cancelRect.top));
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
        g.DrawString(st->canCancel ? L"取消" : L"请稍候", -1, &btnFont, btnR, &btnSf, st->canCancel ? &txtBrush : &mutedBrush);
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
                POINT pt{ (int)(short)LOWORD(lp), (int)(short)HIWORD(lp) };
                bool hov = st->canCancel && PtInRect(&st->cancelRect, pt);
                if (hov != st->hoverCancel) {
                    st->hoverCancel = hov;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            }
            return 0;
        case WM_LBUTTONDOWN:
            if (st) {
                POINT pt{ (int)(short)LOWORD(lp), (int)(short)HIWORD(lp) };
                if (st->canCancel && PtInRect(&st->cancelRect, pt)) {
                    st->cancelled = true;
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
                int pct = (int)wp;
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
            if (st && st->canCancel) st->cancelled = true;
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

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = installDlgProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512)); // IDC_ARROW
    wc.lpszClassName = L"GpuMonWv2InstallDlg";
    RegisterClassExW(&wc);

    InstallDlgState st;
    st.light = isLightTheme();
    int W = 480, H = 180;
    int sx = (GetSystemMetrics(SM_CXSCREEN) - W) / 2;
    int sy = (GetSystemMetrics(SM_CYSCREEN) - H) / 2;

    st.hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
        wc.lpszClassName, L"GPU 仪表盘 - 安装运行环境",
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
        const wchar_t* kInstallerName = L"MicrosoftEdgeWebView2RuntimeInstallerARM64.exe";
        const wchar_t* kMirrorUrl     = L"http://www.2875008.cn:8087/MicrosoftEdgeWebView2RuntimeInstallerARM64.exe";
#elif defined(_M_IX86) || defined(__i386__)
        const wchar_t* kInstallerName = L"MicrosoftEdgeWebView2RuntimeInstallerX86.exe";
        const wchar_t* kMirrorUrl     = L"http://www.2875008.cn:8087/MicrosoftEdgeWebView2RuntimeInstallerX86.exe";
#else
        const wchar_t* kInstallerName = L"MicrosoftEdgeWebView2RuntimeInstallerX64.exe";
        const wchar_t* kMirrorUrl     = L"http://www.2875008.cn:8087/MicrosoftEdgeWebView2RuntimeInstallerX64.exe";
#endif
        wchar_t tmpDir[MAX_PATH]{};
        GetTempPathW(MAX_PATH, tmpDir);
        std::wstring installerPath = std::wstring(tmpDir) + kInstallerName;

        auto* cb = new DownloadBindStatus(&st);
        const wchar_t* urls[2] = {
            kMirrorUrl,
            L"https://go.microsoft.com/fwlink/p/?LinkId=2124703"
        };

        HRESULT hr = E_FAIL;
        for (int i = 0; i < 2 && !st.cancelled; ++i) {
            hr = URLDownloadToFileW(nullptr, urls[i], installerPath.c_str(), 0, cb);
            if (SUCCEEDED(hr)) break;
        }
        cb->Release();

        if (st.cancelled) {
            DeleteFileW(installerPath.c_str());
            st.errText = L"已取消下载。";
        } else if (FAILED(hr)) {
            DeleteFileW(installerPath.c_str());
            st.errText = L"下载 WebView2 运行时失败，请检查网络连接。";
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
                if (code == 0 || isWebView2Installed()) {
                    st.ok = true;
                } else {
                    st.errText = L"WebView2 安装程序返回失败，请手动安装。";
                }
            } else {
                DeleteFileW(installerPath.c_str());
                st.errText = L"未能启动 WebView2 安装程序（可能取消了权限授权）。";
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

    if (!st.ok && !st.cancelled && !st.errText.empty()) {
        int openPage = MessageBoxW(
            nullptr,
            (st.errText + L"\n\n是否打开微软官网手动下载页面？").c_str(),
            L"GPU 仪表盘",
            MB_YESNO | MB_ICONWARNING);
        if (openPage == IDYES) {
            ShellExecuteW(nullptr, L"open", L"https://developer.microsoft.com/microsoft-edge/webview2/", nullptr, nullptr, SW_SHOWNORMAL);
        }
    }
    return st.ok && isWebView2Installed();
}
