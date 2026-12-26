#pragma once
#include <windows.h>
#include <cstdint>
#include <functional>

struct TrayCallbacks {
    std::function<void()> onToggleMini;
    std::function<void()> onShowMain;
    std::function<void()> onShowBar;
    std::function<void()> onShowMini;
    std::function<void()> onToggleDock;
    std::function<bool()> queryDock;
    std::function<void()> onQuit;
    std::function<void(bool& visible, bool& expanded, bool& mini)> queryState;
    std::function<uint64_t()> queryUtil;
};

bool initTray(HWND mainHwnd, HINSTANCE hInst, TrayCallbacks cb);
void removeTray();
void showTrayMenu();   // 在鼠标位置弹出菜单（托盘右键 / 悬浮窗右键共用）
void updateTrayTooltipAndIcon(uint64_t util);
