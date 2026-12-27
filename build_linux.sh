#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v x86_64-w64-mingw32-g++ >/dev/null 2>&1; then
  echo "[错误] 未找到 x86_64-w64-mingw32-g++。"
  echo "在 Arch Linux 上请先安装: sudo pacman -S --needed mingw-w64-gcc"
  exit 1
fi

mkdir -p build

echo "[1/2] 编译资源文件（图标 + 界面 + WebView2Loader）..."
x86_64-w64-mingw32-windres res/resource.rc -O coff -o build/resource.res

echo "[2/2] 交叉编译并链接 gpumon.exe..."
x86_64-w64-mingw32-g++ -std=c++17 -Os -s -mwindows -ffunction-sections -fdata-sections -Wl,--gc-sections \
  src/main.cpp src/gpu_collector.cpp src/tray.cpp src/wv2_install.cpp src/speedtest.cpp src/net_diag.cpp src/net_tools.cpp build/resource.res \
  -o gpumon.exe \
  -static -static-libgcc -static-libstdc++ \
  -ldxgi -lpdh -ldwmapi -lole32 -lshell32 -luser32 -lgdi32 -ladvapi32 -lurlmon -lwinhttp -lgdiplus -lpsapi -luuid -lws2_32 -liphlpapi -ldnsapi

echo "[成功] 已生成 gpumon.exe，大小：$(stat -c%s gpumon.exe) 字节"
