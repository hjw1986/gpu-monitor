@echo off
chcp 65001>nul
setlocal enabledelayedexpansion
cd /d "%~dp0"

echo ==================================================
echo   GPU 仪表盘 (C++ 轻量版) - MinGW-w64 稳健编译
echo ==================================================
echo.

where g++ >nul 2>nul
if errorlevel 1 (
  echo [错误] 没有找到 g++（MinGW-w64）。
  if not defined CI pause
  exit /b 1
)
where windres >nul 2>nul
if errorlevel 1 (
  echo [错误] 没有找到 windres。
  if not defined CI pause
  exit /b 1
)

if not exist build\obj mkdir build\obj

set "CXXFLAGS=-std=c++17 -Os -ffunction-sections -fdata-sections -D_WIN32_DCOM -D_WIN32_WINNT=0x0600"
set "LDFLAGS=-mwindows -s -Wl,--gc-sections -static -static-libgcc -static-libstdc++ -ldxgi -lpdh -ldwmapi -lole32 -loleaut32 -ltaskschd -lshell32 -luser32 -lgdi32 -ladvapi32 -lurlmon -lwininet -lwinhttp -lgdiplus -lpsapi -luuid -lws2_32 -liphlpapi -ldnsapi"

echo [1/3] 编译资源文件...
windres res/resource.rc -O coff -o build/resource.res
if errorlevel 1 goto fail

echo [2/3] 编译源文件...
set "SRCS=main gpu_collector tray wv2_install speedtest net_diag net_tools"
set "OBJS=build/resource.res"
for %%S in (%SRCS%) do (
  echo   - src/%%S.cpp
  g++ %CXXFLAGS% -c "src/%%S.cpp" -o "build/obj/%%S.o"
  if errorlevel 1 goto fail
  set "OBJS=!OBJS! build/obj/%%S.o"
)

echo [3/3] 链接 gpumon.exe...
g++ %OBJS% -o gpumon.exe %LDFLAGS%
if errorlevel 1 goto fail

echo.
for %%A in (gpumon.exe) do echo [成功] 已生成 gpumon.exe，大小：%%~zA 字节
echo.
if not defined CI pause
exit /b 0

:fail
echo.
echo [失败] 编译出错，请把上面的报错信息发回来。
echo.
if not defined CI pause
exit /b 1
