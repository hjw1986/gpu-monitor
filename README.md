# GPU Monitor

GPU Monitor is a native Windows GPU dashboard with network diagnostics and
network-management tools.

## Screenshot

Network diagnostics and multi-target Ping:

![Network diagnostics and multi-target Ping interface](assets/screenshots/network-diagnostics-ping.png)

## Build on Windows

Install MinGW-w64 and the WebView2 runtime, then run `build.bat` from the
repository root. The executable is written to `gpumon.exe`.

## GitHub Actions

The Windows build runs on pull requests and can also be started manually.
Successful pushes to `main` build `gpumon.exe`, create a GitHub Release with the
executable attached, and create a tag named `vYYYY.MM.DD.<run_number>`.
