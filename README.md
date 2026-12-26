# GPU Monitor

GPU Monitor is a native Windows GPU dashboard with network diagnostics and
network-management tools.

## Build on Windows

Install MinGW-w64 and the WebView2 runtime, then run `build.bat` from the
repository root. The executable is written to `gpumon.exe`.

## GitHub Actions

The Windows build runs on pull requests and pushes to `main`, and can also be
started manually. Successful runs upload `gpumon.exe` as a workflow artifact.
Each successful push build on `main` receives an annotated tag named
`vYYYY.MM.DD.<run_number>`.
