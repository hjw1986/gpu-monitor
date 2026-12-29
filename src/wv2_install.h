#pragma once
#include <windows.h>
#include <shlobj.h>
// Returns true if Microsoft Edge WebView2 Runtime is installed.
bool isWebView2Installed();

// Checks WebView2 Runtime; if missing, shows a native Win32 download+install
// progress dialog (downloading from mirror with Microsoft fallback, then /silent /install).
// Returns true once runtime is ready, false if user cancelled or installation failed.
bool ensureWebView2Runtime(HINSTANCE hInst);
