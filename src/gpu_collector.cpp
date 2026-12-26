#include "gpu_collector.h"
#include "net_diag.h"
#include <dxgi.h>
#include <pdh.h>
#include <pdhmsg.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <iphlpapi.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <map>
#include <sstream>
#include <unordered_map>
#include <iomanip>
#include <fstream>
#include <shlobj.h>
#include <shellapi.h>
#include <gdiplus.h>

#pragma comment(lib, "gdiplus.lib")

// 全局 GDI+ 初始化器，用于安全提取进程图标
struct GdiPlusHelper {
    ULONG_PTR token = 0;
    GdiPlusHelper() {
        Gdiplus::GdiplusStartupInput gdiplusStartupInput;
        Gdiplus::GdiplusStartup(&token, &gdiplusStartupInput, NULL);
    }
    ~GdiPlusHelper() {
        if (token) Gdiplus::GdiplusShutdown(token);
    }
};
static GdiPlusHelper g_gdiplusHelper;

// NVML 动态加载函数指针
typedef int (*fn_nvmlInit)();
typedef int (*fn_nvmlShutdown)();
typedef int (*fn_nvmlDeviceGetCount)(unsigned int*);
typedef int (*fn_nvmlDeviceGetHandleByIndex)(unsigned int, void**);
typedef int (*fn_nvmlDeviceGetTemperature)(void*, int, unsigned int*);
typedef int (*fn_nvmlSystemGetDriverVersion)(char*, unsigned int);

std::string wideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &out[0], len, nullptr, nullptr);
    return out;
}

std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (len <= 0) return {};
    std::wstring out(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &out[0], len);
    return out;
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += (char)c;
                }
        }
    }
    return out;
}

// Base64 编码
static const std::string base64_chars = 
             "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
             "abcdefghijklmnopqrstuvwxyz"
             "0123456789+/";
static std::string base64_encode(unsigned char const* bytes_to_encode, unsigned int in_len) {
    std::string ret;
    int i = 0, j = 0;
    unsigned char char_array_3[3], char_array_4[4];
    while (in_len--) {
        char_array_3[i++] = *(bytes_to_encode++);
        if (i == 3) {
            char_array_4[0] = (char_array_3[0] & 0xfc) >> 2;
            char_array_4[1] = ((char_array_3[0] & 0x03) << 4) + ((char_array_3[1] & 0xf0) >> 4);
            char_array_4[2] = ((char_array_3[1] & 0x0f) << 2) + ((char_array_3[2] & 0xc0) >> 6);
            char_array_4[3] = char_array_3[2] & 0x3f;
            for(i = 0; (i <4) ; i++) ret += base64_chars[char_array_4[i]];
            i = 0;
        }
    }
    if (i) {
        for(j = i; j < 3; j++) char_array_3[j] = '\0';
        char_array_4[0] = (char_array_3[0] & 0xfc) >> 2;
        char_array_4[1] = ((char_array_3[0] & 0x03) << 4) + ((char_array_3[1] & 0xf0) >> 4);
        char_array_4[2] = ((char_array_3[1] & 0x0f) << 2) + ((char_array_3[2] & 0xc0) >> 6);
        for (j = 0; (j < i + 1); j++) ret += base64_chars[char_array_4[j]];
        while((i++ < 3)) ret += '=';
    }
    return ret;
}

// 提取图标转 Base64
static std::string getIconBase64(const std::string& pathUtf8) {
    std::wstring wpath = utf8ToWide(pathUtf8);
    if (wpath.empty() || wpath == L"(已退出或系统进程)" || wpath == L"(无权限或系统进程)") return "";
    
    SHFILEINFOW sfi = {0};
    if (SHGetFileInfoW(wpath.c_str(), 0, &sfi, sizeof(sfi), SHGFI_ICON | SHGFI_SMALLICON)) {
        HICON hIcon = sfi.hIcon;
        if (!hIcon) return "";
        
        Gdiplus::Bitmap* bitmap = Gdiplus::Bitmap::FromHICON(hIcon);
        DestroyIcon(hIcon);
        if (!bitmap) return "";
        
        CLSID pngClsid;
        CLSIDFromString(L"{557CF406-1A04-11D3-9A73-0000F81EF32E}", &pngClsid); // PNG CLSID
        
        IStream* pStream = nullptr;
        if (CreateStreamOnHGlobal(NULL, TRUE, &pStream) == S_OK) {
            if (bitmap->Save(pStream, &pngClsid, NULL) == Gdiplus::Ok) {
                STATSTG statstg;
                pStream->Stat(&statstg, STATFLAG_NONAME);
                ULONG size = (ULONG)statstg.cbSize.QuadPart;
                
                LARGE_INTEGER liZero = {};
                pStream->Seek(liZero, STREAM_SEEK_SET, NULL);
                std::vector<BYTE> buffer(size);
                ULONG read = 0;
                pStream->Read(buffer.data(), size, &read);
                
                std::string base64 = base64_encode(buffer.data(), read);
                pStream->Release();
                delete bitmap;
                return "data:image/png;base64," + base64;
            }
            pStream->Release();
        }
        delete bitmap;
    }
    return "";
}

// 图标缓存，避免每帧从硬盘读取
static std::map<std::string, std::string> g_iconCache;
static std::string getCachedIcon(const std::string& path) {
    if (path.empty() || path == "(已退出或系统进程)" || path == "(无权限或系统进程)") return "";
    auto it = g_iconCache.find(path);
    if (it != g_iconCache.end()) return it->second;
    std::string b64 = getIconBase64(path);
    g_iconCache[path] = b64;
    return b64;
}

static std::string formatGbNum(uint64_t bytes) {
    double gb = (double)bytes / (1024.0 * 1024.0 * 1024.0);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.1f", gb);
    return buf;
}

static std::string formatMib(uint64_t bytes) {
    double mb = (double)bytes / (1024.0 * 1024.0);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.1f MiB", mb);
    return buf;
}

static std::string formatLuid(LUID luid) {
    char buf[40];
    std::snprintf(buf, sizeof(buf), "0x%08lx_0x%08lx",
                  (unsigned long)luid.HighPart, (unsigned long)luid.LowPart);
    return buf;
}

static std::string toLowerAscii(std::string s) {
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

static std::string extractLuid(const std::string& inst) {
    std::string low = toLowerAscii(inst);
    size_t pos = low.find("luid_0x");
    if (pos == std::string::npos) return {};
    pos += 5;
    size_t mid = low.find("_0x", pos);
    if (mid == std::string::npos) return {};
    size_t end = low.find('_', mid + 3);
    if (end == std::string::npos) end = low.size();
    return low.substr(pos, end - pos);
}

static uint32_t extractPid(const std::string& inst) {
    std::string low = toLowerAscii(inst);
    size_t pos = low.find("pid_");
    if (pos == std::string::npos) return 0;
    pos += 4;
    uint32_t pid = 0;
    while (pos < low.size() && std::isdigit((unsigned char)low[pos])) {
        pid = pid * 10 + (uint32_t)(low[pos] - '0');
        ++pos;
    }
    return pid;
}

static std::string extractEngine(const std::string& inst) {
    std::string low = toLowerAscii(inst);
    size_t pos = low.find("engtype_");
    if (pos == std::string::npos) return "3D";
    std::string raw = inst.substr(pos + 8);
    size_t next = raw.find('_');
    (void)next;
    return raw.empty() ? "3D" : raw;
}

struct ProcLookup {
    uint32_t ppid = 0;
    std::string name;
    std::string path;
    std::string icon;
    std::string pname;
    std::string ppath;
    std::string picon;
};

static void queryProcPathAndIcon(uint32_t pid, std::string& name, std::string& path, std::string& icon) {
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hp) {
        wchar_t pathBuf[MAX_PATH * 2];
        DWORD sz = (DWORD)(sizeof(pathBuf) / sizeof(wchar_t));
        if (QueryFullProcessImageNameW(hp, 0, pathBuf, &sz)) {
            std::wstring wpath(pathBuf, sz);
            path = wideToUtf8(wpath);
            size_t pos = wpath.find_last_of(L"\\/");
            if (pos != std::wstring::npos) {
                name = wideToUtf8(wpath.substr(pos + 1));
            }
            icon = getCachedIcon(path);
        }
        CloseHandle(hp);
    }
}

static std::map<uint32_t, ProcLookup> snapshotProcesses(const std::vector<uint32_t>& extraPids) {
    struct SysProc { uint32_t ppid = 0; std::string name; };
    std::map<uint32_t, SysProc> sysMap;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                SysProc sp;
                sp.ppid = (uint32_t)pe.th32ParentProcessID;
                sp.name = wideToUtf8(pe.szExeFile);
                sysMap[(uint32_t)pe.th32ProcessID] = std::move(sp);
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }

    std::vector<uint32_t> allPids;
    allPids.reserve(sysMap.size() + extraPids.size());
    for (const auto& kv : sysMap) {
        if (kv.first > 0) allPids.push_back(kv.first);
    }
    for (uint32_t ep : extraPids) {
        if (ep > 0 && sysMap.find(ep) == sysMap.end()) {
            allPids.push_back(ep);
        }
    }

    std::map<uint32_t, ProcLookup> out;
    std::map<uint32_t, ProcLookup> parentCache;
    for (uint32_t pid : allPids) {
        ProcLookup info;
        info.name = "PID " + std::to_string(pid);
        info.path = "(已退出或系统进程)";
        if (auto sit = sysMap.find(pid); sit != sysMap.end()) {
            info.ppid = sit->second.ppid;
            if (!sit->second.name.empty()) info.name = sit->second.name;
        }
        queryProcPathAndIcon(pid, info.name, info.path, info.icon);

        if (info.ppid > 4) {
            auto pcit = parentCache.find(info.ppid);
            if (pcit == parentCache.end()) {
                ProcLookup pinfo;
                if (auto psit = sysMap.find(info.ppid); psit != sysMap.end()) {
                    pinfo.name = psit->second.name;
                    queryProcPathAndIcon(info.ppid, pinfo.name, pinfo.path, pinfo.icon);
                } else {
                    pinfo.name = "PID " + std::to_string(info.ppid) + " (已退出)";
                    pinfo.path = "(父进程已退出)";
                }
                pcit = parentCache.emplace(info.ppid, std::move(pinfo)).first;
            }
            info.pname = pcit->second.name;
            info.ppath = pcit->second.path;
            info.picon = pcit->second.icon;
        }
        out[pid] = std::move(info);
    }
    return out;
}

static std::vector<GpuCardInfo> enumDxgiCards(const std::string& nvDriver) {
    std::vector<GpuCardInfo> cards;
    IDXGIFactory1* factory = nullptr;
    if (FAILED(CreateDXGIFactory1(__uuidof(IDXGIFactory1), (void**)&factory)) || !factory) {
        return cards;
    }
    IDXGIAdapter1* adapter = nullptr;
    for (UINT i = 0; factory->EnumAdapters1(i, &adapter) != DXGI_ERROR_NOT_FOUND; ++i) {
        DXGI_ADAPTER_DESC1 desc{};
        if (SUCCEEDED(adapter->GetDesc1(&desc))) {
            if ((desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) == 0) {
                GpuCardInfo c;
                c.name = wideToUtf8(desc.Description);
                c.vendorId = desc.VendorId;
                c.luid = toLowerAscii(formatLuid(desc.AdapterLuid));
                c.vramTotal = (uint64_t)desc.DedicatedVideoMemory;
                c.label = c.name;
                if (c.vendorId == 0x10de && !nvDriver.empty()) {
                    c.driver = nvDriver;
                }
                cards.push_back(std::move(c));
            }
        }
        adapter->Release();
        adapter = nullptr;
    }
    factory->Release();
    return cards;
}

// 获取程序所在目录的日志路径
std::wstring getAnomalyLogPathW() {
    wchar_t path[MAX_PATH]{};
    DWORD len = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::wstring exePath(path, len);
        size_t pos = exePath.find_last_of(L"\\/");
        if (pos != std::wstring::npos) {
            return exePath.substr(0, pos + 1) + L"gpu_anomaly.log";
        }
    }
    return L"gpu_anomaly.log";
}

bool isRunningAsAdmin() {
    BOOL isAdmin = FALSE;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminGroup = nullptr;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(nullptr, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin != FALSE;
}

bool isAutostartEnabled() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0, sz = 0;
    LONG r = RegQueryValueExW(hKey, L"GpuMonCpp", nullptr, &type, nullptr, &sz);
    RegCloseKey(hKey);
    return (r == ERROR_SUCCESS && sz > 0);
}

bool setAutostartEnabled(bool on) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    LONG r = ERROR_SUCCESS;
    if (on) {
        wchar_t exePath[MAX_PATH]{};
        DWORD len = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
        if (len == 0 || len >= MAX_PATH) {
            RegCloseKey(hKey);
            return false;
        }
        std::wstring val = std::wstring(L"\"") + exePath + L"\"";
        r = RegSetValueExW(hKey, L"GpuMonCpp", 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(val.c_str()),
                           (DWORD)((val.size() + 1) * sizeof(wchar_t)));
    } else {
        r = RegDeleteValueW(hKey, L"GpuMonCpp");
        if (r == ERROR_FILE_NOT_FOUND) r = ERROR_SUCCESS;
    }
    RegCloseKey(hKey);
    return (r == ERROR_SUCCESS);
}

static std::string formatNetRate(uint64_t bps) {
    char buf[32];
    if (bps >= 1024ULL * 1024) {
        std::snprintf(buf, sizeof(buf), "%.1f MB/s", (double)bps / (1024.0 * 1024.0));
    } else if (bps >= 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.1f KB/s", (double)bps / 1024.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%llu B/s", (unsigned long long)bps);
    }
    return std::string(buf);
}

static void enableDebugPrivilege() {
    HANDLE hToken = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        LUID luid{};
        if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid)) {
            TOKEN_PRIVILEGES tp{};
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid = luid;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        }
        CloseHandle(hToken);
    }
}

struct MiniPBI64 {
    ULONG_PTR Reserved1;
    ULONG_PTR PebBaseAddress;
    ULONG_PTR Reserved2[4];
};
struct MiniUnicodeStr64 {
    USHORT Length;
    USHORT MaximumLength;
    ULONG  Pad;
    ULONGLONG Buffer;
};
typedef LONG (WINAPI *fn_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG (WINAPI *fn_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

struct MiniSysProcInfo {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    MiniUnicodeStr64 ImageName;
    LONG BasePriority;
    LONG PadPriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    ULONG PadPageFault;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
};

struct SysProcStat {
    uint64_t cpuTime = 0;
    uint64_t createTime = 0;
    uint64_t workingSet = 0;
};

static std::unordered_map<uint32_t, SysProcStat> queryAllSysProcStats() {
    std::unordered_map<uint32_t, SysProcStat> res;
    static fn_NtQuerySystemInformation pNtQSI = []() -> fn_NtQuerySystemInformation {
        HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
        if (!hNt) return nullptr;
        return (fn_NtQuerySystemInformation)GetProcAddress(hNt, "NtQuerySystemInformation");
    }();
    if (!pNtQSI) return res;

    ULONG bufSize = 512 * 1024;
    std::vector<uint8_t> buf(bufSize);
    ULONG retLen = 0;
    LONG st = 0;
    for (int tries = 0; tries < 6; ++tries) {
        st = pNtQSI(5 /*SystemProcessInformation*/, buf.data(), bufSize, &retLen);
        if (st == (LONG)0xC0000004 /*STATUS_INFO_LENGTH_MISMATCH*/) {
            bufSize = (retLen > bufSize) ? (retLen + 65536) : (bufSize * 2);
            buf.resize(bufSize);
            continue;
        }
        break;
    }
    if (st < 0) return res;

    size_t off = 0;
    while (off + sizeof(MiniSysProcInfo) <= buf.size()) {
        const auto* info = reinterpret_cast<const MiniSysProcInfo*>(buf.data() + off);
        uint32_t pid = (uint32_t)(uintptr_t)info->UniqueProcessId;
        if (pid > 0) {
            SysProcStat s;
            s.cpuTime = (uint64_t)info->KernelTime.QuadPart + (uint64_t)info->UserTime.QuadPart;
            s.createTime = (uint64_t)info->CreateTime.QuadPart;
            s.workingSet = (uint64_t)info->WorkingSetSize;
            res[pid] = s;
        }
        if (info->NextEntryOffset == 0) break;
        off += info->NextEntryOffset;
    }
    return res;
}

static std::string queryProcessCmdline(uint32_t pid) {
    if (pid <= 4) return {};
    static fn_NtQueryInformationProcess pNtQIP = []() -> fn_NtQueryInformationProcess {
        HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
        if (!hNt) return nullptr;
        return (fn_NtQueryInformationProcess)GetProcAddress(hNt, "NtQueryInformationProcess");
    }();
    if (!pNtQIP) return {};

    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hp) return {};

    std::string out;
    MiniPBI64 pbi{};
    ULONG retLen = 0;
    if (pNtQIP(hp, 0, &pbi, sizeof(pbi), &retLen) >= 0 && pbi.PebBaseAddress != 0) {
        ULONGLONG procParams = 0;
        SIZE_T br = 0;
        // x64 PEB + 0x20 = ProcessParameters
        if (ReadProcessMemory(hp, (LPCVOID)(pbi.PebBaseAddress + 0x20), &procParams, sizeof(procParams), &br) && procParams != 0) {
            MiniUnicodeStr64 ucmd{};
            // x64 RTL_USER_PROCESS_PARAMETERS + 0x70 = CommandLine
            if (ReadProcessMemory(hp, (LPCVOID)(procParams + 0x70), &ucmd, sizeof(ucmd), &br) && ucmd.Length > 0 && ucmd.Buffer != 0) {
                size_t wcharCount = ucmd.Length / sizeof(wchar_t);
                if (wcharCount > 2048) wcharCount = 2048;
                std::wstring wbuf(wcharCount, L'\0');
                if (ReadProcessMemory(hp, (LPCVOID)(uintptr_t)ucmd.Buffer, &wbuf[0], wcharCount * sizeof(wchar_t), &br)) {
                    size_t gotChars = br / sizeof(wchar_t);
                    wbuf.resize(gotChars);
                    while (!wbuf.empty() && wbuf.back() == L'\0') wbuf.pop_back();
                    out = wideToUtf8(wbuf);
                }
            }
        }
    }
    CloseHandle(hp);
    return out;
}

static uint64_t fileTimeToU64(const FILETIME& ft) {
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    return uli.QuadPart;
}

struct GpuCollector::Impl {
    PDH_HQUERY query = nullptr;
    PDH_HCOUNTER engCounter = nullptr;
    PDH_HCOUNTER adaMemCounter = nullptr;
    PDH_HCOUNTER procMemCounter = nullptr;
    PDH_HCOUNTER cpuCounter = nullptr;
    PDH_HCOUNTER cpuTempCounter = nullptr;
    uint64_t cpuUtil = 0;
    DWORD numCpus = 1;
    uint64_t prevWallTime = 0;
    uint32_t prevNetIn = 0;
    uint32_t prevNetOut = 0;
    bool hasPrevNet = false;
    std::unordered_map<uint32_t, uint64_t> prevProcCpuTime;
    std::unordered_map<uint32_t, std::pair<uint64_t, std::string>> cmdlineCache;
    bool pdhReady = false;
    std::string nvDriver;
    std::map<std::string, std::vector<GpuProcInfo>> perCardProcs;

    HMODULE nvmlDll = nullptr;
    fn_nvmlInit pInit = nullptr;
    fn_nvmlShutdown pShut = nullptr;
    fn_nvmlDeviceGetCount pGetCount = nullptr;
    fn_nvmlDeviceGetHandleByIndex pGetHandle = nullptr;
    fn_nvmlDeviceGetTemperature pGetTemp = nullptr;

    bool initNvml() {
        nvmlDll = LoadLibraryW(L"nvml.dll");
        if (!nvmlDll) return false;
        pInit = (fn_nvmlInit)GetProcAddress(nvmlDll, "nvmlInit_v2");
        if (!pInit) pInit = (fn_nvmlInit)GetProcAddress(nvmlDll, "nvmlInit");
        pShut = (fn_nvmlShutdown)GetProcAddress(nvmlDll, "nvmlShutdown");
        pGetCount = (fn_nvmlDeviceGetCount)GetProcAddress(nvmlDll, "nvmlDeviceGetCount_v2");
        pGetHandle = (fn_nvmlDeviceGetHandleByIndex)GetProcAddress(nvmlDll, "nvmlDeviceGetHandleByIndex_v2");
        pGetTemp = (fn_nvmlDeviceGetTemperature)GetProcAddress(nvmlDll, "nvmlDeviceGetTemperature");
        
        auto pDrv = (fn_nvmlSystemGetDriverVersion)GetProcAddress(nvmlDll, "nvmlSystemGetDriverVersion");
        if (pInit && pDrv && pInit() == 0) {
            char buf[128] = {};
            if (pDrv(buf, sizeof(buf)) == 0) {
                nvDriver = buf;
            }
            if (pShut) pShut();
        }
        return (pInit && pGetCount && pGetHandle && pGetTemp);
    }

    uint32_t queryTemp() {
        uint32_t temp = 0;
        if (pInit && pGetCount && pGetHandle && pGetTemp && pInit() == 0) {
            unsigned int count = 0;
            if (pGetCount(&count) == 0 && count > 0) {
                void* dev = nullptr;
                if (pGetHandle(0, &dev) == 0) {
                    unsigned int t = 0;
                    if (pGetTemp(dev, 0, &t) == 0) {
                        temp = t;
                    }
                }
            }
            if (pShut) pShut();
        }
        return temp;
    }

    bool initPdh() {
        enableDebugPrivilege();
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        numCpus = std::max<DWORD>(1, si.dwNumberOfProcessors);
        if (PdhOpenQueryW(nullptr, 0, &query) != ERROR_SUCCESS) return false;
        PdhAddEnglishCounterW(query, L"\\GPU Engine(*)\\Utilization Percentage", 0, &engCounter);
        PdhAddEnglishCounterW(query, L"\\GPU Adapter Memory(*)\\Dedicated Usage", 0, &adaMemCounter);
        PdhAddEnglishCounterW(query, L"\\GPU Process Memory(*)\\Dedicated Usage", 0, &procMemCounter);
        PdhAddEnglishCounterW(query, L"\\Processor(_Total)\\% Processor Time", 0, &cpuCounter);
        PdhAddEnglishCounterW(query, L"\\Thermal Zone Information(*)\\Temperature", 0, &cpuTempCounter);
        PdhCollectQueryData(query);
        Sleep(120);
        PdhCollectQueryData(query);
        pdhReady = (engCounter != nullptr);
        return pdhReady;
    }

    ~Impl() {
        if (query) PdhCloseQuery(query);
        if (nvmlDll) FreeLibrary(nvmlDll);
    }
};

GpuCollector::GpuCollector() : impl_(new Impl()) {
    impl_->initNvml();
    impl_->initPdh();
}

GpuCollector::~GpuCollector() {
    delete impl_;
}

template <typename Fn>
static void readPdhArray(PDH_HCOUNTER counter, DWORD fmt, Fn&& cb) {
    if (!counter) return;
    DWORD bufSize = 0, itemCount = 0;
    PDH_STATUS st = PdhGetFormattedCounterArrayW(counter, fmt, &bufSize, &itemCount, nullptr);
    if (st != (PDH_STATUS)PDH_MORE_DATA || bufSize == 0) return;
    std::vector<uint8_t> buf(bufSize);
    auto* items = reinterpret_cast<PDH_FMT_COUNTERVALUE_ITEM_W*>(buf.data());
    if (PdhGetFormattedCounterArrayW(counter, fmt, &bufSize, &itemCount, items) == ERROR_SUCCESS) {
        for (DWORD i = 0; i < itemCount; ++i) {
            if (items[i].FmtValue.CStatus == ERROR_SUCCESS && items[i].szName) {
                cb(wideToUtf8(items[i].szName), items[i].FmtValue);
            }
        }
    }
}

void GpuCollector::sampleOnce() {
    auto cards = enumDxgiCards(impl_->nvDriver);

    std::map<std::string, uint64_t> adaVramMap;
    struct PidAgg {
        std::map<std::string, double> engineUtil;
        uint64_t vramBytes = 0;
        std::string luid;
    };
    std::map<uint32_t, PidAgg> allPidAgg;
    std::map<std::string, std::map<std::string, double>> cardEngineSum;
    std::map<std::string, std::map<uint32_t, PidAgg>> cardPidAgg;

    bool pdhOk = false;
    uint32_t sampledCpuTemp = 0;
    if (impl_->pdhReady && PdhCollectQueryData(impl_->query) == ERROR_SUCCESS) {
        pdhOk = true;
        if (impl_->cpuCounter) {
            PDH_FMT_COUNTERVALUE cpuVal{};
            if (PdhGetFormattedCounterValue(impl_->cpuCounter, PDH_FMT_DOUBLE, nullptr, &cpuVal) == ERROR_SUCCESS &&
                cpuVal.CStatus == ERROR_SUCCESS) {
                double cpu = cpuVal.doubleValue;
                if (cpu < 0) cpu = 0;
                if (cpu > 100) cpu = 100;
                impl_->cpuUtil = (uint64_t)(cpu + 0.5);
            }
        }
        if (impl_->cpuTempCounter) {
            readPdhArray(impl_->cpuTempCounter, PDH_FMT_DOUBLE, [&](const std::string&, const PDH_FMT_COUNTERVALUE& val) {
                double kv = val.doubleValue;
                if (kv > 2000.0) kv /= 10.0;
                double c = kv - 273.15;
                if (c >= 15.0 && c <= 115.0) {
                    uint32_t ct = (uint32_t)(c + 0.5);
                    if (ct > sampledCpuTemp) sampledCpuTemp = ct;
                }
            });
        }
        readPdhArray(impl_->adaMemCounter, PDH_FMT_LARGE, [&](const std::string& name, const PDH_FMT_COUNTERVALUE& val) {
            std::string luid = extractLuid(name);
            if (!luid.empty() && val.largeValue > 0) {
                adaVramMap[luid] += (uint64_t)val.largeValue;
            }
        });

        readPdhArray(impl_->procMemCounter, PDH_FMT_LARGE, [&](const std::string& name, const PDH_FMT_COUNTERVALUE& val) {
            uint32_t pid = extractPid(name);
            std::string luid = extractLuid(name);
            if (pid > 0 && val.largeValue > 0) {
                allPidAgg[pid].vramBytes += (uint64_t)val.largeValue;
                if (!luid.empty()) {
                    cardPidAgg[luid][pid].vramBytes += (uint64_t)val.largeValue;
                }
            }
        });

        readPdhArray(impl_->engCounter, PDH_FMT_DOUBLE, [&](const std::string& name, const PDH_FMT_COUNTERVALUE& val) {
            double v = val.doubleValue;
            if (v <= 0.01) return;
            uint32_t pid = extractPid(name);
            std::string luid = extractLuid(name);
            std::string eng = extractEngine(name);
            if (!luid.empty()) {
                cardEngineSum[luid][eng] += v;
            }
            if (pid > 0) {
                allPidAgg[pid].engineUtil[eng] += v;
                if (!luid.empty()) {
                    cardPidAgg[luid][pid].engineUtil[eng] += v;
                }
            }
        });
    }

    for (auto& c : cards) {
        if (auto it = adaVramMap.find(c.luid); it != adaVramMap.end()) {
            c.vramUsed = it->second;
        }
        double maxEng = 0.0;
        if (auto it = cardEngineSum.find(c.luid); it != cardEngineSum.end()) {
            for (const auto& kv : it->second) {
                if (kv.second > maxEng) maxEng = kv.second;
            }
        }
        if (maxEng > 100.0) maxEng = 100.0;
        c.util = (uint64_t)(maxEng + 0.5);
    }

    std::vector<uint32_t> neededPids;
    for (const auto& kv : allPidAgg) neededPids.push_back(kv.first);
    auto procMap = snapshotProcesses(neededPids);

    // 计算单进程 CPU 占用率 (GetProcessTimes + GetSystemTimeAsFileTime)
    FILETIME ftNow{};
    GetSystemTimeAsFileTime(&ftNow);
    uint64_t curWall = fileTimeToU64(ftNow);
    uint64_t wallDelta = (impl_->prevWallTime > 0 && curWall > impl_->prevWallTime)
        ? (curWall - impl_->prevWallTime) : 0;
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    uint64_t totalPhysMem = 0;
    uint64_t availPhysMem = 0;
    int sysMemPct = 0;
    if (GlobalMemoryStatusEx(&ms)) {
        totalPhysMem = (uint64_t)ms.ullTotalPhys;
        availPhysMem = (uint64_t)ms.ullAvailPhys;
        sysMemPct = (int)ms.dwMemoryLoad;
    }

    uint64_t netDownBps = 0, netUpBps = 0;
    {
        ULONG ifSz = 0;
        if (GetIfTable(nullptr, &ifSz, FALSE) == ERROR_INSUFFICIENT_BUFFER && ifSz > 0) {
            std::vector<uint8_t> ifBuf(ifSz);
            PMIB_IFTABLE ifTbl = reinterpret_cast<PMIB_IFTABLE>(ifBuf.data());
            if (GetIfTable(ifTbl, &ifSz, FALSE) == NO_ERROR) {
                uint32_t sumIn = 0, sumOut = 0;
                for (DWORD i = 0; i < ifTbl->dwNumEntries; ++i) {
                    const MIB_IFROW& row = ifTbl->table[i];
                    if (row.dwType == IF_TYPE_SOFTWARE_LOOPBACK || row.dwType == 131) continue;
                    if (row.dwOperStatus != IF_OPER_STATUS_OPERATIONAL) continue;
                    sumIn += row.dwInOctets;
                    sumOut += row.dwOutOctets;
                }
                if (impl_->hasPrevNet && wallDelta > 0) {
                    uint64_t dIn = (sumIn >= impl_->prevNetIn)
                        ? (uint64_t)(sumIn - impl_->prevNetIn)
                        : (0x100000000ULL + sumIn - impl_->prevNetIn);
                    uint64_t dOut = (sumOut >= impl_->prevNetOut)
                        ? (uint64_t)(sumOut - impl_->prevNetOut)
                        : (0x100000000ULL + sumOut - impl_->prevNetOut);
                    double sec = (double)wallDelta / 10000000.0;
                    if (sec > 0.05) {
                        netDownBps = (uint64_t)((double)dIn / sec);
                        netUpBps = (uint64_t)((double)dOut / sec);
                    }
                }
                impl_->prevNetIn = sumIn;
                impl_->prevNetOut = sumOut;
                impl_->hasPrevNet = true;
            }
        }
    }

    auto sysStats = queryAllSysProcStats();
    auto netCounts = queryAllProcessNetCounts();
    std::unordered_map<uint32_t, double> procCpuMap;
    std::unordered_map<uint32_t, uint64_t> procMemMap;
    std::unordered_map<uint32_t, std::string> procCmdMap;
    std::unordered_map<uint32_t, uint64_t> nextProcCpuTime;
    std::unordered_map<uint32_t, std::pair<uint64_t, std::string>> nextCmdCache;
    nextProcCpuTime.reserve(procMap.size());
    nextCmdCache.reserve(procMap.size());
    for (const auto& pkv : procMap) {
        uint32_t pid = pkv.first;
        uint64_t tot = 0;
        uint64_t ctime = 0;
        bool gotTimes = false;
        bool gotMem = false;

        if (auto sit = sysStats.find(pid); sit != sysStats.end()) {
            tot = sit->second.cpuTime;
            ctime = sit->second.createTime;
            procMemMap[pid] = sit->second.workingSet;
            gotTimes = true;
            gotMem = true;
        }

        HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (hp) {
            if (!gotTimes) {
                FILETIME ftCreate{}, ftExit{}, ftKernel{}, ftUser{};
                if (GetProcessTimes(hp, &ftCreate, &ftExit, &ftKernel, &ftUser)) {
                    ctime = fileTimeToU64(ftCreate);
                    tot = fileTimeToU64(ftKernel) + fileTimeToU64(ftUser);
                    gotTimes = true;
                }
            }
            if (!gotMem) {
                PROCESS_MEMORY_COUNTERS pmc{};
                pmc.cb = sizeof(pmc);
                if (GetProcessMemoryInfo(hp, &pmc, sizeof(pmc))) {
                    procMemMap[pid] = (uint64_t)pmc.WorkingSetSize;
                    gotMem = true;
                }
            }
            CloseHandle(hp);

            auto ccit = impl_->cmdlineCache.find(pid);
            if (ccit != impl_->cmdlineCache.end() && ccit->second.first == ctime) {
                procCmdMap[pid] = ccit->second.second;
                nextCmdCache[pid] = ccit->second;
            } else {
                std::string cmd = queryProcessCmdline(pid);
                procCmdMap[pid] = cmd;
                nextCmdCache[pid] = {ctime, std::move(cmd)};
            }
        }

        if (gotTimes) {
            nextProcCpuTime[pid] = tot;
            if (wallDelta > 0) {
                auto pit = impl_->prevProcCpuTime.find(pid);
                if (pit != impl_->prevProcCpuTime.end() && tot >= pit->second) {
                    double pct = (double)(tot - pit->second) * 100.0 / ((double)wallDelta * (double)impl_->numCpus);
                    if (pct < 0.0) pct = 0.0;
                    if (pct > 100.0) pct = 100.0;
                    procCpuMap[pid] = pct;
                }
            }
        }
    }
    impl_->prevWallTime = curWall;
    impl_->prevProcCpuTime = std::move(nextProcCpuTime);
    impl_->cmdlineCache = std::move(nextCmdCache);

    std::lock_guard<std::mutex> lk(mu_);
    latest_.ok = pdhOk || !cards.empty();
    latest_.errMsg = latest_.ok ? "" : "无法读取 GPU 性能计数器";
    latest_.gpuTemp = impl_->queryTemp();
    latest_.cpuTemp = sampledCpuTemp;
    latest_.cpuUtil = impl_->cpuUtil;
    latest_.sysMemTotal = totalPhysMem;
    latest_.sysMemUsed = (totalPhysMem >= availPhysMem) ? (totalPhysMem - availPhysMem) : 0;
    latest_.sysMemPct = sysMemPct;
    latest_.netDownBps = netDownBps;
    latest_.netUpBps = netUpBps;
    latest_.cards = std::move(cards);

    uint32_t selfPid = GetCurrentProcessId();
    auto isSelfProcessTree = [&](uint32_t pid) -> bool {
        uint32_t cur = pid;
        for (int depth = 0; depth < 32 && cur > 0; ++depth) {
            if (cur == selfPid) return true;
            auto it = procMap.find(cur);
            if (it == procMap.end() || it->second.ppid == 0 || it->second.ppid == cur) break;
            cur = it->second.ppid;
        }
        return false;
    };

    auto makeProcs = [&](const std::map<uint32_t, PidAgg>& src) {
        std::vector<GpuProcInfo> out;
        out.reserve(procMap.size());
        for (const auto& pkv : procMap) {
            uint32_t pid = pkv.first;
            double bestEngVal = 0.0;
            std::string bestEng = "-";
            uint64_t vramBytes = 0;
            if (auto sit = src.find(pid); sit != src.end()) {
                const PidAgg& agg = sit->second;
                vramBytes = agg.vramBytes;
                for (const auto& ekv : agg.engineUtil) {
                    if (ekv.second > bestEngVal) {
                        bestEngVal = ekv.second;
                        bestEng = ekv.first;
                    }
                }
            }
            if (bestEngVal > 100.0) bestEngVal = 100.0;
            uint64_t u = (uint64_t)(bestEngVal + 0.5);
            GpuProcInfo pi;
            pi.pid = pid;
            if (auto nit = netCounts.find(pid); nit != netCounts.end()) {
                pi.netEstab = nit->second.estab;
                pi.netTotal = nit->second.total;
            }
            pi.isSelf = isSelfProcessTree(pid);
            if (auto cmdit = procCmdMap.find(pid); cmdit != procCmdMap.end()) {
                pi.cmdline = cmdit->second;
            }
            pi.util = u;
            if (auto cit = procCpuMap.find(pid); cit != procCpuMap.end()) {
                pi.cpuPct = cit->second;
            }
            if (auto mit = procMemMap.find(pid); mit != procMemMap.end()) {
                pi.memBytes = mit->second;
                if (totalPhysMem > 0) {
                    pi.memPct = (double)pi.memBytes * 100.0 / (double)totalPhysMem;
                    if (pi.memPct > 100.0) pi.memPct = 100.0;
                }
            }
            pi.vramBytes = vramBytes;
            pi.vramStr = formatMib(vramBytes);
            pi.engine = bestEng;
            if (auto pit = procMap.find(pid); pit != procMap.end()) {
                pi.ppid = pit->second.ppid;
                pi.name = pit->second.name;
                pi.path = pit->second.path.empty() ? "(受保护系统进程，需管理员权限查看路径)" : pit->second.path;
                pi.icon = pit->second.icon;
                pi.pname = pit->second.pname;
                pi.ppath = pit->second.ppath;
                pi.picon = pit->second.picon;

            } else {
                pi.name = "PID " + std::to_string(pid);
                pi.path = "(已退出或系统进程)";
            }
            if (pi.pid > 4 && !pi.isSelf) {
                std::vector<std::string> reasons;
                if (pi.util >= 85) {
                    reasons.push_back("GPU 占用过高 (" + std::to_string(pi.util) + "%)");
                }
                if (pi.vramBytes >= 1536ULL * 1024 * 1024) {
                    reasons.push_back("显存占用过大 (" + pi.vramStr + ")");
                }
                if (pi.cpuPct >= 60.0) {
                    reasons.push_back("CPU 占用过高 (" + std::to_string((int)(pi.cpuPct + 0.5)) + "%)");
                }
                if (pi.memBytes >= 2048ULL * 1024 * 1024 || pi.memPct >= 20.0) {
                    reasons.push_back("内存占用过高 (" + formatMib(pi.memBytes) + ")");
                }
                if (pi.netEstab >= 20) {
                    reasons.push_back("网络连接过多 (" + std::to_string(pi.netEstab) + " 条)");
                }
                if (!pi.path.empty() && pi.path[0] != '(') {
                    std::string lp = toLowerAscii(pi.path);
                    if (lp.find("\\temp\\") != std::string::npos ||
                        lp.find("\\users\\public\\") != std::string::npos ||
                        lp.find("\\$recycle.bin\\") != std::string::npos) {
                        reasons.push_back("运行于临时/公共目录");
                    }
                }
                for (size_t ri = 0; ri < reasons.size(); ++ri) {
                    if (ri) pi.anomaly += " · ";
                    pi.anomaly += reasons[ri];
                }
            }
            pi.copyText = pi.name + " (PID " + std::to_string(pi.pid) + ") GPU " +
                          std::to_string(pi.util) + "% 显存 " + pi.vramStr + " " + pi.path;
            if (pi.ppid > 0) {
                pi.copyText += " | 父进程: " + (pi.pname.empty() ? ("PID " + std::to_string(pi.ppid)) : pi.pname) +
                               " (PID " + std::to_string(pi.ppid) + ")";
                if (!pi.ppath.empty()) pi.copyText += " " + pi.ppath;
            }
            out.push_back(std::move(pi));
        }
        return out;
    };

    latest_.procs = makeProcs(allPidAgg);
    impl_->perCardProcs.clear();
    for (const auto& ckv : cardPidAgg) {
        impl_->perCardProcs[ckv.first] = makeProcs(ckv.second);
    }

    uint64_t topUtil = 0;
    for (const auto& c : latest_.cards) {
        if (c.util > topUtil) topUtil = c.util;
    }
    wave_.push_back((int)topUtil);
    if (wave_.size() > 48) {
        wave_.erase(wave_.begin(), wave_.begin() + (wave_.size() - 48));
    }

    checkAndLogAnomalies(latest_.procs);
}

void GpuCollector::checkAndLogAnomalies(const std::vector<GpuProcInfo>& procs) {
    std::wstring pathW = getAnomalyLogPathW();
    uint64_t now = GetTickCount64();
    
    std::vector<uint32_t> validPids;
    for (const auto& pr : procs) validPids.push_back(pr.pid);
    for (auto it = lastLogTime_.begin(); it != lastLogTime_.end(); ) {
        if (std::find(validPids.begin(), validPids.end(), it->first) == validPids.end()) {
            it = lastLogTime_.erase(it);
        } else {
            ++it;
        }
    }

    for (const auto& pr : procs) {
        if (!pr.anomaly.empty()) {
            uint64_t lastTime = lastLogTime_[pr.pid];
            if (now - lastTime > 60000) {
                lastLogTime_[pr.pid] = now;

                SYSTEMTIME st{};
                GetLocalTime(&st);
                char timeBuf[64];
                std::snprintf(timeBuf, sizeof(timeBuf), "%04d-%02d-%02d %02d:%02d:%02d",
                              st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

                std::ofstream logFile(pathW.c_str(), std::ios::app);
                if (logFile.is_open()) {
                    logFile << "[" << timeBuf << "] "
                            << "[异常] " << pr.anomaly << " | "
                            << "进程: " << pr.name << " (PID: " << pr.pid << ") | "
                            << "CPU: " << std::fixed << std::setprecision(1) << pr.cpuPct << "% | "
                            << "内存: " << formatMib(pr.memBytes) << " | "
                            << "GPU: " << pr.util << "% | "
                            << "显存: " << pr.vramStr << " | "
                            << "联网: " << pr.netEstab << " | "
                            << "路径: " << pr.path << "\n";
                    logFile.close();
                }
            }
        }
    }
}

uint64_t GpuCollector::latestUtil() {
    std::lock_guard<std::mutex> lk(mu_);
    uint64_t top = 0;
    for (const auto& c : latest_.cards) {
        if (c.util > top) top = c.util;
    }
    return top;
}

std::string GpuCollector::buildPayloadJson(bool expanded, bool mini, bool lightTheme,
                                           bool vramAlert, int sortKey, bool sortAsc,
                                           const std::string& selLuid) {
    std::lock_guard<std::mutex> lk(mu_);

    const GpuCardInfo* chosen = nullptr;
    for (const auto& c : latest_.cards) {
        if (!selLuid.empty() && c.luid == selLuid) {
            chosen = &c;
            break;
        }
    }
    if (!chosen && selLuid.empty() && !latest_.cards.empty()) {
        chosen = &latest_.cards[0];
        for (const auto& c : latest_.cards) {
            if (c.vramTotal > chosen->vramTotal) chosen = &c;
        }
    }

    uint64_t util = 0;
    uint64_t vramUsed = 0;
    uint64_t vramTotal = 0;
    std::string cardName = "未检测到显卡";
    std::string drv = impl_->nvDriver;
    if (!selLuid.empty() && chosen) {
        util = chosen->util;
        vramUsed = chosen->vramUsed;
        vramTotal = chosen->vramTotal;
        cardName = chosen->name;
        if (!chosen->driver.empty()) drv = chosen->driver;
    } else {
        for (const auto& c : latest_.cards) {
            if (c.util > util) util = c.util;
            vramUsed += c.vramUsed;
            vramTotal += c.vramTotal;
        }
        if (chosen) cardName = chosen->name;
    }

    int vramPct = 0;
    if (vramTotal > 0) {
        vramPct = (int)((vramUsed * 100) / vramTotal);
        if (vramPct > 100) vramPct = 100;
    }
    std::string vramText = (vramTotal > 0)
        ? (formatGbNum(vramUsed) + "/" + formatGbNum(vramTotal) + " GB")
        : formatMib(vramUsed);

    std::string selLabel = selLuid.empty()
        ? ("全部显卡（" + std::to_string(latest_.cards.size()) + "）")
        : (chosen ? chosen->name : selLuid);

    std::string sysMemText = (latest_.sysMemTotal > 0)
        ? (formatGbNum(latest_.sysMemUsed) + "/" + formatGbNum(latest_.sysMemTotal) + " GB (" + std::to_string(latest_.sysMemPct) + "%)")
        : "-";
    std::string meta = "显卡: " + cardName;
    if (!drv.empty()) meta += "  驱动 " + drv;
    std::string netDownStr = formatNetRate(latest_.netDownBps);
    std::string netUpStr = formatNetRate(latest_.netUpBps);
    meta += "  ·  系统内存 " + sysMemText;

    std::string hint = "数据源=系统 GPU 性能计数器（与任务管理器同源），显卡清单 " +
                       std::to_string(latest_.cards.size()) + " 张  |  *右键进程行可复制详情";

    std::vector<GpuProcInfo> procs;
    if (!selLuid.empty()) {
        if (auto it = impl_->perCardProcs.find(selLuid); it != impl_->perCardProcs.end()) {
            procs = it->second;
        }
    } else {
        procs = latest_.procs;
    }

    bool highVram = vramAlert && (vramPct >= 80);
    for (auto& pr : procs) {
        pr.alert = highVram && (pr.vramBytes >= 50ULL * 1024 * 1024);
    }

    std::sort(procs.begin(), procs.end(), [&](const GpuProcInfo& a, const GpuProcInfo& b) {
        int cmp = 0;
        switch (sortKey) {
            case 0: cmp = (a.pid < b.pid) ? -1 : (a.pid > b.pid ? 1 : 0); break;
            case 1: cmp = toLowerAscii(a.name).compare(toLowerAscii(b.name)); break;
            case 3: cmp = (a.vramBytes < b.vramBytes) ? -1 : (a.vramBytes > b.vramBytes ? 1 : 0); break;
            case 4: cmp = (a.cpuPct < b.cpuPct) ? -1 : (a.cpuPct > b.cpuPct ? 1 : 0); break;
            case 5: cmp = (a.memBytes < b.memBytes) ? -1 : (a.memBytes > b.memBytes ? 1 : 0); break;
            case 2:
            default:
                if (a.util != b.util) cmp = (a.util < b.util) ? -1 : 1;
                else cmp = (a.vramBytes < b.vramBytes) ? -1 : (a.vramBytes > b.vramBytes ? 1 : 0);
                break;
        }
        if (sortKey == -1) return cmp > 0;
        return sortAsc ? (cmp < 0) : (cmp > 0);
    });

    SYSTEMTIME st{};
    GetLocalTime(&st);
    char clockBuf[16];
    std::snprintf(clockBuf, sizeof(clockBuf), "%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);

    std::ostringstream js;
    js << "{";
    js << "\"ok\":" << (latest_.ok ? "true" : "false") << ",";
    js << "\"err_msg\":\"" << jsonEscape(latest_.errMsg) << "\",";
    js << "\"meta\":\"" << jsonEscape(meta) << "\",";
    js << "\"hint\":\"" << jsonEscape(hint) << "\",";
    js << "\"util\":" << util << ",";
    js << "\"cpu_util\":" << impl_->cpuUtil << ",";
    js << "\"gpu_temp\":" << latest_.gpuTemp << ",";
    js << "\"cpu_temp\":" << latest_.cpuTemp << ",";
    js << "\"vram_text\":\"" << jsonEscape(vramText) << "\",";
    js << "\"vram_pct\":" << vramPct << ",";
    js << "\"sys_mem_pct\":" << latest_.sysMemPct << ",";
    js << "\"sys_mem_text\":\"" << jsonEscape(sysMemText) << "\",";
    js << "\"is_admin\":" << (isRunningAsAdmin() ? "true" : "false") << ",";
    js << "\"autostart\":" << (isAutostartEnabled() ? "true" : "false") << ",";
    js << "\"net_down_bps\":" << latest_.netDownBps << ",";
    js << "\"net_up_bps\":" << latest_.netUpBps << ",";
    js << "\"net_down_str\":\"" << jsonEscape(netDownStr) << "\",";
    js << "\"net_up_str\":\"" << jsonEscape(netUpStr) << "\",";
    js << "\"clock\":\"" << clockBuf << "\",";
    js << "\"expanded\":" << (expanded ? "true" : "false") << ",";
    js << "\"mini\":" << (mini ? "true" : "false") << ",";
    js << "\"light_theme\":" << (lightTheme ? "true" : "false") << ",";
    js << "\"vram_alert\":" << (vramAlert ? "true" : "false") << ",";
    js << "\"sort_key\":" << sortKey << ",";
    js << "\"sort_asc\":" << (sortAsc ? "true" : "false") << ",";
    js << "\"sel_luid\":\"" << jsonEscape(selLuid) << "\",";
    js << "\"sel_label\":\"" << jsonEscape(selLabel) << "\",";

    js << "\"wave\":[";
    for (size_t i = 0; i < wave_.size(); ++i) {
        if (i) js << ",";
        js << wave_[i];
    }
    js << "],";

    js << "\"cards\":[{\"luid\":\"\",\"label\":\"全部显卡（" << latest_.cards.size() << "）\"}";
    for (const auto& c : latest_.cards) {
        js << ",{\"luid\":\"" << jsonEscape(c.luid) << "\",\"label\":\"" << jsonEscape(c.label) << "\"}";
    }
    js << "],";

    js << "\"procs\":[";
    for (size_t i = 0; i < procs.size(); ++i) {
        const auto& pr = procs[i];
        if (i) js << ",";
        js << "{"
           << "\"pid\":" << pr.pid << ","
           << "\"ppid\":" << pr.ppid << ","
           << "\"name\":\"" << jsonEscape(pr.name) << "\","
           << "\"pname\":\"" << jsonEscape(pr.pname) << "\","
           << "\"ppath\":\"" << jsonEscape(pr.ppath) << "\","
           << "\"picon\":\"" << jsonEscape(pr.picon) << "\","
           << "\"icon\":\"" << jsonEscape(pr.icon) << "\","
           << "\"util\":" << pr.util << ","
           << "\"cpu_pct\":" << std::fixed << std::setprecision(1) << pr.cpuPct << std::defaultfloat << ","
           << "\"mem_bytes\":" << pr.memBytes << ","
           << "\"mem_pct\":" << std::fixed << std::setprecision(1) << pr.memPct << std::defaultfloat << ","
           << "\"net_estab\":" << pr.netEstab << ","
           << "\"net_total\":" << pr.netTotal << ","
           << "\"vram_bytes\":" << pr.vramBytes << ","
           << "\"vram\":\"" << jsonEscape(pr.vramStr) << "\","
           << "\"engine\":\"" << jsonEscape(pr.engine) << "\","
           << "\"path\":\"" << jsonEscape(pr.path) << "\","
           << "\"cmdline\":\"" << jsonEscape(pr.cmdline) << "\","
           << "\"copy\":\"" << jsonEscape(pr.copyText) << "\","
           << "\"is_self\":" << (pr.isSelf ? "true" : "false") << ","
           << "\"alert\":" << (pr.alert ? "true" : "false") << ","
           << "\"anomaly\":\"" << jsonEscape(pr.anomaly) << "\""
           << "}";
    }
    js << "]";
    js << "}";
    return js.str();
}