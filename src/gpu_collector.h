#pragma once
#include <windows.h>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>
#include <map>

struct GpuCardInfo {
    std::string luid;
    std::string name;
    std::string label;
    uint32_t vendorId = 0;
    uint64_t vramTotal = 0;
    uint64_t vramUsed = 0;
    uint64_t util = 0;
    std::string driver;
};

struct GpuProcInfo {
    uint32_t pid = 0;
    uint32_t ppid = 0;
    std::string name;
    std::string pname;
    std::string ppath;
    std::string picon;
    std::string icon; // Base64 格式的进程图标
    uint64_t util = 0;
    double cpuPct = 0.0;
    uint64_t memBytes = 0;
    double memPct = 0.0;
    int netEstab = 0;
    int netTotal = 0;
    uint64_t vramBytes = 0;
    std::string vramStr;
    std::string engine;
    std::string path;
    std::string cmdline;
    std::string copyText;
    bool isSelf = false;
    bool alert = false;
    std::string anomaly;
};

struct GpuSnapshot {
    bool ok = false;
    std::string errMsg;
    std::string meta;
    std::string hint;
    uint64_t util = 0;
    uint64_t cpuUtil = 0;
    uint32_t gpuTemp = 0; // GPU 温度
    uint32_t cpuTemp = 0; // CPU 温度
    std::string vramText;
    int vramPct = 0;
    uint64_t sysMemUsed = 0;
    uint64_t sysMemTotal = 0;
    int sysMemPct = 0;
    uint64_t netDownBps = 0;
    uint64_t netUpBps = 0;
    std::vector<int> wave;
    std::string selLuid;
    std::string selLabel;
    std::vector<GpuCardInfo> cards;
    std::vector<GpuProcInfo> procs;
};

class GpuCollector {
public:
    GpuCollector();
    ~GpuCollector();

    void sampleOnce();
    std::string buildPayloadJson(bool expanded, bool mini, bool lightTheme,
                                 bool vramAlert, int sortKey, bool sortAsc,
                                 const std::string& selLuid);
    uint64_t latestUtil();

private:
    struct Impl;
    Impl* impl_;
    std::mutex mu_;
    GpuSnapshot latest_;
    std::vector<int> wave_;
    
    // 异常日志防抖
    std::map<uint32_t, uint64_t> lastLogTime_;
    void checkAndLogAnomalies(const std::vector<GpuProcInfo>& procs);
};

std::string jsonEscape(const std::string& s);
std::string wideToUtf8(const std::wstring& w);
std::wstring utf8ToWide(const std::string& s);
std::wstring getAnomalyLogPathW();
bool isRunningAsAdmin();
bool isAutostartEnabled();
bool setAutostartEnabled(bool on);