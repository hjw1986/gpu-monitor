#pragma once
#include <cstdint>
#include <atomic>
#include <mutex>
#include <string>
#include <vector>
#include <unordered_map>

struct DiagHop {
    int ttl = 0;
    std::string ip;
    int rttMs = -1;
    std::string note;
};

struct NetDiagSnapshot {
    bool running = false;
    std::string phase = "idle";
    std::string target;
    std::string adapterName;
    std::string localIp;
    std::string gateway;
    std::string dnsServers;
    std::string proxyInfo;
    bool hasProxy = false;

    int gatewayPingMs = -1;
    int dns223Ms = -1;
    int dns119Ms = -1;
    int dns8888Ms = -1;

    int dnsTimeMs = -1;
    std::vector<std::string> resolvedIps;

    int pingAvgMs = -1;
    int pingLossPct = 0;

    int tcpPort = 443;
    int tcpTimeMs = -1;

    int httpStatus = 0;
    int httpDirectMs = -1;
    int httpProxyStatus = 0;
    int httpProxyMs = -1;

    std::vector<DiagHop> hops;
    std::string summary;
};

class NetDiag {
public:
    NetDiag();
    ~NetDiag();

    void start(const std::string& targetHost);
    void stop();
    std::string getSnapshotJson();

private:
    void runWorker(std::string targetHost, uint64_t seq);

    std::mutex mu_;
    NetDiagSnapshot snap_;
    std::atomic<uint64_t> seq_{0};
    std::atomic<bool> cancel_{false};
};

struct ProcNetCount {
    int estab = 0;
    int total = 0;
};
std::unordered_map<uint32_t, ProcNetCount> queryAllProcessNetCounts();
std::string queryProcessConnectionsJson(uint32_t pid);
std::string pingHostOnceJson(const std::string& targetHost);
std::wstring getPingLogPathW();
bool clearPingLogFile();
