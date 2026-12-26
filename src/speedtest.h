#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

struct SpeedNodeInfo {
    std::string id;
    std::string name;
    std::string sponsor;
    std::string city;
    int distanceKm = 0;
    int pingMs = -1;
    std::wstring host;
    unsigned short port = 443;
    bool useHttps = true;
    bool isOokla = false;
    std::wstring pingPath;
    std::wstring pingVerb;
    std::wstring downPath;
    std::wstring upPath;
};

struct ConnSiteInfo {
    std::string name;
    std::string host;
    int pingMs = -1; // -1 = 未测/测试中, -2 = 超时
};

struct SpeedHistoryItem {
    std::string timeStr;
    std::string nodeName;
    double pingMs = 0.0;
    double jitterMs = 0.0;
    double lossPct = 0.0;
    double downMbps = 0.0;
    double upMbps = 0.0;
    bool hasUpload = true;
};

struct SpeedSnapshot {
    bool running = false;
    bool discovering = false;
    std::string phase = "idle"; // idle, ping, download, upload, done, stopped, error
    std::string phaseText = "点击「开始测速」即可在本程序内直接测试";
    std::string nodeId = "auto";
    std::string nodeName = "自动选择最近节点";
    std::string ispInfo;
    int progress = 0;
    double pingMs = 0.0;
    double jitterMs = 0.0;
    double lossPct = 0.0;
    double downMbps = 0.0;
    double downPeakMbps = 0.0;
    double upMbps = 0.0;
    double upPeakMbps = 0.0;
    bool hasUpload = true;
    std::vector<double> downCurve;
    std::vector<double> upCurve;
    std::string errMsg;
};

class SpeedTester {
public:
    SpeedTester();
    ~SpeedTester();

    void refreshNodesAsync();
    void testConnectivityAsync();
    bool start(const std::string& nodeId);
    void stop();
    std::string getSnapshotJson();

private:
    void discoverNodesInternal();
    void testConnectivityInternal();
    void runWorker(std::string nodeId);
    SpeedNodeInfo resolveNodeLocked(const std::string& nodeId);

    std::mutex mu_;
    SpeedSnapshot snap_;
    std::vector<SpeedNodeInfo> nodes_;
    std::vector<ConnSiteInfo> connSites_;
    std::vector<SpeedHistoryItem> history_;
    bool nodesLoaded_ = false;
    std::atomic<bool> discovering_{false};
    std::atomic<bool> connTesting_{false};
    std::atomic<bool> running_{false};
    std::atomic<bool> stopFlag_{false};
    std::thread worker_;
    std::thread discoverThread_;
    std::thread connThread_;
};
