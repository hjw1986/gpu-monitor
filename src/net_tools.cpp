#include "net_tools.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <netioapi.h>
#include <winreg.h>
#include <shlobj.h>
#include <shellapi.h>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
// #pragma comment(lib, "taskschd.lib") // 已改用 schtasks.exe，兼容无 taskschd.h 的 MinGW 环境
#pragma comment(lib, "ole32.lib")

namespace {

struct ScanIpItem {
  std::string ip;
  bool alive = false;
  int rttMs = -1;
  int state = 0; // 0=等待探测（灰） 1=在线/Ping 通（绿） 2=无响应/疑似空闲（红）
  std::string hostname;
  std::string mac;
  std::string deviceName;
  std::string deviceType;
};

std::mutex g_scanMutex;
std::mutex g_hostsMutex;
std::atomic<bool> g_scanRunning{false};
std::atomic<bool> g_scanCancel{false};
std::atomic<int> g_scanDone{0};
std::atomic<int> g_scanTotal{0};
std::string g_scanSubnet;
std::string g_scanStatus;
std::vector<ScanIpItem> g_scanItems;
std::vector<std::string> g_scanFreeIps;

std::string jsonEscape(const std::string& s) {
  std::string out;
  out.reserve(s.size() + 16);
  for (unsigned char c : s) {
    switch (c) {
      case '\"': out += "\\\""; break;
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
          out.push_back(static_cast<char>(c));
        }
    }
  }
  return out;
}

std::string wideToUtf8(const std::wstring& w) {
  if (w.empty()) return {};
  int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
  if (n <= 0) return {};
  std::string out(n, '\0');
  WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), &out[0], n, nullptr, nullptr);
  return out;
}

std::wstring utf8ToWide(const std::string& s) {
  if (s.empty()) return {};
  int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
  if (n <= 0) return {};
  std::wstring out(n, L'\0');
  MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &out[0], n);
  return out;
}

std::string toLowerAscii(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

std::string trimAscii(std::string s) {
  size_t b = 0;
  while (b < s.size() && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
  size_t e = s.size();
  while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
  return s.substr(b, e - b);
}

bool isValidIpv4(const std::string& ip) {
  IN_ADDR addr{};
  return InetPtonA(AF_INET, ip.c_str(), &addr) == 1;
}

bool isValidDomain(const std::string& d) {
  if (d.empty() || d.size() > 253) return false;
  for (char c : d) {
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) {
      return false;
    }
  }
  return d.find('.') != std::string::npos;
}

uint32_t ipv4ToHostOrder(const std::string& ip) {
  IN_ADDR addr{};
  if (InetPtonA(AF_INET, ip.c_str(), &addr) != 1) return 0;
  return ntohl(addr.s_addr);
}

std::string hostOrderToIpv4(uint32_t v) {
  IN_ADDR addr{};
  addr.s_addr = htonl(v);
  char buf[INET_ADDRSTRLEN]{};
  if (!InetNtopA(AF_INET, &addr, buf, sizeof(buf))) return {};
  return buf;
}

bool runCmdCaptureUtf8(const std::wstring& cmdLine, std::string* outText = nullptr, DWORD timeoutMs = 15000, DWORD* outExitCode = nullptr) {
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;
  HANDLE hRead = nullptr, hWrite = nullptr;
  if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return false;
  SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
  si.hStdOutput = hWrite;
  si.hStdError = hWrite;
  si.wShowWindow = SW_HIDE;

  PROCESS_INFORMATION pi{};
  std::wstring mutableCmd = cmdLine;
  BOOL ok = CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
  CloseHandle(hWrite);
  if (!ok) {
    CloseHandle(hRead);
    return false;
  }

  std::string raw;
  char buf[4096];
  // 关键修复：必须“边读边等”。旧写法先 WaitForSingleObject 再 ReadFile，
  // 一旦子进程输出超过管道缓冲（schtasks /query 输出可达数十 KB），
  // 子进程会卡在写管道上、主线程干等到超时，最终被 TerminateProcess 杀掉，
  // 导致计划任务列表为空或残缺。
  BOOL timedOut = FALSE;
  DWORD startTick = GetTickCount();
  DWORD exitCode = STILL_ACTIVE;
  auto drain = [&]() {
    for (;;) {
      DWORD avail = 0;
      if (!PeekNamedPipe(hRead, nullptr, 0, nullptr, &avail, nullptr) || avail == 0) break;
      DWORD want = (avail < sizeof(buf)) ? avail : static_cast<DWORD>(sizeof(buf));
      DWORD got = 0;
      if (!ReadFile(hRead, buf, want, &got, nullptr) || got == 0) break;
      raw.append(buf, got);
      if (got < want) break;
    }
  };
  for (;;) {
    drain();
    if (GetExitCodeProcess(pi.hProcess, &exitCode) && exitCode != STILL_ACTIVE) break;
    if (GetTickCount() - startTick >= timeoutMs) { timedOut = TRUE; break; }
    Sleep(15);
  }
  if (timedOut) {
    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 1000);
    exitCode = 1;
  } else {
    drain(); // 进程已结束，排空管道里剩余的输出
  }
  if (outExitCode) *outExitCode = exitCode;
  CloseHandle(hRead);
  CloseHandle(pi.hProcess);
  CloseHandle(pi.hThread);

  if (outText) {
    int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, raw.data(), static_cast<int>(raw.size()), nullptr, 0);
    UINT cp = (wlen > 0) ? CP_UTF8 : GetACP();
    int wlen2 = MultiByteToWideChar(cp, 0, raw.data(), static_cast<int>(raw.size()), nullptr, 0);
    if (wlen2 > 0) {
      std::wstring w(wlen2, L'\0');
      MultiByteToWideChar(cp, 0, raw.data(), static_cast<int>(raw.size()), &w[0], wlen2);
      *outText = wideToUtf8(w);
    } else {
      *outText = raw;
    }
  }
  return (!timedOut) && (exitCode == 0);
}

std::wstring getHostsPath() {
  wchar_t sysDir[MAX_PATH]{};
  GetSystemDirectoryW(sysDir, MAX_PATH);
  return std::wstring(sysDir) + L"\\drivers\\etc\\hosts";
}

bool readFileBytes(const std::wstring& path, std::string& out) {
  HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) return false;
  LARGE_INTEGER sz{};
  if (!GetFileSizeEx(h, &sz) || sz.QuadPart > 16 * 1024 * 1024) {
    CloseHandle(h);
    return false;
  }
  out.resize(static_cast<size_t>(sz.QuadPart));
  DWORD rd = 0;
  BOOL ok = ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &rd, nullptr);
  CloseHandle(h);
  if (!ok) return false;
  out.resize(rd);
  return true;
}

bool writeFileBytes(const std::wstring& path, const std::string& data) {
  HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) return false;
  DWORD wr = 0;
  BOOL ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &wr, nullptr);
  CloseHandle(h);
  return ok && wr == data.size();
}

bool backupHostsFile(const std::wstring& hostsPath) {
  std::string content;
  if (!readFileBytes(hostsPath, content)) return false;
  SYSTEMTIME st{};
  GetLocalTime(&st);
  wchar_t suffix[64]{};
  std::swprintf(suffix, 64, L".bak.%04u%02u%02u_%02u%02u%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
  return writeFileBytes(hostsPath + suffix, content);
}

std::vector<std::string> splitLines(const std::string& s) {
  std::vector<std::string> lines;
  size_t i = 0;
  while (i < s.size()) {
    size_t e = s.find('\n', i);
    if (e == std::string::npos) e = s.size();
    std::string line = s.substr(i, e - i);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    lines.push_back(line);
    i = e + 1;
  }
  return lines;
}

struct HostsEntry {
  std::string ip;
  std::string domain;
};

std::vector<HostsEntry> parseHostsEntries(const std::string& content) {
  std::vector<HostsEntry> out;
  for (const auto& rawLine : splitLines(content)) {
    std::string line = rawLine;
    size_t hash = line.find('#');
    if (hash != std::string::npos) line = line.substr(0, hash);
    line = trimAscii(line);
    if (line.empty()) continue;
    size_t pos = 0;
    while (pos < line.size() && line[pos] != ' ' && line[pos] != '\t') ++pos;
    std::string ip = line.substr(0, pos);
    while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
    while (pos < line.size()) {
      size_t end = pos;
      while (end < line.size() && line[end] != ' ' && line[end] != '\t') ++end;
      std::string dom = toLowerAscii(line.substr(pos, end - pos));
      if (!dom.empty()) out.push_back({ip, dom});
      pos = end;
      while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
    }
  }
  return out;
}

struct AdapterNetInfo {
  std::wstring luidName;
  std::string name;
  std::string ip;
  int prefix = -1;
  std::string gateway;
  std::string dhcpServer;
  bool connected = false;
  bool gatewayReachable = false;
  int gatewayRttMs = -1;
  bool dhcp = false;
  bool isDefault = false;
  std::vector<std::string> dns;
};

// 复用同一个 ICMP 句柄，避免每个 IP 都 IcmpCreateFile/IcmpCloseHandle 的系统调用开销
int pingIpv4WithHandle(HANDLE hIcmp, const std::string& ip, DWORD timeoutMs = 300) {
  if (hIcmp == INVALID_HANDLE_VALUE) return -1;
  IN_ADDR addr{};
  if (InetPtonA(AF_INET, ip.c_str(), &addr) != 1) return -1;
  char sendData[16] = "gpumon";
  DWORD replySize = sizeof(ICMP_ECHO_REPLY) + sizeof(sendData) + 16;
  char replyBuf[64]{};
  DWORD ret = IcmpSendEcho(hIcmp, addr.s_addr, sendData, sizeof(sendData), nullptr, replyBuf, replySize, timeoutMs);
  int rtt = -1;
  if (ret > 0) {
    auto* echo = reinterpret_cast<PICMP_ECHO_REPLY>(replyBuf);
    if (echo->Status == IP_SUCCESS) rtt = static_cast<int>(echo->RoundTripTime);
  }
  return rtt;
}

int pingIpv4Once(const std::string& ip, DWORD timeoutMs = 300) {
  HANDLE hIcmp = IcmpCreateFile();
  if (hIcmp == INVALID_HANDLE_VALUE) return -1;
  int rtt = pingIpv4WithHandle(hIcmp, ip, timeoutMs);
  IcmpCloseHandle(hIcmp);
  return rtt;
}

std::string queryMacForIpv4(const std::string& ip) {
  IN_ADDR addr{};
  if (InetPtonA(AF_INET, ip.c_str(), &addr) != 1) return {};
  ULONG macWords[2]{};
  ULONG macLen = sizeof(macWords);
  if (SendARP(addr.S_un.S_addr, 0, macWords, &macLen) != NO_ERROR || macLen == 0) return {};
  const auto* mac = reinterpret_cast<const BYTE*>(macWords);
  char out[18]{};
  std::snprintf(out, sizeof(out), "%02X:%02X:%02X:%02X:%02X:%02X",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  return out;
}

std::string queryHostnameForIpv4(const std::string& ip) {
  IN_ADDR addr{};
  if (InetPtonA(AF_INET, ip.c_str(), &addr) != 1) return {};
  hostent* host = gethostbyaddr(reinterpret_cast<const char*>(&addr.S_un.S_addr), sizeof(IN_ADDR), AF_INET);
  if (!host || !host->h_name) return {};
  return host->h_name;
}

bool tcpPortOpen(const std::string& ip, unsigned short port, DWORD timeoutMs = 140) {
  IN_ADDR addr{};
  if (InetPtonA(AF_INET, ip.c_str(), &addr) != 1) return false;
  SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (sock == INVALID_SOCKET) return false;
  u_long nonBlocking = 1;
  ioctlsocket(sock, FIONBIO, &nonBlocking);
  sockaddr_in target{};
  target.sin_family = AF_INET;
  target.sin_port = htons(port);
  target.sin_addr = addr;
  int rc = connect(sock, reinterpret_cast<const sockaddr*>(&target), sizeof(target));
  bool open = false;
  if (rc == 0) {
    open = true;
  } else if (WSAGetLastError() == WSAEWOULDBLOCK || WSAGetLastError() == WSAEINPROGRESS) {
    fd_set writeSet;
    FD_ZERO(&writeSet);
    FD_SET(sock, &writeSet);
    timeval timeout{};
    timeout.tv_sec = static_cast<long>(timeoutMs / 1000);
    timeout.tv_usec = static_cast<long>((timeoutMs % 1000) * 1000);
    if (select(0, nullptr, &writeSet, nullptr, &timeout) > 0) {
      int error = 0;
      int errorLen = sizeof(error);
      open = getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &errorLen) == 0 && error == 0;
    }
  }
  closesocket(sock);
  return open;
}

std::string classifyScanDevice(const std::string& ip, const std::string& gateway, const std::string& hostname) {
  if (!gateway.empty() && ip == gateway) return "路由器 / 网关";
  std::string name = hostname;
  for (char& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  if (name.find("camera") != std::string::npos || name.find("webcam") != std::string::npos ||
      name.find("ipc") != std::string::npos || name.find("nvr") != std::string::npos ||
      name.find("dvr") != std::string::npos || name.find("hikvision") != std::string::npos ||
      name.find("dahua") != std::string::npos || name.find("reolink") != std::string::npos) {
    return "摄像头 / NVR（名称识别）";
  }
  if (name.find("router") != std::string::npos || name.find("gateway") != std::string::npos) return "路由器 / 网关";
  if (name.find("switch") != std::string::npos) return "交换机";
  if (name.find("access-point") != std::string::npos || name.find("accesspoint") != std::string::npos) return "无线接入点";
  if (tcpPortOpen(ip, 554)) return "疑似摄像头 / NVR（RTSP）";
  if (tcpPortOpen(ip, 8000) || tcpPortOpen(ip, 37777) || tcpPortOpen(ip, 34567)) {
    return "疑似监控设备（管理端口）";
  }
  if (tcpPortOpen(ip, 80) || tcpPortOpen(ip, 443)) return "网络设备（Web 管理）";
  return "在线设备（类型未知）";
}

std::vector<AdapterNetInfo> queryAdapters(bool checkGatewayPing = true, bool includeDisconnected = false) {
  std::vector<AdapterNetInfo> out;
  // 注意：必须带 GAA_FLAG_INCLUDE_GATEWAYS，否则 FirstGatewayAddress 恒为空，
  // 网关/默认网卡（is_default）判定会全部失败，进而导致“网扫描 / 网卡 / DNS”三项功能拿不到默认网卡。
  ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
  ULONG bufLen = 64 * 1024;
  std::vector<unsigned char> buf(bufLen);
  auto* addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
  ULONG rc = GetAdaptersAddresses(AF_INET, flags, nullptr, addrs, &bufLen);
  if (rc == ERROR_BUFFER_OVERFLOW) {
    buf.resize(bufLen);
    addrs = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
    rc = GetAdaptersAddresses(AF_INET, flags, nullptr, addrs, &bufLen);
  }
  if (rc != NO_ERROR) return out;

  for (auto* cur = addrs; cur != nullptr; cur = cur->Next) {
    bool connected = cur->OperStatus == IfOperStatusUp;
    if (!connected && !includeDisconnected) continue;
    if (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
    AdapterNetInfo info;
    info.connected = connected;
    info.luidName = cur->FriendlyName ? cur->FriendlyName : L"";
    info.name = wideToUtf8(info.luidName);
    info.dhcp = (cur->Flags & IP_ADAPTER_DHCP_ENABLED) != 0;

    for (auto* ua = cur->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
      if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET) {
        auto* sin = reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
        char ipBuf[INET_ADDRSTRLEN]{};
        if (InetNtopA(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf))) {
          info.ip = ipBuf;
          info.prefix = static_cast<int>(ua->OnLinkPrefixLength);
          break;
        }
      }
    }
    if (cur->Dhcpv4Server.lpSockaddr && cur->Dhcpv4Server.lpSockaddr->sa_family == AF_INET) {
      auto* sin = reinterpret_cast<sockaddr_in*>(cur->Dhcpv4Server.lpSockaddr);
      char serverBuf[INET_ADDRSTRLEN]{};
      if (InetNtopA(AF_INET, &sin->sin_addr, serverBuf, sizeof(serverBuf))) info.dhcpServer = serverBuf;
    }
    for (auto* gw = cur->FirstGatewayAddress; gw != nullptr; gw = gw->Next) {
      if (gw->Address.lpSockaddr && gw->Address.lpSockaddr->sa_family == AF_INET) {
        auto* sin = reinterpret_cast<sockaddr_in*>(gw->Address.lpSockaddr);
        char gwBuf[INET_ADDRSTRLEN]{};
        if (InetNtopA(AF_INET, &sin->sin_addr, gwBuf, sizeof(gwBuf))) {
          info.gateway = gwBuf;
          break;
        }
      }
    }
    for (auto* dns = cur->FirstDnsServerAddress; dns != nullptr; dns = dns->Next) {
      if (dns->Address.lpSockaddr && dns->Address.lpSockaddr->sa_family == AF_INET) {
        auto* sin = reinterpret_cast<sockaddr_in*>(dns->Address.lpSockaddr);
        char dnsBuf[INET_ADDRSTRLEN]{};
        if (InetNtopA(AF_INET, &sin->sin_addr, dnsBuf, sizeof(dnsBuf))) {
          info.dns.push_back(dnsBuf);
        }
      }
    }
    if (!info.ip.empty()) {
      if (checkGatewayPing && !info.gateway.empty()) {
        int rtt = pingIpv4Once(info.gateway, 500);
        info.gatewayRttMs = rtt;
        info.gatewayReachable = (rtt >= 0);
      }
      out.push_back(info);
    }
  }
  for (auto& it : out) {
    if (it.connected && !it.gateway.empty()) {
      it.isDefault = true;
      break;
    }
  }
  return out;
}

std::string resolveHostnameIpv4(const std::string& host) {
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  if (getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || !res) return {};
  char buf[INET_ADDRSTRLEN]{};
  auto* sin = reinterpret_cast<sockaddr_in*>(res->ai_addr);
  std::string out;
  if (InetNtopA(AF_INET, &sin->sin_addr, buf, sizeof(buf))) out = buf;
  freeaddrinfo(res);
  return out;
}

std::string buildScanResultJsonLocked() {
  std::string json = "{\"ok\":true,\"running\":";
  json += g_scanRunning.load() ? "true" : "false";
  int total = g_scanTotal.load();
  int done = g_scanDone.load();
  int pct = total > 0 ? (done * 100 / total) : 0;
  json += ",\"total\":" + std::to_string(total);
  json += ",\"done\":" + std::to_string(done);
  json += ",\"progress\":" + std::to_string(pct);
  json += ",\"subnet\":\"" + jsonEscape(g_scanSubnet) + "\"";
  json += ",\"status\":\"" + jsonEscape(g_scanStatus) + "\"";
  json += ",\"items\":[";
  for (size_t i = 0; i < g_scanItems.size(); ++i) {
    if (i) json += ",";
    const auto& it = g_scanItems[i];
    json += "{\"ip\":\"" + jsonEscape(it.ip) + "\",\"alive\":" + (it.alive ? "true" : "false") +
            ",\"state\":" + std::to_string(it.state);
    json += ",\"status\":\"";
    json += (it.state == 1 ? "alive" : (it.state == 2 ? "dead" : "wait"));
    json += "\",\"rtt_ms\":" + std::to_string(it.rttMs) +
            ",\"hostname\":\"" + jsonEscape(it.hostname) + "\"" +
            ",\"mac\":\"" + jsonEscape(it.mac) + "\"" +
            ",\"device_name\":\"" + jsonEscape(it.deviceName) + "\"" +
            ",\"device_type\":\"" + jsonEscape(it.deviceType) + "\"}";
  }
  json += "],\"free_ips\":[";
  for (size_t i = 0; i < g_scanFreeIps.size(); ++i) {
    if (i) json += ",";
    json += "\"" + jsonEscape(g_scanFreeIps[i]) + "\"";
  }
  json += "]}";
  return json;
}

void runScanTargetsWorker(const std::vector<std::string>& targets, const std::string& label, const std::string& gateway) {
  std::vector<ScanIpItem> items(targets.size());
  for (size_t i = 0; i < targets.size(); ++i) items[i].ip = targets[i];

  g_scanTotal.store(static_cast<int>(targets.size()));
  g_scanDone.store(0);
  {
    std::lock_guard<std::mutex> lk(g_scanMutex);
    g_scanSubnet = label;
    g_scanItems = items;
    g_scanFreeIps.clear();
    g_scanStatus = "正在并发 Ping 扫描 " + std::to_string(targets.size()) + " 个 IP…";
  }

  std::atomic<size_t> nextIdx{0};
  unsigned int threadCount = (std::min)(static_cast<unsigned int>(targets.size()), 64u);
  if (threadCount == 0) threadCount = 1;
  std::vector<std::thread> pool;
  pool.reserve(threadCount);
  const DWORD kPingTimeout = 300; // 不在线 IP 的最坏等待；64 并发下整段 /24 约 1~2 秒
  for (unsigned int t = 0; t < threadCount; ++t) {
    pool.emplace_back([&]() {
      HANDLE hIcmp = IcmpCreateFile(); // 每个工作线程复用一个句柄
      DWORD lastPush = GetTickCount();
      while (true) {
        if (g_scanCancel.load()) break;
        size_t i = nextIdx.fetch_add(1);
        if (i >= targets.size()) break;
        int rtt = -1;
        if (hIcmp != INVALID_HANDLE_VALUE) {
          rtt = pingIpv4WithHandle(hIcmp, targets[i], kPingTimeout);
        } else {
          rtt = pingIpv4Once(targets[i], kPingTimeout); // 极端情况下句柄创建失败的兜底
        }
        std::string mac = queryMacForIpv4(targets[i]);
        bool online = rtt >= 0 || !mac.empty();
        std::string hostname;
        std::string deviceType;
        std::string deviceName;
        if (online) {
          hostname = queryHostnameForIpv4(targets[i]);
          deviceType = classifyScanDevice(targets[i], gateway, hostname);
          deviceName = !hostname.empty() ? hostname : deviceType;
        }
        DWORD now = GetTickCount();
        {
          std::lock_guard<std::mutex> lk(g_scanMutex);
          items[i].rttMs = rtt;
          items[i].alive = online;
          items[i].state = online ? 1 : 2;
          items[i].mac = std::move(mac);
          items[i].hostname = std::move(hostname);
          items[i].deviceName = std::move(deviceName);
          items[i].deviceType = std::move(deviceType);
          int d = g_scanDone.fetch_add(1) + 1;
          if (d % 8 == 0 || d == static_cast<int>(targets.size()) || now - lastPush >= 100) {
            lastPush = now;
            g_scanItems = items;
            g_scanStatus = "正在扫描 " + label + "（" + std::to_string(d) + "/" + std::to_string(targets.size()) + "）";
          }
        }
      }
      if (hIcmp != INVALID_HANDLE_VALUE) IcmpCloseHandle(hIcmp);
    });
  }
  for (auto& th : pool) th.join();

  std::vector<std::string> freeIps;
  for (const auto& it : items) {
    if (it.state == 2) freeIps.push_back(it.ip);
  }
  {
    std::lock_guard<std::mutex> lk(g_scanMutex);
    g_scanItems = std::move(items);
    g_scanFreeIps = std::move(freeIps);
    g_scanStatus = g_scanCancel.load() ? "扫描已取消" : "扫描完成";
  }
  g_scanRunning.store(false);
}

struct StartupEntry {
  std::string id;
  std::string name;
  std::string command;
  std::string source;
  std::string scope;
  bool enabled = true;
};

std::wstring getStartupFolderPath(bool common) {
  wchar_t path[MAX_PATH]{};
  if (SUCCEEDED(SHGetFolderPathW(nullptr, common ? CSIDL_COMMON_STARTUP : CSIDL_STARTUP, nullptr, SHGFP_TYPE_CURRENT, path))) {
    return path;
  }
  return {};
}

std::string resolveShortcutTarget(const std::wstring& lnkPath) {
  HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
  bool needUninit = SUCCEEDED(hr);
  IShellLinkW* psl = nullptr;
  std::string result = wideToUtf8(lnkPath);
  if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void**>(&psl)))) {
    IPersistFile* ppf = nullptr;
    if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&ppf)))) {
      if (SUCCEEDED(ppf->Load(lnkPath.c_str(), STGM_READ))) {
        wchar_t target[MAX_PATH]{};
        wchar_t args[MAX_PATH]{};
        psl->GetPath(target, MAX_PATH, nullptr, 0);
        psl->GetArguments(args, MAX_PATH);
        std::wstring combined = target;
        if (args[0]) { combined += L" "; combined += args; }
        if (!combined.empty()) result = wideToUtf8(combined);
      }
      ppf->Release();
    }
    psl->Release();
  }
  if (needUninit) CoUninitialize();
  return result;
}

bool isApprovedInRegistry(HKEY root, const std::wstring& subKey, const std::wstring& valueName) {
  HKEY hKey = nullptr;
  if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) return true;
  DWORD type = 0, size = 0;
  std::vector<unsigned char> data;
  bool enabled = true;
  if (RegQueryValueExW(hKey, valueName.c_str(), nullptr, &type, nullptr, &size) == ERROR_SUCCESS && size >= 4) {
    data.resize(size);
    if (RegQueryValueExW(hKey, valueName.c_str(), nullptr, &type, data.data(), &size) == ERROR_SUCCESS) {
      DWORD flag = *reinterpret_cast<DWORD*>(data.data());
      if (flag == 3 || flag == 1) enabled = false;
    }
  }
  RegCloseKey(hKey);
  return enabled;
}

bool setApprovedInRegistry(HKEY root, const std::wstring& subKey, const std::wstring& valueName, bool enabled) {
  HKEY hKey = nullptr;
  if (RegCreateKeyExW(root, subKey.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr) != ERROR_SUCCESS) return false;
  unsigned char val[12]{};
  val[0] = enabled ? 2 : 3;
  LONG rc = RegSetValueExW(hKey, valueName.c_str(), 0, REG_BINARY, val, sizeof(val));
  RegCloseKey(hKey);
  return rc == ERROR_SUCCESS;
}

void collectRunKeyEntries(HKEY root, const std::wstring& keyPath, const std::wstring& approvedPath,
                           const std::string& source, const std::string& scope, std::vector<StartupEntry>& out) {
  HKEY hKey = nullptr;
  if (RegOpenKeyExW(root, keyPath.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) return;
  DWORD count = 0, maxName = 0, maxVal = 0;
  RegQueryInfoKeyW(hKey, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &count, &maxName, &maxVal, nullptr, nullptr);
  std::wstring nameBuf(maxName + 2, L'\0');
  std::vector<unsigned char> valBuf((maxVal + 4) * sizeof(wchar_t));
  for (DWORD i = 0; i < count; ++i) {
    DWORD nLen = static_cast<DWORD>(nameBuf.size()), vLen = static_cast<DWORD>(valBuf.size()), type = 0;
    if (RegEnumValueW(hKey, i, nameBuf.data(), &nLen, nullptr, &type, valBuf.data(), &vLen) == ERROR_SUCCESS) {
      std::wstring wName(nameBuf.data(), nLen);
      std::wstring wCmd;
      if (type == REG_SZ || type == REG_EXPAND_SZ) {
        wCmd.assign(reinterpret_cast<wchar_t*>(valBuf.data()), vLen / sizeof(wchar_t));
        while (!wCmd.empty() && wCmd.back() == L'\0') wCmd.pop_back();
      }
      StartupEntry e;
      e.id = wideToUtf8(wName);
      e.name = e.id;
      e.command = wideToUtf8(wCmd);
      e.source = source;
      e.scope = scope;
      e.enabled = isApprovedInRegistry(root, approvedPath, wName);
      out.push_back(std::move(e));
    }
  }
  RegCloseKey(hKey);
}

void collectStartupFolderEntries(bool common, std::vector<StartupEntry>& out) {
  std::wstring dir = getStartupFolderPath(common);
  if (dir.empty()) return;
  WIN32_FIND_DATAW ffd{};
  HANDLE hFind = FindFirstFileW((dir + L"\\*").c_str(), &ffd);
  if (hFind == INVALID_HANDLE_VALUE) return;
  do {
    if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
    std::wstring fname = ffd.cFileName;
    if (fname == L"desktop.ini") continue;
    bool disabled = (fname.size() > 9 && fname.substr(fname.size() - 9) == L".disabled");
    std::wstring full = dir + L"\\" + fname;
    StartupEntry e;
    e.id = wideToUtf8(full);
    e.name = wideToUtf8(disabled ? fname.substr(0, fname.size() - 9) : fname);
    std::wstring lower = fname;
    for (wchar_t& c : lower) c = towlower(c);
    if (lower.find(L".lnk") != std::wstring::npos) e.command = resolveShortcutTarget(full);
    else e.command = wideToUtf8(full);
    e.source = "folder";
    e.scope = common ? "所有用户" : "当前用户";
    e.enabled = !disabled;
    out.push_back(std::move(e));
  } while (FindNextFileW(hFind, &ffd));
  FindClose(hFind);
}

void collectUwpStartupEntries(std::vector<StartupEntry>& out) {
  HKEY hKey = nullptr;
  const std::wstring base = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupTask";
  if (RegOpenKeyExW(HKEY_CURRENT_USER, base.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) return;
  DWORD subCount = 0, maxSub = 0;
  RegQueryInfoKeyW(hKey, nullptr, nullptr, nullptr, &subCount, &maxSub, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
  std::wstring subBuf(maxSub + 2, L'\0');
  for (DWORD i = 0; i < subCount; ++i) {
    DWORD len = static_cast<DWORD>(subBuf.size());
    if (RegEnumKeyExW(hKey, i, subBuf.data(), &len, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
      std::wstring pkg(subBuf.data(), len);
      HKEY hPkg = nullptr;
      if (RegOpenKeyExW(hKey, pkg.c_str(), 0, KEY_READ, &hPkg) == ERROR_SUCCESS) {
        DWORD vCount = 0, maxV = 0;
        RegQueryInfoKeyW(hPkg, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &vCount, &maxV, nullptr, nullptr, nullptr);
        std::wstring vBuf(maxV + 2, L'\0');
        for (DWORD j = 0; j < vCount; ++j) {
          DWORD vLen = static_cast<DWORD>(vBuf.size()), type = 0, dSize = 0;
          if (RegEnumValueW(hPkg, j, vBuf.data(), &vLen, nullptr, &type, nullptr, &dSize) == ERROR_SUCCESS) {
            std::wstring taskName(vBuf.data(), vLen);
            StartupEntry e;
            e.id = wideToUtf8(pkg + L"\\" + taskName);
            e.name = wideToUtf8(taskName);
            e.command = wideToUtf8(pkg);
            e.source = "uwp";
            e.scope = "UWP";
            e.enabled = isApprovedInRegistry(HKEY_CURRENT_USER, base + L"\\" + pkg, taskName);
            out.push_back(std::move(e));
          }
        }
        RegCloseKey(hPkg);
      }
    }
  }
  RegCloseKey(hKey);
}

void collectServiceEntries(std::vector<StartupEntry>& out) {
  SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
  if (!hScm) return;
  DWORD bytesNeeded = 0, count = 0, resume = 0;
  EnumServicesStatusExW(hScm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, nullptr, 0, &bytesNeeded, &count, &resume, nullptr);
  if (bytesNeeded == 0) { CloseServiceHandle(hScm); return; }
  std::vector<unsigned char> buf(bytesNeeded);
  auto* arr = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
  if (EnumServicesStatusExW(hScm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buf.data(), bytesNeeded, &bytesNeeded, &count, &resume, nullptr)) {
    for (DWORD i = 0; i < count; ++i) {
      SC_HANDLE hSvc = OpenServiceW(hScm, arr[i].lpServiceName, SERVICE_QUERY_CONFIG);
      if (!hSvc) continue;
      DWORD cfgSize = 0;
      QueryServiceConfigW(hSvc, nullptr, 0, &cfgSize);
      if (cfgSize > 0) {
        std::vector<unsigned char> cfgBuf(cfgSize);
        auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfgBuf.data());
        if (QueryServiceConfigW(hSvc, cfg, cfgSize, &cfgSize)) {
          if (cfg->dwStartType == SERVICE_AUTO_START || cfg->dwStartType == SERVICE_DISABLED) {
            StartupEntry e;
            e.id = wideToUtf8(arr[i].lpServiceName);
            e.name = wideToUtf8(arr[i].lpDisplayName ? arr[i].lpDisplayName : arr[i].lpServiceName);
            e.command = wideToUtf8(cfg->lpBinaryPathName ? cfg->lpBinaryPathName : L"");
            e.source = "service";
            e.scope = "系统服务";
            e.enabled = (cfg->dwStartType != SERVICE_DISABLED);
            out.push_back(std::move(e));
          }
        }
      }
      CloseServiceHandle(hSvc);
    }
  }
  CloseServiceHandle(hScm);
}

void collectTaskEntries(std::vector<StartupEntry>& out) {
  std::string csv;
  if (!runCmdCaptureUtf8(L"schtasks /query /fo CSV /nh", &csv, 8000)) return;
  for (const auto& line : splitLines(csv)) {
    if (line.empty()) continue;
    std::vector<std::string> cols;
    bool inQ = false;
    std::string cur;
    for (char c : line) {
      if (c == '"') inQ = !inQ;
      else if (c == ',' && !inQ) { cols.push_back(cur); cur.clear(); }
      else cur.push_back(c);
    }
    cols.push_back(cur);
    if (cols.size() < 3) continue;
    std::string path = trimAscii(cols[0]);
    std::string status = trimAscii(cols[2]);
    if (path.rfind("\\Microsoft\\", 0) == 0) continue;
    StartupEntry e;
    e.id = path;
    size_t slash = path.find_last_of('\\');
    e.name = (slash == std::string::npos) ? path : path.substr(slash + 1);
    e.command = path;
    e.source = "task";
    e.scope = "计划任务";
    e.enabled = (toLowerAscii(status).find("disabled") == std::string::npos && status.find("已禁用") == std::string::npos);
    out.push_back(std::move(e));
  }
}

} // namespace

std::string flushDnsJson() {
  HMODULE hDns = LoadLibraryW(L"dnsapi.dll");
  if (!hDns) return "{\"ok\":false,\"error\":\"无法加载 dnsapi.dll\"}";
  using FlushFn = BOOL(WINAPI*)();
  auto fn = reinterpret_cast<FlushFn>(GetProcAddress(hDns, "DnsFlushResolverCache"));
  BOOL ok = fn ? fn() : FALSE;
  FreeLibrary(hDns);
  if (!ok) return "{\"ok\":false,\"error\":\"DnsFlushResolverCache 调用失败\"}";
  return "{\"ok\":true,\"message\":\"已刷新本机 DNS 解析缓存\"}";
}

std::string scanSubnetJson() {
  if (g_scanRunning.exchange(true)) {
    std::lock_guard<std::mutex> lk(g_scanMutex);
    return buildScanResultJsonLocked();
  }
  g_scanCancel.store(false);
  // 扫描场景不需要逐块网卡 ping 网关（多虚拟网卡时会串行空等数百毫秒~数秒），
  // 只要拿到默认网卡的 IPv4 与网段即可，故传 false 跳过网关可达性检测。
  auto adapters = queryAdapters(false);
  std::string localIp;
  std::string gatewayIp;
  for (const auto& a : adapters) {
    if (a.isDefault && !a.ip.empty()) { localIp = a.ip; gatewayIp = a.gateway; break; }
  }
  if (localIp.empty() && !adapters.empty()) {
    localIp = adapters[0].ip;
    gatewayIp = adapters[0].gateway;
  }
  if (localIp.empty()) {
    g_scanRunning.store(false);
    return "{\"ok\":false,\"error\":\"未检测到活动 IPv4 网卡\"}";
  }
  uint32_t hostIp = ipv4ToHostOrder(localIp);
  int prefix = -1;
  for (const auto& a : adapters) {
    if (a.isDefault && a.ip == localIp) { prefix = a.prefix; break; }
  }
  if (prefix < 0) prefix = 24;
  if (prefix < 16) {
    g_scanRunning.store(false);
    return "{\"ok\":false,\"error\":\"当前子网地址数量超过扫描限制（最多 65534 个）\"}";
  }
  if (prefix > 32) prefix = 24;
  uint32_t mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
  uint32_t network = hostIp & mask;
  uint32_t broadcast = network | ~mask;
  std::vector<std::string> targets;
  uint64_t hostCount = prefix >= 31 ? 1u : (static_cast<uint64_t>(broadcast - network) - 1u);
  targets.reserve(static_cast<size_t>(hostCount));
  uint32_t first = prefix >= 31 ? network : network + 1;
  uint32_t last = prefix >= 31 ? broadcast : broadcast - 1;
  for (uint32_t v = first; v <= last; ++v) {
    targets.push_back(hostOrderToIpv4(v));
    if (targets.size() >= 65534) break;
  }
  if (targets.empty()) {
    g_scanRunning.store(false);
    return "{\"ok\":false,\"error\":\"未能生成有效的扫描地址范围\"}";
  }
  std::string subnet = hostOrderToIpv4(network) + "/" + std::to_string(prefix);
  std::thread(runScanTargetsWorker, std::move(targets), subnet, gatewayIp).detach();
  std::lock_guard<std::mutex> lk(g_scanMutex);
  return buildScanResultJsonLocked();
}

std::string scanTargetsJson(const std::string& targetsSpec) {
  if (g_scanRunning.exchange(true)) {
    std::lock_guard<std::mutex> lk(g_scanMutex);
    return buildScanResultJsonLocked();
  }
  g_scanCancel.store(false);
  std::vector<std::string> targets;
  size_t pos = 0;
  while (pos < targetsSpec.size()) {
    size_t comma = targetsSpec.find_first_of(",;\n\r", pos);
    std::string tok = trimAscii(targetsSpec.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos));
    if (!tok.empty()) {
      size_t dash = tok.find('-');
      if (dash != std::string::npos) {
        std::string a = trimAscii(tok.substr(0, dash));
        std::string b = trimAscii(tok.substr(dash + 1));
        uint32_t startIp = ipv4ToHostOrder(a);
        uint32_t endIp = isValidIpv4(b) ? ipv4ToHostOrder(b) : ((startIp & 0xFFFFFF00u) | static_cast<uint32_t>(std::strtoul(b.c_str(), nullptr, 10)));
        if (startIp && endIp >= startIp && (endIp - startIp) <= 65533) {
          for (uint32_t v = startIp; v <= endIp; ++v) targets.push_back(hostOrderToIpv4(v));
        }
      } else if (isValidIpv4(tok)) {
        targets.push_back(tok);
      }
    }
    if (comma == std::string::npos) break;
    pos = comma + 1;
  }
  if (targets.empty()) {
    g_scanRunning.store(false);
    return "{\"ok\":false,\"error\":\"请输入有效的 IPv4 地址或范围\"}";
  }
  std::string gatewayIp;
  for (const auto& adapter : queryAdapters(false)) {
    if (adapter.isDefault) { gatewayIp = adapter.gateway; break; }
  }
  std::thread(runScanTargetsWorker, std::move(targets), "自定义范围", gatewayIp).detach();
  std::lock_guard<std::mutex> lk(g_scanMutex);
  return buildScanResultJsonLocked();
}

std::string networkScanStatusJson() {
  std::lock_guard<std::mutex> lk(g_scanMutex);
  return buildScanResultJsonLocked();
}

std::string cancelLanScanJson() {
  g_scanCancel.store(true);
  std::lock_guard<std::mutex> lk(g_scanMutex);
  g_scanStatus = "正在取消扫描";
  return buildScanResultJsonLocked();
}

std::string hostsListJson() {
  std::lock_guard<std::mutex> lk(g_hostsMutex);
  std::string content;
  if (!readFileBytes(getHostsPath(), content)) {
    return "{\"ok\":false,\"error\":\"无法读取 hosts 文件\"}";
  }
  auto items = parseHostsEntries(content);
  std::string json = "{\"ok\":true,\"items\":[";
  for (size_t i = 0; i < items.size(); ++i) {
    if (i) json += ",";
    json += "{\"ip\":\"" + jsonEscape(items[i].ip) + "\",\"domain\":\"" + jsonEscape(items[i].domain) + "\"}";
  }
  json += "]}";
  return json;
}

std::string hostsAddJson(const std::string& ip, const std::string& domain) {
  std::lock_guard<std::mutex> lk(g_hostsMutex);
  std::string cleanIp = trimAscii(ip);
  std::string cleanDom = toLowerAscii(trimAscii(domain));
  if (!isValidIpv4(cleanIp)) return "{\"ok\":false,\"error\":\"目标 IPv4 格式无效\"}";
  if (!isValidDomain(cleanDom)) return "{\"ok\":false,\"error\":\"域名格式无效\"}";
  std::wstring path = getHostsPath();
  std::string content;
  if (!readFileBytes(path, content)) return "{\"ok\":false,\"error\":\"读取 hosts 失败\"}";
  backupHostsFile(path);

  auto lines = splitLines(content);
  std::vector<std::string> outLines;
  for (const auto& line : lines) {
    std::string trimmed = trimAscii(line);
    if (!trimmed.empty() && trimmed[0] != '#') {
      std::string beforeComment = trimmed.substr(0, trimmed.find('#'));
      std::vector<std::string> fields;
      size_t pos = 0;
      while (pos < beforeComment.size()) {
        while (pos < beforeComment.size() && (beforeComment[pos] == ' ' || beforeComment[pos] == '\t')) ++pos;
        size_t end = pos;
        while (end < beforeComment.size() && beforeComment[end] != ' ' && beforeComment[end] != '\t') ++end;
        if (pos < end) fields.push_back(toLowerAscii(beforeComment.substr(pos, end - pos)));
        pos = end;
      }
      bool removeLine = false;
      for (size_t i = 1; i < fields.size(); ++i) {
        if (fields[i] == cleanDom) { removeLine = true; break; }
      }
      if (removeLine) continue;
    }
    outLines.push_back(line);
  }
  outLines.push_back(cleanIp + "\t" + cleanDom);
  std::string out;
  for (const auto& l : outLines) out += l + "\r\n";
  if (!writeFileBytes(path, out)) {
    return "{\"ok\":false,\"error\":\"写入 hosts 失败，请以管理员身份运行\"}";
  }
  return "{\"ok\":true}";
}

std::string hostsRemoveJson(const std::string& domain) {
  std::lock_guard<std::mutex> lk(g_hostsMutex);
  std::string target = toLowerAscii(trimAscii(domain));
  if (target.empty()) return "{\"ok\":false,\"error\":\"域名不能为空\"}";
  std::wstring path = getHostsPath();
  std::string content;
  if (!readFileBytes(path, content)) return "{\"ok\":false,\"error\":\"读取 hosts 失败\"}";
  backupHostsFile(path);

  auto lines = splitLines(content);
  std::vector<std::string> outLines;
  for (const auto& line : lines) {
    std::string trimmed = trimAscii(line);
    if (!trimmed.empty() && trimmed[0] != '#') {
      auto ents = parseHostsEntries(line);
      bool match = false;
      for (const auto& e : ents) {
        if (e.domain == target) { match = true; break; }
      }
      if (match) continue;
    }
    outLines.push_back(line);
  }
  std::string out;
  for (const auto& l : outLines) out += l + "\r\n";
  if (!writeFileBytes(path, out)) {
    return "{\"ok\":false,\"error\":\"写入 hosts 失败，请以管理员身份运行\"}";
  }
  return "{\"ok\":true}";
}

std::string resetHostsDefaultJson() {
  std::lock_guard<std::mutex> lk(g_hostsMutex);
  std::wstring path = getHostsPath();
  backupHostsFile(path);
  static const char* kDefaultHosts =
      "# Copyright (c) 1993-2009 Microsoft Corp.\r\n"
      "#\r\n"
      "# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\r\n"
      "#\r\n"
      "127.0.0.1       localhost\r\n"
      "::1             localhost\r\n";
  if (!writeFileBytes(path, kDefaultHosts)) {
    return "{\"ok\":false,\"error\":\"恢复默认 hosts 失败，请以管理员身份运行\"}";
  }
  return "{\"ok\":true,\"message\":\"已备份原文件并恢复默认 Hosts 配置\"}";
}

std::string networkInfoJson() {
  // Adapter details and default-gateway detection should not wait for ICMP replies.
  auto adapters = queryAdapters(false, true);
  std::string json = "{\"ok\":true,\"items\":[";
  for (size_t i = 0; i < adapters.size(); ++i) {
    if (i) json += ",";
    const auto& a = adapters[i];
    std::string primary = a.dns.size() > 0 ? a.dns[0] : "";
    std::string secondary = a.dns.size() > 1 ? a.dns[1] : "";
    json += "{\"name\":\"" + jsonEscape(a.name) + "\",\"ip\":\"" + jsonEscape(a.ip) +
            "\",\"prefix\":" + std::to_string(a.prefix) + ",\"dhcp_server\":\"" + jsonEscape(a.dhcpServer) +
            "\",\"gateway\":\"" + jsonEscape(a.gateway) + "\",\"gateway_found\":" + (!a.gateway.empty() ? "true" : "false") +
            ",\"gateway_reachable\":" + (a.gatewayReachable ? "true" : "false") +
            ",\"gateway_rtt_ms\":" + std::to_string(a.gatewayRttMs) +
            ",\"dhcp\":" + (a.dhcp ? "true" : "false") + ",\"connected\":" + (a.connected ? "true" : "false") +
            ",\"is_default\":" + (a.isDefault ? "true" : "false") +
            ",\"dns_primary\":\"" + jsonEscape(primary) + "\",\"dns_secondary\":\"" + jsonEscape(secondary) + "\",\"dns\":[";
    for (size_t j = 0; j < a.dns.size(); ++j) {
      if (j) json += ",";
      json += "\"" + jsonEscape(a.dns[j]) + "\"";
    }
    json += "]}";
  }
  json += "]}";
  return json;
}

std::string setNetworkDnsJson(const std::string& adapterName, const std::string& primary, const std::string& secondary) {
  if (adapterName.empty()) return "{\"ok\":false,\"error\":\"请选择网卡\"}";
  if (!isValidIpv4(primary)) return "{\"ok\":false,\"error\":\"首选 DNS 格式无效\"}";
  if (!secondary.empty() && !isValidIpv4(secondary)) return "{\"ok\":false,\"error\":\"备用 DNS 格式无效\"}";
  std::wstring wAdapter = utf8ToWide(adapterName);
  std::wstring wPri = utf8ToWide(primary);
  std::wstring cmd = L"netsh interface ip set dns name=\"" + wAdapter + L"\" static " + wPri + L" primary";
  if (!runCmdCaptureUtf8(cmd)) return "{\"ok\":false,\"error\":\"设置首选 DNS 失败，请以管理员身份运行\"}";
  if (!secondary.empty()) {
    std::wstring wSec = utf8ToWide(secondary);
    std::wstring cmd2 = L"netsh interface ip add dns name=\"" + wAdapter + L"\" " + wSec + L" index=2";
    runCmdCaptureUtf8(cmd2);
  }
  return "{\"ok\":true,\"message\":\"DNS 设置已应用\"}";
}

std::string setNetworkDnsDhcpJson(const std::string& adapterName) {
  if (adapterName.empty()) return "{\"ok\":false,\"error\":\"请选择网卡\"}";
  std::wstring wAdapter = utf8ToWide(adapterName);
  std::wstring cmd = L"netsh interface ip set dns name=\"" + wAdapter + L"\" dhcp";
  if (!runCmdCaptureUtf8(cmd)) return "{\"ok\":false,\"error\":\"恢复 DHCP DNS 失败，请以管理员身份运行\"}";
  return "{\"ok\":true,\"message\":\"已恢复自动获取 DNS\"}";
}

std::string startupListJson() {
  std::vector<StartupEntry> items;
  collectRunKeyEntries(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                       L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run",
                       "run", "当前用户", items);
  collectRunKeyEntries(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                       L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run",
                       "run", "所有用户", items);
  collectRunKeyEntries(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                       L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\RunOnce",
                       "runonce", "当前用户", items);
  collectRunKeyEntries(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                       L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\RunOnce",
                       "runonce", "所有用户", items);
  collectStartupFolderEntries(false, items);
  collectStartupFolderEntries(true, items);
  collectUwpStartupEntries(items);
  collectServiceEntries(items);
  collectTaskEntries(items);

  std::string json = "{\"ok\":true,\"items\":[";
  for (size_t i = 0; i < items.size(); ++i) {
    if (i) json += ",";
    const auto& it = items[i];
    bool canToggle = it.source != "runonce";
    bool canDelete = it.source == "run" || it.source == "runonce" || it.source == "folder";
    json += "{\"id\":\"" + jsonEscape(it.id) + "\",\"name\":\"" + jsonEscape(it.name) +
            "\",\"command\":\"" + jsonEscape(it.command) + "\",\"source\":\"" + jsonEscape(it.source) +
            "\",\"scope\":\"" + jsonEscape(it.scope) + "\",\"enabled\":" + (it.enabled ? "true" : "false") +
            ",\"can_toggle\":" + (canToggle ? "true" : "false") +
            ",\"can_delete\":" + (canDelete ? "true" : "false") + "}";
  }
  json += "]}";
  return json;
}

std::string startupAddJson(const std::string& name, const std::string& command) {
  std::string n = trimAscii(name), c = trimAscii(command);
  if (n.empty() || c.empty()) return "{\"ok\":false,\"error\":\"名称和命令不能为空\"}";
  HKEY hKey = nullptr;
  if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr) != ERROR_SUCCESS) {
    return "{\"ok\":false,\"error\":\"无法打开 HKCU Run 注册表项\"}";
  }
  std::wstring wName = utf8ToWide(n);
  std::wstring wCmd = utf8ToWide(c);
  LONG rc = RegSetValueExW(hKey, wName.c_str(), 0, REG_SZ, reinterpret_cast<const BYTE*>(wCmd.c_str()), static_cast<DWORD>((wCmd.size() + 1) * sizeof(wchar_t)));
  RegCloseKey(hKey);
  if (rc != ERROR_SUCCESS) return "{\"ok\":false,\"error\":\"写入启动项失败\"}";
  return "{\"ok\":true}";
}

// 通过 schtasks.exe 命令行启用/禁用计划任务。
// 兼容不含 taskschd.h / comdef.h 的精简版 MinGW-w64 工具链。
// fullPath 形如 "\Folder\TaskName"（含前导反斜杠）。
// 成功返回空串；失败返回 UTF-8 中文错误说明。
static std::string setScheduledTaskEnabledCom(const std::wstring& fullPath, bool enabled) {
  std::wstring normPath = fullPath;
  while (!normPath.empty() && (normPath[0] == L'\\' || normPath[0] == L'/')) {
    normPath.erase(0, 1);
  }
  if (normPath.empty()) return "无效的计划任务路径";
  normPath = L"\\" + normPath;

  std::wstring args = L"/Change /TN \"" + normPath + L"\" " +
                      (enabled ? L"/ENABLE" : L"/DISABLE");

  SHELLEXECUTEINFOW sei{};
  sei.cbSize = sizeof(sei);
  sei.fMask = SEE_MASK_NOCLOSEPROCESS;
  sei.lpVerb = L"open";
  sei.lpFile = L"schtasks.exe";
  sei.lpParameters = args.c_str();
  sei.nShow = SW_HIDE;

  if (!ShellExecuteExW(&sei)) {
    DWORD err = GetLastError();
    return "无法启动 schtasks.exe（错误码 " + std::to_string(err) + "）";
  }

  DWORD exitCode = 1;
  if (sei.hProcess) {
    WaitForSingleObject(sei.hProcess, 10000);
    GetExitCodeProcess(sei.hProcess, &exitCode);
    CloseHandle(sei.hProcess);
  }

  if (exitCode != 0) {
    return "修改计划任务状态失败（schtasks 退出码 " + std::to_string(exitCode) + "，请尝试以管理员身份运行）";
  }
  return "";
}

std::string startupSetStateJson(const std::string& id, const std::string& source, bool enabled) {
  if (source == "run") {
    std::wstring wId = utf8ToWide(id);
    bool ok = setApprovedInRegistry(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run", wId, enabled);
    if (!ok) ok = setApprovedInRegistry(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run", wId, enabled);
    return ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"修改注册表启动项状态失败\"}";
  }
  if (source == "folder") {
    std::wstring path = utf8ToWide(id);
    std::wstring target = path;
    static const std::wstring kExt = L".disabled";
    bool hasExt = path.size() > kExt.size() && path.substr(path.size() - kExt.size()) == kExt;
    if (enabled && hasExt) target = path.substr(0, path.size() - kExt.size());
    else if (!enabled && !hasExt) target = path + kExt;
    if (target == path) return "{\"ok\":true}";
    return MoveFileExW(path.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING)
               ? "{\"ok\":true}"
               : "{\"ok\":false,\"error\":\"重命名启动文件夹项目失败\"}";
  }
  if (source == "uwp") {
    size_t slash = id.find('\\');
    if (slash == std::string::npos) return "{\"ok\":false,\"error\":\"无效的 UWP 启动项 ID\"}";
    std::wstring pkg = utf8ToWide(id.substr(0, slash));
    std::wstring task = utf8ToWide(id.substr(slash + 1));
    bool ok = setApprovedInRegistry(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupTask\\" + pkg, task, enabled);
    return ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"修改 UWP 启动项状态失败\"}";
  }
  if (source == "service") {
    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!hScm) return "{\"ok\":false,\"error\":\"无法连接服务管理器\"}";
    std::wstring wSvc = utf8ToWide(id);
    SC_HANDLE hSvc = OpenServiceW(hScm, wSvc.c_str(), SERVICE_CHANGE_CONFIG);
    if (!hSvc) { CloseServiceHandle(hScm); return "{\"ok\":false,\"error\":\"打开服务失败，请以管理员身份运行\"}"; }
    BOOL ok = ChangeServiceConfigW(hSvc, SERVICE_NO_CHANGE, enabled ? SERVICE_AUTO_START : SERVICE_DISABLED,
                                   SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    CloseServiceHandle(hSvc);
    CloseServiceHandle(hScm);
    return ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"修改服务启动类型失败\"}";
  }
  if (source == "task") {
    // id 形如 "\TaskName" 或 "\Folder\Sub\TaskName"（含前导反斜杠）。
    // 优先用任务计划 COM 接口直接改 Enabled，绕开 schtasks 命令行/外部进程的环境问题；
    // COM 失败再退回 schtasks，双保险。
    std::wstring wTask = utf8ToWide(id);
    if (wTask.empty()) return "{\"ok\":false,\"error\":\"无效的计划任务路径\"}";

    std::string comErr = setScheduledTaskEnabledCom(wTask, enabled);
    if (comErr.empty()) return "{\"ok\":true}";

    // 兜底：schtasks 外部进程方式
    std::wstring cmd = L"schtasks /change /tn \"" + wTask + L"\" " + (enabled ? L"/enable" : L"/disable");
    std::string outText;
    DWORD exitCode = 1;
    bool ok = runCmdCaptureUtf8(cmd, &outText, 15000, &exitCode);
    if (!ok) {
      std::string err = trimAscii(outText);
      if (err.empty()) err = "修改计划任务状态失败（退出码 " + std::to_string(exitCode) + "）";
      if (err.find("拒绝访问") != std::string::npos || err.find("Access is denied") != std::string::npos ||
          err.find("ACCESS_DENIED") != std::string::npos) {
        err += "（修改系统或其它账户创建的计划任务需以管理员身份运行本程序）";
      }
      // 把 COM 的真实错误也带给前端，便于定位
      err += "；系统接口返回：" + comErr;
      return "{\"ok\":false,\"error\":\"" + jsonEscape(err) + "\"}";
    }
    return "{\"ok\":true}";
  }
  return "{\"ok\":false,\"error\":\"不支持的启动项来源\"}";
}

std::string startupRemoveJson(const std::string& id, const std::string& source, const std::string& scope) {
  if (source == "run" || source == "runonce") {
    std::wstring sub = (source == "runonce")
                           ? L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
                           : L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    std::wstring wId = utf8ToWide(id);
    HKEY root = scope == "所有用户" ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_WRITE, &hKey) == ERROR_SUCCESS) {
      LONG rc = RegDeleteValueW(hKey, wId.c_str());
      RegCloseKey(hKey);
      if (rc == ERROR_SUCCESS) return "{\"ok\":true}";
    }
    return scope == "所有用户"
               ? "{\"ok\":false,\"error\":\"删除系统级注册表启动项失败，请以管理员身份运行\"}"
               : "{\"ok\":false,\"error\":\"删除当前用户注册表启动项失败\"}";
  }
  if (source == "folder") {
    std::wstring path = utf8ToWide(id);
    return DeleteFileW(path.c_str()) ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"删除启动文件失败\"}";
  }
  return "{\"ok\":false,\"error\":\"该类型启动项不支持直接删除\"}";
}

std::string resolveHostIpJson(const std::string& host) {
  std::string ip = resolveHostnameIpv4(trimAscii(host));
  if (ip.empty()) return "{\"ok\":false,\"ip\":\"\"}";
  return "{\"ok\":true,\"ip\":\"" + jsonEscape(ip) + "\"}";
}
std::string scanLanIpsJson(const std::string& targetsSpec) {
  std::string t = trimAscii(targetsSpec);
  if (t.empty() || t == "auto" || t == "subnet") return scanSubnetJson();
  return scanTargetsJson(t);
}

std::string scanLanFreeIpsJson() {
  return scanLanIpsJson("auto");
}

std::string flushDnsCacheJson() {
  return flushDnsJson();
}

std::string setDnsServersJson(const std::string& adapterName,
                              const std::string& primary,
                              const std::string& secondary) {
  return setNetworkDnsJson(adapterName, primary, secondary);
}

std::string setDnsDhcpJson(const std::string& adapterName) {
  return setNetworkDnsDhcpJson(adapterName);
}

std::string startupSetStateJson(const std::string& id,
                              const std::string& source,
                              const std::string& scope,
                              bool enabled) {
  if (source == "run") {
    HKEY root = scope == "所有用户" ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
    std::wstring wId = utf8ToWide(id);
    bool ok = setApprovedInRegistry(root, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run", wId, enabled);
    return ok ? "{\"ok\":true}" : "{\"ok\":false,\"error\":\"修改注册表启动项状态失败，请检查权限\"}";
  }
  return startupSetStateJson(id, source, enabled);
}