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
#include <initializer_list>
#include <map>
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
  std::string vendor;      // 厂商（MAC OUI 对照表命中）
  std::string nameSource;  // 名称来源：DNS 反查 / mDNS / NetBIOS / SSDP / 主动发现
  std::string adapter;     // 设备所属本机网卡（多网卡时标注）
};

std::mutex g_scanMutex;
std::mutex g_hostsMutex;
std::atomic<bool> g_scanRunning{false};
std::atomic<bool> g_scanCancel{false};
std::atomic<int> g_scanDone{0};
std::atomic<int> g_scanTotal{0};
std::string g_scanSubnet;
std::string g_scanStatus;
std::string g_scanAdapterName;  // 扫描参数 adapter= 指定的网卡（空 = 默认路由网卡）
std::string g_scanAdapterUsed;  // 本轮实际使用的扫描网卡名，供状态回显
struct AdapterSubnet { std::string name; uint32_t network; uint32_t mask; };
std::vector<AdapterSubnet> g_scanAdapterSubnets;  // 各网卡子网，用于把设备归属到网卡
std::vector<ScanIpItem> g_scanItems;
std::vector<std::string> g_scanFreeIps;

// ===== 主动发现（mDNS / SSDP / NetBIOS）可配置开关 =====
// 由前端“高级探测选项”经扫描参数传入；缺省值保证与旧行为一致。
std::atomic<bool> g_probeEnabled{true};   // 总开关：是否启用 mDNS/SSDP 组播主动发现
std::atomic<bool> g_probeSsdp{true};      // SSDP（UPnP）组播发现
std::atomic<bool> g_probeMdns{true};      // mDNS 组播发现
std::atomic<bool> g_probeNetbios{true};   // 逐 IP NetBIOS 名称 / MAC 查询
std::atomic<int>  g_probeWindowMs{1200};  // 组播探测窗口（毫秒，0 表示跳过等待）
std::atomic<int>  g_probeWindowUsed{0};   // 本轮实际使用的探测窗口，供状态回显
std::atomic<int>  g_scanProbeFound{0};    // 主动发现到的设备数（去重）
std::string g_scanProbeStage;             // idle / discovering / scanning / done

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
  // 边读边等，避免 schtasks 等长输出撑满管道导致死锁超时
  BOOL timedOut = FALSE;
  ULONGLONG startTick = GetTickCount64();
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
    if (GetTickCount64() - startTick >= timeoutMs) { timedOut = TRUE; break; }
    Sleep(15);
  }
  if (timedOut) {
    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 1000);
    exitCode = 1;
  } else {
    drain();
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
  if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 16 * 1024 * 1024) {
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
  std::string mac;
  std::string netType = "other";  // wired / wireless / other
  long long speedMbps = 0;        // 链路协商速率（0=未知，虚拟网卡常见）
  bool adminUp = true;            // 管理状态：是否启用（区别于是否已连接）
};

int pingIpv4WithHandle(HANDLE hIcmp, const std::string& ip, DWORD timeoutMs = 300) {
  if (hIcmp == INVALID_HANDLE_VALUE) return -1;
  IN_ADDR addr{};
  if (InetPtonA(AF_INET, ip.c_str(), &addr) != 1) return -1;
  char sendData[16] = "gpumon";
  DWORD replySize = sizeof(ICMP_ECHO_REPLY) + sizeof(sendData) + 16;
  std::vector<unsigned char> replyBuf(replySize, 0);
  DWORD ret = IcmpSendEcho(hIcmp, addr.s_addr, sendData, sizeof(sendData), nullptr,
                           replyBuf.data(), replySize, timeoutMs);
  int rtt = -1;
  if (ret > 0) {
    auto* echo = reinterpret_cast<PICMP_ECHO_REPLY>(replyBuf.data());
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
  sockaddr_in sa{};
  sa.sin_family = AF_INET;
  sa.sin_addr = addr;
  char host[NI_MAXHOST]{};
  if (getnameinfo(reinterpret_cast<const sockaddr*>(&sa), sizeof(sa), host, sizeof(host), nullptr, 0, NI_NAMEREQD) != 0) {
    return {};
  }
  return host;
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

// ===================== 局域网主动发现：mDNS / SSDP / NetBIOS =====================
//
// 背景：ICMP/ARP 只能判定“是否在线”，拿不到设备身份；标准 DNS 反向解析对家用设备基本失效
// （路由器、手机、智能家电都不注册 PTR 记录）。这里补充三种局域网内通用的主动发现协议，
// 采集设备主动公开的名称与类型线索，再交给 classifyScanDevice 归类：
//   · mDNS    UDP 5353 / 224.0.0.251：反向 PTR 单播查询取 “xxx.local” 主机名；
//                                     组播探测常见服务类型（打印机 / Apple / Chromecast / HomeKit 等）。
//   · SSDP    UDP 1900 / 239.255.255.250：组播 M-SEARCH 取 UPnP 设备身份（SERVER / USN / 设备描述 XML）。
//   · NetBIOS UDP 137：NBSTAT 节点状态查询，取 Windows 计算机名与网卡 MAC。
//
// 三者都只读取设备主动公开的信息，报文体量小、超时短，不发送畸形报文，也不做端口漏洞探测。

struct LanProbeInfo {
  std::string mdnsName;                   // mDNS 反查/服务发现的 “xxx.local” 主机名
  std::vector<std::string> mdnsServices;  // 该设备声明的 mDNS 服务类型（已转小写）
  std::string ssdpServer;                 // SSDP 响应 SERVER 头
  std::string ssdpUsn;                    // SSDP 响应 USN / ST
  std::string ssdpFriendlyName;           // UPnP 设备描述 friendlyName
  std::string ssdpModelName;              // UPnP 设备描述 modelName
  std::string netbiosName;                // NetBIOS 计算机名
  std::string netbiosMac;                 // NetBIOS 返回的 MAC（ARP 失败时补充）
};

// 把探测到的信息合并进目标结构（同名/同项保留先到者）。
void mergeProbeInfo(LanProbeInfo& dst, const LanProbeInfo& src) {
  if (dst.mdnsName.empty()) dst.mdnsName = src.mdnsName;
  for (const auto& s : src.mdnsServices) {
    bool dup = false;
    for (const auto& d : dst.mdnsServices) {
      if (d == s) { dup = true; break; }
    }
    if (!dup) dst.mdnsServices.push_back(s);
  }
  if (dst.ssdpServer.empty()) dst.ssdpServer = src.ssdpServer;
  if (dst.ssdpUsn.empty()) dst.ssdpUsn = src.ssdpUsn;
  if (dst.ssdpFriendlyName.empty()) dst.ssdpFriendlyName = src.ssdpFriendlyName;
  if (dst.ssdpModelName.empty()) dst.ssdpModelName = src.ssdpModelName;
  if (dst.netbiosName.empty()) dst.netbiosName = src.netbiosName;
  if (dst.netbiosMac.empty()) dst.netbiosMac = src.netbiosMac;
}

// ---------- 通用 socket 工具 ----------

SOCKET createUdpSocket(unsigned short localPort, bool reuseAddr) {
  SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (s == INVALID_SOCKET) return INVALID_SOCKET;
  if (reuseAddr) {
    BOOL on = TRUE;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&on), sizeof(on));
  }
  sockaddr_in local{};
  local.sin_family = AF_INET;
  local.sin_addr.s_addr = htonl(INADDR_ANY);
  local.sin_port = htons(localPort);
  if (bind(s, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0) {
    closesocket(s);
    return INVALID_SOCKET;
  }
  return s;
}

bool joinMulticastGroup(SOCKET s, const std::string& group, const std::string& localIp = std::string()) {
  ip_mreq mreq{};
  if (InetPtonA(AF_INET, group.c_str(), &mreq.imr_multiaddr) != 1) return false;
  if (!localIp.empty() && InetPtonA(AF_INET, localIp.c_str(), &mreq.imr_interface) != 1) {
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
  } else if (localIp.empty()) {
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
  }
  return setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP,
                    reinterpret_cast<const char*>(&mreq), sizeof(mreq)) == 0;
}

void setSocketTimeout(SOCKET s, DWORD recvMs, DWORD sendMs) {
  DWORD rv = recvMs;
  DWORD sv = sendMs;
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rv), sizeof(rv));
  setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&sv), sizeof(sv));
}

std::string ipFromSockaddr(const sockaddr_in& sa) {
  char buf[INET_ADDRSTRLEN]{};
  if (InetNtopA(AF_INET, &sa.sin_addr, buf, sizeof(buf)) != nullptr) return buf;
  return {};
}

// ---------- DNS 名字编解码（mDNS 报文解析共用） ----------

bool dnsEncodeName(const std::string& name, std::vector<unsigned char>& out) {
  size_t start = 0;
  while (start < name.size()) {
    size_t dot = name.find('.', start);
    std::string label = name.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
    if (label.empty() || label.size() > 63) return false;
    out.push_back(static_cast<unsigned char>(label.size()));
    out.insert(out.end(), label.begin(), label.end());
    if (dot == std::string::npos) break;
    start = dot + 1;
  }
  out.push_back(0);
  return true;
}

// 读取 DNS 名字，支持 0xC0 压缩指针；nextOff 回填“紧随该名字之后”的偏移。
// 只允许向前跳转并限制跳数，越界或成环时返回空串（nextOff 退回原偏移）。
std::string dnsReadName(const unsigned char* buf, size_t len, size_t off, size_t* nextOff) {
  std::string name;
  size_t cursor = off;
  size_t next = off;
  bool haveNext = false;
  int hops = 0;
  while (cursor < len && hops < 160) {
    unsigned char c = buf[cursor];
    if ((c & 0xC0) == 0xC0) {
      if (cursor + 1 >= len) break;
      if (!haveNext) { next = cursor + 2; haveNext = true; }
      size_t target = (static_cast<size_t>(c & 0x3F) << 8) | buf[cursor + 1];
      if (target >= cursor) break;  // 只允许向前跳，防环
      cursor = target;
      ++hops;
      continue;
    }
    if (c == 0) {
      if (!haveNext) { next = cursor + 1; haveNext = true; }
      break;
    }
    if (cursor + 1 + c > len) break;
    if (!name.empty()) name.push_back('.');
    name.append(reinterpret_cast<const char*>(buf + cursor + 1), c);
    cursor += 1 + c;
    ++hops;
  }
  if (nextOff != nullptr) *nextOff = haveNext ? next : off;
  return name;
}

std::vector<unsigned char> buildDnsQuery(uint16_t id, const std::string& name,
                                         uint16_t qtype, uint16_t qclass) {
  std::vector<unsigned char> q;
  q.push_back(static_cast<unsigned char>(id >> 8));
  q.push_back(static_cast<unsigned char>(id & 0xFF));
  q.push_back(0x00);
  q.push_back(0x00);  // Flags：标准查询
  q.push_back(0x00);
  q.push_back(0x01);  // QDCOUNT
  q.push_back(0x00);
  q.push_back(0x00);  // ANCOUNT
  q.push_back(0x00);
  q.push_back(0x00);  // NSCOUNT
  q.push_back(0x00);
  q.push_back(0x00);  // ARCOUNT
  if (!dnsEncodeName(name, q)) return {};
  q.push_back(static_cast<unsigned char>(qtype >> 8));
  q.push_back(static_cast<unsigned char>(qtype & 0xFF));
  q.push_back(static_cast<unsigned char>(qclass >> 8));
  q.push_back(static_cast<unsigned char>(qclass & 0xFF));
  return q;
}

// 遍历一条 DNS/mDNS 报文里的全部资源记录，回调 (报文, 长度, 记录名, 类型, rdata 偏移, rdlen)。
template <typename Fn>
void forEachDnsRecord(const unsigned char* buf, size_t len, Fn&& fn) {
  if (len < 12) return;
  auto rd16 = [buf, len](size_t p) -> uint16_t {
    if (p + 1 >= len) return 0;
    return static_cast<uint16_t>((buf[p] << 8) | buf[p + 1]);
  };
  uint16_t qd = rd16(4);
  uint32_t total = static_cast<uint32_t>(rd16(6)) + rd16(8) + rd16(10);
  size_t off = 12;
  for (uint16_t i = 0; i < qd; ++i) {
    size_t next = off;
    dnsReadName(buf, len, off, &next);
    if (next <= off) return;
    off = next + 4;
    if (off > len) return;
  }
  for (uint32_t i = 0; i < total; ++i) {
    size_t next = off;
    std::string rname = dnsReadName(buf, len, off, &next);
    if (next <= off) return;
    off = next;
    if (off + 10 > len) return;
    uint16_t rtype = rd16(off);
    uint16_t rdlen = rd16(off + 8);
    size_t rdata = off + 10;
    if (rdata + rdlen > len) return;
    fn(buf, len, rname, rtype, rdata, rdlen);
    off = rdata + rdlen;
  }
}

bool endsWithLower(const std::string& s, const char* suffix) {
  std::string low = toLowerAscii(s);
  size_t sl = std::strlen(suffix);
  return low.size() >= sl && low.compare(low.size() - sl, sl, suffix) == 0;
}

// 解析一条 mDNS 响应：抽取 PTR/SRV/TXT 里的服务类型、主机名与型号，并入 info。
void parseMdnsResponse(const unsigned char* buf, size_t len, LanProbeInfo& info) {
  forEachDnsRecord(buf, len,
                   [&info](const unsigned char* b, size_t l, const std::string& rname,
                           uint16_t rtype, size_t rdata, uint16_t rdlen) {
                     (void)rname;
                     if (rtype == 12 && rdlen > 0) {  // PTR：服务实例名 / 服务类型
                       size_t nr = rdata;
                       std::string ptr = dnsReadName(b, l, rdata, &nr);
                       if (ptr.empty()) return;
                       std::string low = toLowerAscii(ptr);
                       for (const auto& d : info.mdnsServices) {
                         if (d == low) return;
                       }
                       info.mdnsServices.push_back(low);
                     } else if (rtype == 33 && rdlen >= 7) {  // SRV：target 为 “host.local”
                       size_t nr = rdata + 6;
                       std::string target = dnsReadName(b, l, rdata + 6, &nr);
                       if (!target.empty() && endsWithLower(target, ".local") && info.mdnsName.empty()) {
                         info.mdnsName = target;
                       }
                     } else if (rtype == 16) {  // TXT：model= / ty= 等型号键值
                       size_t p = rdata;
                       size_t end = rdata + rdlen;
                       while (p < end) {
                         unsigned int l2 = b[p++];
                         if (p + l2 > end) break;
                         std::string txt(reinterpret_cast<const char*>(b + p), l2);
                         p += l2;
                         std::string low = toLowerAscii(txt);
                         if ((low.size() >= 6 && low.compare(0, 6, "model=") == 0) ||
                             (low.size() >= 3 && low.compare(0, 3, "ty=") == 0)) {
                           size_t eq = txt.find('=');
                           std::string val = eq == std::string::npos ? std::string() : trimAscii(txt.substr(eq + 1));
                           if (!val.empty()) {
                             std::string entry = "txt:" + toLowerAscii(val);
                             bool dup = false;
                             for (const auto& d : info.mdnsServices) {
                               if (d == entry) { dup = true; break; }
                             }
                             if (!dup) info.mdnsServices.push_back(entry);
                           }
                         }
                       }
                     }
                   });
}

// 从单条 DNS 响应里取第一条 PTR 记录的目标名。
std::string parseFirstPtrName(const unsigned char* buf, size_t len) {
  std::string out;
  forEachDnsRecord(buf, len,
                   [&out](const unsigned char* b, size_t l, const std::string& rname,
                          uint16_t rtype, size_t rdata, uint16_t rdlen) {
                     (void)rname;
                     if (!out.empty()) return;
                     if (rtype == 12 && rdlen > 0) {
                       size_t nr = rdata;
                       std::string ptr = dnsReadName(b, l, rdata, &nr);
                       if (!ptr.empty()) out = ptr;
                     }
                   });
  return out;
}

// 反向名：d.c.b.a.in-addr.arpa
std::string ipv4ReverseName(const std::string& ip) {
  IN_ADDR addr{};
  if (InetPtonA(AF_INET, ip.c_str(), &addr) != 1) return {};
  const unsigned char* b = reinterpret_cast<const unsigned char*>(&addr.s_addr);
  char rev[64]{};
  std::snprintf(rev, sizeof(rev), "%u.%u.%u.%u.in-addr.arpa", b[0], b[1], b[2], b[3]);
  return rev;
}

// 对单个 IP 发 mDNS 反向 PTR 单播查询（QU=1，要求单播响应），取 “xxx.local” 主机名；失败返回空串。
std::string queryMdnsHostnameForIpv4(const std::string& ip, DWORD timeoutMs = 220) {
  IN_ADDR addr{};
  if (InetPtonA(AF_INET, ip.c_str(), &addr) != 1) return {};
  std::string rev = ipv4ReverseName(ip);
  if (rev.empty()) return {};

  SOCKET s = createUdpSocket(0, false);
  if (s == INVALID_SOCKET) return {};
  setSocketTimeout(s, timeoutMs, timeoutMs);
  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(5353);
  dst.sin_addr = addr;

  auto query = buildDnsQuery(0x0001, rev, 12 /* PTR */, 0x8001 /* QU | IN */);
  std::string result;
  if (!query.empty() &&
      sendto(s, reinterpret_cast<const char*>(query.data()), static_cast<int>(query.size()), 0,
             reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) > 0) {
    unsigned char buf[2048];
    int n = recvfrom(s, reinterpret_cast<char*>(buf), sizeof(buf), 0, nullptr, nullptr);
    if (n >= 12) result = parseFirstPtrName(buf, static_cast<size_t>(n));
  }
  closesocket(s);
  return result;
}

// 组播 mDNS 服务发现：向 224.0.0.251:5353 发常见服务类型的 PTR 查询，收集各设备响应。
std::map<std::string, LanProbeInfo> mdnsDiscoverAll(DWORD windowMs = 1200) {
  static const char* kServices[] = {
      "_services._dns-sd._udp.local", "_http._tcp.local",          "_ipp._tcp.local",
      "_printer._tcp.local",          "_pdl-datastream._tcp.local", "_scanner._tcp.local",
      "_airplay._tcp.local",          "_raop._tcp.local",           "_googlecast._tcp.local",
      "_hap._tcp.local",              "_airport._tcp.local",        "_sleep-proxy._udp.local",
      "_smb._tcp.local",              "_workstation._tcp.local",    "_device-info._tcp.local",
      "_companion-link._tcp.local",   "_adb._tcp.local"};
  std::map<std::string, LanProbeInfo> result;
  uint16_t qclass = 0x0001;                // IN，多播响应
  SOCKET s = createUdpSocket(5353, true);  // 绑标准端口，才能收到多播响应
  if (s != INVALID_SOCKET) {
    joinMulticastGroup(s, "224.0.0.251");
  } else {
    s = createUdpSocket(0, false);         // 5353 被占用：退化为临时端口 + 请求单播响应
    qclass = 0x8001;
  }
  if (s == INVALID_SOCKET) return result;

  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(5353);
  InetPtonA(AF_INET, "224.0.0.251", &dst.sin_addr);

  uint16_t id = 0x2000;
  for (const char* svc : kServices) {
    auto q = buildDnsQuery(id++, svc, 12 /* PTR */, qclass);
    if (!q.empty()) {
      sendto(s, reinterpret_cast<const char*>(q.data()), static_cast<int>(q.size()), 0,
             reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
    }
  }

  ULONGLONG deadline = GetTickCount64() + windowMs;
  while (GetTickCount64() < deadline) {
    ULONGLONG left = deadline - GetTickCount64();
    DWORD slice = left > 200 ? 200 : static_cast<DWORD>(left);
    setSocketTimeout(s, slice, 200);
    unsigned char buf[4096];
    sockaddr_in from{};
    int fromLen = sizeof(from);
    int n = recvfrom(s, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                     reinterpret_cast<sockaddr*>(&from), &fromLen);
    if (n <= 0) continue;
    if (fromLen != sizeof(from) || from.sin_family != AF_INET) continue;
    std::string ip = ipFromSockaddr(from);
    if (ip.empty()) continue;
    parseMdnsResponse(buf, static_cast<size_t>(n), result[ip]);
  }
  closesocket(s);
  return result;
}

// ---------- SSDP（UPnP 发现） ----------

std::string httpHeaderValue(const std::string& text, const char* name) {
  std::string lowerName = toLowerAscii(name);
  size_t pos = 0;
  while (pos < text.size()) {
    size_t eol = text.find("\r\n", pos);
    if (eol == std::string::npos) eol = text.size();
    std::string line = text.substr(pos, eol - pos);
    pos = eol + 2;
    size_t colon = line.find(':');
    if (colon == std::string::npos) continue;
    if (toLowerAscii(trimAscii(line.substr(0, colon))) == lowerName) {
      return trimAscii(line.substr(colon + 1));
    }
  }
  return {};
}

bool parseHttpUrl(const std::string& url, std::string& host, unsigned short& port, std::string& path) {
  std::string u = url;
  size_t scheme = u.find("://");
  if (scheme != std::string::npos) u = u.substr(scheme + 3);
  size_t slash = u.find('/');
  std::string authority = slash == std::string::npos ? u : u.substr(0, slash);
  path = slash == std::string::npos ? std::string("/") : u.substr(slash);
  size_t colon = authority.find(':');
  if (colon != std::string::npos) {
    host = authority.substr(0, colon);
    long p = std::strtol(authority.c_str() + colon + 1, nullptr, 10);
    if (p > 0 && p <= 65535) port = static_cast<unsigned short>(p);
  } else {
    host = authority;
  }
  return !host.empty();
}

// 简易 HTTP/1.1 GET（明文端口），用于抓取 SSDP 的 LOCATION 设备描述 XML。
std::string httpGetText(const std::string& host, unsigned short port, const std::string& path,
                        DWORD timeoutMs = 900) {
  IN_ADDR addr{};
  if (InetPtonA(AF_INET, host.c_str(), &addr) != 1) return {};
  SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (s == INVALID_SOCKET) return {};
  setSocketTimeout(s, timeoutMs, timeoutMs);
  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(port);
  dst.sin_addr = addr;
  std::string body;
  if (connect(s, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) == 0) {
    std::string req = "GET " + (path.empty() ? std::string("/") : path) + " HTTP/1.1\r\nHost: " +
                      host + "\r\nConnection: close\r\nUser-Agent: LanScan/1.0\r\n\r\n";
    send(s, req.c_str(), static_cast<int>(req.size()), 0);
    std::string resp;
    char buf[2048];
    int n = 0;
    while ((n = recv(s, buf, sizeof(buf), 0)) > 0) {
      resp.append(buf, static_cast<size_t>(n));
      if (resp.size() > 64 * 1024) break;
    }
    size_t sp = resp.find("\r\n\r\n");
    if (sp != std::string::npos) body = resp.substr(sp + 4);
  }
  closesocket(s);
  return body;
}

std::string extractXmlTag(const std::string& xml, const char* tag) {
  std::string open = "<";
  open += tag;
  size_t p = xml.find(open);
  if (p == std::string::npos) return {};
  size_t gt = xml.find('>', p);
  if (gt == std::string::npos) return {};
  std::string close = "</";
  close += tag;
  size_t e = xml.find(close, gt);
  if (e == std::string::npos || e <= gt) return {};
  return trimAscii(xml.substr(gt + 1, e - gt - 1));
}

// 组播 SSDP M-SEARCH，收集 UPnP 设备响应（SERVER / USN / 设备描述 XML）。
std::map<std::string, LanProbeInfo> ssdpDiscoverAll(DWORD windowMs = 1500) {
  std::map<std::string, LanProbeInfo> result;
  SOCKET s = createUdpSocket(0, true);
  if (s == INVALID_SOCKET) return result;

  static const char* kSearch =
      "M-SEARCH * HTTP/1.1\r\n"
      "HOST: 239.255.255.250:1900\r\n"
      "MAN: \"ssdp:discover\"\r\n"
      "MX: 2\r\n"
      "ST: ssdp:all\r\n"
      "\r\n";
  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(1900);
  InetPtonA(AF_INET, "239.255.255.250", &dst.sin_addr);
  for (int i = 0; i < 2; ++i) {  // 连发两次，降低丢包概率
    sendto(s, kSearch, static_cast<int>(std::strlen(kSearch)), 0,
           reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
  }

  int xmlFetched = 0;
  ULONGLONG deadline = GetTickCount64() + windowMs;
  while (GetTickCount64() < deadline) {
    ULONGLONG left = deadline - GetTickCount64();
    DWORD slice = left > 200 ? 200 : static_cast<DWORD>(left);
    setSocketTimeout(s, slice, 200);
    char buf[4096];
    sockaddr_in from{};
    int fromLen = sizeof(from);
    int n = recvfrom(s, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from), &fromLen);
    if (n <= 0) continue;
    std::string ip = ipFromSockaddr(from);
    if (ip.empty()) continue;
    std::string text(buf, static_cast<size_t>(n));
    LanProbeInfo& info = result[ip];
    std::string server = httpHeaderValue(text, "SERVER");
    if (!server.empty() && info.ssdpServer.empty()) info.ssdpServer = server;
    std::string usn = httpHeaderValue(text, "USN");
    if (!usn.empty() && info.ssdpUsn.empty()) info.ssdpUsn = usn;
    std::string st = httpHeaderValue(text, "ST");
    if (!st.empty() && info.ssdpUsn.find(st) == std::string::npos) {
      info.ssdpUsn += info.ssdpUsn.empty() ? st : (" " + st);
    }
    // 抓取设备描述 XML（仅限响应源 IP，最多 8 次，避免拖慢扫描）
    if (info.ssdpFriendlyName.empty() && xmlFetched < 8) {
      std::string loc = httpHeaderValue(text, "LOCATION");
      if (!loc.empty()) {
        std::string host;
        std::string path;
        unsigned short port = 80;
        if (parseHttpUrl(loc, host, port, path) && host == ip) {
          ++xmlFetched;
          std::string xml = httpGetText(host, port, path);
          if (!xml.empty()) {
            info.ssdpFriendlyName = extractXmlTag(xml, "friendlyName");
            info.ssdpModelName = extractXmlTag(xml, "modelName");
          }
        }
      }
    }
  }
  closesocket(s);
  return result;
}

// ---------- NetBIOS 节点状态查询（NBSTAT） ----------

// 解析 NBSTAT 响应：跳过 header 与 question，读 answer 的 RDATA 名字表与末尾 MAC。
bool parseNetbiosResponse(const unsigned char* buf, size_t len, LanProbeInfo& info) {
  if (len < 12) return false;
  auto rd16 = [buf, len](size_t p) -> uint16_t {
    if (p + 1 >= len) return 0;
    return static_cast<uint16_t>((buf[p] << 8) | buf[p + 1]);
  };
  uint16_t qd = rd16(4);
  if (rd16(6) == 0) return false;  // 无 answer
  size_t off = 12;
  for (uint16_t i = 0; i < qd; ++i) {
    size_t next = off;
    dnsReadName(buf, len, off, &next);
    if (next <= off) return false;
    off = next + 4;
    if (off > len) return false;
  }
  size_t next = off;
  dnsReadName(buf, len, off, &next);  // answer 名（通常为压缩指针）
  off = next;
  if (off + 10 > len) return false;
  uint16_t rtype = rd16(off);
  uint16_t rdlen = rd16(off + 8);
  size_t rdata = off + 10;
  if (rtype != 0x0021 || rdlen < 1 || rdata + rdlen > len) return false;

  size_t p = rdata;
  unsigned int numNames = buf[p++];
  std::string first;
  for (unsigned int i = 0; i < numNames && p + 18 <= len; ++i) {
    std::string nm(reinterpret_cast<const char*>(buf + p), 15);
    unsigned char suffix = buf[p + 15];
    unsigned short flags = static_cast<unsigned short>((buf[p + 16] << 8) | buf[p + 17]);
    bool isGroup = (flags & 0x8000) != 0;
    // 取第一个唯一（非组）名字作为计算机名；suffix 0x00=工作站、0x20=文件服务
    if (first.empty() && !isGroup && (suffix == 0x00 || suffix == 0x20)) {
      size_t end = nm.find_last_not_of(' ');
      if (end != std::string::npos) first = nm.substr(0, end + 1);
    }
    p += 18;
  }
  if (!first.empty()) info.netbiosName = first;

  size_t macOff = rdata + rdlen - 6;
  if (macOff >= rdata + 1 && macOff + 6 <= len) {
    const unsigned char* m = buf + macOff;
    bool allZero = true;
    for (int i = 0; i < 6; ++i) {
      if (m[i] != 0) { allZero = false; break; }
    }
    if (!allZero) {
      char mac[18]{};
      std::snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
                    m[0], m[1], m[2], m[3], m[4], m[5]);
      info.netbiosMac = mac;
    }
  }
  return !info.netbiosName.empty() || !info.netbiosMac.empty();
}

// 向 ip:137 发 NBSTAT 查询，取 NetBIOS 计算机名与网卡 MAC。
bool netbiosQuery(const std::string& ip, LanProbeInfo& info, DWORD timeoutMs = 220) {
  IN_ADDR addr{};
  if (InetPtonA(AF_INET, ip.c_str(), &addr) != 1) return false;

  // 报文：header(12) + 通配名 "*"（编码为 CK + 15*AA）(34) + QTYPE 0x0021 + QCLASS 0x0001
  unsigned char req[50] = {0};
  size_t p = 0;
  req[p++] = 0x82;
  req[p++] = 0x1A;  // Transaction ID（任意，取非 0 值）
  req[p++] = 0x00;
  req[p++] = 0x00;  // Flags：查询
  req[p++] = 0x00;
  req[p++] = 0x01;  // QDCOUNT
  req[p++] = 0x00;
  req[p++] = 0x00;  // ANCOUNT
  req[p++] = 0x00;
  req[p++] = 0x00;  // NSCOUNT
  req[p++] = 0x00;
  req[p++] = 0x00;  // ARCOUNT
  req[p++] = 0x20;  // 名字长度 32
  req[p++] = 'C';
  req[p++] = 'K';   // '*'（0x2A）的 NetBIOS 编码
  for (int i = 0; i < 15; ++i) {
    req[p++] = 'A';
    req[p++] = 'A';  // 15 个 0x00 的编码
  }
  req[p++] = 0x00;  // 名字结束
  req[p++] = 0x00;
  req[p++] = 0x21;  // QTYPE = NBSTAT
  req[p++] = 0x00;
  req[p++] = 0x01;  // QCLASS = IN

  SOCKET s = createUdpSocket(0, false);
  if (s == INVALID_SOCKET) return false;
  setSocketTimeout(s, timeoutMs, timeoutMs);
  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(137);
  dst.sin_addr = addr;

  bool ok = false;
  if (sendto(s, reinterpret_cast<const char*>(req), static_cast<int>(p), 0,
             reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) > 0) {
    unsigned char buf[1024];
    int n = recvfrom(s, reinterpret_cast<char*>(buf), sizeof(buf), 0, nullptr, nullptr);
    if (n > 12) ok = parseNetbiosResponse(buf, static_cast<size_t>(n), info);
  }
  closesocket(s);
  return ok;
}

bool nameHasAny(const std::string& lowered, std::initializer_list<const char*> keys) {
  for (const char* k : keys) {
    if (k != nullptr && *k != '\0' && lowered.find(k) != std::string::npos) return true;
  }
  return false;
}

// 取 MAC 的前三个字节（OUI 厂商标识），返回大写无分隔的 6 个十六进制字符，如 "C83A35"。
std::string macOui(const std::string& mac) {
  std::string oui;
  for (char c : mac) {
    if (c == ':' || c == '-' || c == ' ') continue;
    if (oui.size() >= 6) break;
    oui += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  }
  return oui.size() == 6 ? oui : std::string();
}

// 判断 MAC 是否为「本地管理位」地址（首字节第 1 位为 1）。
// 手机 / 平板 / 部分 IoT 开启「私有地址/随机 MAC」后即为该类地址，真实厂商 OUI 被抹掉。
bool isRandomizedMac(const std::string& mac) {
  unsigned int b0 = 0;
  if (mac.size() >= 2 && std::sscanf(mac.c_str(), "%2x", &b0) == 1) {
    return (b0 & 0x02) != 0;
  }
  return false;
}

// OUI 前缀 → {厂商名, 类型倾向} 对照表。厂商数据来自 nmap-mac-prefixes（IEEE 注册表镜像），
// 叠加原内置条目；类型倾向为空表示只报厂商名、不据此判类型。摄像头/打印机/IoT 模组厂商指向性强。
struct OuiInfo { const char* oui; const char* vendor; const char* type; };
const OuiInfo kOuiTable[] = {
    {"00000C", "思科", "交换机"},
    {"000048", "爱普生", "打印机"},
    {"000074", "理光", "打印机"},
    {"000142", "思科", "交换机"},
    {"000143", "思科", "交换机"},
    {"000163", "思科", "交换机"},
    {"000164", "思科", "交换机"},
    {"000196", "思科", "交换机"},
    {"000197", "思科", "交换机"},
    {"0001C7", "思科", "交换机"},
    {"0001C9", "思科", "交换机"},
    {"0001E6", "惠普", ""},
    {"0001E7", "惠普", ""},
    {"000216", "思科", "交换机"},
    {"000217", "思科", "交换机"},
    {"00023D", "思科", "交换机"},
    {"00024A", "思科", "交换机"},
    {"00024B", "思科", "交换机"},
    {"00027D", "思科", "交换机"},
    {"00027E", "思科", "交换机"},
    {"0002A5", "惠普", ""},
    {"0004EA", "惠普", ""},
    {"000802", "惠普", ""},
    {"000883", "惠普", ""},
    {"0008C7", "惠普", ""},
    {"00095B", "网件", "AP/Wi-Fi"},
    {"000A57", "惠普", ""},
    {"000AC2", "烽火", "路由器"},
    {"000AEB", "TP-LINK", "AP/Wi-Fi"},
    {"000B86", "惠普", ""},
    {"000BCD", "惠普", ""},
    {"000C6E", "华硕", "AP/Wi-Fi"},
    {"000D9D", "惠普", ""},
    {"000E7F", "惠普", ""},
    {"000EA6", "华硕", "AP/Wi-Fi"},
    {"000FB5", "网件", "AP/Wi-Fi"},
    {"000FE2", "新华三H3C", "交换机"},
    {"000FE5", "水星", "AP/Wi-Fi"},
    {"00112F", "华硕", "AP/Wi-Fi"},
    {"0011D8", "华硕", "AP/Wi-Fi"},
    {"001346", "D-Link", "AP/Wi-Fi"},
    {"0013D4", "华硕", "AP/Wi-Fi"},
    {"00146C", "网件", "AP/Wi-Fi"},
    {"001478", "TP-LINK", "AP/Wi-Fi"},
    {"0014F2", "思科", "交换机"},
    {"0015E9", "D-Link", "AP/Wi-Fi"},
    {"0015F2", "华硕", "AP/Wi-Fi"},
    {"001731", "华硕", "AP/Wi-Fi"},
    {"00184D", "网件", "AP/Wi-Fi"},
    {"0018F3", "华硕", "AP/Wi-Fi"},
    {"0019E0", "TP-LINK", "AP/Wi-Fi"},
    {"001A2A", "海康威视", "摄像头"},
    {"001A92", "华硕", "AP/Wi-Fi"},
    {"001A95", "海信", "智能设备"},
    {"001B2F", "网件", "AP/Wi-Fi"},
    {"001BFC", "华硕", "AP/Wi-Fi"},
    {"001D0F", "TP-LINK", "AP/Wi-Fi"},
    {"001D60", "华硕", "AP/Wi-Fi"},
    {"001E0E", "爱普生", "打印机"},
    {"001E2A", "网件", "AP/Wi-Fi"},
    {"001E8C", "华硕", "AP/Wi-Fi"},
    {"001EC1", "思科", "交换机"},
    {"001F33", "网件", "AP/Wi-Fi"},
    {"001FC6", "华硕", "AP/Wi-Fi"},
    {"00209F", "水星", "AP/Wi-Fi"},
    {"002127", "TP-LINK", "AP/Wi-Fi"},
    {"002215", "华硕", "AP/Wi-Fi"},
    {"00223F", "网件", "AP/Wi-Fi"},
    {"002354", "华硕", "AP/Wi-Fi"},
    {"002389", "新华三H3C", "交换机"},
    {"0023AB", "思科", "交换机"},
    {"0023CD", "TP-LINK", "AP/Wi-Fi"},
    {"00248C", "华硕", "AP/Wi-Fi"},
    {"0024B2", "网件", "AP/Wi-Fi"},
    {"002586", "TP-LINK", "AP/Wi-Fi"},
    {"00260D", "水星", "AP/Wi-Fi"},
    {"0026AB", "爱普生", "打印机"},
    {"0026F2", "网件", "AP/Wi-Fi"},
    {"002719", "TP-LINK", "AP/Wi-Fi"},
    {"00271C", "水星", "AP/Wi-Fi"},
    {"002FD9", "烽火", "路由器"},
    {"003192", "TP-LINK", "AP/Wi-Fi"},
    {"00408C", "安讯士AXIS", "摄像头"},
    {"004B12", "乐鑫Espressif", "智能设备"},
    {"004BF3", "水星", "AP/Wi-Fi"},
    {"00500F", "思科", "交换机"},
    {"005CC2", "水星", "AP/Wi-Fi"},
    {"005F67", "TP-LINK", "AP/Wi-Fi"},
    {"006762", "烽火", "路由器"},
    {"007007", "乐鑫Espressif", "智能设备"},
    {"007147", "亚马逊", "智能设备"},
    {"008092", "兄弟", "打印机"},
    {"0080B6", "水星", "AP/Wi-Fi"},
    {"008621", "亚马逊", "智能设备"},
    {"00878D", "理光", "打印机"},
    {"008EF2", "网件", "AP/Wi-Fi"},
    {"00904F", "理光", "打印机"},
    {"009EC8", "小米", "手机"},
    {"00B00C", "腾达", "AP/Wi-Fi"},
    {"00BB3A", "亚马逊", "智能设备"},
    {"00BC99", "海康威视", "摄像头"},
    {"00BE9E", "烽火", "路由器"},
    {"00C30A", "小米", "手机"},
    {"00CAE0", "OPPO", "手机"},
    {"00E04C", "瑞昱", "电脑/服务器"},
    {"00E0FC", "华为", "交换机"},
    {"00EC0A", "小米", "手机"},
    {"00F361", "亚马逊", "智能设备"},
    {"00FC8B", "亚马逊", "智能设备"},
    {"040312", "海康威视", "摄像头"},
    {"040F66", "TP-LINK", "AP/Wi-Fi"},
    {"04106B", "小米", "手机"},
    {"0422E7", "烽火", "路由器"},
    {"042405", "OPPO", "手机"},
    {"044BA5", "水星", "AP/Wi-Fi"},
    {"046761", "小米", "手机"},
    {"047A0B", "小米", "手机"},
    {"048308", "乐鑫Espressif", "智能设备"},
    {"049226", "华硕", "AP/Wi-Fi"},
    {"0495E6", "腾达", "AP/Wi-Fi"},
    {"04A151", "网件", "AP/Wi-Fi"},
    {"04A2F3", "烽火", "路由器"},
    {"04AE47", "小米", "手机"},
    {"04B167", "小米", "手机"},
    {"04B247", "乐鑫Espressif", "智能设备"},
    {"04C1B9", "烽火", "路由器"},
    {"04C807", "小米", "手机"},
    {"04C845", "TP-LINK", "AP/Wi-Fi"},
    {"04CF8C", "小米", "手机"},
    {"04D13A", "小米", "手机"},
    {"04DBD9", "OPPO", "手机"},
    {"04E598", "小米", "手机"},
    {"04ECBB", "烽火", "路由器"},
    {"04EECD", "海康威视", "摄像头"},
    {"04F938", "明科", "交换机"},
    {"04F9F8", "TP-LINK", "AP/Wi-Fi"},
    {"08028E", "网件", "AP/Wi-Fi"},
    {"081075", "腾达", "AP/Wi-Fi"},
    {"0812A5", "亚马逊", "智能设备"},
    {"081C6E", "小米", "手机"},
    {"081F71", "TP-LINK", "AP/Wi-Fi"},
    {"082525", "小米", "手机"},
    {"0830CE", "烽火", "路由器"},
    {"0836C9", "网件", "AP/Wi-Fi"},
    {"083A8D", "乐鑫Espressif", "智能设备"},
    {"083AF2", "乐鑫Espressif", "智能设备"},
    {"083BC1", "海康威视", "摄像头"},
    {"0840F3", "腾达", "AP/Wi-Fi"},
    {"0846C7", "烽火", "路由器"},
    {"084ACF", "OPPO", "手机"},
    {"085411", "海康威视", "摄像头"},
    {"085700", "TP-LINK", "AP/Wi-Fi"},
    {"0857FB", "亚马逊", "智能设备"},
    {"085DDD", "水星", "AP/Wi-Fi"},
    {"08674E", "海信", "智能设备"},
    {"086AE5", "亚马逊", "智能设备"},
    {"087458", "烽火", "路由器"},
    {"087C39", "亚马逊", "智能设备"},
    {"08849D", "亚马逊", "智能设备"},
    {"089115", "亚马逊", "智能设备"},
    {"0891A3", "亚马逊", "智能设备"},
    {"089272", "乐鑫Espressif", "智能设备"},
    {"08A189", "海康威视", "摄像头"},
    {"08A6BC", "亚马逊", "智能设备"},
    {"08A6F7", "乐鑫Espressif", "智能设备"},
    {"08B339", "小米", "手机"},
    {"08B61F", "乐鑫Espressif", "智能设备"},
    {"08BA5F", "海信", "智能设备"},
    {"08BD43", "网件", "AP/Wi-Fi"},
    {"08C224", "亚马逊", "智能设备"},
    {"08CC81", "海康威视", "摄像头"},
    {"08D0B7", "海信", "智能设备"},
    {"08D1F9", "乐鑫Espressif", "智能设备"},
    {"08DD03", "OPPO", "手机"},
    {"08EDED", "大华", "摄像头"},
    {"08F9E0", "乐鑫Espressif", "智能设备"},
    {"0C07DF", "小米", "手机"},
    {"0C1DAF", "小米", "手机"},
    {"0C2A86", "烽火", "路由器"},
    {"0C35FE", "烽火", "路由器"},
    {"0C43F9", "亚马逊", "智能设备"},
    {"0C47C9", "亚马逊", "智能设备"},
    {"0C4B54", "TP-LINK", "AP/Wi-Fi"},
    {"0C4EA0", "乐鑫Espressif", "智能设备"},
    {"0C6ABC", "烽火", "路由器"},
    {"0C722C", "TP-LINK", "AP/Wi-Fi"},
    {"0C7474", "烽火", "路由器"},
    {"0C75D2", "海康威视", "摄像头"},
    {"0C8063", "TP-LINK", "AP/Wi-Fi"},
    {"0C8268", "TP-LINK", "AP/Wi-Fi"},
    {"0C8447", "烽火", "路由器"},
    {"0C8509", "腾达", "AP/Wi-Fi"},
    {"0C8B95", "乐鑫Espressif", "智能设备"},
    {"0C938F", "OPPO", "手机"},
    {"0C96CD", "水星", "AP/Wi-Fi"},
    {"0C9838", "小米", "手机"},
    {"0CB815", "乐鑫Espressif", "智能设备"},
    {"0CBD75", "OPPO", "手机"},
    {"0CC6FD", "小米", "手机"},
    {"0CDA41", "新华三H3C", "交换机"},
    {"0CDC7E", "乐鑫Espressif", "智能设备"},
    {"0CDC91", "亚马逊", "智能设备"},
    {"0CEDC8", "小米", "手机"},
    {"0CEE99", "亚马逊", "智能设备"},
    {"0CEF15", "TP-LINK", "AP/Wi-Fi"},
    {"0CF346", "小米", "手机"},
    {"10003B", "乐鑫Espressif", "智能设备"},
    {"10061C", "乐鑫Espressif", "智能设备"},
    {"1009F9", "亚马逊", "智能设备"},
    {"100C6B", "网件", "AP/Wi-Fi"},
    {"1012FB", "海康威视", "摄像头"},
    {"1016B1", "OPPO", "手机"},
    {"1020BA", "乐鑫Espressif", "智能设备"},
    {"1027F5", "TP-LINK", "AP/Wi-Fi"},
    {"102AB3", "小米", "手机"},
    {"10394E", "海信", "智能设备"},
    {"103F44", "小米", "手机"},
    {"1051DB", "乐鑫Espressif", "智能设备"},
    {"10521C", "乐鑫Espressif", "智能设备"},
    {"105A95", "TP-LINK", "AP/Wi-Fi"},
    {"10634B", "水星", "AP/Wi-Fi"},
    {"1091A8", "乐鑫Espressif", "智能设备"},
    {"109693", "亚马逊", "智能设备"},
    {"1097BD", "乐鑫Espressif", "智能设备"},
    {"10AE60", "亚马逊", "智能设备"},
    {"10B41D", "乐鑫Espressif", "智能设备"},
    {"10BDA3", "乐鑫Espressif", "智能设备"},
    {"10BF67", "亚马逊", "智能设备"},
    {"10CE02", "亚马逊", "智能设备"},
    {"10FEED", "TP-LINK", "AP/Wi-Fi"},
    {"140808", "乐鑫Espressif", "智能设备"},
    {"140AC5", "亚马逊", "智能设备"},
    {"142B2F", "乐鑫Espressif", "智能设备"},
    {"142E43", "海信", "智能设备"},
    {"14335C", "乐鑫Espressif", "智能设备"},
    {"1449D4", "小米", "手机"},
    {"146393", "乐鑫Espressif", "智能设备"},
    {"147590", "TP-LINK", "AP/Wi-Fi"},
    {"14A78B", "大华", "摄像头"},
    {"14C19F", "乐鑫Espressif", "智能设备"},
    {"18300C", "海信", "智能设备"},
    {"1868CB", "海康威视", "摄像头"},
    {"188025", "海康威视", "摄像头"},
    {"188B0E", "乐鑫Espressif", "智能设备"},
    {"18C23C", "Aqara绿米", "智能设备"},
    {"1C60DE", "水星", "AP/Wi-Fi"},
    {"1C6932", "海信", "智能设备"},
    {"1C7B23", "海信", "智能设备"},
    {"20BEB4", "海信", "智能设备"},
    {"240F9B", "海康威视", "摄像头"},
    {"2428FD", "海康威视", "摄像头"},
    {"2432AE", "海康威视", "摄像头"},
    {"244845", "海康威视", "摄像头"},
    {"24526A", "大华", "摄像头"},
    {"24698E", "水星", "AP/Wi-Fi"},
    {"24B105", "海康威视", "摄像头"},
    {"24E271", "海信", "智能设备"},
    {"284EE9", "水星", "AP/Wi-Fi"},
    {"2857BE", "海康威视", "摄像头"},
    {"28C68F", "华硕", "AP/Wi-Fi"},
    {"2CA59C", "海康威视", "摄像头"},
    {"2CA7EF", "一加", "手机"},
    {"2CFEE2", "海信", "智能设备"},
    {"30055C", "兄弟", "打印机"},
    {"30BB7D", "一加", "手机"},
    {"30DDAA", "大华", "摄像头"},
    {"340962", "海康威视", "摄像头"},
    {"381A52", "爱普生", "打印机"},
    {"3822D6", "新华三H3C", "交换机"},
    {"386B1C", "水星", "AP/Wi-Fi"},
    {"3891D5", "新华三H3C", "交换机"},
    {"3897D6", "新华三H3C", "交换机"},
    {"389D92", "爱普生", "打印机"},
    {"38AF29", "大华", "摄像头"},
    {"38C497", "海康威视", "摄像头"},
    {"3C1BF8", "海康威视", "摄像头"},
    {"3C8C40", "新华三H3C", "交换机"},
    {"3CDFC9", "大华", "摄像头"},
    {"3CE36B", "大华", "摄像头"},
    {"3CE5A6", "新华三H3C", "交换机"},
    {"3CEF8C", "大华", "摄像头"},
    {"407AA4", "大华", "摄像头"},
    {"40ACBF", "海康威视", "摄像头"},
    {"4419B6", "海康威视", "摄像头"},
    {"4447CC", "海康威视", "摄像头"},
    {"44A56E", "华硕", "AP/Wi-Fi"},
    {"44A642", "海康威视", "摄像头"},
    {"44D244", "爱普生", "打印机"},
    {"44F971", "水星", "AP/Wi-Fi"},
    {"4801C5", "一加", "手机"},
    {"487412", "一加", "手机"},
    {"48785B", "海康威视", "摄像头"},
    {"487ADA", "新华三H3C", "交换机"},
    {"488AD2", "水星", "AP/Wi-Fi"},
    {"48EA63", "宇视", "摄像头"},
    {"4C11BF", "大华", "摄像头"},
    {"4C1F86", "海康威视", "摄像头"},
    {"4C4FEE", "一加", "手机"},
    {"4C62DF", "海康威视", "摄像头"},
    {"4C7766", "水星", "AP/Wi-Fi"},
    {"4C99E8", "大华", "摄像头"},
    {"4CB7E0", "水星", "AP/Wi-Fi"},
    {"4CBD8F", "海康威视", "摄像头"},
    {"500FF5", "腾达", "AP/Wi-Fi"},
    {"502B73", "腾达", "AP/Wi-Fi"},
    {"503AA0", "水星", "AP/Wi-Fi"},
    {"50579C", "爱普生", "打印机"},
    {"50C7BF", "TP-LINK", "AP/Wi-Fi"},
    {"50DA00", "新华三H3C", "交换机"},
    {"54C415", "海康威视", "摄像头"},
    {"54EF44", "Aqara绿米", "智能设备"},
    {"5805D9", "爱普生", "打印机"},
    {"5866BA", "新华三H3C", "交换机"},
    {"586AB1", "新华三H3C", "交换机"},
    {"58D9D5", "腾达", "AP/Wi-Fi"},
    {"5C17CF", "一加", "手机"},
    {"5CDD70", "新华三H3C", "交换机"},
    {"5CF51A", "大华", "摄像头"},
    {"600B03", "新华三H3C", "交换机"},
    {"6032B1", "TP-LINK", "AP/Wi-Fi"},
    {"60DA83", "新华三H3C", "交换机"},
    {"64A2F9", "一加", "手机"},
    {"64C6D2", "爱普生", "打印机"},
    {"64EB8C", "爱普生", "打印机"},
    {"64FD29", "大华", "摄像头"},
    {"6855D4", "爱普生", "打印机"},
    {"6C1C71", "大华", "摄像头"},
    {"6C6016", "一加", "手机"},
    {"6CF17E", "宇视", "摄像头"},
    {"703D15", "新华三H3C", "交换机"},
    {"74C929", "大华", "摄像头"},
    {"78EDBC", "一加", "手机"},
    {"7C7F64", "海康威视", "摄像头"},
    {"7CF0E5", "一加", "手机"},
    {"807B7E", "大华", "摄像头"},
    {"809FE4", "腾达", "AP/Wi-Fi"},
    {"88263F", "宇视", "摄像头"},
    {"8C0528", "腾达", "AP/Wi-Fi"},
    {"8C44BB", "腾达", "AP/Wi-Fi"},
    {"8C64A2", "一加", "手机"},
    {"8CE9B4", "大华", "摄像头"},
    {"9002A9", "大华", "摄像头"},
    {"908D7E", "网件", "AP/Wi-Fi"},
    {"94652D", "一加", "手机"},
    {"946A7C", "一加", "手机"},
    {"9809CF", "一加", "手机"},
    {"984827", "TP-LINK", "AP/Wi-Fi"},
    {"98F9CC", "大华", "摄像头"},
    {"9C1416", "大华", "摄像头"},
    {"9C1463", "大华", "摄像头"},
    {"9CAED3", "爱普生", "打印机"},
    {"A091A2", "一加", "手机"},
    {"A0BD1D", "大华", "摄像头"},
    {"A0F3C1", "TP-LINK", "AP/Wi-Fi"},
    {"A4D73C", "爱普生", "打印机"},
    {"A4EE57", "爱普生", "打印机"},
    {"A8CA87", "大华", "摄像头"},
    {"AC1826", "爱普生", "打印机"},
    {"AC2205", "华硕", "AP/Wi-Fi"},
    {"AC5FEA", "一加", "手机"},
    {"ACCC8E", "安讯士AXIS", "摄像头"},
    {"B0DFC1", "腾达", "AP/Wi-Fi"},
    {"B0E892", "爱普生", "打印机"},
    {"B40F3B", "腾达", "AP/Wi-Fi"},
    {"B44C3B", "大华", "摄像头"},
    {"B83A08", "腾达", "AP/Wi-Fi"},
    {"BC325F", "大华", "摄像头"},
    {"C0395A", "大华", "摄像头"},
    {"C06118", "TP-LINK", "AP/Wi-Fi"},
    {"C0A0BB", "海康威视", "摄像头"},
    {"C42F90", "海康威视", "摄像头"},
    {"C47905", "宇视", "摄像头"},
    {"C4AAC4", "大华", "摄像头"},
    {"C83A35", "腾达", "AP/Wi-Fi"},
    {"C86000", "华硕", "AP/Wi-Fi"},
    {"CC2D21", "腾达", "AP/Wi-Fi"},
    {"D0176A", "华硕", "AP/Wi-Fi"},
    {"D4808B", "爱普生", "打印机"},
    {"D83214", "腾达", "AP/Wi-Fi"},
    {"DC83BF", "爱普生", "打印机"},
    {"DCCD2F", "爱普生", "打印机"},
    {"E0508B", "大华", "摄像头"},
    {"E0BB9E", "爱普生", "打印机"},
    {"E477D4", "乔安", "摄像头"},
    {"E865D4", "腾达", "AP/Wi-Fi"},
    {"EC086B", "TP-LINK", "AP/Wi-Fi"},
    {"EC71DB", "Reolink", "摄像头"},
    {"F4EC38", "TP-LINK", "AP/Wi-Fi"},
    {"F4F26D", "TP-LINK", "AP/Wi-Fi"},
    {"F82551", "爱普生", "打印机"},
    {"F8D027", "爱普生", "打印机"},
    {"FC7516", "网件", "AP/Wi-Fi"},
};

// 返回 {厂商名, 类型倾向}；未命中返回空对。
std::pair<std::string, std::string> lookupOui(const std::string& oui) {
  if (oui.empty()) return {};
  for (const auto& e : kOuiTable) {
    if (oui == e.oui) return {e.vendor, e.type};
  }
  return {};
}

// 取 IPv4 最后一段主机号（如 192.168.2.1 -> 1），非法返回 -1。
int ipv4LastOctet(const std::string& ip) {
  size_t dot = ip.rfind('.');
  if (dot == std::string::npos || dot + 1 >= ip.size()) return -1;
  bool digits = true;
  for (size_t i = dot + 1; i < ip.size(); ++i) {
    if (!std::isdigit(static_cast<unsigned char>(ip[i]))) { digits = false; break; }
  }
  if (!digits) return -1;
  int v = std::atoi(ip.c_str() + dot + 1);
  return (v >= 0 && v <= 255) ? v : -1;
}

// 设备类型归类：输出「路由器 / 交换机 / AP/Wi-Fi / 摄像头 / 手机 / 打印机 / 电脑/服务器 / 智能设备 / 未知」九类。
// 判定顺序：网关 IP → 高置信主动发现证据 → 名称关键字（含 IoT/电视）→ 摄像头/打印机厂商 OUI →
//           专用端口 → 网络设备厂商 OUI → 智能设备厂商 OUI → 电脑端口/OUI → 手机品牌 OUI → 首末地址兜底 → 未知。
// outVendor 回填 OUI 命中的厂商名，供前端展示。
std::string classifyScanDevice(const std::string& ip, const std::string& gateway,
                               const std::string& hostname, const std::string& mac,
                               const LanProbeInfo* probe = nullptr, std::string* outVendor = nullptr) {
  if (outVendor) outVendor->clear();
  // —— 0) 网关地址：最可靠的路由器判据 ——
  if (!gateway.empty() && ip == gateway) return "路由器";

  // 汇总所有来源的名称证据：DNS 反查 + mDNS 主机名 + NetBIOS 计算机名 + SSDP 友好名/型号/USN + mDNS 服务名。
  // 单一来源常为空（家用设备普遍不注册 DNS 反查），合并后按名称判类别的命中率显著提高。
  // 注意：SSDP 的 SERVER 头描述的是操作系统/软件栈（常含 Linux、Windows），不并入关键字，
  // 否则大量基于 Linux 固件的智能设备会被误判成“电脑/服务器”。
  std::string name = toLowerAscii(hostname);
  std::string svc;
  if (probe != nullptr) {
    name += " " + toLowerAscii(probe->mdnsName);
    name += " " + toLowerAscii(probe->netbiosName);
    name += " " + toLowerAscii(probe->ssdpFriendlyName);
    name += " " + toLowerAscii(probe->ssdpModelName);
    name += " " + toLowerAscii(probe->ssdpUsn);
    for (const auto& s : probe->mdnsServices) {
      svc += s;
      svc += ' ';
      name += s;
      name += ' ';
    }
  }

  // —— 0.5) 主动发现得到的高置信类型证据（指向明确者优先于通用名称关键字） ——
  if (name.find("internetgatewaydevice") != std::string::npos) return "路由器";  // UPnP 网关设备
  if (svc.find("_airport") != std::string::npos || svc.find("_sleep-proxy") != std::string::npos)
    return "路由器";                                                             // Apple 基站/睡眠代理
  if (svc.find("_airplay") != std::string::npos || svc.find("_raop") != std::string::npos ||
      svc.find("_googlecast") != std::string::npos || name.find("mediarenderer") != std::string::npos)
    return "智能设备";                                                           // 投屏/音箱/电视盒子（原误判路由器）
  if (svc.find("_ipp") != std::string::npos || svc.find("_printer") != std::string::npos ||
      svc.find("_pdl-datastream") != std::string::npos || svc.find("_scanner") != std::string::npos)
    return "打印机";                                                             // IPP / LPD / 扫描

  // —— 1) 按名称关键字识别 ——
  if (nameHasAny(name, {"router", "gateway", "tp-link", "tplink", "tenda", "mercury",
                        "netgear", "linksys", "dlink", "d-link", "asus", "mi-router",
                        "miwifi", "xiaomi-router", "openwrt", "padavan", "mikrotik",
                        "routeros", "hiwifi", "fast-", "路由", "网关", "光猫", "宽带猫"}))
    return "路由器";
  if (nameHasAny(name, {"switch", "cisco", "h3c", "huawei-switch", "sw-", "-sw",
                        "ethernet-switch", "交换"}))
    return "交换机";
  if (nameHasAny(name, {"access-point", "accesspoint", "access point", "wifi", "wi-fi",
                        "wireless", "wlan", "ssid", "unifi", "mesh", "repeater", "wap",
                        "airport", "ap-", "-ap", "wifi-ap", "无线ap", "无线接入"}))
    return "AP/Wi-Fi";
  if (nameHasAny(name, {"camera", "webcam", "ipc", "nvr", "dvr", "hikvision", "dahua",
                        "reolink", "ezviz", "cctv", "yoosee", "v380", "onvif",
                        "摄像", "监控", "探头", "ip-camera", "ipc-"}))
    return "摄像头";
  if (nameHasAny(name, {"printer", "print-", "-print", "canon", "epson", "brother",
                        "lexmark", "xerox", "ricoh", "kyocera", "hp-", "hpprinter",
                        "mfc-", "laserjet", "打印"}))
    return "打印机";
  if (nameHasAny(name, {"sonos", "chromecast", "googlehome", "google home", "echo-", "alexa",
                        "homekit", "tuya", "smartlife", "aqara", "lumi", "yeelight", "roborock",
                        "dreame", "espressif", "zigbee", "smart-plug", "smartplug", "mi tv",
                        "miot", "电视", "音响", "音箱", "插座", "扫地机", "摄像头盒子"}))
    return "智能设备";
  if (nameHasAny(name, {"bravia", "webos", "tizen", "viera", "vidda", "smarttv", "smart-tv",
                        "smart tv", "androidtv", "android-tv", "fire tv", "ktv", "ledtv"}))
    return "智能设备";
  if (nameHasAny(name, {"iphone", "ipad", "ipod", "android", "smartphone", "phone-",
                        "-phone", "xiaomi", "redmi", "poco", "huawei", "honor", "oppo",
                        "vivo", "realme", "oneplus", "meizu", "galaxy", "pixel-",
                        "手机", "平板"}))
    return "手机";
  if (nameHasAny(name, {"desktop", "laptop", "notebook", "server", "workstation", "macbook",
                        "imac", "thinkpad", "surface", "pc-", "-pc", "windows", "ubuntu",
                        "linux", "debian", "centos", "raspberry", "nuc-", "win-",
                        "电脑", "主机", "服务器"}))
    return "电脑/服务器";

  // —— 2) 指向性最强的摄像头 / 打印机厂商 OUI（优先于通用电脑端口，避免 NVR 开 445 被误判） ——
  const std::string oui = macOui(mac);
  const std::pair<std::string, std::string> ouiHit = lookupOui(oui);
  if (outVendor && !ouiHit.first.empty()) *outVendor = ouiHit.first;
  const std::string vendorType = ouiHit.second;
  if (vendorType == "摄像头" || vendorType == "打印机") return vendorType;

  // —— 3) 主机名/OUI 不足时，按最通用的专用服务端口推断（控制探测数量，避免拖慢扫描） ——
  if (tcpPortOpen(ip, 554) || tcpPortOpen(ip, 37777))
    return "摄像头";                                                             // RTSP / 海康大华私有
  if (tcpPortOpen(ip, 8000) || tcpPortOpen(ip, 34567))
    return "摄像头";                                                             // 常见监控/Onvif 管理端口
  if (tcpPortOpen(ip, 9100) || tcpPortOpen(ip, 631) || tcpPortOpen(ip, 515))
    return "打印机";                                                             // RAW / IPP / LPD

  // —— 3.1) 移动设备特征端口（手机/平板）：iPhone lockdownd 62078、Android ADB 5555 ——
  if (tcpPortOpen(ip, 62078) || tcpPortOpen(ip, 5555))
    return "手机";

  // —— 4) 网络设备厂商 OUI：非网关的家用路由/AP、数通交换机（手机/电脑/IoT 品牌延后判定） ——
  if (vendorType == "交换机" || vendorType == "路由器" || vendorType == "AP/Wi-Fi") return vendorType;

  // —— 4.5) IoT 模组厂商（乐鑫 / 涂鸦 / Aqara / Sonos / Roku 等）→ 智能设备 ——
  if (vendorType == "智能设备") return vendorType;

  // —— 5) 电脑/服务器通用端口 + 网卡芯片厂商 OUI ——
  if (tcpPortOpen(ip, 445) || tcpPortOpen(ip, 3389) || tcpPortOpen(ip, 22))
    return "电脑/服务器";                                                        // SMB / RDP / SSH
  if (vendorType == "电脑/服务器") return vendorType;

  // —— 5.5) 手机品牌 OUI（名称与端口均无证据时的次级判据） ——
  if (vendorType == "手机") return vendorType;

  // —— 6) 网段首/末典型地址兜底为路由器 ——
  // 修正：不再要求系统网关为空；.1/.254 是家用路由器最强先验，即使取不到网关也应命中，
  // 否则真实路由器会因名称/端口/OUI 全无证据而落到“未知”。
  {
    int last = ipv4LastOctet(ip);
    if (last == 1 || last == 254) return "路由器";
  }

  // —— 7) 随机/私有 MAC（多为手机、平板、IoT 的隐私地址）无主机名与端口时无法可靠区分，仍归未知 ——
  (void)isRandomizedMac;
  return "未知";
}

std::vector<AdapterNetInfo> queryAdapters(bool checkGatewayPing = true, bool includeDisconnected = false) {
  std::vector<AdapterNetInfo> out;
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
    if (cur->PhysicalAddressLength == 6) {
      char macBuf[18]{};
      std::snprintf(macBuf, sizeof(macBuf), "%02X:%02X:%02X:%02X:%02X:%02X",
                    cur->PhysicalAddress[0], cur->PhysicalAddress[1], cur->PhysicalAddress[2],
                    cur->PhysicalAddress[3], cur->PhysicalAddress[4], cur->PhysicalAddress[5]);
      info.mac = macBuf;
    }
    info.netType = (cur->IfType == 71) ? "wireless" : (cur->IfType == 6 ? "wired" : "other");
    ULONGLONG sp = cur->ReceiveLinkSpeed > 0 ? cur->ReceiveLinkSpeed : cur->TransmitLinkSpeed;
    if (sp > 0 && sp != (ULONGLONG)-1) info.speedMbps = static_cast<long long>(sp / 1000000ULL);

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

// 记录本机所有活动网卡的 IPv4 子网，用于把扫描到的设备归属到具体网卡。
void fillAdapterSubnets() {
  g_scanAdapterSubnets.clear();
  for (const auto& a : queryAdapters(false)) {
    if (a.ip.empty()) continue;
    uint32_t prefix = (a.prefix < 0 || a.prefix > 32) ? 24u : static_cast<uint32_t>(a.prefix);
    uint32_t mask = prefix >= 32 ? 0xFFFFFFFFu : (prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix)));
    uint32_t net = ipv4ToHostOrder(a.ip) & mask;
    if (net) g_scanAdapterSubnets.push_back({a.name, net, mask});
  }
}

// 解析 netsh interface show interface，得到“接口名 → 是否启用”。解析失败返回空表。
std::map<std::string, bool> queryAdapterAdminStates() {
  std::map<std::string, bool> out;
  std::string text;
  if (!runCmdCaptureUtf8(L"netsh interface show interface", &text, 8000)) return out;
  for (const auto& raw : splitLines(text)) {
    std::string line = trimAscii(raw);
    if (line.empty()) continue;
    std::vector<std::string> cols;
    size_t i = 0;
    while (i < line.size()) {
      while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i]))) ++i;
      size_t start = i;
      while (i < line.size()) {
        if (std::isspace(static_cast<unsigned char>(line[i]))) {
          size_t s2 = i;
          while (s2 < line.size() && std::isspace(static_cast<unsigned char>(line[s2]))) ++s2;
          if (s2 - i >= 2) break;  // 连续 2 个以上空白视为列分隔
          i = s2;
        } else ++i;
      }
      size_t end = i;
      while (end > start && std::isspace(static_cast<unsigned char>(line[end - 1]))) --end;
      if (end > start) cols.push_back(line.substr(start, end - start));
    }
    if (cols.size() < 4) continue;
    std::string st = toLowerAscii(cols[0]);
    bool disabled = st.find("disabled") != std::string::npos || cols[0].find("禁用") != std::string::npos;
    bool enabled = st.find("enabled") != std::string::npos || cols[0].find("启用") != std::string::npos;
    if (!disabled && !enabled) continue;  // 表头或不认识的状态行
    out[trimAscii(cols.back())] = !disabled;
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
  json += ",\"scan_adapter\":\"" + jsonEscape(g_scanAdapterUsed) + "\"";
  json += ",\"status\":\"" + jsonEscape(g_scanStatus) + "\"";
  // 主动发现（mDNS / SSDP / NetBIOS）配置与阶段回显，供前端开关与状态提示使用。
  int winUsed = g_probeWindowUsed.load();
  if (winUsed <= 0) winUsed = g_probeWindowMs.load();
  json += ",\"probe_stage\":\"" + jsonEscape(g_scanProbeStage) + "\"";
  json += ",\"probe_enabled\":" + std::string(g_probeEnabled.load() ? "true" : "false");
  json += ",\"probe_ssdp\":" + std::string(g_probeSsdp.load() ? "true" : "false");
  json += ",\"probe_mdns\":" + std::string(g_probeMdns.load() ? "true" : "false");
  json += ",\"probe_netbios\":" + std::string(g_probeNetbios.load() ? "true" : "false");
  json += ",\"probe_window_ms\":" + std::to_string(winUsed);
  json += ",\"probe_found\":" + std::to_string(g_scanProbeFound.load());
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
            ",\"device_type\":\"" + jsonEscape(it.deviceType) + "\"" +
            ",\"vendor\":\"" + jsonEscape(it.vendor) + "\"" +
            ",\"name_source\":\"" + jsonEscape(it.nameSource) + "\"" +
            ",\"adapter\":\"" + jsonEscape(it.adapter) + "\"}";
  }
  json += "],\"free_ips\":[";
  for (size_t i = 0; i < g_scanFreeIps.size(); ++i) {
    if (i) json += ",";
    json += "\"" + jsonEscape(g_scanFreeIps[i]) + "\"";
  }
  json += "]}";
  return json;
}

// 解析扫描参数中的“高级探测选项”，并写入全局配置：
//   192.168.1.10-80#probe=1;ssdp=1;mdns=1;nb=1;win=1200
// '#' 之前为 IP / 范围主体，'#' 之后为探测开关；未出现的项保持当前值不变。
// 兼容旧调用：不含 '#' 时整串即为主体，探测配置沿用上一次设置。
std::string applyScanProbeOptions(const std::string& spec) {
  size_t hash = spec.find('#');
  if (hash == std::string::npos) return trimAscii(spec);
  std::string target = trimAscii(spec.substr(0, hash));
  std::string opts = spec.substr(hash + 1);
  size_t pos = 0;
  while (pos <= opts.size()) {
    size_t sep = opts.find_first_of(";,&", pos);
    std::string kv = trimAscii(opts.substr(pos, sep == std::string::npos ? std::string::npos : sep - pos));
    if (!kv.empty()) {
      std::string key = kv, val = "1";
      size_t eq = kv.find('=');
      if (eq != std::string::npos) {
        key = trimAscii(kv.substr(0, eq));
        val = trimAscii(kv.substr(eq + 1));
      }
      std::string lk = toLowerAscii(key);
      std::string lv = toLowerAscii(val);
      bool on = !(val == "0" || lv == "false" || lv == "off" || lv == "no");
      if (lk == "probe" || lk == "enable" || lk == "enabled" || lk == "on") {
        g_probeEnabled.store(on);
      } else if (lk == "ssdp") {
        g_probeSsdp.store(on);
      } else if (lk == "mdns") {
        g_probeMdns.store(on);
      } else if (lk == "nb" || lk == "netbios") {
        g_probeNetbios.store(on);
      } else if (lk == "adapter" || lk == "nic") {
        g_scanAdapterName = val;
      } else if (lk == "win" || lk == "window" || lk == "windowms" || lk == "ms") {
        long v = std::strtol(val.c_str(), nullptr, 10);
        if (v < 0) v = 0;
        if (v > 5000) v = 5000;
        g_probeWindowMs.store(static_cast<int>(v));
      }
    }
    if (sep == std::string::npos) break;
    pos = sep + 1;
  }
  return target;
}

void runScanTargetsWorker(const std::vector<std::string>& targets, const std::string& label, const std::string& gateway) {
  std::vector<ScanIpItem> initItems(targets.size());
  for (size_t i = 0; i < targets.size(); ++i) {
    initItems[i].ip = targets[i];
    uint32_t v = ipv4ToHostOrder(targets[i]);
    for (const auto& sn : g_scanAdapterSubnets) {
      if (v && sn.mask && (v & sn.mask) == sn.network) { initItems[i].adapter = sn.name; break; }
    }
  }

  g_scanTotal.store(static_cast<int>(targets.size()));
  g_scanDone.store(0);
  {
    std::lock_guard<std::mutex> lk(g_scanMutex);
    g_scanSubnet = label;
    g_scanItems = std::move(initItems);
    g_scanFreeIps.clear();
    g_scanProbeStage = "idle";
    g_scanStatus = "正在初始化扫描 " + std::to_string(targets.size()) + " 个 IP…";
  }
  g_scanProbeFound.store(0);

  // 主动发现阶段（可开关）：SSDP 与 mDNS 两次组播发现并行执行（各自独立 socket），
  // 设备自报的名称、服务类型与 UPnP 身份在这里一次性收集完，供后续逐 IP 归类使用。
  // 是否执行、以及探测窗口时长，都来自前端“高级探测选项”，缺省为开启 + 1200ms。
  std::map<std::string, LanProbeInfo> ssdpMap;
  std::map<std::string, LanProbeInfo> mdnsMap;
  const bool probeOn = g_probeEnabled.load();
  const bool doSsdp = probeOn && g_probeSsdp.load();
  const bool doMdns = probeOn && g_probeMdns.load();
  const bool doNb = probeOn && g_probeNetbios.load();
  int winMs = g_probeWindowMs.load();
  if (winMs < 0) winMs = 0;
  if (winMs > 5000) winMs = 5000;
  g_probeWindowUsed.store(winMs);
  if (doSsdp || doMdns) {
    {
      std::lock_guard<std::mutex> lk(g_scanMutex);
      g_scanProbeStage = "discovering";
      std::string who = doSsdp ? "SSDP" : "";
      if (doSsdp && doMdns) who += " / ";
      if (doMdns) who += "mDNS";
      if (winMs > 0) {
        g_scanStatus = "正在探测局域网设备（" + who + "，窗口 " + std::to_string(winMs) + "ms）…";
      } else {
        g_scanStatus = "正在探测局域网设备（" + who + "，不等待）…";
      }
    }
    std::thread tSsdp;
    std::thread tMdns;
    if (doSsdp) tSsdp = std::thread([&ssdpMap, winMs]() { ssdpMap = ssdpDiscoverAll(static_cast<DWORD>(winMs)); });
    if (doMdns) tMdns = std::thread([&mdnsMap, winMs]() { mdnsMap = mdnsDiscoverAll(static_cast<DWORD>(winMs)); });
    if (tSsdp.joinable()) tSsdp.join();
    if (tMdns.joinable()) tMdns.join();
    std::map<std::string, bool> found;
    for (const auto& kv : ssdpMap) found[kv.first] = true;
    for (const auto& kv : mdnsMap) found[kv.first] = true;
    g_scanProbeFound.store(static_cast<int>(found.size()));
    std::lock_guard<std::mutex> lk(g_scanMutex);
    g_scanProbeStage = "scanning";
    if (!found.empty()) {
      g_scanStatus = "主动发现 " + std::to_string(found.size()) + " 台设备，开始逐 IP 扫描…";
    } else {
      g_scanStatus = "未发现主动上报设备，开始逐 IP 扫描…";
    }
  } else {
    std::lock_guard<std::mutex> lk(g_scanMutex);
    g_scanProbeStage = "scanning";
    g_scanStatus = "主动发现已关闭，直接并发 Ping 扫描 " + std::to_string(targets.size()) + " 个 IP…";
  }

  std::atomic<size_t> nextIdx{0};
  unsigned int threadCount = (std::min)(static_cast<unsigned int>(targets.size()), 64u);
  if (threadCount == 0) threadCount = 1;
  std::vector<std::thread> pool;
  pool.reserve(threadCount);
  const DWORD kPingTimeout = 300;
  for (unsigned int t = 0; t < threadCount; ++t) {
    pool.emplace_back([&]() {
      HANDLE hIcmp = IcmpCreateFile();
      ULONGLONG lastPush = GetTickCount64();
      while (true) {
        if (g_scanCancel.load()) break;
        size_t i = nextIdx.fetch_add(1);
        if (i >= targets.size()) break;
        const std::string& targetIp = targets[i];
        std::string mac = queryMacForIpv4(targetIp);
        bool isGateway = (!gateway.empty() && targetIp == gateway);
        int rtt = (hIcmp != INVALID_HANDLE_VALUE)
                      ? pingIpv4WithHandle(hIcmp, targetIp, kPingTimeout)
                      : pingIpv4Once(targetIp, kPingTimeout);
        // 网关（路由器）常对局域网 ICMP/ARP 扫描静默或限速，这里以系统网关地址为准强制判活，
        // 避免把真实默认网关误标成空闲 IP。
        bool online = rtt >= 0 || !mac.empty() || isGateway;
        std::string hostname;
        std::string deviceType;
        std::string deviceName;
        std::string vendor;
        std::string nameSource;
        if (online) {
          // 合并该 IP 的主动发现结果（组播阶段已有 + 本次单播探测）
          LanProbeInfo probe;
          auto sit = ssdpMap.find(targetIp);
          if (sit != ssdpMap.end()) mergeProbeInfo(probe, sit->second);
          auto mit = mdnsMap.find(targetIp);
          if (mit != mdnsMap.end()) mergeProbeInfo(probe, mit->second);
          // NetBIOS：取 Windows 计算机名与网卡 MAC（单次超时 220ms，随线程池并发）；
          // 受“高级探测选项”中的 NetBIOS 开关控制，关闭时不发起该查询。
          if (doNb) netbiosQuery(targetIp, probe);
          // 主机名：标准 DNS 反查 → mDNS 反查 → NetBIOS 名，逐级兜底
          hostname = queryHostnameForIpv4(targetIp);
          if (!hostname.empty()) nameSource = "DNS 反查";
          if (hostname.empty()) {
            std::string mdnsHost;
            if (doMdns) mdnsHost = queryMdnsHostnameForIpv4(targetIp);
            if (!mdnsHost.empty()) {
              hostname = mdnsHost;
              nameSource = "mDNS 查询";
              if (probe.mdnsName.empty()) probe.mdnsName = mdnsHost;
            } else if (!probe.netbiosName.empty()) {
              hostname = probe.netbiosName;
              nameSource = "NetBIOS 查询";
            }
          }
          // MAC：ARP 取不到时用 NetBIOS 返回的网卡地址补充
          if (mac.empty() && !probe.netbiosMac.empty()) mac = probe.netbiosMac;
          // SSDP/组播阶段拿到的设备自报名称作为最后兜底
          if (hostname.empty()) {
            if (!probe.ssdpFriendlyName.empty()) { hostname = probe.ssdpFriendlyName; nameSource = "SSDP 设备上报"; }
            else if (!probe.mdnsName.empty()) { hostname = probe.mdnsName; nameSource = "mDNS 服务公告"; }
          }
          deviceType = classifyScanDevice(targetIp, gateway, hostname, mac, &probe, &vendor);
          if (isGateway && deviceType == "未知") deviceType = "路由器";
          deviceName = !hostname.empty() ? hostname : deviceType;
        }
        ULONGLONG now = GetTickCount64();
        {
          std::lock_guard<std::mutex> lk(g_scanMutex);
          if (i < g_scanItems.size()) {
            ScanIpItem& slot = g_scanItems[i];
            slot.rttMs = rtt;
            slot.alive = online;
            slot.state = online ? 1 : 2;
            slot.mac = std::move(mac);
            slot.hostname = std::move(hostname);
            slot.deviceName = std::move(deviceName);
            slot.deviceType = std::move(deviceType);
            slot.vendor = std::move(vendor);
            slot.nameSource = std::move(nameSource);
          }
          int d = g_scanDone.fetch_add(1) + 1;
          if (d % 8 == 0 || d == static_cast<int>(targets.size()) || now - lastPush >= 100) {
            lastPush = now;
            g_scanStatus = "正在扫描 " + label + "（" + std::to_string(d) + "/" + std::to_string(targets.size()) + "）";
          }
        }
      }
      if (hIcmp != INVALID_HANDLE_VALUE) IcmpCloseHandle(hIcmp);
    });
  }
  for (auto& th : pool) th.join();

  std::vector<std::string> freeIps;
  {
    std::lock_guard<std::mutex> lk(g_scanMutex);
    for (const auto& it : g_scanItems) {
      if (it.state == 2) freeIps.push_back(it.ip);
    }
    g_scanFreeIps = std::move(freeIps);
    g_scanProbeStage = "done";
    int probed = g_scanProbeFound.load();
    if (g_scanCancel.load()) {
      g_scanStatus = "扫描已取消";
    } else if (probed > 0) {
      g_scanStatus = "扫描完成（主动发现 " + std::to_string(probed) + " 台设备）";
    } else {
      g_scanStatus = "扫描完成";
    }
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
  fillAdapterSubnets();
  g_scanAdapterUsed.clear();
  auto adapters = queryAdapters(false);
  std::string localIp;
  std::string gatewayIp;
  const std::string wantAdapter = trimAscii(g_scanAdapterName);
  if (!wantAdapter.empty()) {
    // 前端指定了扫描来源网卡（扫描参数 adapter=名称）：按该网卡的 IPv4/前缀/网关组网段
    const std::string wantLow = toLowerAscii(wantAdapter);
    for (const auto& a : adapters) {
      const std::string nLow = toLowerAscii(a.name);
      if (nLow == wantLow || nLow.find(wantLow) != std::string::npos || wantLow.find(nLow) != std::string::npos) {
        localIp = a.ip;
        gatewayIp = a.gateway;
        g_scanAdapterUsed = a.name;
        break;
      }
    }
    if (localIp.empty()) {
      g_scanRunning.store(false);
      g_scanAdapterName.clear();
      return "{\"ok\":false,\"error\":\"未找到可用网卡 " + jsonEscape(wantAdapter) + "（可能已禁用或暂无 IPv4 地址）\"}";
    }
  } else {
    for (const auto& a : adapters) {
      if (a.isDefault && !a.ip.empty()) { localIp = a.ip; gatewayIp = a.gateway; g_scanAdapterUsed = a.name; break; }
    }
    if (localIp.empty() && !adapters.empty()) {
      localIp = adapters[0].ip;
      gatewayIp = adapters[0].gateway;
      g_scanAdapterUsed = adapters[0].name;
    }
  }
  if (localIp.empty()) {
    g_scanRunning.store(false);
    g_scanAdapterUsed.clear();
    return "{\"ok\":false,\"error\":\"未检测到活动 IPv4 网卡\"}";
  }
  uint32_t hostIp = ipv4ToHostOrder(localIp);
  int prefix = -1;
  for (const auto& a : adapters) {
    if (a.ip == localIp) { prefix = a.prefix; break; }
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
  // 系统取不到网关时（极少数网卡/虚拟化环境），用本网段首个可用地址作推断网关，
  // 使常见的 .1 路由器即使静默也能被标记在线并归类为路由器。
  if (gatewayIp.empty() && prefix < 31) {
    gatewayIp = hostOrderToIpv4(network + 1);
  }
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
  // 若参数中携带探测选项（形如 ...#probe=1;mdns=0;win=800），先剥离并写入全局配置。
  const std::string scanSpec = applyScanProbeOptions(targetsSpec);
  g_scanAdapterUsed.clear();
  fillAdapterSubnets();
  std::vector<std::string> targets;
  size_t pos = 0;
  while (pos < scanSpec.size()) {
    size_t comma = scanSpec.find_first_of(",;\n\r", pos);
    std::string tok = trimAscii(scanSpec.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos));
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
  // 修正：自定义范围扫描此前不补网关兜底，一旦默认网卡取不到网关（多网卡/虚拟网卡/无默认网关），
  // 真实路由器既不会命中“网关==IP”判据，也会因 ICMP/ARP 静默被误判成“空闲 IP”，从而从列表消失。
  // 这里按范围推断网关（优先最后一段为 1，其次组内最小地址），并确保它在扫描列表内以强制判活。
  if (gatewayIp.empty() && !targets.empty()) {
    std::string inferred;
    uint32_t inferredVal = 0;
    for (const auto& t : targets) {
      if (ipv4LastOctet(t) == 1) {
        uint32_t v = ipv4ToHostOrder(t);
        if (inferred.empty() || v < inferredVal) { inferred = t; inferredVal = v; }
      }
    }
    if (inferred.empty()) {
      for (const auto& t : targets) {
        uint32_t v = ipv4ToHostOrder(t);
        if (v == 0) continue;
        if (inferred.empty() || v < inferredVal) { inferred = t; inferredVal = v; }
      }
    }
    gatewayIp = inferred;
    if (!gatewayIp.empty()) {
      bool present = false;
      for (const auto& t : targets) { if (t == gatewayIp) { present = true; break; } }
      if (!present) targets.push_back(gatewayIp);
    }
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
  auto adapters = queryAdapters(false, true);
  const auto adminStates = queryAdapterAdminStates();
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
            ",\"mac\":\"" + jsonEscape(a.mac) + "\",\"type\":\"" + jsonEscape(a.netType) +
            "\",\"speed_mbps\":" + std::to_string(a.speedMbps) +
            ",\"admin_up\":" + ((adminStates.count(a.name) ? adminStates.at(a.name) : a.connected) ? "true" : "false") +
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
    std::wstring wTask = utf8ToWide(id);
    if (wTask.empty()) return "{\"ok\":false,\"error\":\"无效的计划任务路径\"}";

    std::string comErr = setScheduledTaskEnabledCom(wTask, enabled);
    if (comErr.empty()) return "{\"ok\":true}";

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
  // 探测选项（mDNS/SSDP/NetBIOS 开关与窗口）随扫描参数以 '#' 传入，这里统一剥离并写入配置。
  std::string t = applyScanProbeOptions(targetsSpec);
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

std::string setAdapterStateJson(const std::string& adapter, bool enable) {
  std::string name = trimAscii(adapter);
  if (name.empty()) return "{\"ok\":false,\"error\":\"请选择网卡\"}";
  std::wstring wName = utf8ToWide(name);
  std::string outText;
  DWORD exitCode = 1;
  std::wstring cmd = L"netsh interface set interface name=\"" + wName + L"\" admin=" + (enable ? L"enabled" : L"disabled");
  bool done = runCmdCaptureUtf8(cmd, &outText, 12000, &exitCode);
  if (!done) {
    std::wstring cmd2 = L"netsh interface set interface \"" + wName + L"\" " + (enable ? L"enable" : L"disable");
    done = runCmdCaptureUtf8(cmd2, &outText, 12000, &exitCode);
  }
  if (!done) {
    std::string err = trimAscii(outText);
    if (err.empty()) err = enable ? "启用网卡失败" : "禁用网卡失败";
    return "{\"ok\":false,\"error\":\"" + jsonEscape(err) + "（启用/禁用网卡需要管理员权限）\"}";
  }
  return std::string("{\"ok\":true,\"message\":\"") + (enable ? "已启用网卡 " : "已禁用网卡 ") + jsonEscape(name) + "\"}";
}

std::string renewAdapterIpJson(const std::string& adapter) {
  std::string name = trimAscii(adapter);
  if (name.empty()) return "{\"ok\":false,\"error\":\"请选择网卡\"}";
  std::wstring wName = utf8ToWide(name);
  std::string outText;
  runCmdCaptureUtf8(L"ipconfig /release \"" + wName + L"\"", &outText, 20000);  // 静态地址会失败，可忽略
  bool renewOk = runCmdCaptureUtf8(L"ipconfig /renew \"" + wName + L"\"", &outText, 30000);
  if (!renewOk) {
    std::string err = trimAscii(outText);
    if (err.empty()) err = "更新 IP 地址失败";
    return "{\"ok\":false,\"error\":\"" + jsonEscape(err) + "（静态配置的网卡无法更新，操作需要管理员权限）\"}";
  }
  return "{\"ok\":true,\"message\":\"已向 DHCP 服务器重新申请 IP 地址\"}";
}