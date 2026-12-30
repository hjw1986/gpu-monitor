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
#include <tlhelp32.h>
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
#include <utility>
#include <vector>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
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
std::string g_scanSourceIpUsed; // 本轮实际使用的本机 IPv4，供状态回显
struct AdapterSubnet { std::string name; uint32_t network; uint32_t mask; };
std::vector<AdapterSubnet> g_scanAdapterSubnets;
std::vector<ScanIpItem> g_scanItems;
std::vector<std::string> g_scanFreeIps;

// ===== 主动发现（mDNS / SSDP / NetBIOS）可配置开关 =====
std::atomic<bool> g_probeEnabled{true};
std::atomic<bool> g_probeSsdp{true};
std::atomic<bool> g_probeMdns{true};
std::atomic<bool> g_probeNetbios{true};
std::atomic<int>  g_probeWindowMs{1200};
std::atomic<int>  g_probeWindowUsed{0};
std::atomic<int>  g_scanProbeFound{0};
std::string g_scanProbeStage;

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
  std::string netType = "other";
  long long speedMbps = 0;
  bool adminUp = true;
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

bool tcpPortOpen(const std::string& ip, unsigned short port, DWORD timeoutMs = 85) {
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

struct LanProbeInfo {
  std::string mdnsName;
  std::vector<std::string> mdnsServices;
  std::string ssdpServer;
  std::string ssdpUsn;
  std::string ssdpFriendlyName;
  std::string ssdpModelName;
  std::string netbiosName;
  std::string netbiosMac;
};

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
      if (target >= cursor) break;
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
  q.push_back(0x00); q.push_back(0x00);
  q.push_back(0x00); q.push_back(0x01);
  q.push_back(0x00); q.push_back(0x00);
  q.push_back(0x00); q.push_back(0x00);
  q.push_back(0x00); q.push_back(0x00);
  if (!dnsEncodeName(name, q)) return {};
  q.push_back(static_cast<unsigned char>(qtype >> 8));
  q.push_back(static_cast<unsigned char>(qtype & 0xFF));
  q.push_back(static_cast<unsigned char>(qclass >> 8));
  q.push_back(static_cast<unsigned char>(qclass & 0xFF));
  return q;
}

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

void parseMdnsResponse(const unsigned char* buf, size_t len, LanProbeInfo& info) {
  forEachDnsRecord(buf, len,
                   [&info](const unsigned char* b, size_t l, const std::string& rname,
                           uint16_t rtype, size_t rdata, uint16_t rdlen) {
                     (void)rname;
                     if (rtype == 12 && rdlen > 0) {
                       size_t nr = rdata;
                       std::string ptr = dnsReadName(b, l, rdata, &nr);
                       if (ptr.empty()) return;
                       std::string low = toLowerAscii(ptr);
                       for (const auto& d : info.mdnsServices) {
                         if (d == low) return;
                       }
                       info.mdnsServices.push_back(low);
                     } else if (rtype == 33 && rdlen >= 7) {
                       size_t nr = rdata + 6;
                       std::string target = dnsReadName(b, l, rdata + 6, &nr);
                       if (!target.empty() && endsWithLower(target, ".local") && info.mdnsName.empty()) {
                         info.mdnsName = target;
                       }
                     } else if (rtype == 16) {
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

std::string ipv4ReverseName(const std::string& ip) {
  IN_ADDR addr{};
  if (InetPtonA(AF_INET, ip.c_str(), &addr) != 1) return {};
  const unsigned char* b = reinterpret_cast<const unsigned char*>(&addr.s_addr);
  char rev[64]{};
  std::snprintf(rev, sizeof(rev), "%u.%u.%u.%u.in-addr.arpa", b[0], b[1], b[2], b[3]);
  return rev;
}

std::string queryMdnsHostnameForIpv4(const std::string& ip, DWORD timeoutMs = 200) {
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

  auto query = buildDnsQuery(0x0001, rev, 12, 0x8001);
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

std::map<std::string, LanProbeInfo> mdnsDiscoverAll(DWORD windowMs = 1200) {
  static const char* kServices[] = {
      "_services._dns-sd._udp.local", "_http._tcp.local",          "_ipp._tcp.local",
      "_printer._tcp.local",          "_pdl-datastream._tcp.local", "_scanner._tcp.local",
      "_airplay._tcp.local",          "_raop._tcp.local",           "_googlecast._tcp.local",
      "_hap._tcp.local",              "_airport._tcp.local",        "_sleep-proxy._udp.local",
      "_smb._tcp.local",              "_workstation._tcp.local",    "_device-info._tcp.local",
      "_companion-link._tcp.local",   "_adb._tcp.local"};
  std::map<std::string, LanProbeInfo> result;
  uint16_t qclass = 0x0001;
  SOCKET s = createUdpSocket(5353, true);
  if (s != INVALID_SOCKET) {
    joinMulticastGroup(s, "224.0.0.251");
  } else {
    s = createUdpSocket(0, false);
    qclass = 0x8001;
  }
  if (s == INVALID_SOCKET) return result;

  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(5353);
  InetPtonA(AF_INET, "224.0.0.251", &dst.sin_addr);

  uint16_t id = 0x2000;
  for (const char* svc : kServices) {
    auto q = buildDnsQuery(id++, svc, 12, qclass);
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

std::string httpGetText(const std::string& host, unsigned short port, const std::string& path,
                        DWORD timeoutMs = 450) {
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
  for (int i = 0; i < 2; ++i) {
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
    if (info.ssdpFriendlyName.empty() && xmlFetched < 8) {
      std::string loc = httpHeaderValue(text, "LOCATION");
      if (!loc.empty()) {
        std::string host;
        std::string path;
        unsigned short port = 80;
        if (parseHttpUrl(loc, host, port, path) && host == ip) {
          ++xmlFetched;
          std::string xml = httpGetText(host, port, path, 450);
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

bool parseNetbiosResponse(const unsigned char* buf, size_t len, LanProbeInfo& info) {
  if (len < 12) return false;
  auto rd16 = [buf, len](size_t p) -> uint16_t {
    if (p + 1 >= len) return 0;
    return static_cast<uint16_t>((buf[p] << 8) | buf[p + 1]);
  };
  uint16_t qd = rd16(4);
  if (rd16(6) == 0) return false;
  size_t off = 12;
  for (uint16_t i = 0; i < qd; ++i) {
    size_t next = off;
    dnsReadName(buf, len, off, &next);
    if (next <= off) return false;
    off = next + 4;
    if (off > len) return false;
  }
  size_t next = off;
  dnsReadName(buf, len, off, &next);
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

bool netbiosQuery(const std::string& ip, LanProbeInfo& info, DWORD timeoutMs = 180) {
  IN_ADDR addr{};
  if (InetPtonA(AF_INET, ip.c_str(), &addr) != 1) return false;

  unsigned char req[50] = {0};
  size_t p = 0;
  req[p++] = 0x82; req[p++] = 0x1A;
  req[p++] = 0x00; req[p++] = 0x00;
  req[p++] = 0x00; req[p++] = 0x01;
  req[p++] = 0x00; req[p++] = 0x00;
  req[p++] = 0x00; req[p++] = 0x00;
  req[p++] = 0x00; req[p++] = 0x00;
  req[p++] = 0x20; req[p++] = 'C'; req[p++] = 'K';
  for (int i = 0; i < 15; ++i) { req[p++] = 'A'; req[p++] = 'A'; }
  req[p++] = 0x00;
  req[p++] = 0x00; req[p++] = 0x21;
  req[p++] = 0x00; req[p++] = 0x01;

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

std::string macOui(const std::string& mac) {
  std::string oui;
  for (char c : mac) {
    if (c == ':' || c == '-' || c == ' ') continue;
    if (oui.size() >= 6) break;
    oui += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  }
  return oui.size() == 6 ? oui : std::string();
}

bool isRandomizedMac(const std::string& mac) {
  unsigned int b0 = 0;
  if (mac.size() >= 2 && std::sscanf(mac.c_str(), "%2x", &b0) == 1) {
    return (b0 & 0x02) != 0;
  }
  return false;
}

struct OuiInfo { const char* oui; const char* vendor; const char* type; };
const OuiInfo kOuiTable[] = {
    {"00000C", "思科", "交换机"}, {"000048", "爱普生", "打印机"}, {"000074", "理光", "打印机"},
    {"000142", "思科", "交换机"}, {"0001E6", "惠普", "打印机"}, {"00095B", "网件", "AP/Wi-Fi"},
    {"000AC2", "烽火", "路由器"}, {"000AEB", "TP-LINK", "AP/Wi-Fi"}, {"000FE2", "新华三H3C", "交换机"},
    {"000FE5", "水星", "AP/Wi-Fi"}, {"001132", "群晖NAS", "电脑/服务器"}, {"001122", "群晖NAS", "电脑/服务器"},
    {"245EBE", "威联通QNAP", "电脑/服务器"}, {"001478", "TP-LINK", "AP/Wi-Fi"}, {"001A2A", "海康威视", "摄像头"},
    {"001E0E", "爱普生", "打印机"}, {"00408C", "安讯士AXIS", "摄像头"}, {"004B12", "乐鑫Espressif", "智能设备"},
    {"007007", "乐鑫Espressif", "智能设备"}, {"008092", "兄弟", "打印机"}, {"009EC8", "小米", "手机"},
    {"640980", "小米", "手机"}, {"F8A45F", "小米", "手机"}, {"00B00C", "腾达", "AP/Wi-Fi"},
    {"00BC99", "海康威视", "摄像头"}, {"C056E3", "海康威视", "摄像头"}, {"00E0FC", "华为", "交换机"},
    {"08EDED", "大华", "摄像头"}, {"14A78B", "大华", "摄像头"}, {"E0508B", "大华", "摄像头"},
    {"18C23C", "Aqara绿米", "智能设备"}, {"240F9B", "海康威视", "摄像头"}, {"28C68F", "华硕", "AP/Wi-Fi"},
    {"30055C", "兄弟", "打印机"}, {"48EA63", "宇视", "摄像头"}, {"50C7BF", "TP-LINK", "AP/Wi-Fi"},
    {"54EF44", "Aqara绿米", "智能设备"}, {"6032B1", "TP-LINK", "AP/Wi-Fi"}, {"7483C2", "Ubiquiti", "AP/Wi-Fi"},
    {"A0F3C1", "TP-LINK", "AP/Wi-Fi"}, {"A4C138", "涂鸦Tuya", "智能设备"}, {"D81F12", "涂鸦Tuya", "智能设备"},
    {"ACCC8E", "安讯士AXIS", "摄像头"}, {"B827EB", "树莓派", "电脑/服务器"}, {"DCA632", "树莓派", "电脑/服务器"},
    {"D83ADD", "树莓派", "电脑/服务器"}, {"E45F01", "树莓派", "电脑/服务器"}, {"C83A35", "腾达", "AP/Wi-Fi"},
    {"D89EF3", "华硕", "AP/Wi-Fi"}, {"E43883", "Ubiquiti", "AP/Wi-Fi"}, {"EC71DB", "Reolink", "摄像头"},
    {"F09FC2", "Ubiquiti", "AP/Wi-Fi"}, {"F4EC38", "TP-LINK", "AP/Wi-Fi"}, {"FC3497", "华硕", "AP/Wi-Fi"},
};

std::pair<std::string, std::string> lookupOui(const std::string& oui) {
  if (oui.empty()) return {};
  for (const auto& e : kOuiTable) {
    if (oui == e.oui) return {e.vendor, e.type};
  }
  return {};
}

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

bool isPureIpv4OrHost(const std::string& s) {
  if (s.empty()) return true;
  if (isValidIpv4(s)) return true;
  std::string low = toLowerAscii(s);
  return low == "localhost" || low == "localhost.localdomain" || low == "workgroup" || low == "mshome";
}

std::string sanitizeDeviceLabel(const std::string& raw) {
  std::string s = trimAscii(raw);
  if (s.empty()) return {};
  static const char* kSuffixes[] = {
      ".local.", ".local", ".lan", ".home", ".arpa", ".internal"
  };
  std::string low = toLowerAscii(s);
  for (const char* suf : kSuffixes) {
    size_t sl = std::strlen(suf);
    if (low.size() > sl && low.compare(low.size() - sl, sl, suf) == 0) {
      s.erase(s.size() - sl);
      s = trimAscii(s);
      break;
    }
  }
  if (isPureIpv4OrHost(s)) return {};
  return s;
}

bool isGenericProbeName(const std::string& name) {
  std::string low = toLowerAscii(trimAscii(name));
  if (low.empty()) return true;
  return nameHasAny(low, {
      "generic", "unknown", "device", "dlna", "upnp", "mediarenderer",
      "basic device", "igd", "internet gateway device", "workgroup"
  });
}

struct NamePick {
  std::string name;
  std::string source;
};

NamePick pickBestDeviceName(const std::string& dnsHost,
                              const LanProbeInfo& probe,
                              const std::string& vendor,
                              const std::string& deviceType) {
  auto tryCandidate = [](const std::string& raw, const std::string& src, NamePick& out) -> bool {
    std::string clean = sanitizeDeviceLabel(raw);
    if (clean.empty() || isGenericProbeName(clean)) return false;
    out.name = clean;
    out.source = src;
    return true;
  };

  NamePick picked;
  if (tryCandidate(probe.ssdpFriendlyName, "SSDP 设备上报", picked)) return picked;
  if (tryCandidate(probe.ssdpModelName, "SSDP 型号", picked)) return picked;
  if (tryCandidate(probe.mdnsName, "mDNS 服务公告", picked)) return picked;
  if (tryCandidate(probe.netbiosName, "NetBIOS 查询", picked)) return picked;
  if (tryCandidate(dnsHost, "DNS 反查", picked)) return picked;

  if (!vendor.empty() && !deviceType.empty() && deviceType != "未知") {
    picked.name = vendor + " " + deviceType;
    picked.source = "MAC OUI";
    return picked;
  }
  if (!deviceType.empty() && deviceType != "未知") {
    picked.name = deviceType;
    picked.source = "特征推断";
    return picked;
  }
  return {};
}

std::string classifyScanDevice(const std::string& ip, const std::string& gateway,
                               const std::string& hostname, const std::string& mac,
                               const LanProbeInfo* probe, bool allowPortProbe,
                               std::string* outVendor) {
  if (outVendor) outVendor->clear();

  std::string name = toLowerAscii(hostname);
  std::string svc;
  if (probe != nullptr) {
    name += " " + toLowerAscii(probe->mdnsName);
    name += " " + toLowerAscii(probe->netbiosName);
    name += " " + toLowerAscii(probe->ssdpFriendlyName);
    name += " " + toLowerAscii(probe->ssdpModelName);
    name += " " + toLowerAscii(probe->ssdpUsn);
    for (const auto& s : probe->mdnsServices) {
      svc += s; svc += ' ';
      name += s; name += ' ';
    }
  }

  if (name.find("internetgatewaydevice") != std::string::npos) return "路由器";
  if (svc.find("_airport") != std::string::npos || svc.find("_sleep-proxy") != std::string::npos) return "路由器";
  if (svc.find("_ipp") != std::string::npos || svc.find("_printer") != std::string::npos ||
      svc.find("_pdl-datastream") != std::string::npos || svc.find("_scanner") != std::string::npos) return "打印机";
  if (svc.find("_airplay") != std::string::npos || svc.find("_raop") != std::string::npos ||
      svc.find("_googlecast") != std::string::npos || name.find("mediarenderer") != std::string::npos) return "智能设备";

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
  if (nameHasAny(name, {"synology", "qnap", "fnnas", "fnos", "unraid", "truenas", "nas-",
                        "diskstation", "rackstation"}))
    return "电脑/服务器";
  if (nameHasAny(name, {"sonos", "chromecast", "googlehome", "google home", "echo-", "alexa",
                        "homekit", "tuya", "smartlife", "aqara", "lumi", "yeelight", "roborock",
                        "dreame", "espressif", "zigbee", "smart-plug", "smartplug", "mi tv",
                        "miot", "电视", "音响", "音箱", "插座", "扫地机", "摄像头盒子",
                        "bravia", "webos", "tizen", "viera", "vidda", "smarttv", "smart-tv"}))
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

  const std::string oui = macOui(mac);
  const std::pair<std::string, std::string> ouiHit = lookupOui(oui);
  if (outVendor && !ouiHit.first.empty()) *outVendor = ouiHit.first;
  const std::string vendorType = ouiHit.second;
  if (!vendorType.empty()) return vendorType;

  if (allowPortProbe) {
    const DWORD kPortMs = 85;
    if (tcpPortOpen(ip, 554, kPortMs) || tcpPortOpen(ip, 37777, kPortMs) ||
        tcpPortOpen(ip, 8000, kPortMs) || tcpPortOpen(ip, 34567, kPortMs))
      return "摄像头";
    if (tcpPortOpen(ip, 9100, kPortMs) || tcpPortOpen(ip, 631, kPortMs) || tcpPortOpen(ip, 515, kPortMs))
      return "打印机";
    if (tcpPortOpen(ip, 62078, kPortMs) || tcpPortOpen(ip, 5555, kPortMs))
      return "手机";
    if (tcpPortOpen(ip, 445, kPortMs) || tcpPortOpen(ip, 3389, kPortMs) ||
        tcpPortOpen(ip, 135, kPortMs) || tcpPortOpen(ip, 139, kPortMs) ||
        tcpPortOpen(ip, 22, kPortMs))
      return "电脑/服务器";
  }

  if (!gateway.empty() && ip == gateway) return "路由器";
  int last = ipv4LastOctet(ip);
  if (last == 1 || last == 254) return "路由器";
  // 仅靠随机/本地管理 MAC（0x02 位）不能断定是手机（Windows 网卡、虚拟机、公司 PC 也会置位），
  // 若前面有 NetBIOS 主机名响应则优先归为电脑/服务器，否则返回未知。
  if (probe && !sanitizeDeviceLabel(probe->netbiosName).empty()) return "电脑/服务器";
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

bool resolveSelectedAdapter(const std::vector<AdapterNetInfo>& adapters, AdapterNetInfo& outAdp) {
  const std::string wantAdapter = trimAscii(g_scanAdapterName);
  if (!wantAdapter.empty()) {
    const std::string wantLow = toLowerAscii(wantAdapter);
    for (const auto& a : adapters) {
      if (toLowerAscii(a.name) == wantLow && !a.ip.empty()) { outAdp = a; return true; }
    }
    for (const auto& a : adapters) {
      const std::string nLow = toLowerAscii(a.name);
      if ((nLow.find(wantLow) != std::string::npos || wantLow.find(nLow) != std::string::npos) && !a.ip.empty()) {
        outAdp = a;
        return true;
      }
    }
    return false;
  }
  for (const auto& a : adapters) {
    if (a.isDefault && !a.ip.empty()) { outAdp = a; return true; }
  }
  for (const auto& a : adapters) {
    if (a.connected && !a.ip.empty()) { outAdp = a; return true; }
  }
  for (const auto& a : adapters) {
    if (!a.ip.empty()) { outAdp = a; return true; }
  }
  return false;
}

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
          if (s2 - i >= 2) break;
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
    if (!disabled && !enabled) continue;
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
  json += ",\"scan_ip\":\"" + jsonEscape(g_scanSourceIpUsed) + "\"";
  json += ",\"status\":\"" + jsonEscape(g_scanStatus) + "\"";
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

std::string applyScanProbeOptions(const std::string& spec) {
  size_t hash = spec.find('#');
  std::string target = (hash == std::string::npos) ? trimAscii(spec) : trimAscii(spec.substr(0, hash));
  std::string opts;
  if (hash != std::string::npos) opts = spec.substr(hash + 1);

  auto parseKvList = [&](const std::string& s) {
    size_t pos = 0;
    while (pos <= s.size()) {
      size_t sep = s.find_first_of(";,&", pos);
      std::string kv = trimAscii(s.substr(pos, sep == std::string::npos ? std::string::npos : sep - pos));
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
  };

  if (!opts.empty()) parseKvList(opts);
  size_t q = target.find('?');
  if (q != std::string::npos) {
    parseKvList(target.substr(q + 1));
    target = trimAscii(target.substr(0, q));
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
    if (initItems[i].adapter.empty()) initItems[i].adapter = g_scanAdapterUsed;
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
      g_scanStatus = winMs > 0
          ? ("正在探测局域网设备（" + who + "，窗口 " + std::to_string(winMs) + "ms）…")
          : ("正在探测局域网设备（" + who + "，不等待）…");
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
    g_scanStatus = !found.empty()
        ? ("主动发现 " + std::to_string(found.size()) + " 台设备，开始逐 IP 扫描…")
        : "未发现主动上报设备，开始逐 IP 扫描…";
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
        bool online = rtt >= 0 || !mac.empty() || isGateway;
        std::string hostname;
        std::string deviceType;
        std::string deviceName;
        std::string vendor;
        std::string nameSource;
        if (online) {
          LanProbeInfo probe;
          auto sit = ssdpMap.find(targetIp);
          if (sit != ssdpMap.end()) mergeProbeInfo(probe, sit->second);
          auto mit = mdnsMap.find(targetIp);
          if (mit != mdnsMap.end()) mergeProbeInfo(probe, mit->second);
          if (doNb) netbiosQuery(targetIp, probe);

          hostname = queryHostnameForIpv4(targetIp);
          if (hostname.empty() && doMdns) {
            std::string mdnsHost = queryMdnsHostnameForIpv4(targetIp);
            if (!mdnsHost.empty()) {
              hostname = mdnsHost;
              if (probe.mdnsName.empty()) probe.mdnsName = mdnsHost;
            }
          }
          if (mac.empty() && !probe.netbiosMac.empty()) mac = probe.netbiosMac;

          std::string prelimType = classifyScanDevice(targetIp, gateway, hostname, mac, &probe, false, &vendor);
          bool needPortProbe = (prelimType == "未知" ||
                                (vendor.empty() && sanitizeDeviceLabel(hostname).empty() &&
                                 sanitizeDeviceLabel(probe.ssdpFriendlyName).empty() &&
                                 sanitizeDeviceLabel(probe.netbiosName).empty()));
          deviceType = classifyScanDevice(targetIp, gateway, hostname, mac, &probe, needPortProbe, &vendor);

          NamePick picked = pickBestDeviceName(hostname, probe, vendor, deviceType);
          deviceName = picked.name;
          nameSource = picked.source;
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
  g_scanSourceIpUsed.clear();
  auto adapters = queryAdapters(false);
  AdapterNetInfo adp{};
  if (!resolveSelectedAdapter(adapters, adp) || adp.ip.empty()) {
    g_scanRunning.store(false);
    const std::string want = trimAscii(g_scanAdapterName);
    g_scanAdapterName.clear();
    return want.empty()
        ? "{\"ok\":false,\"error\":\"未检测到活动 IPv4 网卡\"}"
        : ("{\"ok\":false,\"error\":\"未找到可用网卡 " + jsonEscape(want) + "（可能已禁用或暂无 IPv4 地址）\"}");
  }
  g_scanAdapterUsed = adp.name;
  g_scanSourceIpUsed = adp.ip;

  uint32_t hostIp = ipv4ToHostOrder(adp.ip);
  int prefix = adp.prefix < 0 ? 24 : adp.prefix;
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
  std::string gatewayIp = adp.gateway;
  if (gatewayIp.empty() && prefix < 31) gatewayIp = hostOrderToIpv4(network + 1);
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
  const std::string scanSpec = applyScanProbeOptions(targetsSpec);
  g_scanAdapterUsed.clear();
  g_scanSourceIpUsed.clear();
  fillAdapterSubnets();

  auto adapters = queryAdapters(false);
  AdapterNetInfo adp{};
  std::string gatewayIp;
  if (resolveSelectedAdapter(adapters, adp)) {
    g_scanAdapterUsed = adp.name;
    g_scanSourceIpUsed = adp.ip;
    gatewayIp = adp.gateway;
  }

  std::vector<std::string> targets;
  size_t pos = 0;
  while (pos < scanSpec.size()) {
    size_t comma = scanSpec.find_first_of(",;\n\r", pos);
    std::string tok = trimAscii(scanSpec.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos));
    if (!tok.empty()) {
      size_t dash = tok.find('-');
      size_t slash = tok.find('/');
      if (dash != std::string::npos) {
        std::string a = trimAscii(tok.substr(0, dash));
        std::string b = trimAscii(tok.substr(dash + 1));
        uint32_t startIp = ipv4ToHostOrder(a);
        uint32_t endIp = isValidIpv4(b) ? ipv4ToHostOrder(b) : ((startIp & 0xFFFFFF00u) | static_cast<uint32_t>(std::strtoul(b.c_str(), nullptr, 10)));
        if (startIp && endIp >= startIp && (endIp - startIp) <= 65533) {
          for (uint32_t v = startIp; v <= endIp; ++v) targets.push_back(hostOrderToIpv4(v));
        }
      } else if (slash != std::string::npos) {
        std::string ipPart = trimAscii(tok.substr(0, slash));
        std::string prePart = trimAscii(tok.substr(slash + 1));
        char* endPtr = nullptr;
        unsigned long prefix = std::strtoul(prePart.c_str(), &endPtr, 10);
        uint32_t baseIp = ipv4ToHostOrder(ipPart);
        if (baseIp && endPtr && *endPtr == '\0' && prefix >= 16 && prefix <= 32) {
          uint32_t mask = (prefix == 32) ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - prefix));
          uint32_t network = baseIp & mask;
          uint32_t broadcast = network | (~mask);
          uint32_t first = (prefix <= 30) ? (network + 1) : network;
          uint32_t last = (prefix <= 30) ? (broadcast - 1) : broadcast;
          if (last >= first && (last - first) <= 65533) {
            for (uint32_t v = first; v <= last; ++v) targets.push_back(hostOrderToIpv4(v));
          }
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

std::string setScheduledTaskEnabledCom(const std::wstring& fullPath, bool enabled) {
  std::wstring normPath = fullPath;
  while (!normPath.empty() && (normPath[0] == L'\\' || normPath[0] == L'/')) normPath.erase(0, 1);
  if (normPath.empty()) return "无效的计划任务路径";
  normPath = L"\\" + normPath;
  std::wstring args = L"/Change /TN \"" + normPath + L"\" " + (enabled ? L"/ENABLE" : L"/DISABLE");
  SHELLEXECUTEINFOW sei{};
  sei.cbSize = sizeof(sei);
  sei.fMask = SEE_MASK_NOCLOSEPROCESS;
  sei.lpVerb = L"open";
  sei.lpFile = L"schtasks.exe";
  sei.lpParameters = args.c_str();
  sei.nShow = SW_HIDE;
  if (!ShellExecuteExW(&sei)) return "无法启动 schtasks.exe（错误码 " + std::to_string(GetLastError()) + "）";
  DWORD exitCode = 1;
  if (sei.hProcess) {
    WaitForSingleObject(sei.hProcess, 10000);
    GetExitCodeProcess(sei.hProcess, &exitCode);
    CloseHandle(sei.hProcess);
  }
  if (exitCode != 0) return "修改计划任务状态失败（schtasks 退出码 " + std::to_string(exitCode) + "）";
  return "";
}

std::string startupSetStateInner(const std::string& id, const std::string& source, bool enabled) {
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
    if (!runCmdCaptureUtf8(cmd, &outText, 15000, &exitCode)) {
      std::string err = trimAscii(outText);
      if (err.empty()) err = "修改计划任务状态失败（退出码 " + std::to_string(exitCode) + "）";
      err += "；系统接口返回：" + comErr;
      return "{\"ok\":false,\"error\":\"" + jsonEscape(err) + "\"}";
    }
    return "{\"ok\":true}";
  }
  return "{\"ok\":false,\"error\":\"不支持的启动项来源\"}";
}

} // namespace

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
  if (!readFileBytes(getHostsPath(), content)) return "{\"ok\":false,\"error\":\"无法读取 hosts 文件\"}";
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
  if (!writeFileBytes(path, out)) return "{\"ok\":false,\"error\":\"写入 hosts 失败，请以管理员身份运行\"}";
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
  if (!writeFileBytes(path, out)) return "{\"ok\":false,\"error\":\"写入 hosts 失败，请以管理员身份运行\"}";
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
  if (!writeFileBytes(path, kDefaultHosts)) return "{\"ok\":false,\"error\":\"恢复默认 hosts 失败，请以管理员身份运行\"}";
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

std::string startupListJson() {
  std::vector<StartupEntry> items;
  collectRunKeyEntries(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                       L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run", "run", "当前用户", items);
  collectRunKeyEntries(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                       L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run", "run", "所有用户", items);
  collectRunKeyEntries(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                       L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\RunOnce", "runonce", "当前用户", items);
  collectRunKeyEntries(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                       L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\RunOnce", "runonce", "所有用户", items);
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
  return startupSetStateInner(id, source, enabled);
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
  runCmdCaptureUtf8(L"ipconfig /release \"" + wName + L"\"", &outText, 20000);
  bool renewOk = runCmdCaptureUtf8(L"ipconfig /renew \"" + wName + L"\"", &outText, 30000);
  if (!renewOk) {
    std::string err = trimAscii(outText);
    if (err.empty()) err = "更新 IP 地址失败";
    return "{\"ok\":false,\"error\":\"" + jsonEscape(err) + "（静态配置的网卡无法更新，操作需要管理员权限）\"}";
  }
  return "{\"ok\":true,\"message\":\"已向 DHCP 服务器重新申请 IP 地址\"}";
}

// ============================================================
// 新增工具箱后端实现：端口占用 / TCP 端口扫描 / ARP 表 / WOL / 网络急救 / Wi-Fi 密码
// ============================================================

static std::string wellKnownPortService(unsigned short port) {
  switch (port) {
    case 21: return "FTP";
    case 22: return "SSH";
    case 23: return "Telnet";
    case 25: return "SMTP";
    case 53: return "DNS";
    case 80: return "HTTP";
    case 110: return "POP3";
    case 123: return "NTP";
    case 135: return "RPC";
    case 137: return "NetBIOS-NS";
    case 139: return "NetBIOS-SSN";
    case 143: return "IMAP";
    case 443: return "HTTPS";
    case 445: return "SMB";
    case 554: return "RTSP";
    case 631: return "IPP/打印";
    case 1433: return "MSSQL";
    case 3000: return "Dev/Node";
    case 3306: return "MySQL";
    case 3389: return "RDP";
    case 5000: return "HTTP-Alt";
    case 5173: return "Vite";
    case 5432: return "PostgreSQL";
    case 5900: return "VNC";
    case 6379: return "Redis";
    case 8000: return "HTTP-8000";
    case 8080: return "HTTP-Proxy";
    case 8443: return "HTTPS-Alt";
    case 8888: return "HTTP-8888";
    case 9000: return "HTTP-9000";
    case 9100: return "JetDirect";
    case 27017: return "MongoDB";
    default: return "";
  }
}

static std::map<DWORD, std::string> buildProcessNameMap() {
  std::map<DWORD, std::string> mp;
  HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (hSnap == INVALID_HANDLE_VALUE) return mp;
  PROCESSENTRY32W pe{};
  pe.dwSize = sizeof(pe);
  if (Process32FirstW(hSnap, &pe)) {
    do {
      mp[pe.th32ProcessID] = wideToUtf8(pe.szExeFile);
    } while (Process32NextW(hSnap, &pe));
  }
  CloseHandle(hSnap);
  return mp;
}

static std::string tcpStateLabel(DWORD st) {
  switch (st) {
    case MIB_TCP_STATE_LISTEN: return "LISTENING";
    case MIB_TCP_STATE_ESTAB: return "ESTABLISHED";
    case MIB_TCP_STATE_SYN_SENT: return "SYN_SENT";
    case MIB_TCP_STATE_SYN_RCVD: return "SYN_RCVD";
    case MIB_TCP_STATE_FIN_WAIT1: return "FIN_WAIT1";
    case MIB_TCP_STATE_FIN_WAIT2: return "FIN_WAIT2";
    case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
    case MIB_TCP_STATE_CLOSING: return "CLOSING";
    case MIB_TCP_STATE_LAST_ACK: return "LAST_ACK";
    case MIB_TCP_STATE_TIME_WAIT: return "TIME_WAIT";
    case MIB_TCP_STATE_CLOSED: return "CLOSED";
    default: return "OTHER";
  }
}

std::string listListeningPortsJson(const std::string& filter) {
  const std::string q = toLowerAscii(trimAscii(filter));
  auto procMap = buildProcessNameMap();
  struct PortEntry {
    std::string proto;
    std::string ip;
    unsigned short port = 0;
    std::string state;
    DWORD pid = 0;
    std::string name;
  };
  std::vector<PortEntry> rows;

  // TCP 监听端口
  DWORD tcpSize = 0;
  GetExtendedTcpTable(nullptr, &tcpSize, TRUE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
  if (tcpSize > 0) {
    std::vector<unsigned char> buf(tcpSize);
    if (GetExtendedTcpTable(buf.data(), &tcpSize, TRUE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0) == NO_ERROR) {
      auto* tbl = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
      for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
        const auto& r = tbl->table[i];
        IN_ADDR addr{};
        addr.S_un.S_addr = r.dwLocalAddr;
        char ipBuf[INET_ADDRSTRLEN]{};
        InetNtopA(AF_INET, &addr, ipBuf, sizeof(ipBuf));
        unsigned short port = ntohs(static_cast<u_short>(r.dwLocalPort));
        std::string pname = procMap.count(r.dwOwningPid) ? procMap[r.dwOwningPid] : "";
        rows.push_back({"TCP", ipBuf, port, tcpStateLabel(r.dwState), r.dwOwningPid, pname});
      }
    }
  }

  // UDP 端口
  DWORD udpSize = 0;
  GetExtendedUdpTable(nullptr, &udpSize, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0);
  if (udpSize > 0) {
    std::vector<unsigned char> buf(udpSize);
    if (GetExtendedUdpTable(buf.data(), &udpSize, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
      auto* tbl = reinterpret_cast<MIB_UDPTABLE_OWNER_PID*>(buf.data());
      for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
        const auto& r = tbl->table[i];
        IN_ADDR addr{};
        addr.S_un.S_addr = r.dwLocalAddr;
        char ipBuf[INET_ADDRSTRLEN]{};
        InetNtopA(AF_INET, &addr, ipBuf, sizeof(ipBuf));
        unsigned short port = ntohs(static_cast<u_short>(r.dwLocalPort));
        std::string pname = procMap.count(r.dwOwningPid) ? procMap[r.dwOwningPid] : "";
        rows.push_back({"UDP", ipBuf, port, "UDP", r.dwOwningPid, pname});
      }
    }
  }

  std::sort(rows.begin(), rows.end(), [](const PortEntry& a, const PortEntry& b) {
    if (a.port != b.port) return a.port < b.port;
    return a.proto < b.proto;
  });

  std::string json = "{\"ok\":true,\"items\":[";
  bool first = true;
  for (const auto& it : rows) {
    if (!q.empty()) {
      std::string hay = toLowerAscii(it.proto + " " + it.ip + ":" + std::to_string(it.port) + " " +
                                     std::to_string(it.pid) + " " + it.name + " " + wellKnownPortService(it.port));
      if (hay.find(q) == std::string::npos) continue;
    }
    if (!first) json += ",";
    first = false;
    json += "{\"proto\":\"" + jsonEscape(it.proto) +
            "\",\"ip\":\"" + jsonEscape(it.ip) +
            "\",\"port\":" + std::to_string(it.port) +
            ",\"state\":\"" + jsonEscape(it.state) +
            "\",\"pid\":" + std::to_string(it.pid) +
            ",\"name\":\"" + jsonEscape(it.name) +
            "\",\"service\":\"" + jsonEscape(wellKnownPortService(it.port)) + "\"}";
  }
  json += "]}";
  return json;
}

std::string scanTcpPortsJson(const std::string& host, const std::string& portsSpec) {
  std::string target = trimAscii(host);
  if (target.empty()) return "{\"ok\":false,\"error\":\"请输入目标 IP 或域名\"}";
  std::string ip = isValidIpv4(target) ? target : resolveHostnameIpv4(target);
  if (ip.empty()) return "{\"ok\":false,\"error\":\"无法解析目标地址：" + jsonEscape(target) + "\"}";

  std::string spec = trimAscii(portsSpec);
  if (spec.empty()) spec = "21,22,23,53,80,135,139,443,445,1433,3306,3389,5432,5900,6379,8000,8080,8443,27017";

  std::vector<unsigned short> ports;
  size_t pos = 0;
  while (pos < spec.size() && ports.size() < 256) {
    size_t sep = spec.find_first_of(",; \t\r\n", pos);
    std::string tok = trimAscii(spec.substr(pos, sep == std::string::npos ? std::string::npos : sep - pos));
    if (!tok.empty()) {
      size_t dash = tok.find('-');
      if (dash != std::string::npos) {
        long a = std::strtol(trimAscii(tok.substr(0, dash)).c_str(), nullptr, 10);
        long b = std::strtol(trimAscii(tok.substr(dash + 1)).c_str(), nullptr, 10);
        if (a >= 1 && b >= a && b <= 65535) {
          for (long p = a; p <= b && ports.size() < 256; ++p) ports.push_back(static_cast<unsigned short>(p));
        }
      } else {
        long p = std::strtol(tok.c_str(), nullptr, 10);
        if (p >= 1 && p <= 65535) ports.push_back(static_cast<unsigned short>(p));
      }
    }
    if (sep == std::string::npos) break;
    pos = sep + 1;
  }
  std::sort(ports.begin(), ports.end());
  ports.erase(std::unique(ports.begin(), ports.end()), ports.end());
  if (ports.empty()) return "{\"ok\":false,\"error\":\"请输入有效的端口号或范围（1-65535）\"}";

  struct PortScanRes { unsigned short port = 0; bool open = false; int rttMs = -1; };
  std::vector<PortScanRes> results(ports.size());
  std::atomic<size_t> idx{0};
  unsigned int threads = (std::min)(static_cast<unsigned int>(ports.size()), 32u);
  if (threads == 0) threads = 1;

  IN_ADDR addr{};
  InetPtonA(AF_INET, ip.c_str(), &addr);

  std::vector<std::thread> pool;
  pool.reserve(threads);
  for (unsigned int t = 0; t < threads; ++t) {
    pool.emplace_back([&]() {
      while (true) {
        size_t i = idx.fetch_add(1);
        if (i >= ports.size()) break;
        unsigned short port = ports[i];
        bool open = false;
        int rtt = -1;
        SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sock != INVALID_SOCKET) {
          u_long nb = 1;
          ioctlsocket(sock, FIONBIO, &nb);
          sockaddr_in dst{};
          dst.sin_family = AF_INET;
          dst.sin_port = htons(port);
          dst.sin_addr = addr;
          ULONGLONG t0 = GetTickCount64();
          int rc = connect(sock, reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
          if (rc == 0) {
            open = true;
            rtt = static_cast<int>(GetTickCount64() - t0);
          } else if (WSAGetLastError() == WSAEWOULDBLOCK || WSAGetLastError() == WSAEINPROGRESS) {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(sock, &wfds);
            timeval tv{};
            tv.tv_sec = 0;
            tv.tv_usec = 260000;
            if (select(0, nullptr, &wfds, nullptr, &tv) > 0) {
              int err = 0;
              int len = sizeof(err);
              if (getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len) == 0 && err == 0) {
                open = true;
                rtt = static_cast<int>(GetTickCount64() - t0);
              }
            }
          }
          closesocket(sock);
        }
        results[i] = {port, open, rtt};
      }
    });
  }
  for (auto& th : pool) th.join();

  int openCnt = 0;
  std::string json = "{\"ok\":true,\"host\":\"" + jsonEscape(target) + "\",\"ip\":\"" + jsonEscape(ip) +
                     "\",\"total\":" + std::to_string(results.size()) + ",\"items\":[";
  for (size_t i = 0; i < results.size(); ++i) {
    if (i) json += ",";
    const auto& r = results[i];
    if (r.open) ++openCnt;
    json += "{\"port\":" + std::to_string(r.port) +
            ",\"open\":" + (r.open ? "true" : "false") +
            ",\"rtt_ms\":" + std::to_string(r.rttMs) +
            ",\"service\":\"" + jsonEscape(wellKnownPortService(r.port)) + "\"}";
  }
  json += "],\"open\":" + std::to_string(openCnt) + "}";
  return json;
}

std::string listArpTableJson() {
  ULONG sz = 0;
  GetIpNetTable(nullptr, &sz, TRUE);
  if (sz == 0) return "{\"ok\":true,\"items\":[]}";
  std::vector<unsigned char> buf(sz);
  auto* tbl = reinterpret_cast<MIB_IPNETTABLE*>(buf.data());
  if (GetIpNetTable(tbl, &sz, TRUE) != NO_ERROR) {
    return "{\"ok\":false,\"error\":\"读取系统 ARP 缓存表失败\"}";
  }

  std::string json = "{\"ok\":true,\"items\":[";
  bool first = true;
  for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
    const auto& row = tbl->table[i];
    if (row.dwPhysAddrLen != 6) continue;
    bool allZero = true;
    for (int k = 0; k < 6; ++k) if (row.bPhysAddr[k] != 0) allZero = false;
    if (allZero) continue;
    IN_ADDR addr{};
    addr.S_un.S_addr = row.dwAddr;
    char ipBuf[INET_ADDRSTRLEN]{};
    InetNtopA(AF_INET, &addr, ipBuf, sizeof(ipBuf));
    char macBuf[18]{};
    std::snprintf(macBuf, sizeof(macBuf), "%02X:%02X:%02X:%02X:%02X:%02X",
                  row.bPhysAddr[0], row.bPhysAddr[1], row.bPhysAddr[2],
                  row.bPhysAddr[3], row.bPhysAddr[4], row.bPhysAddr[5]);
    const char* tStr = (row.dwType == 4) ? "静态" : (row.dwType == 3 ? "动态" : (row.dwType == 2 ? "无效" : "其他"));
    std::string vendor = lookupOui(macOui(macBuf)).first;
    if (!first) json += ",";
    first = false;
    json += "{\"ip\":\"" + jsonEscape(ipBuf) +
            "\",\"mac\":\"" + jsonEscape(macBuf) +
            "\",\"type\":\"" + jsonEscape(tStr) +
            "\",\"vendor\":\"" + jsonEscape(vendor) + "\"}";
  }
  json += "]}";
  return json;
}

std::string clearArpCacheJson() {
  std::string outText;
  DWORD exitCode = 1;
  bool ok = runCmdCaptureUtf8(L"arp -d *", &outText, 10000, &exitCode);
  if (!ok) {
    std::string err = trimAscii(outText);
    if (err.empty()) err = "清理 ARP 缓存失败（需要管理员权限）";
    return "{\"ok\":false,\"error\":\"" + jsonEscape(err) + "\"}";
  }
  return "{\"ok\":true,\"message\":\"已清理本机 ARP 缓存表\"}";
}

std::string sendWolMagicPacketJson(const std::string& mac, const std::string& broadcastIp, int port) {
  std::string hex;
  for (char c : mac) {
    if (std::isxdigit(static_cast<unsigned char>(c))) {
      hex.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
  }
  if (hex.size() != 12) return "{\"ok\":false,\"error\":\"MAC 地址格式无效（需要 12 位十六进制字符）\"}";

  unsigned char macBytes[6]{};
  for (int i = 0; i < 6; ++i) {
    unsigned int v = 0;
    std::sscanf(hex.c_str() + i * 2, "%2x", &v);
    macBytes[i] = static_cast<unsigned char>(v);
  }
  std::string bcast = trimAscii(broadcastIp);
  if (bcast.empty()) bcast = "255.255.255.255";
  if (!isValidIpv4(bcast)) return "{\"ok\":false,\"error\":\"广播地址格式无效\"}";
  if (port < 1 || port > 65535) port = 9;

  unsigned char pkt[102]{};
  for (int i = 0; i < 6; ++i) pkt[i] = 0xFF;
  for (int r = 0; r < 16; ++r) std::memcpy(pkt + 6 + r * 6, macBytes, 6);

  SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (sock == INVALID_SOCKET) return "{\"ok\":false,\"error\":\"无法创建 UDP 套接字\"}";
  BOOL on = TRUE;
  setsockopt(sock, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&on), sizeof(on));
  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(static_cast<u_short>(port));
  InetPtonA(AF_INET, bcast.c_str(), &dst.sin_addr);

  int sent = sendto(sock, reinterpret_cast<const char*>(pkt), sizeof(pkt), 0,
                    reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
  closesocket(sock);
  if (sent != static_cast<int>(sizeof(pkt))) {
    return "{\"ok\":false,\"error\":\"发送 Magic Packet 失败\"}";
  }
  char fmtMac[18]{};
  std::snprintf(fmtMac, sizeof(fmtMac), "%02X:%02X:%02X:%02X:%02X:%02X",
                macBytes[0], macBytes[1], macBytes[2], macBytes[3], macBytes[4], macBytes[5]);
  return "{\"ok\":true,\"message\":\"已发送 Magic Packet 唤醒包到 " + std::string(fmtMac) +
         "（" + jsonEscape(bcast) + ":" + std::to_string(port) + "）\"}";
}

std::string resetNetworkStackJson(const std::string& mode) {
  std::string m = toLowerAscii(trimAscii(mode));
  std::string outAll;
  bool anyFail = false;

  if (m == "winsock" || m == "all") {
    std::string t;
    if (!runCmdCaptureUtf8(L"netsh winsock reset", &t, 20000)) anyFail = true;
    outAll += "Winsock: " + (trimAscii(t).empty() ? "完成" : trimAscii(t)) + "\n";
  }
  if (m == "ip" || m == "all") {
    std::string t;
    if (!runCmdCaptureUtf8(L"netsh int ip reset", &t, 20000)) anyFail = true;
    outAll += "TCP/IP: " + (trimAscii(t).empty() ? "完成" : trimAscii(t)) + "\n";
  }
  if (m == "dns" || m == "all") {
    flushDnsJson();
    outAll += "DNS 缓存: 已刷新\n";
  }
  if (m == "arp" || m == "all") {
    std::string t;
    runCmdCaptureUtf8(L"arp -d *", &t, 10000);
    outAll += "ARP 缓存: 已尝试清理\n";
  }
  if (anyFail) {
    return "{\"ok\":false,\"error\":\"" + jsonEscape(trimAscii(outAll) + "（部分操作需要管理员权限）") + "\"}";
  }
  std::string note = (m == "winsock" || m == "ip" || m == "all") ? "建议重启电脑以完全生效。" : "";
  return "{\"ok\":true,\"message\":\"" + jsonEscape(trimAscii(outAll) + (note.empty() ? "" : ("\n" + note))) + "\"}";
}

std::string listWifiProfilesJson() {
  std::string listOut;
  DWORD exitCode = 1;
  bool ok = runCmdCaptureUtf8(L"netsh wlan show profiles", &listOut, 12000, &exitCode);
  if (!ok || listOut.empty()) {
    return "{\"ok\":true,\"items\":[],\"note\":\"未检测到无线网卡或暂无已保存的 Wi-Fi 配置\"}";
  }

  std::vector<std::string> ssids;
  for (const auto& raw : splitLines(listOut)) {
    std::string line = trimAscii(raw);
    if (line.find("All User Profile") != std::string::npos ||
        line.find("User Profile") != std::string::npos ||
        line.find("所有用户配置文件") != std::string::npos ||
        line.find("用户配置文件") != std::string::npos) {
      size_t col = line.find(':');
      if (col == std::string::npos) col = line.find("：");
      if (col != std::string::npos) {
        std::string name = trimAscii(line.substr(col + (line[col] == ':' ? 1 : 3)));
        if (!name.empty() && std::find(ssids.begin(), ssids.end(), name) == ssids.end()) {
          ssids.push_back(name);
        }
      }
    }
  }
  if (ssids.empty()) {
    return "{\"ok\":true,\"items\":[],\"note\":\"当前没有已保存的 Wi-Fi 网络\"}";
  }

  auto extractVal = [](const std::string& line) -> std::string {
    size_t col = line.find(':');
    if (col == std::string::npos) {
      size_t c2 = line.find("：");
      if (c2 == std::string::npos) return {};
      return trimAscii(line.substr(c2 + 3));
    }
    return trimAscii(line.substr(col + 1));
  };

  std::string json = "{\"ok\":true,\"items\":[";
  bool first = true;
  size_t limit = (std::min)(ssids.size(), static_cast<size_t>(30));
  for (size_t i = 0; i < limit; ++i) {
    const std::string& ssid = ssids[i];
    std::wstring cmd = L"netsh wlan show profile name=\"" + utf8ToWide(ssid) + L"\" key=clear";
    std::string detail;
    runCmdCaptureUtf8(cmd, &detail, 8000);
    std::string auth, pwd;
    for (const auto& raw : splitLines(detail)) {
      std::string line = trimAscii(raw);
      if (auth.empty() && (line.find("Authentication") != std::string::npos || line.find("身份验证") != std::string::npos)) {
        auth = extractVal(line);
      } else if (pwd.empty() && (line.find("Key Content") != std::string::npos || line.find("关键内容") != std::string::npos)) {
        pwd = extractVal(line);
      }
    }
    if (!first) json += ",";
    first = false;
    json += "{\"ssid\":\"" + jsonEscape(ssid) +
            "\",\"auth\":\"" + jsonEscape(auth) +
            "\",\"password\":\"" + jsonEscape(pwd) + "\"}";
  }
  json += "]}";
  return json;
}