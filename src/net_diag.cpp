#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <windows.h>
#include <winhttp.h>

#include "net_diag.h"
#include "gpu_collector.h"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <cstring>
#include <sstream>
#include <thread>
#include <unordered_map>


static std::string extractSimpleJsonField(const std::string& json, const std::string& key) {
    std::string pat = "\"" + key + "\"";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return {};
    pos = json.find(':', pos + pat.size());
    if (pos == std::string::npos) return {};
    ++pos;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) ++pos;
    if (pos >= json.size() || json[pos] != '"') return {};
    ++pos;
    std::string out;
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '\\' && pos < json.size()) {
            char n = json[pos++];
            if (n == '"' || n == '\\' || n == '/') out.push_back(n);
            else if (n == 'n') out.push_back(' ');
            else if (n == 'u' && pos + 4 <= json.size()) {
                unsigned int cp = 0;
                if (std::sscanf(json.c_str() + pos, "%4x", &cp) == 1) {
                    if (cp < 0x80) {
                        out.push_back((char)cp);
                    } else if (cp < 0x800) {
                        out.push_back((char)(0xC0 | (cp >> 6)));
                        out.push_back((char)(0x80 | (cp & 0x3F)));
                    } else {
                        out.push_back((char)(0xE0 | (cp >> 12)));
                        out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
                        out.push_back((char)(0x80 | (cp & 0x3F)));
                    }
                    pos += 4;
                }
            }
        } else if (c == '"') {
            break;
        } else {
            out.push_back(c);
        }
    }
    return out;
}

static std::string httpGetSimple(const wchar_t* host, const std::wstring& path, bool https, int timeoutMs) {
    HINTERNET hSess = WinHttpOpen(L"gpumon-iploc/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSess) return {};
    WinHttpSetTimeouts(hSess, timeoutMs, timeoutMs, timeoutMs, timeoutMs);
    HINTERNET hConn = WinHttpConnect(hSess, host, https ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT, 0);
    std::string body;
    if (hConn) {
        DWORD flags = https ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", path.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (hReq) {
            if (https) {
                DWORD secFlags = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
                WinHttpSetOption(hReq, WINHTTP_OPTION_SECURITY_FLAGS, &secFlags, sizeof(secFlags));
            }
            if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(hReq, nullptr)) {
                DWORD avail = 0;
                while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
                    std::string chunk(avail, '\0');
                    DWORD read = 0;
                    if (!WinHttpReadData(hReq, &chunk[0], avail, &read) || read == 0) break;
                    chunk.resize(read);
                    body += chunk;
                    if (body.size() > 32768) break;
                }
            }
            WinHttpCloseHandle(hReq);
        }
        WinHttpCloseHandle(hConn);
    }
    WinHttpCloseHandle(hSess);
    return body;
}

static std::string classifySpecialIpv4(const std::string& ip) {
    unsigned int a = 0, b = 0, c = 0, d = 0;
    if (std::sscanf(ip.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return {};
    if (a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168)) return "局域网内网";
    if (a == 100 && b >= 64 && b <= 127) return "运营商级 NAT (CGNAT)";
    if (a == 127) return "本机回环";
    if (a == 169 && b == 254) return "链路本地地址";
    if (a == 26 || (a == 198 && (b == 18 || b == 19))) return "虚拟组网 / 保留地址";
    return {};
}

static std::string lookupIpLocation(const std::string& ip) {
    if (ip.empty() || ip == "*") return {};
    std::string sp = classifySpecialIpv4(ip);
    if (!sp.empty()) return sp;

    static std::mutex cacheMu;
    static std::unordered_map<std::string, std::string> cache;
    {
        std::lock_guard<std::mutex> lk(cacheMu);
        auto it = cache.find(ip);
        if (it != cache.end()) return it->second;
    }

    std::string loc;
    // 1. Baidu IP location API (fast in China, UTF-8)
    std::wstring q = L"/api.php?query=" + utf8ToWide(ip) + L"&co=&resource_id=6006&oe=utf8";
    std::string bBody = httpGetSimple(L"opendata.baidu.com", q, true, 1300);
    if (!bBody.empty()) {
        loc = extractSimpleJsonField(bBody, "location");
    }

    // 2. Fallback to ip-api.com (Chinese)
    if (loc.empty()) {
        std::wstring q2 = L"/json/" + utf8ToWide(ip) + L"?lang=zh-CN&fields=status,country,regionName,city,isp";
        std::string iBody = httpGetSimple(L"ip-api.com", q2, false, 1500);
        if (!iBody.empty() && extractSimpleJsonField(iBody, "status") == "success") {
            std::string country = extractSimpleJsonField(iBody, "country");
            std::string reg = extractSimpleJsonField(iBody, "regionName");
            std::string city = extractSimpleJsonField(iBody, "city");
            std::string isp = extractSimpleJsonField(iBody, "isp");
            if (!country.empty()) loc += country;
            if (!reg.empty() && reg != country) loc += (loc.empty() ? "" : " ") + reg;
            if (!city.empty() && city != reg) loc += (loc.empty() ? "" : " ") + city;
            if (!isp.empty()) loc += (loc.empty() ? "" : " · ") + isp;
        }
    }

    if (!loc.empty()) {
        std::lock_guard<std::mutex> lk(cacheMu);
        cache[ip] = loc;
    }
    return loc;
}

static std::string sockAddrToStr(const SOCKADDR* sa) {
    if (!sa) return {};
    char buf[INET6_ADDRSTRLEN]{};
    if (sa->sa_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(sa);
        if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) return buf;
    } else if (sa->sa_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) return buf;
    }
    return {};
}

static std::string normalizeHostInput(std::string s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.erase(s.begin());
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.pop_back();
    if (s.rfind("https://", 0) == 0) s = s.substr(8);
    else if (s.rfind("http://", 0) == 0) s = s.substr(7);
    size_t slash = s.find('/');
    if (slash != std::string::npos) s = s.substr(0, slash);
    size_t colon = s.find(':');
    if (colon != std::string::npos && s.find(']') == std::string::npos) s = s.substr(0, colon);
    return s;
}

static int icmpPingOnce(uint32_t ipNetOrder, int timeoutMs, int ttl, std::string* outHopIp, ULONG* outStatus) {
    if (ipNetOrder == 0) return -1;
    HANDLE hIcmp = IcmpCreateFile();
    if (hIcmp == INVALID_HANDLE_VALUE) return -1;

    char reqData[32] = "gpumon-netdiag-ping";
    char replyBuf[sizeof(ICMP_ECHO_REPLY) + sizeof(reqData) + 32]{};
    IP_OPTION_INFORMATION opts{};
    opts.Ttl = (UCHAR)(ttl > 0 ? ttl : 128);

    auto t0 = std::chrono::steady_clock::now();
    DWORD ret = IcmpSendEcho(
        hIcmp,
        (IPAddr)ipNetOrder,
        reqData,
        (WORD)sizeof(reqData),
        (ttl > 0 ? &opts : nullptr),
        replyBuf,
        (DWORD)sizeof(replyBuf),
        (DWORD)timeoutMs
    );
    auto t1 = std::chrono::steady_clock::now();
    int elapsedMs = (int)std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();

    int rtt = -1;
    if (ret > 0) {
        const auto* rep = reinterpret_cast<const ICMP_ECHO_REPLY*>(replyBuf);
        if (outStatus) *outStatus = rep->Status;
        if (outHopIp) {
            IN_ADDR addr{};
            addr.S_un.S_addr = rep->Address;
            char ipBuf[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &addr, ipBuf, sizeof(ipBuf))) {
                *outHopIp = ipBuf;
            }
        }
        if (rep->Status == 0 || rep->Status == 11013 /*IP_TTL_EXPIRED_TRANSIT*/) {
            rtt = (int)rep->RoundTripTime;
            if (rtt == 0 && elapsedMs > 0) rtt = elapsedMs;
        }
    }
    IcmpCloseHandle(hIcmp);
    return rtt;
}

static int icmpPingIpStr(const std::string& ipStr, int count, int timeoutMs, int* outLossPct) {
    IN_ADDR addr{};
    if (inet_pton(AF_INET, ipStr.c_str(), &addr) != 1) {
        if (outLossPct) *outLossPct = 100;
        return -1;
    }
    int ok = 0, sum = 0;
    for (int i = 0; i < count; ++i) {
        int r = icmpPingOnce(addr.S_un.S_addr, timeoutMs, 0, nullptr, nullptr);
        if (r >= 0) {
            ++ok;
            sum += r;
        }
        if (i + 1 < count) Sleep(80);
    }
    if (outLossPct) *outLossPct = ((count - ok) * 100) / (count > 0 ? count : 1);
    return ok > 0 ? (sum / ok) : -1;
}

static int tcpConnectTest(const std::string& ipStr, uint16_t port, int timeoutMs) {
    IN_ADDR addr{};
    if (inet_pton(AF_INET, ipStr.c_str(), &addr) != 1) return -1;

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;

    u_long nonBlock = 1;
    ioctlsocket(s, FIONBIO, &nonBlock);

    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr = addr;

    auto t0 = std::chrono::steady_clock::now();
    int rc = connect(s, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa));
    int ms = -1;
    if (rc == 0) {
        ms = (int)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
        fd_set wset, eset;
        FD_ZERO(&wset);
        FD_ZERO(&eset);
        FD_SET(s, &wset);
        FD_SET(s, &eset);
        timeval tv{};
        tv.tv_sec = timeoutMs / 1000;
        tv.tv_usec = (timeoutMs % 1000) * 1000;
        int sel = select(0, nullptr, &wset, &eset, &tv);
        if (sel > 0 && FD_ISSET(s, &wset)) {
            int soErr = 0;
            int len = sizeof(soErr);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &len) == 0 && soErr == 0) {
                ms = (int)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
            }
        }
    }
    closesocket(s);
    return ms;
}

static int winhttpHeadTest(const std::string& host, bool useProxy, const std::wstring& namedProxy, const std::wstring& proxyBypass, int& outStatus) {
    outStatus = 0;
    DWORD accessType = WINHTTP_ACCESS_TYPE_NO_PROXY;
    LPCWSTR pName = WINHTTP_NO_PROXY_NAME;
    LPCWSTR pBypass = WINHTTP_NO_PROXY_BYPASS;
    if (useProxy) {
        if (!namedProxy.empty()) {
            accessType = WINHTTP_ACCESS_TYPE_NAMED_PROXY;
            pName = namedProxy.c_str();
            if (!proxyBypass.empty()) pBypass = proxyBypass.c_str();
        } else {
            accessType = WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
        }
    }
    HINTERNET hSess = WinHttpOpen(L"gpumon-netdiag/1.0", accessType, pName, pBypass, 0);
    if (!hSess && useProxy) {
        hSess = WinHttpOpen(L"gpumon-netdiag/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    }
    if (!hSess) return -1;

    WinHttpSetTimeouts(hSess, 5000, 5000, 5000, 5000);
    std::wstring whost = utf8ToWide(host);
    HINTERNET hConn = WinHttpConnect(hSess, whost.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0);
    int ms = -1;
    if (hConn) {
        HINTERNET hReq = WinHttpOpenRequest(hConn, L"HEAD", L"/", nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        if (hReq) {
            DWORD secFlags = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
            WinHttpSetOption(hReq, WINHTTP_OPTION_SECURITY_FLAGS, &secFlags, sizeof(secFlags));

            auto t0 = std::chrono::steady_clock::now();
            if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(hReq, nullptr)) {
                ms = (int)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
                DWORD statusCode = 0, sz = sizeof(statusCode);
                if (WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                        WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &sz, WINHTTP_NO_HEADER_INDEX)) {
                    outStatus = (int)statusCode;
                }
            }
            WinHttpCloseHandle(hReq);
        }
        WinHttpCloseHandle(hConn);
    }
    WinHttpCloseHandle(hSess);
    return ms;
}

NetDiag::NetDiag() {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);
}

NetDiag::~NetDiag() {
    stop();
    WSACleanup();
}

void NetDiag::stop() {
    cancel_ = true;
    ++seq_;
}

void NetDiag::start(const std::string& targetHost) {
    std::string host = normalizeHostInput(targetHost);
    if (host.empty()) host = "www.baidu.com";

    cancel_ = false;
    uint64_t mySeq = ++seq_;

    {
        std::lock_guard<std::mutex> lk(mu_);
        snap_ = NetDiagSnapshot{};
        snap_.running = true;
        snap_.phase = "env";
        snap_.target = host;
    }

    std::thread([this, host, mySeq]() {
        runWorker(host, mySeq);
    }).detach();
}

void NetDiag::runWorker(std::string targetHost, uint64_t seq) {
    auto aborted = [&]() -> bool {
        return cancel_.load() || seq_.load() != seq;
    };

    // 1. Local network adapters, gateway, DNS & system proxy
    std::string adapterName, localIp, gateway, dnsList;
    ULONG bufLen = 16384;
    std::vector<uint8_t> abuf(bufLen);
    ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX;
    DWORD gr = GetAdaptersAddresses(AF_INET, flags, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(abuf.data()), &bufLen);
    if (gr == ERROR_BUFFER_OVERFLOW) {
        abuf.resize(bufLen);
        gr = GetAdaptersAddresses(AF_INET, flags, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(abuf.data()), &bufLen);
    }
    if (gr == NO_ERROR) {
        const auto* best = reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(abuf.data());
        auto isVirtualAdapter = [](const IP_ADAPTER_ADDRESSES* a) -> bool {
            if (a->IfType == IF_TYPE_TUNNEL || a->IfType == IF_TYPE_PROP_VIRTUAL) return true;
            std::string s = (a->FriendlyName ? wideToUtf8(a->FriendlyName) : "") + " " +
                            (a->Description ? wideToUtf8(a->Description) : "");
            for (char& c : s) c = (char)std::tolower((unsigned char)c);
            const char* kws[] = {"radmin", "virtual", "vmware", "hyper-v", "vbox", "tap-", "wintun", "zerotier", "tailscale", "wireguard", "clash", "sing-box", "v2ray", "nekobox", "tun"};
            for (const char* kw : kws) {
                if (s.find(kw) != std::string::npos) return true;
            }
            return false;
        };
        const IP_ADAPTER_ADDRESSES* chosen = nullptr;
        int bestScore = -999999;
        for (const auto* cur = best; cur; cur = cur->Next) {
            if (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK || cur->OperStatus != IfOperStatusUp) continue;
            if (!cur->FirstUnicastAddress) continue;
            int score = 0;
            if (cur->FirstGatewayAddress) score += 100;
            if (cur->FirstDnsServerAddress) score += 50;
            if (cur->IfType == IF_TYPE_ETHERNET_CSMACD || cur->IfType == IF_TYPE_IEEE80211) score += 30;
            if (isVirtualAdapter(cur)) score -= 200;
            if (!chosen || score > bestScore) {
                bestScore = score;
                chosen = cur;
            }
        }
        if (chosen) {
            adapterName = chosen->FriendlyName ? wideToUtf8(chosen->FriendlyName) : "";
            for (const auto* ua = chosen->FirstUnicastAddress; ua; ua = ua->Next) {
                if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET) {
                    localIp = sockAddrToStr(ua->Address.lpSockaddr);
                    break;
                }
            }
            for (const auto* gw = chosen->FirstGatewayAddress; gw; gw = gw->Next) {
                if (gw->Address.lpSockaddr && gw->Address.lpSockaddr->sa_family == AF_INET) {
                    gateway = sockAddrToStr(gw->Address.lpSockaddr);
                    break;
                }
            }
            std::vector<std::string> dnsVec;
            for (const auto* dn = chosen->FirstDnsServerAddress; dn; dn = dn->Next) {
                std::string ds = sockAddrToStr(dn->Address.lpSockaddr);
                if (!ds.empty() && std::find(dnsVec.begin(), dnsVec.end(), ds) == dnsVec.end()) {
                    dnsVec.push_back(ds);
                }
            }
            for (size_t i = 0; i < dnsVec.size() && i < 3; ++i) {
                if (i) dnsList += ", ";
                dnsList += dnsVec[i];
            }
        }
    }

    bool hasProxy = false;
    std::string proxyInfo = "未开启系统代理（直连）";
    std::wstring wNamedProxy, wProxyBypass;
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG ieCfg{};
    if (WinHttpGetIEProxyConfigForCurrentUser(&ieCfg)) {
        if (ieCfg.lpszProxy && wcslen(ieCfg.lpszProxy) > 0) {
            hasProxy = true;
            wNamedProxy = ieCfg.lpszProxy;
            if (ieCfg.lpszProxyBypass) wProxyBypass = ieCfg.lpszProxyBypass;
            proxyInfo = "已开启系统代理: " + wideToUtf8(ieCfg.lpszProxy);
        } else if (ieCfg.lpszAutoConfigUrl && wcslen(ieCfg.lpszAutoConfigUrl) > 0) {
            hasProxy = true;
            proxyInfo = "PAC 自动代理: " + wideToUtf8(ieCfg.lpszAutoConfigUrl);
        }
        if (ieCfg.lpszProxy) GlobalFree(ieCfg.lpszProxy);
        if (ieCfg.lpszProxyBypass) GlobalFree(ieCfg.lpszProxyBypass);
        if (ieCfg.lpszAutoConfigUrl) GlobalFree(ieCfg.lpszAutoConfigUrl);
    }

    int gwMs = -1, d223 = -1, d119 = -1, d888 = -1;
    {
        std::thread tGw([&]() { if (!gateway.empty()) gwMs = icmpPingIpStr(gateway, 2, 900, nullptr); });
        std::thread t223([&]() { d223 = icmpPingIpStr("223.5.5.5", 2, 900, nullptr); });
        std::thread t119([&]() { d119 = icmpPingIpStr("119.29.29.29", 2, 900, nullptr); });
        std::thread t888([&]() { d888 = icmpPingIpStr("8.8.8.8", 2, 1000, nullptr); });
        tGw.join(); t223.join(); t119.join(); t888.join();
    }

    if (aborted()) return;
    {
        std::lock_guard<std::mutex> lk(mu_);
        snap_.adapterName = adapterName;
        snap_.localIp = localIp;
        snap_.gateway = gateway;
        snap_.dnsServers = dnsList;
        snap_.hasProxy = hasProxy;
        snap_.proxyInfo = proxyInfo;
        snap_.gatewayPingMs = gwMs;
        snap_.dns223Ms = d223;
        snap_.dns119Ms = d119;
        snap_.dns8888Ms = d888;
        snap_.phase = "dns";
    }

    // 2. DNS Resolution
    std::vector<std::string> resolvedIps;
    std::string primaryIpv4;
    auto dnsT0 = std::chrono::steady_clock::now();
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* resList = nullptr;
    int gai = getaddrinfo(targetHost.c_str(), nullptr, &hints, &resList);
    int dnsMs = (int)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - dnsT0).count();
    if (gai == 0 && resList) {
        for (const addrinfo* p = resList; p; p = p->ai_next) {
            std::string ip = sockAddrToStr(p->ai_addr);
            if (!ip.empty() && std::find(resolvedIps.begin(), resolvedIps.end(), ip) == resolvedIps.end()) {
                resolvedIps.push_back(ip);
                if (primaryIpv4.empty() && p->ai_family == AF_INET) primaryIpv4 = ip;
            }
            if (resolvedIps.size() >= 6) break;
        }
        freeaddrinfo(resList);
    } else {
        dnsMs = -1;
    }

    if (aborted()) return;
    {
        std::lock_guard<std::mutex> lk(mu_);
        snap_.dnsTimeMs = dnsMs;
        snap_.resolvedIps = resolvedIps;
        snap_.phase = "ping";
    }

    // 3. Target Ping & TCP 443
    int pingAvg = -1, pingLoss = 100, tcpMs = -1;
    if (!primaryIpv4.empty()) {
        pingAvg = icmpPingIpStr(primaryIpv4, 4, 1500, &pingLoss);
        if (aborted()) return;
        {
            std::lock_guard<std::mutex> lk(mu_);
            snap_.pingAvgMs = pingAvg;
            snap_.pingLossPct = pingLoss;
            snap_.phase = "tcp";
        }
        tcpMs = tcpConnectTest(primaryIpv4, 443, 3000);
        if (tcpMs < 0) {
            int tcp80 = tcpConnectTest(primaryIpv4, 80, 2500);
            if (tcp80 >= 0) {
                tcpMs = tcp80;
                std::lock_guard<std::mutex> lk(mu_);
                snap_.tcpPort = 80;
            }
        }
    }

    if (aborted()) return;
    {
        std::lock_guard<std::mutex> lk(mu_);
        snap_.tcpTimeMs = tcpMs;
        snap_.phase = "http";
    }

    // 4. HTTPS Head test (Direct vs System Proxy)
    int httpStatus = 0, httpDirectMs = -1;
    int httpProxyStatus = 0, httpProxyMs = -1;
    if (!resolvedIps.empty()) {
        httpDirectMs = winhttpHeadTest(targetHost, false, L"", L"", httpStatus);
    }
    if (hasProxy) {
        httpProxyMs = winhttpHeadTest(targetHost, true, wNamedProxy, wProxyBypass, httpProxyStatus);
    }

    if (aborted()) return;
    {
        std::lock_guard<std::mutex> lk(mu_);
        snap_.httpStatus = httpStatus;
        snap_.httpDirectMs = httpDirectMs;
        snap_.httpProxyStatus = httpProxyStatus;
        snap_.httpProxyMs = httpProxyMs;
        snap_.phase = "trace";
    }

    // 5. Concurrent Traceroute (TTL 1..18 in parallel, ~1s total)
    std::vector<DiagHop> hops;
    int lastReachableIdx = -1;
    bool reachedTarget = false;
    if (!primaryIpv4.empty()) {
        IN_ADDR dstAddr{};
        if (inet_pton(AF_INET, primaryIpv4.c_str(), &dstAddr) == 1) {
            constexpr int MAX_TTL = 18;
            struct RawHop {
                std::string ip;
                int rtt = -1;
                ULONG st = 0xFFFFFFFFu;
                std::string loc;
            };
            std::vector<RawHop> raw(MAX_TTL);
            std::vector<std::thread> threads;
            threads.reserve(MAX_TTL);
            for (int ttl = 1; ttl <= MAX_TTL; ++ttl) {
                threads.emplace_back([&, ttl]() {
                    RawHop& rh = raw[ttl - 1];
                    rh.rtt = icmpPingOnce(dstAddr.S_un.S_addr, 1000, ttl, &rh.ip, &rh.st);
                    if (rh.rtt >= 0 && !rh.ip.empty()) {
                        rh.loc = lookupIpLocation(rh.ip);
                    }
                });
            }
            for (auto& t : threads) t.join();
            if (aborted()) return;

            int cutLen = MAX_TTL;
            for (int i = 0; i < MAX_TTL; ++i) {
                if (raw[i].rtt >= 0 && (raw[i].ip == primaryIpv4 || raw[i].st == 0)) {
                    cutLen = i + 1;
                    reachedTarget = true;
                    break;
                }
            }
            if (!reachedTarget) {
                int lastOk = -1;
                for (int i = 0; i < MAX_TTL; ++i) {
                    if (raw[i].rtt >= 0) lastOk = i;
                }
                cutLen = std::min(MAX_TTL, std::max(6, lastOk + 3));
            }

            std::vector<bool> hasLaterOk(cutLen, false);
            bool seenOk = false;
            for (int i = cutLen - 1; i >= 0; --i) {
                hasLaterOk[i] = seenOk;
                if (raw[i].rtt >= 0) seenOk = true;
            }

            hops.reserve(cutLen);
            for (int i = 0; i < cutLen; ++i) {
                DiagHop h;
                h.ttl = i + 1;
                h.ip = raw[i].ip.empty() ? "*" : raw[i].ip;
                h.rttMs = raw[i].rtt;
                if (raw[i].rtt < 0) {
                    h.note = hasLaterOk[i] ? "中间节点禁 ICMP（链路正常）" : "无响应 / 疑似在此后阻断";
                } else {
                    lastReachableIdx = i;
                    std::string role;
                    if (!gateway.empty() && raw[i].ip == gateway) role = "本地网关";
                    else if (raw[i].ip == primaryIpv4 || raw[i].st == 0) role = "目标主机";
                    if (!role.empty() && !raw[i].loc.empty()) h.note = role + " · " + raw[i].loc;
                    else if (!role.empty()) h.note = role;
                    else h.note = raw[i].loc;
                }
                hops.push_back(std::move(h));
            }
            {
                std::lock_guard<std::mutex> lk(mu_);
                snap_.hops = hops;
            }
        }
    }

    // 6. Auto diagnosis summary
    std::string summary;
    if (gwMs < 0 && !gateway.empty()) {
        summary = "本地网关 (" + gateway + ") Ping 超时，请先检查网线、Wi-Fi 信号或路由器状态。";
    } else if (dnsMs < 0 || resolvedIps.empty()) {
        summary = "DNS 解析失败：无法解析 " + targetHost + "。建议检查当前 DNS (" + (dnsList.empty() ? "自动" : dnsList) + ") 或更换为 223.5.5.5 / 119.29.29.29。";
    } else if (gwMs > 20) {
        summary = "本地内网网关延迟偏高 (" + std::to_string(gwMs) + "ms)，内网 Wi-Fi/路由器可能存在干扰或拥塞。";
    } else if (httpDirectMs < 0 && hasProxy && httpProxyMs >= 0) {
        std::string breakHint;
        if (!reachedTarget && lastReachableIdx >= 0 && lastReachableIdx < (int)hops.size()) {
            const auto& lh = hops[lastReachableIdx];
            breakHint = "（直连路由在第 " + std::to_string(lh.ttl) + " 跳 " + lh.ip +
                        (lh.note.empty() ? "" : (" [" + lh.note + "]")) + " 后无响应）";
        }
        summary = "直连超时" + breakHint + "，但通过系统代理访问正常 (" + std::to_string(httpProxyMs) + "ms)，该站点需走代理访问。";
    } else if (httpDirectMs >= 0 && hasProxy && httpProxyMs < 0) {
        summary = "直连正常 (" + std::to_string(httpDirectMs) + "ms)，但系统代理访问失败，请检查代理节点或分流规则。";
    } else if (tcpMs < 0) {
        std::string breakHint;
        if (!reachedTarget && lastReachableIdx >= 0 && lastReachableIdx < (int)hops.size()) {
            const auto& lh = hops[lastReachableIdx];
            breakHint = "，路由在第 " + std::to_string(lh.ttl) + " 跳 " + lh.ip +
                        (lh.note.empty() ? "" : (" [" + lh.note + "]")) + " 之后中断";
        }
        summary = "DNS 解析正常 (" + primaryIpv4 + ")，但 TCP 端口连接超时" + breakHint + "。";
    } else if (dnsMs > 150) {
        summary = "DNS 解析偏慢 (" + std::to_string(dnsMs) + "ms)，建议尝试更换更快的国内公共 DNS（如 223.5.5.5）。";
    } else if (pingLoss >= 25) {
        summary = "到目标节点存在明显丢包 (" + std::to_string(pingLoss) + "%)，链路可能发生跨网拥塞或国际出口波动。";
    } else if (httpDirectMs > 300) {
        summary = "TCP 连通正常，但 HTTPS 响应较慢 (" + std::to_string(httpDirectMs) + "ms)，可能是目标服务器繁忙或路由绕行。";
    } else {
        summary = "各阶段连通性正常（网关 " + std::to_string(gwMs) + "ms · DNS " + std::to_string(dnsMs) + "ms · HTTPS " + std::to_string(httpDirectMs) + "ms）。";
    }

    if (aborted()) return;
    {
        std::lock_guard<std::mutex> lk(mu_);
        snap_.summary = summary;
        snap_.phase = "done";
        snap_.running = false;
    }
}

std::string NetDiag::getSnapshotJson() {
    std::lock_guard<std::mutex> lk(mu_);
    std::ostringstream js;
    js << "{";
    js << "\"running\":" << (snap_.running ? "true" : "false") << ",";
    js << "\"phase\":\"" << jsonEscape(snap_.phase) << "\",";
    js << "\"target\":\"" << jsonEscape(snap_.target) << "\",";
    js << "\"adapter_name\":\"" << jsonEscape(snap_.adapterName) << "\",";
    js << "\"local_ip\":\"" << jsonEscape(snap_.localIp) << "\",";
    js << "\"gateway\":\"" << jsonEscape(snap_.gateway) << "\",";
    js << "\"dns_servers\":\"" << jsonEscape(snap_.dnsServers) << "\",";
    js << "\"proxy_info\":\"" << jsonEscape(snap_.proxyInfo) << "\",";
    js << "\"has_proxy\":" << (snap_.hasProxy ? "true" : "false") << ",";
    js << "\"gw_ping_ms\":" << snap_.gatewayPingMs << ",";
    js << "\"dns223_ms\":" << snap_.dns223Ms << ",";
    js << "\"dns119_ms\":" << snap_.dns119Ms << ",";
    js << "\"dns8888_ms\":" << snap_.dns8888Ms << ",";
    js << "\"dns_time_ms\":" << snap_.dnsTimeMs << ",";
    js << "\"resolved_ips\":[";
    for (size_t i = 0; i < snap_.resolvedIps.size(); ++i) {
        if (i) js << ",";
        js << "\"" << jsonEscape(snap_.resolvedIps[i]) << "\"";
    }
    js << "],";
    js << "\"ping_avg_ms\":" << snap_.pingAvgMs << ",";
    js << "\"ping_loss_pct\":" << snap_.pingLossPct << ",";
    js << "\"tcp_port\":" << snap_.tcpPort << ",";
    js << "\"tcp_time_ms\":" << snap_.tcpTimeMs << ",";
    js << "\"http_status\":" << snap_.httpStatus << ",";
    js << "\"http_direct_ms\":" << snap_.httpDirectMs << ",";
    js << "\"http_proxy_status\":" << snap_.httpProxyStatus << ",";
    js << "\"http_proxy_ms\":" << snap_.httpProxyMs << ",";
    js << "\"hops\":[";
    for (size_t i = 0; i < snap_.hops.size(); ++i) {
        const auto& h = snap_.hops[i];
        if (i) js << ",";
        js << "{\"ttl\":" << h.ttl
           << ",\"ip\":\"" << jsonEscape(h.ip) << "\""
           << ",\"rtt\":" << h.rttMs
           << ",\"note\":\"" << jsonEscape(h.note) << "\"}";
    }
    js << "],";
    js << "\"summary\":\"" << jsonEscape(snap_.summary) << "\"";
    js << "}";
    return js.str();
}


struct ProcConnRow {
    std::string proto;
    std::string local;
    std::string remote;
    std::string remoteIp;
    std::string state;
    int sortRank = 9;
    uint16_t lport = 0;
};

static std::string fmtIpv4Port(DWORD addrNetOrder, DWORD portNetOrder, uint16_t* outPort = nullptr) {
    IN_ADDR a{};
    a.S_un.S_addr = addrNetOrder;
    char buf[INET_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET, &a, buf, sizeof(buf))) std::snprintf(buf, sizeof(buf), "0.0.0.0");
    uint16_t p = ntohs((uint16_t)portNetOrder);
    if (outPort) *outPort = p;
    return std::string(buf) + ":" + std::to_string(p);
}

static std::string fmtIpv4Only(DWORD addrNetOrder) {
    IN_ADDR a{};
    a.S_un.S_addr = addrNetOrder;
    char buf[INET_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET, &a, buf, sizeof(buf))) return "";
    return buf;
}

static std::string fmtIpv6Port(const UCHAR addrBytes[16], DWORD portNetOrder, uint16_t* outPort = nullptr) {
    IN6_ADDR a{};
    std::memcpy(&a, addrBytes, 16);
    char buf[INET6_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET6, &a, buf, sizeof(buf))) std::snprintf(buf, sizeof(buf), "::");
    uint16_t p = ntohs((uint16_t)portNetOrder);
    if (outPort) *outPort = p;
    return "[" + std::string(buf) + "]:" + std::to_string(p);
}

static std::string fmtIpv6Only(const UCHAR addrBytes[16]) {
    IN6_ADDR a{};
    std::memcpy(&a, addrBytes, 16);
    char buf[INET6_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET6, &a, buf, sizeof(buf))) return "";
    return buf;
}

static void tcpStateInfo(DWORD st, std::string& label, int& rank) {
    switch (st) {
        case MIB_TCP_STATE_ESTAB:      label = "已连接"; rank = 0; break;
        case MIB_TCP_STATE_LISTEN:     label = "监听中"; rank = 1; break;
        case MIB_TCP_STATE_SYN_SENT:   label = "SYN_SENT"; rank = 2; break;
        case MIB_TCP_STATE_SYN_RCVD:   label = "SYN_RCVD"; rank = 2; break;
        case MIB_TCP_STATE_CLOSE_WAIT: label = "CLOSE_WAIT"; rank = 4; break;
        case MIB_TCP_STATE_TIME_WAIT:  label = "TIME_WAIT"; rank = 4; break;
        case MIB_TCP_STATE_FIN_WAIT1:
        case MIB_TCP_STATE_FIN_WAIT2:  label = "FIN_WAIT"; rank = 4; break;
        case MIB_TCP_STATE_CLOSING:
        case MIB_TCP_STATE_LAST_ACK:   label = "关闭中"; rank = 4; break;
        default:                       label = "已关闭"; rank = 5; break;
    }
}


std::unordered_map<uint32_t, ProcNetCount> queryAllProcessNetCounts() {
    std::unordered_map<uint32_t, ProcNetCount> res;
    DWORD sz = 0;
    if (GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
        std::vector<uint8_t> buf(sz);
        if (GetExtendedTcpTable(buf.data(), &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& r = tbl->table[i];
                if (r.dwOwningPid == 0) continue;
                auto& c = res[r.dwOwningPid];
                ++c.total;
                if (r.dwState == MIB_TCP_STATE_ESTAB) ++c.estab;
            }
        }
    }
    sz = 0;
    if (GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
        std::vector<uint8_t> buf(sz);
        if (GetExtendedTcpTable(buf.data(), &sz, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& r = tbl->table[i];
                if (r.dwOwningPid == 0) continue;
                auto& c = res[r.dwOwningPid];
                ++c.total;
                if (r.dwState == MIB_TCP_STATE_ESTAB) ++c.estab;
            }
        }
    }
    sz = 0;
    if (GetExtendedUdpTable(nullptr, &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
        std::vector<uint8_t> buf(sz);
        if (GetExtendedUdpTable(buf.data(), &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& r = tbl->table[i];
                if (r.dwOwningPid == 0) continue;
                ++res[r.dwOwningPid].total;
            }
        }
    }
    sz = 0;
    if (GetExtendedUdpTable(nullptr, &sz, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
        std::vector<uint8_t> buf(sz);
        if (GetExtendedUdpTable(buf.data(), &sz, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID*>(buf.data());
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& r = tbl->table[i];
                if (r.dwOwningPid == 0) continue;
                ++res[r.dwOwningPid].total;
            }
        }
    }
    return res;
}

std::string queryProcessConnectionsJson(uint32_t pid) {
    std::vector<ProcConnRow> rows;
    if (pid > 0) {
        // TCP v4
        DWORD sz = 0;
        if (GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
            std::vector<uint8_t> buf(sz);
            if (GetExtendedTcpTable(buf.data(), &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
                const auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    const auto& r = tbl->table[i];
                    if (r.dwOwningPid != pid) continue;
                    ProcConnRow cr;
                    cr.proto = "TCP";
                    cr.local = fmtIpv4Port(r.dwLocalAddr, r.dwLocalPort, &cr.lport);
                    if (r.dwState == MIB_TCP_STATE_LISTEN || (r.dwRemoteAddr == 0 && r.dwRemotePort == 0)) {
                        cr.remote = "*:*";
                    } else {
                        cr.remote = fmtIpv4Port(r.dwRemoteAddr, r.dwRemotePort);
                        cr.remoteIp = fmtIpv4Only(r.dwRemoteAddr);
                    }
                    tcpStateInfo(r.dwState, cr.state, cr.sortRank);
                    rows.push_back(std::move(cr));
                }
            }
        }
        // TCP v6
        sz = 0;
        if (GetExtendedTcpTable(nullptr, &sz, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
            std::vector<uint8_t> buf(sz);
            if (GetExtendedTcpTable(buf.data(), &sz, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
                const auto* tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    const auto& r = tbl->table[i];
                    if (r.dwOwningPid != pid) continue;
                    ProcConnRow cr;
                    cr.proto = "TCP6";
                    cr.local = fmtIpv6Port(r.ucLocalAddr, r.dwLocalPort, &cr.lport);
                    if (r.dwState == MIB_TCP_STATE_LISTEN) {
                        cr.remote = "*:*";
                    } else {
                        cr.remote = fmtIpv6Port(r.ucRemoteAddr, r.dwRemotePort);
                        cr.remoteIp = fmtIpv6Only(r.ucRemoteAddr);
                    }
                    tcpStateInfo(r.dwState, cr.state, cr.sortRank);
                    rows.push_back(std::move(cr));
                }
            }
        }
        // UDP v4
        sz = 0;
        if (GetExtendedUdpTable(nullptr, &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
            std::vector<uint8_t> buf(sz);
            if (GetExtendedUdpTable(buf.data(), &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
                const auto* tbl = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    const auto& r = tbl->table[i];
                    if (r.dwOwningPid != pid) continue;
                    ProcConnRow cr;
                    cr.proto = "UDP";
                    cr.local = fmtIpv4Port(r.dwLocalAddr, r.dwLocalPort, &cr.lport);
                    cr.remote = "*:*";
                    cr.state = "UDP";
                    cr.sortRank = 3;
                    rows.push_back(std::move(cr));
                }
            }
        }
        // UDP v6
        sz = 0;
        if (GetExtendedUdpTable(nullptr, &sz, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
            std::vector<uint8_t> buf(sz);
            if (GetExtendedUdpTable(buf.data(), &sz, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
                const auto* tbl = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    const auto& r = tbl->table[i];
                    if (r.dwOwningPid != pid) continue;
                    ProcConnRow cr;
                    cr.proto = "UDP6";
                    cr.local = fmtIpv6Port(r.ucLocalAddr, r.dwLocalPort, &cr.lport);
                    cr.remote = "*:*";
                    cr.state = "UDP";
                    cr.sortRank = 3;
                    rows.push_back(std::move(cr));
                }
            }
        }
    }

    std::sort(rows.begin(), rows.end(), [](const ProcConnRow& a, const ProcConnRow& b) {
        if (a.sortRank != b.sortRank) return a.sortRank < b.sortRank;
        return a.lport < b.lport;
    });

    int estabCnt = 0, listenCnt = 0;
    for (const auto& r : rows) {
        if (r.sortRank == 0) ++estabCnt;
        else if (r.sortRank == 1) ++listenCnt;
    }

    size_t limit = std::min<size_t>(rows.size(), 120);
    std::ostringstream js;
    js << "{\"pid\":" << pid
       << ",\"total\":" << rows.size()
       << ",\"estab\":" << estabCnt
       << ",\"listen\":" << listenCnt
       << ",\"items\":[";
    for (size_t i = 0; i < limit; ++i) {
        const auto& r = rows[i];
        if (i) js << ",";
        js << "{\"proto\":\"" << jsonEscape(r.proto) << "\","
           << "\"local\":\"" << jsonEscape(r.local) << "\","
           << "\"remote\":\"" << jsonEscape(r.remote) << "\","
           << "\"remote_ip\":\"" << jsonEscape(r.remoteIp) << "\","
           << "\"state\":\"" << jsonEscape(r.state) << "\","
           << "\"rank\":" << r.sortRank << "}";
    }
    js << "]}";
    return js.str();
}



static std::mutex& getPingLogMutex() {
    static std::mutex mu;
    return mu;
}

std::wstring getPingLogPathW() {
    wchar_t path[MAX_PATH]{};
    DWORD len = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::wstring exePath(path, len);
        size_t pos = exePath.find_last_of(L"\\/");
        if (pos != std::wstring::npos) {
            return exePath.substr(0, pos + 1) + L"ping_history.log";
        }
    }
    return L"ping_history.log";
}

bool clearPingLogFile() {
    std::lock_guard<std::mutex> lk(getPingLogMutex());
    std::ofstream ofs(getPingLogPathW().c_str(), std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) return false;
    ofs.close();
    return true;
}

static void appendPingLogLine(const std::string& host, const std::string& ip, int rttMs) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char ts[32];
    std::snprintf(ts, sizeof(ts), "%04d-%02d-%02d %02d:%02d:%02d",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::lock_guard<std::mutex> lk(getPingLogMutex());
    std::ofstream ofs(getPingLogPathW().c_str(), std::ios::binary | std::ios::app);
    if (!ofs.is_open()) return;
    ofs << ts << "  " << host << "  (" << (ip.empty() ? "--" : ip) << ")  ";
    if (rttMs >= 0) ofs << rttMs << " ms  OK\r\n";
    else ofs << "TIMEOUT\r\n";
}

std::string pingHostOnceJson(const std::string& targetHost) {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    std::string host = normalizeHostInput(targetHost);
    if (host.empty()) host = "www.baidu.com";

    struct DnsCacheEntry {
        std::string ip;
        uint32_t ipNetOrder = 0;
        std::chrono::steady_clock::time_point ts;
    };
    static std::mutex dnsCacheMu;
    static std::unordered_map<std::string, DnsCacheEntry> dnsCache;

    std::string ip;
    uint32_t ipNetOrder = 0;
    IN_ADDR addr{};
    if (inet_pton(AF_INET, host.c_str(), &addr) == 1) {
        ip = host;
        ipNetOrder = addr.S_un.S_addr;
    } else {
        auto now = std::chrono::steady_clock::now();
        {
            std::lock_guard<std::mutex> lk(dnsCacheMu);
            auto it = dnsCache.find(host);
            if (it != dnsCache.end() &&
                std::chrono::duration_cast<std::chrono::seconds>(now - it->second.ts).count() < 60) {
                ip = it->second.ip;
                ipNetOrder = it->second.ipNetOrder;
            }
        }
        if (ipNetOrder == 0) {
            addrinfo hints{};
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_STREAM;
            addrinfo* res = nullptr;
            if (getaddrinfo(host.c_str(), nullptr, &hints, &res) == 0 && res) {
                auto* sin = reinterpret_cast<sockaddr_in*>(res->ai_addr);
                ipNetOrder = sin->sin_addr.S_un.S_addr;
                char buf[INET_ADDRSTRLEN]{};
                if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) ip = buf;
                freeaddrinfo(res);
                if (ipNetOrder != 0) {
                    std::lock_guard<std::mutex> lk(dnsCacheMu);
                    dnsCache[host] = DnsCacheEntry{ip, ipNetOrder, now};
                }
            }
        }
    }

    int rtt = -1;
    if (ipNetOrder != 0) {
        rtt = icmpPingOnce(ipNetOrder, 950, 0, nullptr, nullptr);
    }

    appendPingLogLine(host, ip, rtt);

    std::string out = "{";
    out += "\"ok\":" + std::string(ipNetOrder != 0 ? "true" : "false");
    out += ",\"host\":\"" + jsonEscape(host) + "\"";
    out += ",\"ip\":\"" + jsonEscape(ip) + "\"";
    out += ",\"rtt_ms\":" + std::to_string(rtt);
    out += "}";
    return out;
}
