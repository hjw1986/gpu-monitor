#include "speedtest.h"
#include "gpu_collector.h"

#include <winhttp.h>
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <numeric>

#ifndef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
#define WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY 4
#endif

namespace {

static SpeedNodeInfo makeCloudflareNode() {
    SpeedNodeInfo n;
    n.id = "cf";
    n.name = "Cloudflare 全球节点 (下载+上传)";
    n.sponsor = "Cloudflare";
    n.city = "Anycast";
    n.distanceKm = 0;
    n.host = L"speed.cloudflare.com";
    n.port = INTERNET_DEFAULT_HTTPS_PORT;
    n.useHttps = true;
    n.isOokla = false;
    n.pingPath = L"/__down?bytes=0";
    n.pingVerb = L"GET";
    n.downPath = L"/__down?bytes=25000000";
    n.upPath = L"/__up";
    return n;
}

static double nowSec() {
    static LARGE_INTEGER freq = []() {
        LARGE_INTEGER f{};
        QueryPerformanceFrequency(&f);
        return f;
    }();
    LARGE_INTEGER cnt{};
    QueryPerformanceCounter(&cnt);
    return (double)cnt.QuadPart / (double)freq.QuadPart;
}

static std::string currentTimeStr() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);
    return buf;
}

static std::string toLowerAscii(std::string s) {
    for (char& c : s) {
        c = (char)std::tolower((unsigned char)c);
    }
    return s;
}

static HINTERNET openSession(bool direct = false) {
    DWORD accessType = direct ? WINHTTP_ACCESS_TYPE_NO_PROXY : WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
    HINTERNET h = WinHttpOpen(
        L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        accessType,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0);
    if (!h) {
        h = WinHttpOpen(
            L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            WINHTTP_NO_PROXY_NAME,
            WINHTTP_NO_PROXY_BYPASS,
            0);
    }
    if (h) {
        WinHttpSetTimeouts(h, 5000, 5000, 10000, 10000);
    }
    return h;
}

static void relaxOoklaSslIfNeeded(HINTERNET hReq, const SpeedNodeInfo& node) {
    if (!node.useHttps || !node.isOokla) return;
    DWORD secFlags = SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
    WinHttpSetOption(hReq, WINHTTP_OPTION_SECURITY_FLAGS, &secFlags, sizeof(secFlags));
}

static std::string httpGetString(HINTERNET hSession, const wchar_t* host, const wchar_t* path,
                                 const wchar_t* extraHeaders = nullptr, DWORD* outStatus = nullptr) {
    std::string res;
    if (outStatus) *outStatus = 0;
    HINTERNET hConn = WinHttpConnect(hSession, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConn) return res;

    HINTERNET hReq = WinHttpOpenRequest(
        hConn, L"GET", path, nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_REFRESH | WINHTTP_FLAG_SECURE);
    if (hReq) {
        DWORD hdrLen = extraHeaders ? (DWORD)wcslen(extraHeaders) : 0;
        if (WinHttpSendRequest(hReq, extraHeaders ? extraHeaders : WINHTTP_NO_ADDITIONAL_HEADERS, hdrLen,
                               WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
            WinHttpReceiveResponse(hReq, nullptr)) {
            if (outStatus) {
                DWORD st = 0, sz = sizeof(st);
                WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    nullptr, &st, &sz, nullptr);
                *outStatus = st;
            }
            DWORD avail = 0;
            char buf[8192];
            while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
                DWORD toRead = std::min<DWORD>(avail, sizeof(buf));
                DWORD nread = 0;
                if (!WinHttpReadData(hReq, buf, toRead, &nread) || nread == 0) break;
                res.append(buf, nread);
                if (res.size() > 8 * 1024 * 1024) break;
            }
        }
        WinHttpCloseHandle(hReq);
    }
    WinHttpCloseHandle(hConn);
    return res;
}

static std::string extractXmlAttr(const std::string& xml, const std::string& attr) {
    std::string pat = attr + "=\"";
    size_t p = xml.find(pat);
    if (p == std::string::npos) return {};
    p += pat.size();
    size_t e = xml.find('"', p);
    if (e == std::string::npos) return {};
    return xml.substr(p, e - p);
}

static void appendUtf8Codepoint(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out += (char)cp;
    } else if (cp <= 0x7FF) {
        out += (char)(0xC0 | ((cp >> 6) & 0x1F));
        out += (char)(0x80 | (cp & 0x3F));
    } else if (cp <= 0xFFFF) {
        out += (char)(0xE0 | ((cp >> 12) & 0x0F));
        out += (char)(0x80 | ((cp >> 6) & 0x3F));
        out += (char)(0x80 | (cp & 0x3F));
    } else if (cp <= 0x10FFFF) {
        out += (char)(0xF0 | ((cp >> 18) & 0x07));
        out += (char)(0x80 | ((cp >> 12) & 0x3F));
        out += (char)(0x80 | ((cp >> 6) & 0x3F));
        out += (char)(0x80 | (cp & 0x3F));
    }
}

static int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static size_t findJsonKeyColon(const std::string& obj, const std::string& key) {
    std::string pat = "\"" + key + "\"";
    size_t pos = 0;
    while (pos < obj.size()) {
        size_t f = obj.find(pat, pos);
        if (f == std::string::npos) return std::string::npos;
        size_t p = f + pat.size();
        while (p < obj.size() && (obj[p] == ' ' || obj[p] == '\t' || obj[p] == '\r' || obj[p] == '\n')) ++p;
        if (p < obj.size() && obj[p] == ':') {
            return p + 1;
        }
        pos = f + pat.size();
    }
    return std::string::npos;
}

static std::string extractJsonStrField(const std::string& obj, const std::string& key) {
    size_t pos = findJsonKeyColon(obj, key);
    if (pos == std::string::npos) return {};
    while (pos < obj.size() && (obj[pos] == ' ' || obj[pos] == '\t' || obj[pos] == '\r' || obj[pos] == '\n')) ++pos;
    if (pos >= obj.size() || obj[pos] != '"') return {};
    ++pos;
    std::string out;
    while (pos < obj.size()) {
        char c = obj[pos++];
        if (c == '\\' && pos < obj.size()) {
            char n = obj[pos++];
            if (n == '"' || n == '\\' || n == '/') out += n;
            else if (n == 'n') out += '\n';
            else if (n == 'r') out += '\r';
            else if (n == 't') out += '\t';
            else if (n == 'u' && pos + 4 <= obj.size()) {
                uint32_t cp = 0;
                bool ok = true;
                for (int k = 0; k < 4; ++k) {
                    int hv = hexVal(obj[pos + k]);
                    if (hv < 0) { ok = false; break; }
                    cp = (cp << 4) | (uint32_t)hv;
                }
                if (ok) {
                    pos += 4;
                    appendUtf8Codepoint(out, cp);
                } else {
                    out += n;
                }
            } else {
                out += n;
            }
        } else if (c == '"') {
            break;
        } else {
            out += c;
        }
    }
    return out;
}

static int extractJsonNumField(const std::string& obj, const std::string& key) {
    size_t pos = findJsonKeyColon(obj, key);
    if (pos == std::string::npos) return 0;
    while (pos < obj.size() && (obj[pos] == ' ' || obj[pos] == '\t' || obj[pos] == '"')) ++pos;
    return (int)std::strtol(obj.c_str() + pos, nullptr, 10);
}

static void replaceCaseInsensitive(std::string& s, const char* pat, const char* rep) {
    std::string lp = toLowerAscii(pat);
    size_t pos = 0;
    while (pos < s.size()) {
        std::string ls = toLowerAscii(s);
        size_t f = ls.find(lp, pos);
        if (f == std::string::npos) break;
        s.replace(f, lp.size(), rep);
        pos = f + std::strlen(rep);
    }
}

static std::string trimSpaces(std::string s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == ',' || s.front() == '-')) s.erase(s.begin());
    while (!s.empty() && (s.back() == ' ' || s.back() == ',' || s.back() == '-')) s.pop_back();
    std::string out;
    bool prevSp = false;
    for (char c : s) {
        if (c == ' ') {
            if (!prevSp) out.push_back(c);
            prevSp = true;
        } else {
            out.push_back(c);
            prevSp = false;
        }
    }
    return out;
}

static std::string translateGeoCn(std::string s) {
    static const struct { const char* en; const char* cn; } kGeo[] = {
        {"Inner Mongolia", "内蒙古"},
        {"Heilongjiang", "黑龙江"},
        {"Shijiazhuang", "石家庄"},
        {"Hohhot", "呼和浩特"},
        {"Guangdong", "广东"},
        {"Guangzhou", "广州"},
        {"Shenzhen", "深圳"},
        {"Chongqing", "重庆"},
        {"Changchun", "长春"},
        {"Changsha", "长沙"},
        {"Changzhou", "常州"},
        {"Zhengzhou", "郑州"},
        {"Hangzhou", "杭州"},
        {"Shanghai", "上海"},
        {"Shenyang", "沈阳"},
        {"Shaanxi", "陕西"},
        {"Shandong", "山东"},
        {"Zhejiang", "浙江"},
        {"Liaoning", "辽宁"},
        {"Nanchang", "南昌"},
        {"Dongguan", "东莞"},
        {"Zhongshan", "中山"},
        {"Nantong", "南通"},
        {"Yangzhou", "扬州"},
        {"Shaoxing", "绍兴"},
        {"Qingdao", "青岛"},
        {"Kunming", "昆明"},
        {"Guiyang", "贵阳"},
        {"Nanning", "南宁"},
        {"Harbin", "哈尔滨"},
        {"Taiyuan", "太原"},
        {"Lanzhou", "兰州"},
        {"Urumqi", "乌鲁木齐"},
        {"Yinchuan", "银川"},
        {"Tianjin", "天津"},
        {"Beijing", "北京"},
        {"Nanjing", "南京"},
        {"Chengdu", "成都"},
        {"Sichuan", "四川"},
        {"Jiangsu", "江苏"},
        {"Jiangxi", "江西"},
        {"Guangxi", "广西"},
        {"Guizhou", "贵阳"},
        {"Yunnan", "云南"},
        {"Fujian", "福建"},
        {"Xiamen", "厦门"},
        {"Fuzhou", "福州"},
        {"Quanzhou", "泉州"},
        {"Jiaxing", "嘉兴"},
        {"Taizhou", "台州"},
        {"Wenzhou", "温州"},
        {"Ningbo", "宁波"},
        {"Jinhua", "金华"},
        {"Suzhou", "苏州"},
        {"Xuzhou", "徐州"},
        {"Yantai", "烟台"},
        {"Weifang", "威海"},
        {"Luoyang", "洛阳"},
        {"Huizhou", "惠州"},
        {"Foshan", "佛山"},
        {"Zhuhai", "珠海"},
        {"Haikou", "海口"},
        {"Hainan", "海南"},
        {"Sanya", "三亚"},
        {"Wuhan", "武汉"},
        {"Hubei", "湖北"},
        {"Hunan", "湖南"},
        {"Henan", "河南"},
        {"Hebei", "河北"},
        {"Anhui", "安徽"},
        {"Hefei", "合肥"},
        {"Wuhu", "芜湖"},
        {"Jinan", "济南"},
        {"Dalian", "大连"},
        {"Shanxi", "山西"},
        {"Jilin", "吉林"},
        {"Gansu", "甘肃"},
        {"Qinghai", "青海"},
        {"Xining", "西宁"},
        {"Ningxia", "宁夏"},
        {"Xinjiang", "新疆"},
        {"Tibet", "西藏"},
        {"Lhasa", "拉萨"},
        {"Wuxi", "无锡"},
        {"Xi'an", "西安"},
        {"Xian", "西安"},
        {"Hong Kong", "香港"},
        {"Macau", "澳门"},
        {"Taipei", "台北"},
        {"Kaohsiung", "高雄"},
        {"Singapore", "新加坡"},
        {"Tokyo", "东京"},
        {"Osaka", "大阪"},
        {"Seoul", "首尔"},
        {"Los Angeles", "洛杉矶"},
        {"San Jose", "圣何塞"},
        {"Frankfurt", "法兰克福"},
        {"London", "伦敦"}
    };
    for (const auto& item : kGeo) {
        replaceCaseInsensitive(s, item.en, item.cn);
    }
    replaceCaseInsensitive(s, ", China", "");
    replaceCaseInsensitive(s, "China", "");
    return trimSpaces(s);
}

static std::string translateSponsorCn(std::string s) {
    replaceCaseInsensitive(s, "China Telecom", "中国电信");
    replaceCaseInsensitive(s, "Chinanet", "中国电信");
    replaceCaseInsensitive(s, "China Mobile", "中国移动");
    replaceCaseInsensitive(s, "CMCC", "中国移动");
    replaceCaseInsensitive(s, "China Unicom", "中国联通");
    replaceCaseInsensitive(s, "China Broadnet", "中国广电");
    replaceCaseInsensitive(s, "CERNET", "中国教育网");
    replaceCaseInsensitive(s, "CSTNET", "中国科技网");
    replaceCaseInsensitive(s, "Alibaba", "阿里云");
    replaceCaseInsensitive(s, "Aliyun", "阿里云");
    replaceCaseInsensitive(s, "Tencent", "腾讯云");
    replaceCaseInsensitive(s, "Baidu", "百度云");
    replaceCaseInsensitive(s, "Huawei", "华为云");
    replaceCaseInsensitive(s, "Group", "");
    replaceCaseInsensitive(s, "Co., Ltd.", "");
    replaceCaseInsensitive(s, "Co.,Ltd.", "");
    replaceCaseInsensitive(s, "Co.,Ltd", "");
    replaceCaseInsensitive(s, "Corporation", "");
    replaceCaseInsensitive(s, "Branch", "");
    replaceCaseInsensitive(s, "Province", "");
    replaceCaseInsensitive(s, "Telecom", "电信");
    replaceCaseInsensitive(s, "Mobile", "移动");
    replaceCaseInsensitive(s, "Unicom", "联通");
    s = translateGeoCn(std::move(s));
    return trimSpaces(s);
}


static std::vector<SpeedNodeInfo> parseOoklaServersJson(const std::string& json) {
    std::vector<SpeedNodeInfo> list;
    size_t pos = 0;
    while (pos < json.size()) {
        size_t s = json.find('{', pos);
        if (s == std::string::npos) break;
        bool inStr = false;
        int depth = 0;
        size_t e = s;
        while (e < json.size()) {
            char c = json[e];
            if (c == '\\' && inStr) { e += 2; continue; }
            if (c == '"') inStr = !inStr;
            else if (!inStr) {
                if (c == '{') ++depth;
                else if (c == '}') {
                    --depth;
                    if (depth == 0) { ++e; break; }
                }
            }
            ++e;
        }
        if (depth != 0) break;
        std::string obj = json.substr(s, e - s);
        pos = e;

        std::string id = extractJsonStrField(obj, "id");
        std::string url = extractJsonStrField(obj, "url");
        std::string hostStr = extractJsonStrField(obj, "host");
        std::string sponsor = extractJsonStrField(obj, "sponsor");
        std::string city = extractJsonStrField(obj, "name");
        std::string cc = extractJsonStrField(obj, "cc");
        int httpsOk = extractJsonNumField(obj, "https_functional");
        int dist = extractJsonNumField(obj, "distance");

        if (id.empty() || hostStr.empty()) continue;
        // 只保留中国大陆节点（cc == CN）
        if (!cc.empty() && cc != "CN") continue;

        // 解析 host:port
        std::string hostOnly = hostStr;
        unsigned short port = 8080;
        size_t colon = hostStr.rfind(':');
        if (colon != std::string::npos) {
            hostOnly = hostStr.substr(0, colon);
            int p = std::atoi(hostStr.substr(colon + 1).c_str());
            if (p > 0 && p <= 65535) port = (unsigned short)p;
        }

        // 解析 url 中的路径目录，如 http://xxx/speedtest/upload.php -> /speedtest
        std::string basePath = "/speedtest";
        size_t schemeEnd = url.find("://");
        size_t pathStart = (schemeEnd != std::string::npos) ? url.find('/', schemeEnd + 3) : url.find('/');
        if (pathStart != std::string::npos) {
            size_t lastSlash = url.rfind('/');
            if (lastSlash != std::string::npos && lastSlash >= pathStart) {
                basePath = url.substr(pathStart, lastSlash - pathStart);
            }
        }
        if (basePath == "/") basePath = "";

        SpeedNodeInfo n;
        n.id = "ookla_" + id;
        std::string cnSponsor = sponsor.empty() ? "测速节点" : translateSponsorCn(sponsor);
        std::string cnCity = city.empty() ? "" : translateGeoCn(city);
        n.sponsor = cnSponsor;
        n.city = cnCity;
        n.distanceKm = dist;
        n.name = n.sponsor;
        if (!cnCity.empty()) n.name += " · " + cnCity;
        if (dist > 0) n.name += " (" + std::to_string(dist) + " km)";

        n.host = utf8ToWide(hostOnly);
        n.port = port;
        n.useHttps = (url.rfind("https://", 0) == 0) || (httpsOk == 1 && port == 443);
        n.isOokla = true;
        n.pingPath = utf8ToWide(basePath + "/latency.txt");
        n.pingVerb = L"GET";
        n.downPath = utf8ToWide(basePath + "/random4000x4000.jpg");
        n.upPath = utf8ToWide(basePath + "/upload.php");
        list.push_back(std::move(n));
    }
    return list;
}




static bool parseHttpUrlParts(const std::string& url, bool& useHttps, std::string& host, unsigned short& port, std::string& path) {
    if (url.empty()) return false;
    size_t pos = 0;
    if (url.rfind("https://", 0) == 0) {
        useHttps = true;
        pos = 8;
        port = 443;
    } else if (url.rfind("http://", 0) == 0) {
        useHttps = false;
        pos = 7;
        port = 80;
    } else {
        return false;
    }
    size_t slash = url.find('/', pos);
    std::string hostPort = (slash == std::string::npos) ? url.substr(pos) : url.substr(pos, slash - pos);
    path = (slash == std::string::npos) ? "/" : url.substr(slash);
    size_t colon = hostPort.rfind(':');
    if (colon != std::string::npos) {
        host = hostPort.substr(0, colon);
        int p = std::atoi(hostPort.substr(colon + 1).c_str());
        if (p > 0 && p <= 65535) port = (unsigned short)p;
    } else {
        host = hostPort;
    }
    return !host.empty();
}

static std::vector<SpeedNodeInfo> parseSpeedtestCnJson(const std::string& json) {
    std::vector<SpeedNodeInfo> list;
    // nodes.speedtest.cn 可能返回顶层数组 [{...}] 或外层包装 {"code":...,"data":[{...}]}
    size_t pos = 0;
    size_t endLimit = json.size();
    {
        bool inStr = false;
        for (size_t i = 0; i < json.size(); ++i) {
            char c = json[i];
            if (c == '\\' && inStr) { ++i; continue; }
            if (c == '"') inStr = !inStr;
            else if (!inStr && c == '[') {
                size_t j = i + 1;
                while (j < json.size() && (json[j] == ' ' || json[j] == '\t' || json[j] == '\r' || json[j] == '\n')) ++j;
                if (j < json.size() && json[j] == '{') {
                    pos = j;
                    break;
                }
            }
        }
    }
    while (pos < endLimit) {
        while (pos < endLimit && json[pos] != '{' && json[pos] != ']') ++pos;
        if (pos >= endLimit || json[pos] == ']') break;
        size_t s = pos;
        bool inStr = false;
        int depth = 0;
        size_t e = s;
        while (e < endLimit) {
            char c = json[e];
            if (c == '\\' && inStr) { e += 2; continue; }
            if (c == '"') inStr = !inStr;
            else if (!inStr) {
                if (c == '{') ++depth;
                else if (c == '}') {
                    --depth;
                    if (depth == 0) { ++e; break; }
                }
            }
            ++e;
        }
        if (depth != 0) break;
        std::string obj = json.substr(s, e - s);
        pos = e;

        if (findJsonKeyColon(obj, "active") != std::string::npos && extractJsonNumField(obj, "active") == 0) {
            continue;
        }

        std::string dlUrl = extractJsonStrField(obj, "downloadUrl");
        if (dlUrl.empty()) dlUrl = extractJsonStrField(obj, "download");
        std::string ulUrl = extractJsonStrField(obj, "uploadUrl");
        if (ulUrl.empty()) ulUrl = extractJsonStrField(obj, "upload");
        std::string hiUrl = extractJsonStrField(obj, "pingUrl");
        if (hiUrl.empty()) hiUrl = extractJsonStrField(obj, "hello");
        std::string hostField = extractJsonStrField(obj, "host");
        if (dlUrl.empty() && hiUrl.empty() && hostField.empty()) continue;

        bool useHttps = (extractJsonNumField(obj, "https") == 1);
        std::string host, downPath = "/download?size=25000000", upPath = "/upload", pingPath = "/hello";
        unsigned short port = useHttps ? 443 : 8080;

        if (!dlUrl.empty()) {
            if (!parseHttpUrlParts(dlUrl, useHttps, host, port, downPath)) continue;
            if (downPath.find('?') == std::string::npos && downPath.find("download") != std::string::npos) {
                downPath += "?size=25000000";
            }
        } else if (!hiUrl.empty()) {
            if (!parseHttpUrlParts(hiUrl, useHttps, host, port, pingPath)) continue;
        } else {
            size_t colon = hostField.rfind(':');
            if (colon != std::string::npos) {
                host = hostField.substr(0, colon);
                int p = std::atoi(hostField.substr(colon + 1).c_str());
                if (p > 0 && p <= 65535) port = (unsigned short)p;
            } else {
                host = hostField;
            }
        }

        if (!hiUrl.empty()) {
            bool hHttps = useHttps; std::string hHost; unsigned short hPort = port; std::string hPath;
            if (parseHttpUrlParts(hiUrl, hHttps, hHost, hPort, hPath)) pingPath = hPath;
        }
        if (!ulUrl.empty()) {
            bool uHttps = useHttps; std::string uHost; unsigned short uPort = port; std::string uPath;
            if (parseHttpUrlParts(ulUrl, uHttps, uHost, uPort, uPath)) upPath = uPath;
        }

        std::string id = extractJsonStrField(obj, "id");
        if (id.empty()) {
            int nid = extractJsonNumField(obj, "id");
            id = (nid > 0) ? std::to_string(nid) : host;
        }
        std::string name = extractJsonStrField(obj, "name");
        std::string sponsor = extractJsonStrField(obj, "sponsor");
        std::string op = extractJsonStrField(obj, "operator");
        if (op.empty()) op = extractJsonStrField(obj, "isp");
        std::string prov = extractJsonStrField(obj, "province");
        std::string city = extractJsonStrField(obj, "city");
        std::string cc = extractJsonStrField(obj, "country_code");
        if (!cc.empty() && cc != "CN") continue;

        if (op == "电信") op = "中国电信";
        else if (op == "移动") op = "中国移动";
        else if (op == "联通") op = "中国联通";
        else if (op == "广电") op = "中国广电";

        std::string dispSponsor = !op.empty() ? translateSponsorCn(op)
                                : (!sponsor.empty() ? translateSponsorCn(sponsor) : "测速网节点");
        std::string dispGeo = translateGeoCn(prov + (city.empty() || city == prov ? "" : (" " + city)));
        std::string dispName = dispSponsor;
        if (!dispGeo.empty()) dispName += " · " + dispGeo;
        if (!name.empty() && name != dispSponsor && name != dispGeo) {
            dispName += " (" + translateSponsorCn(name) + ")";
        } else if (!sponsor.empty() && sponsor != op && sponsor.find("云测节点") == std::string::npos) {
            std::string cnSp = translateSponsorCn(sponsor);
            if (dispName.find(cnSp) == std::string::npos) dispName += " (" + cnSp + ")";
        }

        int distKm = extractJsonNumField(obj, "distance");
        if (distKm <= 0) distKm = 50;

        SpeedNodeInfo n;
        n.id = "scn_" + id;
        n.sponsor = dispSponsor;
        n.city = dispGeo;
        n.distanceKm = distKm;
        n.name = "[测速网] " + dispName;
        n.host = utf8ToWide(host);
        n.port = port;
        n.useHttps = useHttps;
        n.isOokla = true;
        n.pingPath = utf8ToWide(pingPath);
        n.pingVerb = L"GET";
        n.downPath = utf8ToWide(downPath);
        n.upPath = utf8ToWide(upPath);
        list.push_back(std::move(n));
    }
    return list;
}

static std::vector<SpeedNodeInfo> parseGlobalSpeedJson(const std::string& json) {
    std::vector<SpeedNodeInfo> list;
    size_t pos = 0;
    size_t endLimit = json.size();
    {
        bool inStr = false;
        for (size_t i = 0; i < json.size(); ++i) {
            char c = json[i];
            if (c == '\\' && inStr) { ++i; continue; }
            if (c == '"') inStr = !inStr;
            else if (!inStr && c == '[') {
                size_t j = i + 1;
                while (j < json.size() && (json[j] == ' ' || json[j] == '\t' || json[j] == '\r' || json[j] == '\n')) ++j;
                if (j < json.size() && json[j] == '{') {
                    pos = j;
                    break;
                }
            }
        }
    }
    while (pos < endLimit) {
        while (pos < endLimit && json[pos] != '{' && json[pos] != ']') ++pos;
        if (pos >= endLimit || json[pos] == ']') break;
        size_t s = pos;
        bool inStr = false;
        int depth = 0;
        size_t e = s;
        while (e < endLimit) {
            char c = json[e];
            if (c == '\\' && inStr) { e += 2; continue; }
            if (c == '"') inStr = !inStr;
            else if (!inStr) {
                if (c == '{') ++depth;
                else if (c == '}') {
                    --depth;
                    if (depth == 0) { ++e; break; }
                }
            }
            ++e;
        }
        if (depth != 0) break;
        std::string obj = json.substr(s, e - s);
        pos = e;

        if (findJsonKeyColon(obj, "active") != std::string::npos && extractJsonNumField(obj, "active") == 0) continue;
        if (findJsonKeyColon(obj, "status") != std::string::npos && extractJsonNumField(obj, "status") == 0 &&
            extractJsonStrField(obj, "status").empty()) continue;

        std::string cc = extractJsonStrField(obj, "country_code");
        if (cc.empty()) cc = extractJsonStrField(obj, "cc");
        if (cc.empty()) cc = extractJsonStrField(obj, "country");
        if (!cc.empty() && cc != "CN" && cc != "China" && cc != "中国") continue;

        std::string dlUrl = extractJsonStrField(obj, "downloadUrl");
        if (dlUrl.empty()) dlUrl = extractJsonStrField(obj, "download_url");
        if (dlUrl.empty()) dlUrl = extractJsonStrField(obj, "download");
        if (dlUrl.empty()) dlUrl = extractJsonStrField(obj, "downUrl");
        if (dlUrl.empty()) dlUrl = extractJsonStrField(obj, "dl_url");
        if (dlUrl.empty()) dlUrl = extractJsonStrField(obj, "url");

        std::string ulUrl = extractJsonStrField(obj, "uploadUrl");
        if (ulUrl.empty()) ulUrl = extractJsonStrField(obj, "upload_url");
        if (ulUrl.empty()) ulUrl = extractJsonStrField(obj, "upload");
        if (ulUrl.empty()) ulUrl = extractJsonStrField(obj, "upUrl");
        if (ulUrl.empty()) ulUrl = extractJsonStrField(obj, "ul_url");

        std::string hiUrl = extractJsonStrField(obj, "pingUrl");
        if (hiUrl.empty()) hiUrl = extractJsonStrField(obj, "ping_url");
        if (hiUrl.empty()) hiUrl = extractJsonStrField(obj, "hello");
        if (hiUrl.empty()) hiUrl = extractJsonStrField(obj, "ping");
        if (hiUrl.empty()) hiUrl = extractJsonStrField(obj, "latency_url");

        std::string hostField = extractJsonStrField(obj, "host");
        if (hostField.empty()) hostField = extractJsonStrField(obj, "ip");
        if (hostField.empty()) hostField = extractJsonStrField(obj, "server");
        if (hostField.empty()) hostField = extractJsonStrField(obj, "serverIp");
        if (hostField.empty()) hostField = extractJsonStrField(obj, "addr");
        if (hostField.empty()) hostField = extractJsonStrField(obj, "domain");

        if (dlUrl.empty() && hiUrl.empty() && hostField.empty()) continue;

        bool useHttps = (extractJsonNumField(obj, "https") == 1) || (extractJsonNumField(obj, "ssl") == 1);
        int explicitPort = extractJsonNumField(obj, "port");
        std::string host;
        unsigned short port = (explicitPort > 0 && explicitPort <= 65535) ? (unsigned short)explicitPort : (useHttps ? 443 : 80);
        std::string downPath = "/download?size=25000000";
        std::string upPath = "/upload";
        std::string pingPath = "/hello";

        if (!dlUrl.empty() && (dlUrl.rfind("http://", 0) == 0 || dlUrl.rfind("https://", 0) == 0)) {
            if (!parseHttpUrlParts(dlUrl, useHttps, host, port, downPath)) continue;
            if (downPath.find('?') == std::string::npos && downPath.find("download") != std::string::npos) {
                downPath += "?size=25000000";
            }
        } else if (!hiUrl.empty() && (hiUrl.rfind("http://", 0) == 0 || hiUrl.rfind("https://", 0) == 0)) {
            if (!parseHttpUrlParts(hiUrl, useHttps, host, port, pingPath)) continue;
        } else if (!hostField.empty()) {
            if (hostField.rfind("http://", 0) == 0 || hostField.rfind("https://", 0) == 0) {
                std::string tmpPath;
                if (!parseHttpUrlParts(hostField, useHttps, host, port, tmpPath)) continue;
            } else {
                size_t colon = hostField.rfind(':');
                if (colon != std::string::npos) {
                    host = hostField.substr(0, colon);
                    int p = std::atoi(hostField.substr(colon + 1).c_str());
                    if (p > 0 && p <= 65535) port = (unsigned short)p;
                } else {
                    host = hostField;
                }
            }
            if (!dlUrl.empty() && dlUrl.front() == '/') downPath = dlUrl;
        } else {
            continue;
        }

        if (explicitPort > 0 && explicitPort <= 65535 && dlUrl.find(':') == std::string::npos) {
            port = (unsigned short)explicitPort;
        }
        if (!hiUrl.empty()) {
            if (hiUrl.rfind("http://", 0) == 0 || hiUrl.rfind("https://", 0) == 0) {
                bool hHttps = useHttps; std::string hHost; unsigned short hPort = port; std::string hPath;
                if (parseHttpUrlParts(hiUrl, hHttps, hHost, hPort, hPath)) pingPath = hPath;
            } else if (hiUrl.front() == '/') {
                pingPath = hiUrl;
            }
        }
        if (!ulUrl.empty()) {
            if (ulUrl.rfind("http://", 0) == 0 || ulUrl.rfind("https://", 0) == 0) {
                bool uHttps = useHttps; std::string uHost; unsigned short uPort = port; std::string uPath;
                if (parseHttpUrlParts(ulUrl, uHttps, uHost, uPort, uPath)) upPath = uPath;
            } else if (ulUrl.front() == '/') {
                upPath = ulUrl;
            }
        }

        std::string id = extractJsonStrField(obj, "id");
        if (id.empty()) {
            int nid = extractJsonNumField(obj, "id");
            id = (nid > 0) ? std::to_string(nid) : (host + "_" + std::to_string(port));
        }

        std::string op = extractJsonStrField(obj, "operator");
        if (op.empty()) op = extractJsonStrField(obj, "isp");
        if (op.empty()) op = extractJsonStrField(obj, "ispName");
        if (op.empty()) op = extractJsonStrField(obj, "carrier");
        if (op.empty()) op = extractJsonStrField(obj, "telecom");

        std::string prov = extractJsonStrField(obj, "province");
        if (prov.empty()) prov = extractJsonStrField(obj, "prov");
        if (prov.empty()) prov = extractJsonStrField(obj, "provinceName");
        if (prov.empty()) prov = extractJsonStrField(obj, "region");

        std::string city = extractJsonStrField(obj, "city");
        if (city.empty()) city = extractJsonStrField(obj, "cityName");
        if (city.empty()) city = extractJsonStrField(obj, "area");

        std::string name = extractJsonStrField(obj, "name");
        if (name.empty()) name = extractJsonStrField(obj, "nodeName");
        std::string sponsor = extractJsonStrField(obj, "sponsor");

        if (op == "电信" || op == "CT") op = "中国电信";
        else if (op == "移动" || op == "CM" || op == "CMCC") op = "中国移动";
        else if (op == "联通" || op == "CU") op = "中国联通";
        else if (op == "广电") op = "中国广电";
        if (op.empty()) {
            std::string hint = name + " " + sponsor;
            if (hint.find("电信") != std::string::npos || toLowerAscii(hint).find("telecom") != std::string::npos) op = "中国电信";
            else if (hint.find("移动") != std::string::npos || toLowerAscii(hint).find("mobile") != std::string::npos) op = "中国移动";
            else if (hint.find("联通") != std::string::npos || toLowerAscii(hint).find("unicom") != std::string::npos) op = "中国联通";
            else if (hint.find("广电") != std::string::npos) op = "中国广电";
        }

        std::string dispSponsor = !op.empty() ? translateSponsorCn(op)
                                : (!sponsor.empty() ? translateSponsorCn(sponsor) : "");
        std::string dispGeo = translateGeoCn(prov + (city.empty() || city == prov ? "" : (" " + city)));
        std::string dispName;
        if (!name.empty()) {
            dispName = translateSponsorCn(name);
            if (!dispGeo.empty() && dispName.find(dispGeo) == std::string::npos) {
                dispName = dispGeo + " · " + dispName;
            }
        } else {
            dispName = dispSponsor.empty() ? "测速节点" : dispSponsor;
            if (!dispGeo.empty()) dispName += " · " + dispGeo;
        }

        int distKm = extractJsonNumField(obj, "distance");
        if (distKm <= 0) distKm = 60;

        SpeedNodeInfo n;
        n.id = "caict_" + id;
        n.sponsor = dispSponsor;
        n.city = dispGeo;
        n.distanceKm = distKm;
        n.name = "[全球网测] " + dispName;
        n.host = utf8ToWide(host);
        n.port = port;
        n.useHttps = useHttps;
        n.isOokla = true;
        n.pingPath = utf8ToWide(pingPath);
        n.pingVerb = L"GET";
        n.downPath = utf8ToWide(downPath);
        n.upPath = utf8ToWide(upPath);
        list.push_back(std::move(n));
    }
    return list;
}

static std::vector<SpeedNodeInfo> parseOoklaServersXml(const std::string& xml) {
    std::vector<SpeedNodeInfo> list;
    size_t pos = 0;
    while (pos < xml.size()) {
        size_t s = xml.find("<server ", pos);
        if (s == std::string::npos) break;
        size_t e = xml.find('>', s);
        if (e == std::string::npos) break;
        std::string tag = xml.substr(s, e - s + 1);
        pos = e + 1;

        std::string id = extractXmlAttr(tag, "id");
        std::string url = extractXmlAttr(tag, "url");
        std::string hostStr = extractXmlAttr(tag, "host");
        std::string sponsor = extractXmlAttr(tag, "sponsor");
        std::string city = extractXmlAttr(tag, "name");
        std::string cc = extractXmlAttr(tag, "cc");

        if (id.empty() || hostStr.empty()) continue;
        if (!cc.empty() && cc != "CN") continue;

        std::string hostOnly = hostStr;
        unsigned short port = 8080;
        size_t colon = hostStr.rfind(':');
        if (colon != std::string::npos) {
            hostOnly = hostStr.substr(0, colon);
            int p = std::atoi(hostStr.substr(colon + 1).c_str());
            if (p > 0 && p <= 65535) port = (unsigned short)p;
        }

        std::string basePath = "/speedtest";
        size_t schemeEnd = url.find("://");
        size_t pathStart = (schemeEnd != std::string::npos) ? url.find('/', schemeEnd + 3) : url.find('/');
        if (pathStart != std::string::npos) {
            size_t lastSlash = url.rfind('/');
            if (lastSlash != std::string::npos && lastSlash >= pathStart) {
                basePath = url.substr(pathStart, lastSlash - pathStart);
            }
        }
        if (basePath == "/") basePath = "";

        SpeedNodeInfo n;
        n.id = "ookla_" + id;
        n.sponsor = sponsor.empty() ? "测速节点" : translateSponsorCn(sponsor);
        n.city = city.empty() ? "" : translateGeoCn(city);
        n.distanceKm = 9999;
        n.name = n.sponsor;
        if (!n.city.empty()) n.name += " · " + n.city;
        n.host = utf8ToWide(hostOnly);
        n.port = port;
        n.useHttps = (url.rfind("https://", 0) == 0);
        n.isOokla = true;
        n.pingPath = utf8ToWide(basePath + "/latency.txt");
        n.pingVerb = L"GET";
        n.downPath = utf8ToWide(basePath + "/random4000x4000.jpg");
        n.upPath = utf8ToWide(basePath + "/upload.php");
        list.push_back(std::move(n));
    }
    return list;
}

static std::vector<SpeedNodeInfo> makeBuiltinEastChinaNodes() {
    struct Seed { const char* id; const char* tag; const char* sponsor; const char* city; const wchar_t* host; unsigned short port; bool https; int dist; };
    static const Seed kSeeds[] = {
        {"caict_218_2_122_246", "[全球网测]", "中国电信", "江苏 南京", L"218.2.122.246", 65499, false, 320},
        {"scn_429180", "[测速网]", "中国移动", "浙江 杭州", L"speedtest.139play.com.prod.hosts.ooklaserver.net", 8080, true, 208},
        {"scn_407806", "[测速网]", "中国联通/移动", "浙江 杭州", L"5g.shunicomtest.com.prod.hosts.ooklaserver.net", 8080, true, 208},
        {"scn_433579", "[测速网]", "中国移动", "江苏 南京", L"speedtest.jsqiuying.com", 8080, true, 320},
        {"scn_415111", "[测速网]", "中国移动 5G", "江苏 南京", L"node-183-213-92-194.speedtest.cn", 51090, true, 320},
        {"scn_433656", "[测速网]", "中国移动", "福建 福州", L"csfw.fj.chinamobile.com.prod.hosts.ooklaserver.net", 8080, true, 360},
        {"scn_433663", "[测速网]", "中国移动", "四川 成都", L"node-112-45-112-83.speedtest.cn", 51090, true, 1341}
    };
    std::vector<SpeedNodeInfo> out;
    for (const auto& s : kSeeds) {
        SpeedNodeInfo n;
        n.id = s.id;
        n.sponsor = s.sponsor;
        n.city = s.city;
        n.distanceKm = s.dist;
        n.name = std::string(s.tag) + " " + s.sponsor + " · " + s.city;
        n.host = s.host;
        n.port = s.port;
        n.useHttps = s.https;
        n.isOokla = true;
        n.pingPath = L"/hello";
        n.pingVerb = L"GET";
        n.downPath = L"/download?size=25000000";
        n.upPath = L"/upload";
        out.push_back(std::move(n));
    }
    return out;
}

static bool ispMatchesSponsor(const std::string& isp, const std::string& sponsor) {
    std::string li = toLowerAscii(isp);
    std::string ls = toLowerAscii(sponsor);
    if (li.empty() || ls.empty()) return false;
    if (li.find("telecom") != std::string::npos || isp.find("电信") != std::string::npos) {
        return ls.find("telecom") != std::string::npos || sponsor.find("电信") != std::string::npos;
    }
    if (li.find("mobile") != std::string::npos || isp.find("移动") != std::string::npos) {
        return ls.find("mobile") != std::string::npos || sponsor.find("移动") != std::string::npos;
    }
    if (li.find("unicom") != std::string::npos || isp.find("联通") != std::string::npos) {
        return ls.find("unicom") != std::string::npos || sponsor.find("联通") != std::string::npos;
    }
    return false;
}

} // namespace

SpeedTester::SpeedTester() {
    nodes_.push_back(makeCloudflareNode());
    connSites_ = {
        {"百度", "www.baidu.com", -1},
        {"京东", "www.jd.com", -1},
        {"淘宝", "www.taobao.com", -1},
        {"哔哩哔哩", "www.bilibili.com", -1},
        {"抖音", "www.douyin.com", -1},
        {"腾讯", "www.qq.com", -1},
        {"网易", "www.163.com", -1},
        {"携程", "www.ctrip.com", -1},
        {"今日头条", "www.toutiao.com", -1},
        {"GitHub", "github.com", -1}
    };
}

SpeedTester::~SpeedTester() {
    stop();
    if (worker_.joinable()) worker_.join();
    if (discoverThread_.joinable()) discoverThread_.join();
    if (connThread_.joinable()) connThread_.join();
}

void SpeedTester::testConnectivityAsync() {
    if (connTesting_.load()) return;
    if (connThread_.joinable()) connThread_.join();
    connTesting_ = true;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& s : connSites_) s.pingMs = -1;
    }
    connThread_ = std::thread([this]() {
        testConnectivityInternal();
        connTesting_ = false;
    });
}

void SpeedTester::testConnectivityInternal() {
    std::vector<ConnSiteInfo> sites;
    {
        std::lock_guard<std::mutex> lk(mu_);
        sites = connSites_;
    }
    HINTERNET hSess = openSession(true);
    if (!hSess) {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto& s : connSites_) s.pingMs = -2;
        return;
    }
    WinHttpSetTimeouts(hSess, 2500, 2500, 2500, 2500);
    std::atomic<size_t> nextIdx{0};
    const int numThreads = 5;
    std::vector<std::thread> threads;
    for (int t = 0; t < numThreads; ++t) {
        threads.emplace_back([&]() {
            while (true) {
                size_t idx = nextIdx.fetch_add(1);
                if (idx >= sites.size()) break;
                std::wstring whost = utf8ToWide(sites[idx].host);
                HINTERNET hc = WinHttpConnect(hSess, whost.c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0);
                int resultMs = -2;
                if (hc) {
                    double bestMs = -1.0;
                    for (int p = 0; p < 2; ++p) {
                        HINTERNET hr = WinHttpOpenRequest(
                            hc, L"HEAD", L"/", nullptr,
                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                            WINHTTP_FLAG_REFRESH | WINHTTP_FLAG_SECURE);
                        double t0 = nowSec();
                        bool ok = false;
                        if (hr) {
                            DWORD secFlags = SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
                            WinHttpSetOption(hr, WINHTTP_OPTION_SECURITY_FLAGS, &secFlags, sizeof(secFlags));
                            if (WinHttpSendRequest(hr, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                                WinHttpReceiveResponse(hr, nullptr)) {
                                DWORD status = 0, sz = sizeof(status);
                                WinHttpQueryHeaders(hr, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                                    nullptr, &status, &sz, nullptr);
                                if (status >= 200 && status < 500) ok = true;
                            }
                            WinHttpCloseHandle(hr);
                        }
                        double dt = (nowSec() - t0) * 1000.0;
                        if (!ok) break;
                        if (bestMs < 0.0 || p == 1) bestMs = dt;
                    }
                    WinHttpCloseHandle(hc);
                    if (bestMs >= 0.0) {
                        resultMs = std::max(1, (int)std::lround(bestMs));
                    }
                }
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    if (idx < connSites_.size()) connSites_[idx].pingMs = resultMs;
                }
            }
        });
    }
    for (auto& th : threads) {
        if (th.joinable()) th.join();
    }
    WinHttpCloseHandle(hSess);
}

void SpeedTester::refreshNodesAsync() {
    if (discovering_.load()) return;
    if (discoverThread_.joinable()) discoverThread_.join();

    discovering_ = true;
    {
        std::lock_guard<std::mutex> lk(mu_);
        snap_.discovering = true;
    }
    discoverThread_ = std::thread([this]() {
        discoverNodesInternal();
        discovering_ = false;
        std::lock_guard<std::mutex> lk(mu_);
        snap_.discovering = false;
    });
}

void SpeedTester::discoverNodesInternal() {
    HINTERNET hSession = openSession(true);
    if (!hSession) return;

    // 优先使用国内 IP 接口识别真实国内宽带出口与运营商（避免双线/分流路由器把海外 speedtest.net 走另一条线）
    std::string ip, isp, geoLabel;
    {
        std::string ipipJson = httpGetString(hSession, L"myip.ipip.net", L"/json");
        if (!ipipJson.empty() && ipipJson.find("\"ret\":\"ok\"") != std::string::npos) {
            ip = extractJsonStrField(ipipJson, "ip");
            size_t locPos = ipipJson.find("\"location\":[");
            if (locPos != std::string::npos) {
                size_t locEnd = ipipJson.find(']', locPos);
                if (locEnd != std::string::npos) {
                    std::string arr = ipipJson.substr(locPos + 12, locEnd - (locPos + 12));
                    std::vector<std::string> parts;
                    size_t p = 0;
                    while (p < arr.size()) {
                        size_t q1 = arr.find('"', p);
                        if (q1 == std::string::npos) break;
                        size_t q2 = arr.find('"', q1 + 1);
                        if (q2 == std::string::npos) break;
                        std::string rawPart = arr.substr(q1 + 1, q2 - q1 - 1);
                        std::string wrapped = "{\"v\":\"" + rawPart + "\"}";
                        parts.push_back(extractJsonStrField(wrapped, "v"));
                        p = q2 + 1;
                    }
                    if (parts.size() >= 3) {
                        std::string prov = parts[1], city = parts[2];
                        if (!prov.empty() || !city.empty()) {
                            geoLabel = prov + (city.empty() || city == prov ? "" : city);
                        }
                    }
                    if (parts.size() >= 5 && !parts[4].empty()) {
                        isp = parts[4];
                    }
                }
            }
        }
    }
    if (ip.empty() || isp.empty()) {
        std::string cfgXml = httpGetString(hSession, L"www.speedtest.net", L"/speedtest-config.php");
        if (ip.empty()) ip = extractXmlAttr(cfgXml, "ip");
        if (isp.empty()) isp = extractXmlAttr(cfgXml, "isp");
    }

    // 并发请求 全球网测 (CAICT/泰尔)、国内测速网 (speedtest.cn) 与 Ookla (speedtest.net) 节点
    static const wchar_t* kScnHeaders =
        L"Referer: https://www.speedtest.cn/\r\n"
        L"Origin: https://www.speedtest.cn\r\n"
        L"Accept: application/json, text/plain, */*\r\n";
    const wchar_t* scnQueries[] = {
        L"/?https=1",
        L"/?https=1&browser=1&page=1",
        L"/?https=1&browser=1&page=2",
        L"/?https=1&browser=1&page=3",
        L"/?https=1&browser=1&page=4",
        L"/?https=1&browser=1&page=5",
        L"/?https=1&browser=1&page=6",
        L"/?https=1&browser=1&page=7",
        L"/?https=1&browser=1&page=8",
        L"/?https=0&browser=1&page=1",
        L"/?https=0&browser=1&page=2"
    };
    const int scnCount = (int)(sizeof(scnQueries) / sizeof(scnQueries[0]));
    std::vector<std::string> scnResults(scnCount);

    const wchar_t* apiQueries[] = {
        L"/api/js/servers?engine=js&limit=20",
        L"/api/js/servers?search=Beijing&limit=20",
        L"/api/js/servers?search=Shanghai&limit=20",
        L"/api/js/servers?search=Hangzhou&limit=20",
        L"/api/js/servers?search=Guangzhou&limit=20",
        L"/api/js/servers?search=Shenzhen&limit=20",
        L"/api/js/servers?search=Chengdu&limit=20",
        L"/api/js/servers?search=Wuhan&limit=20",
        L"/api/js/servers?search=Nanjing&limit=20",
        L"/api/js/servers?search=Chongqing&limit=20",
        L"/api/js/servers?search=Xi%27an&limit=20",
        L"/api/js/servers?search=Tianjin&limit=20",
        L"/api/js/servers?search=Suzhou&limit=20",
        L"/api/js/servers?search=Ningbo&limit=20",
        L"/api/js/servers?search=Fuzhou&limit=20",
        L"/api/js/servers?search=Changsha&limit=20",
        L"/api/js/servers?search=Zhengzhou&limit=20",
        L"/api/js/servers?search=Jinan&limit=20",
        L"/api/js/servers?search=Qingdao&limit=20",
        L"/api/js/servers?search=Shenyang&limit=20",
        L"/api/js/servers?search=Harbin&limit=20",
        L"/api/js/servers?search=Kunming&limit=20",
        L"/api/js/servers?search=Hefei&limit=20",
        L"/api/js/servers?search=Nanchang&limit=20",
        L"/api/js/servers?search=China%20Telecom&limit=25",
        L"/api/js/servers?search=China%20Mobile&limit=25",
        L"/api/js/servers?search=China%20Unicom&limit=25",
        L"/api/js/servers?search=China%20Broadnet&limit=20"
    };
    const int qCount = (int)(sizeof(apiQueries) / sizeof(apiQueries[0]));
    std::vector<std::string> qResults(qCount);
    std::string caictJson;

    std::vector<std::thread> qThreads;
    // 全球网测节点列表：优先走国内加速镜像，失败时回退系统代理拉取 GitHub Raw
    qThreads.emplace_back([&]() {
        std::string s = httpGetString(hSession, L"cdn.gh-proxy.org",
            L"/https://raw.githubusercontent.com/transflo/speedtaier/main/serverlist_decrypted.json");
        if (s.find('{') == std::string::npos) {
            s = httpGetString(hSession, L"gh-proxy.org",
                L"/https://raw.githubusercontent.com/transflo/speedtaier/main/serverlist_decrypted.json");
        }
        if (s.find('{') == std::string::npos) {
            HINTERNET hProxy = openSession(false);
            if (hProxy) {
                s = httpGetString(hProxy, L"raw.githubusercontent.com",
                    L"/transflo/speedtaier/main/serverlist_decrypted.json");
                WinHttpCloseHandle(hProxy);
            }
        }
        if (s.find('{') != std::string::npos) {
            caictJson = std::move(s);
        }
    });
    for (int si = 0; si < scnCount; ++si) {
        qThreads.emplace_back([&, si]() {
            scnResults[si] = httpGetString(hSession, L"nodes.speedtest.cn", scnQueries[si], kScnHeaders);
        });
    }
    for (int qi = 0; qi < qCount; ++qi) {
        qThreads.emplace_back([&, qi]() {
            qResults[qi] = httpGetString(hSession, L"www.speedtest.net", apiQueries[qi]);
        });
    }
    for (auto& qt : qThreads) {
        if (qt.joinable()) qt.join();
    }

    std::vector<SpeedNodeInfo> parsedCaict, parsedScn, parsedOokla;
    auto mergeTo = [](std::vector<SpeedNodeInfo>& dst, std::vector<SpeedNodeInfo>&& extra) {
        for (auto& item : extra) {
            bool dup = false;
            for (const auto& ex : dst) {
                if (ex.id == item.id || (ex.host == item.host && ex.port == item.port)) { dup = true; break; }
            }
            if (!dup) dst.push_back(std::move(item));
        }
    };

    if (!caictJson.empty()) {
        mergeTo(parsedCaict, parseGlobalSpeedJson(caictJson));
    }
    for (int si = 0; si < scnCount; ++si) {
        if (!scnResults[si].empty()) {
            mergeTo(parsedScn, parseSpeedtestCnJson(scnResults[si]));
        }
    }
    mergeTo(parsedScn, makeBuiltinEastChinaNodes());

    for (int qi = 0; qi < qCount; ++qi) {
        if (!qResults[qi].empty()) {
            mergeTo(parsedOokla, parseOoklaServersJson(qResults[qi]));
        }
    }
    if (parsedCaict.size() + parsedScn.size() + parsedOokla.size() < 15) {
        std::string xmlStr = httpGetString(hSession, L"c.speedtest.net", L"/speedtest-servers-static.php");
        if (!xmlStr.empty()) {
            mergeTo(parsedOokla, parseOoklaServersXml(xmlStr));
        }
    }
    WinHttpCloseHandle(hSession);

    auto sortByIspDist = [&](std::vector<SpeedNodeInfo>& v) {
        std::stable_sort(v.begin(), v.end(), [&](const SpeedNodeInfo& a, const SpeedNodeInfo& b) {
            bool ma = ispMatchesSponsor(isp, a.sponsor);
            bool mb = ispMatchesSponsor(isp, b.sponsor);
            if (ma != mb) return ma > mb;
            return a.distanceKm < b.distanceKm;
        });
    };
    sortByIspDist(parsedCaict);
    sortByIspDist(parsedScn);
    sortByIspDist(parsedOokla);
    if (parsedCaict.size() > 50) parsedCaict.resize(50);
    if (parsedScn.size() > 50) parsedScn.resize(50);
    if (parsedOokla.size() > 40) parsedOokla.resize(40);

    std::vector<SpeedNodeInfo> finalNodes = std::move(parsedCaict);
    mergeTo(finalNodes, std::move(parsedScn));
    mergeTo(finalNodes, std::move(parsedOokla));
    finalNodes.push_back(makeCloudflareNode());

    {
        std::lock_guard<std::mutex> lk(mu_);
        if (!isp.empty()) {
            std::string cnIsp = translateSponsorCn(isp);
            if (cnIsp == "电信") cnIsp = "中国电信";
            else if (cnIsp == "移动") cnIsp = "中国移动";
            else if (cnIsp == "联通") cnIsp = "中国联通";
            snap_.ispInfo = (cnIsp.empty() ? isp : cnIsp);
            if (!geoLabel.empty()) snap_.ispInfo += " · " + geoLabel;
            if (!ip.empty()) snap_.ispInfo += " (" + ip + ")";
        }
    }

    // 并发探测每个节点的真实延迟 (ms)
    HINTERNET hPingSess = openSession(true);
    if (hPingSess) {
        WinHttpSetTimeouts(hPingSess, 1200, 1200, 1200, 1200);
        const size_t nCount = finalNodes.size();
        std::vector<int> pings(nCount, -2);
        std::atomic<size_t> nextIdx{0};
        const int numThreads = (int)std::min<size_t>(32, nCount);
        std::vector<std::thread> threads;
        for (int t = 0; t < numThreads; ++t) {
            threads.emplace_back([&]() {
                while (true) {
                    size_t idx = nextIdx.fetch_add(1);
                    if (idx >= nCount) break;
                    const auto& cn = finalNodes[idx];
                    DWORD cf = WINHTTP_FLAG_REFRESH | (cn.useHttps ? WINHTTP_FLAG_SECURE : 0);
                    HINTERNET hc = WinHttpConnect(hPingSess, cn.host.c_str(), cn.port, 0);
                    if (!hc) continue;
                    double bestMs = -1.0;
                    for (int p = 0; p < 2; ++p) {
                        HINTERNET hr = WinHttpOpenRequest(
                            hc, cn.pingVerb.c_str(), cn.pingPath.c_str(), nullptr,
                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, cf);
                        double t0 = nowSec();
                        bool ok = false;
                        if (hr) {
                            relaxOoklaSslIfNeeded(hr, cn);
                            if (WinHttpSendRequest(hr, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                                   WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                                WinHttpReceiveResponse(hr, nullptr)) {
                                DWORD status = 0, sz = sizeof(status);
                                WinHttpQueryHeaders(hr, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                                    nullptr, &status, &sz, nullptr);
                                if (status >= 200 && status < 400) ok = true;
                            }
                            WinHttpCloseHandle(hr);
                        }
                        double dt = (nowSec() - t0) * 1000.0;
                        if (ok && (bestMs < 0.0 || p == 1)) bestMs = dt;
                    }
                    WinHttpCloseHandle(hc);
                    if (bestMs >= 0.0) {
                        pings[idx] = std::max(1, (int)std::lround(bestMs));
                    }
                }
            });
        }
        for (auto& th : threads) {
            if (th.joinable()) th.join();
        }
        WinHttpCloseHandle(hPingSess);

        for (size_t i = 0; i < nCount; ++i) {
            finalNodes[i].pingMs = pings[i];
        }
        std::stable_sort(finalNodes.begin(), finalNodes.end(), [&](const SpeedNodeInfo& a, const SpeedNodeInfo& b) {
            bool aReach = (a.pingMs >= 0);
            bool bReach = (b.pingMs >= 0);
            if (aReach != bReach) return aReach > bReach;
            if (a.id == "cf" && b.id != "cf") return false;
            if (b.id == "cf" && a.id != "cf") return true;
            bool ma = ispMatchesSponsor(isp, a.sponsor);
            bool mb = ispMatchesSponsor(isp, b.sponsor);
            if (ma != mb) return ma > mb;
            if (aReach && bReach) return a.pingMs < b.pingMs;
            return a.distanceKm < b.distanceKm;
        });
        // 过滤掉超时的死节点（包括超时的 Cloudflare，只要有可用节点就不显示超时节点）
        std::vector<SpeedNodeInfo> liveNodes;
        for (auto& fn : finalNodes) {
            if (fn.pingMs >= 0) {
                liveNodes.push_back(std::move(fn));
            }
        }
        if (!liveNodes.empty()) {
            finalNodes = std::move(liveNodes);
        }
        std::lock_guard<std::mutex> lk(mu_);
        nodes_ = std::move(finalNodes);
        nodesLoaded_ = true;
    } else {
        std::lock_guard<std::mutex> lk(mu_);
        nodes_ = std::move(finalNodes);
        nodesLoaded_ = true;
    }
}

SpeedNodeInfo SpeedTester::resolveNodeLocked(const std::string& nodeId) {
    if (nodeId == "auto" || nodeId.empty()) {
        if (!nodes_.empty()) return nodes_.front();
        return makeCloudflareNode();
    }
    for (const auto& n : nodes_) {
        if (n.id == nodeId) return n;
    }
    if (!nodes_.empty()) return nodes_.front();
    return makeCloudflareNode();
}

bool SpeedTester::start(const std::string& nodeId) {
    if (running_.load()) return false;
    if (worker_.joinable()) worker_.join();

    {
        std::lock_guard<std::mutex> lk(mu_);
        snap_.running = true;
        snap_.phase = "ping";
        snap_.phaseText = nodesLoaded_ ? "正在连接节点并测试延迟…" : "正在自动匹配附近运营商测速节点…";
        snap_.nodeId = nodeId.empty() ? "auto" : nodeId;
        snap_.progress = 2;
        snap_.pingMs = 0.0;
        snap_.jitterMs = 0.0;
        snap_.lossPct = 0.0;
        snap_.downMbps = 0.0;
        snap_.downPeakMbps = 0.0;
        snap_.upMbps = 0.0;
        snap_.upPeakMbps = 0.0;
        snap_.downCurve.clear();
        snap_.upCurve.clear();
        snap_.errMsg.clear();
    }

    stopFlag_ = false;
    running_ = true;
    worker_ = std::thread(&SpeedTester::runWorker, this, nodeId);
    return true;
}

void SpeedTester::stop() {
    stopFlag_ = true;
}

void SpeedTester::runWorker(std::string nodeId) {
    bool needDiscover = false;
    {
        std::lock_guard<std::mutex> lk(mu_);
        needDiscover = !nodesLoaded_;
    }
    if (needDiscover && !stopFlag_.load()) {
        discoverNodesInternal();
    }

    HINTERNET hSession = openSession(true);


    SpeedNodeInfo node;
    if (nodeId == "auto" || nodeId.empty()) {
        std::vector<SpeedNodeInfo> cands;
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (size_t i = 0; i < nodes_.size() && i < 5; ++i) {
                cands.push_back(nodes_[i]);
            }
            snap_.phaseText = "正在优选最低延迟运营商节点…";
        }
        double bestRtt = 1e9;
        size_t bestIdx = 0;
        for (size_t i = 0; i < cands.size() && !stopFlag_.load(); ++i) {
            const auto& cn = cands[i];
            DWORD cf = WINHTTP_FLAG_REFRESH | (cn.useHttps ? WINHTTP_FLAG_SECURE : 0);
            HINTERNET hc = WinHttpConnect(hSession, cn.host.c_str(), cn.port, 0);
            if (!hc) continue;
            // 2 probes: 1st warms TCP+TLS, 2nd measures RTT
            double rtt = 1e9;
            for (int p = 0; p < 2; ++p) {
                HINTERNET hr = WinHttpOpenRequest(hc, cn.pingVerb.c_str(), cn.pingPath.c_str(),
                                                  nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, cf);
                double t0 = nowSec();
                bool ok = false;
                if (hr) {
                    relaxOoklaSslIfNeeded(hr, cn);
                    if (WinHttpSendRequest(hr, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                           WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                        WinHttpReceiveResponse(hr, nullptr)) {
                        DWORD status = 0, sz = sizeof(status);
                        WinHttpQueryHeaders(hr, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                            nullptr, &status, &sz, nullptr);
                        if (status >= 200 && status < 400) ok = true;
                    }
                    WinHttpCloseHandle(hr);
                }
                double dt = (nowSec() - t0) * 1000.0;
                if (p == 1 && ok) rtt = dt;
            }
            WinHttpCloseHandle(hc);
            if (rtt < bestRtt) {
                bestRtt = rtt;
                bestIdx = i;
            }
        }
        if (!cands.empty()) node = cands[bestIdx];
        else {
            std::lock_guard<std::mutex> lk(mu_);
            node = resolveNodeLocked(nodeId);
        }
    } else {
        std::lock_guard<std::mutex> lk(mu_);
        node = resolveNodeLocked(nodeId);
    }

    {
        std::lock_guard<std::mutex> lk(mu_);
        snap_.nodeId = node.id;
        snap_.nodeName = node.name;
        snap_.hasUpload = !node.upPath.empty();
        snap_.phaseText = "正在连接 " + node.name + " …";
    }

    bool hasUp = !node.upPath.empty();
    DWORD reqFlags = WINHTTP_FLAG_REFRESH | (node.useHttps ? WINHTTP_FLAG_SECURE : 0);
    if (!hSession) {
        std::lock_guard<std::mutex> lk(mu_);
        snap_.running = false;
        snap_.phase = "error";
        snap_.phaseText = "无法初始化 WinHTTP 网络模块";
        snap_.errMsg = "WinHttpOpen 失败";
        running_ = false;
        return;
    }

    // ---- Phase 1: Ping / Jitter / Loss ----
    double pingMs = 0.0, jitterMs = 0.0, lossPct = 0.0;
    {
        HINTERNET hConn = WinHttpConnect(hSession, node.host.c_str(), node.port, 0);
        if (!hConn) {
            WinHttpCloseHandle(hSession);
            std::lock_guard<std::mutex> lk(mu_);
            snap_.running = false;
            snap_.phase = "error";
            snap_.phaseText = "无法连接到测速服务器";
            snap_.errMsg = "连接服务器失败";
            running_ = false;
            return;
        }

        const int totalProbes = 8; // 第 1 次预热 TLS，统计后 7 次
        std::vector<double> rtts;
        int fails = 0;
        char discard[4096];

        for (int i = 0; i < totalProbes && !stopFlag_.load(); ++i) {
            HINTERNET hReq = WinHttpOpenRequest(
                hConn, node.pingVerb.c_str(), node.pingPath.c_str(), nullptr,
                WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, reqFlags);
            bool ok = false;
            double t0 = nowSec();
            if (hReq) {
                relaxOoklaSslIfNeeded(hReq, node);
                if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                       WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                    WinHttpReceiveResponse(hReq, nullptr)) {
                    DWORD status = 0, sz = sizeof(status);
                    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                        nullptr, &status, &sz, nullptr);
                    DWORD avail = 0, read = 0;
                    while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
                        WinHttpReadData(hReq, discard, (DWORD)sizeof(discard), &read);
                        if (read == 0) break;
                    }
                    if (status >= 200 && status < 400) ok = true;
                }
                WinHttpCloseHandle(hReq);
            }
            double dtMs = (nowSec() - t0) * 1000.0;
            if (i > 0) {
                if (ok) rtts.push_back(dtMs);
                else ++fails;
            }

            {
                std::lock_guard<std::mutex> lk(mu_);
                snap_.progress = 2 + (i + 1) * 13 / totalProbes;
                if (!rtts.empty()) {
                    snap_.pingMs = std::accumulate(rtts.begin(), rtts.end(), 0.0) / (double)rtts.size();
                }
            }
            if (!stopFlag_.load() && i + 1 < totalProbes) Sleep(50);
        }
        WinHttpCloseHandle(hConn);

        if (stopFlag_.load()) {
            WinHttpCloseHandle(hSession);
            std::lock_guard<std::mutex> lk(mu_);
            snap_.running = false;
            snap_.phase = "stopped";
            snap_.phaseText = "已停止测速";
            running_ = false;
            return;
        }

        if (rtts.empty()) {
            WinHttpCloseHandle(hSession);
            std::lock_guard<std::mutex> lk(mu_);
            snap_.running = false;
            snap_.phase = "error";
            snap_.phaseText = "节点响应超时，请切换其他节点";
            snap_.errMsg = "所有延迟探测均失败";
            snap_.lossPct = 100.0;
            running_ = false;
            return;
        }

        pingMs = std::accumulate(rtts.begin(), rtts.end(), 0.0) / (double)rtts.size();
        if (rtts.size() >= 2) {
            double jsum = 0.0;
            for (size_t i = 1; i < rtts.size(); ++i) {
                jsum += std::fabs(rtts[i] - rtts[i - 1]);
            }
            jitterMs = jsum / (double)(rtts.size() - 1);
        }
        int counted = (int)rtts.size() + fails;
        lossPct = counted > 0 ? (double)fails * 100.0 / (double)counted : 0.0;

        std::lock_guard<std::mutex> lk(mu_);
        snap_.pingMs = pingMs;
        snap_.jitterMs = jitterMs;
        snap_.lossPct = lossPct;
        snap_.progress = 15;
    }

    // ---- Phase 2: Multi-stream Download ----
    double finalDownMbps = 0.0, peakDownMbps = 0.0;
    {
        {
            std::lock_guard<std::mutex> lk(mu_);
            snap_.phase = "download";
            snap_.phaseText = "正在进行多线程下载测速…";
        }

        const double durSec = 10.0;
        const int numStreams = 10;
        std::atomic<uint64_t> totalBytes{0};
        std::atomic<bool> dlDone{false};
        double tStart = nowSec();
        double tEnd = tStart + durSec;

        std::vector<std::thread> workers;
        for (int s = 0; s < numStreams; ++s) {
            workers.emplace_back([&]() {
                HINTERNET hConn = WinHttpConnect(hSession, node.host.c_str(), node.port, 0);
                if (!hConn) return;
                std::vector<char> buf(262144);
                while (!stopFlag_.load() && !dlDone.load() && nowSec() < tEnd) {
                    HINTERNET hReq = WinHttpOpenRequest(
                        hConn, L"GET", node.downPath.c_str(), nullptr,
                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, reqFlags);
                    if (!hReq) break;
                    relaxOoklaSslIfNeeded(hReq, node);
                    bool ok = WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                                 WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                              WinHttpReceiveResponse(hReq, nullptr);
                    if (ok) {
                        DWORD nread = 0;
                        while (!stopFlag_.load() && !dlDone.load() && nowSec() < tEnd) {
                            if (!WinHttpReadData(hReq, buf.data(), (DWORD)buf.size(), &nread) || nread == 0) {
                                break;
                            }
                            totalBytes.fetch_add(nread, std::memory_order_relaxed);
                        }
                    }
                    WinHttpCloseHandle(hReq);
                    if (!ok) Sleep(100);
                }
                WinHttpCloseHandle(hConn);
            });
        }

        uint64_t prevBytes = 0;
        double prevT = tStart;
        uint64_t warmupBytes = 0;
        double warmupT = tStart;
        bool warmupCaptured = false;

        while (!stopFlag_.load()) {
            Sleep(200);
            double now = nowSec();
            double elapsed = now - tStart;
            uint64_t curBytes = totalBytes.load(std::memory_order_relaxed);

            if (!warmupCaptured && elapsed >= 2.0) {
                warmupBytes = curBytes;
                warmupT = now;
                warmupCaptured = true;
            }

            double dt = now - prevT;
            if (dt > 0.05) {
                double instMbps = ((double)(curBytes - prevBytes) * 8.0) / (dt * 1000000.0);
                if (instMbps > peakDownMbps) peakDownMbps = instMbps;

                double avgMbps = 0.0;
                if (warmupCaptured && (now - warmupT) > 0.3) {
                    avgMbps = ((double)(curBytes - warmupBytes) * 8.0) / ((now - warmupT) * 1000000.0);
                } else if (elapsed > 0.1) {
                    avgMbps = ((double)curBytes * 8.0) / (elapsed * 1000000.0);
                }
                finalDownMbps = avgMbps;

                int pctSpan = hasUp ? 45 : 85;
                double frac = std::min(1.0, elapsed / durSec);

                std::lock_guard<std::mutex> lk(mu_);
                snap_.downMbps = finalDownMbps;
                snap_.downPeakMbps = peakDownMbps;
                snap_.downCurve.push_back(instMbps);
                snap_.progress = 15 + (int)(frac * pctSpan);
            }
            prevBytes = curBytes;
            prevT = now;

            if (elapsed >= durSec) break;
        }

        dlDone = true;
        for (auto& w : workers) {
            if (w.joinable()) w.join();
        }

        if (stopFlag_.load()) {
            WinHttpCloseHandle(hSession);
            std::lock_guard<std::mutex> lk(mu_);
            snap_.running = false;
            snap_.phase = "stopped";
            snap_.phaseText = "已停止测速";
            running_ = false;
            return;
        }
    }

    // ---- Phase 3: Multi-stream Upload ----
    double finalUpMbps = 0.0, peakUpMbps = 0.0;
    if (hasUp) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            snap_.phase = "upload";
            snap_.phaseText = "正在进行多线程上传测速…";
            snap_.progress = 60;
        }

        const double durSec = 10.0;
        const int numStreams = 6;
        const DWORD chunkBytes = 262144;
        const DWORD postTotalBytes = 8 * 1024 * 1024; // 8 MB per POST
        std::vector<char> upPayload(chunkBytes, 'A');
        for (size_t i = 0; i < upPayload.size(); ++i) {
            upPayload[i] = (char)('A' + (i % 26));
        }

        std::atomic<uint64_t> totalBytes{0};
        std::atomic<bool> ulDone{false};
        double tStart = nowSec();
        double tEnd = tStart + durSec;

        std::vector<std::thread> workers;
        for (int s = 0; s < numStreams; ++s) {
            workers.emplace_back([&]() {
                HINTERNET hConn = WinHttpConnect(hSession, node.host.c_str(), node.port, 0);
                if (!hConn) return;
                const wchar_t* hdr = node.isOokla
                    ? L"Content-Type: application/x-www-form-urlencoded\r\n"
                    : L"Content-Type: application/octet-stream\r\n";
                char discard[1024];
                while (!stopFlag_.load() && !ulDone.load() && nowSec() < tEnd) {
                    HINTERNET hReq = WinHttpOpenRequest(
                        hConn, L"POST", node.upPath.c_str(), nullptr,
                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, reqFlags);
                    if (!hReq) break;
                    relaxOoklaSslIfNeeded(hReq, node);

                    bool ok = WinHttpSendRequest(
                        hReq, hdr, (DWORD)-1L,
                        WINHTTP_NO_REQUEST_DATA, 0, postTotalBytes, 0) != FALSE;

                    if (ok) {
                        DWORD sent = 0;
                        bool firstChunk = true;
                        while (sent < postTotalBytes && !stopFlag_.load() && !ulDone.load() && nowSec() < tEnd) {
                            DWORD toWrite = std::min(chunkBytes, postTotalBytes - sent);
                            DWORD written = 0;
                            if (firstChunk && node.isOokla && toWrite >= 9) {
                                std::vector<char> firstBuf = upPayload;
                                std::memcpy(firstBuf.data(), "content1=", 9);
                                ok = WinHttpWriteData(hReq, firstBuf.data(), toWrite, &written) != FALSE;
                                firstChunk = false;
                            } else {
                                ok = WinHttpWriteData(hReq, upPayload.data(), toWrite, &written) != FALSE;
                            }
                            if (!ok || written == 0) {
                                ok = false;
                                break;
                            }
                            sent += written;
                            totalBytes.fetch_add(written, std::memory_order_relaxed);
                        }
                        if (ok && sent == postTotalBytes && WinHttpReceiveResponse(hReq, nullptr)) {
                            DWORD avail = 0, nread = 0;
                            while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
                                WinHttpReadData(hReq, discard, (DWORD)sizeof(discard), &nread);
                                if (nread == 0) break;
                            }
                        }
                    }
                    WinHttpCloseHandle(hReq);
                    if (!ok) Sleep(100);
                }
                WinHttpCloseHandle(hConn);
            });
        }

        uint64_t prevBytes = 0;
        double prevT = tStart;
        uint64_t warmupBytes = 0;
        double warmupT = tStart;
        bool warmupCaptured = false;

        while (!stopFlag_.load()) {
            Sleep(200);
            double now = nowSec();
            double elapsed = now - tStart;
            uint64_t curBytes = totalBytes.load(std::memory_order_relaxed);

            if (!warmupCaptured && elapsed >= 2.0) {
                warmupBytes = curBytes;
                warmupT = now;
                warmupCaptured = true;
            }

            double dt = now - prevT;
            if (dt > 0.05) {
                double instMbps = ((double)(curBytes - prevBytes) * 8.0) / (dt * 1000000.0);
                if (instMbps > peakUpMbps) peakUpMbps = instMbps;

                double avgMbps = 0.0;
                if (warmupCaptured && (now - warmupT) > 0.3) {
                    avgMbps = ((double)(curBytes - warmupBytes) * 8.0) / ((now - warmupT) * 1000000.0);
                } else if (elapsed > 0.1) {
                    avgMbps = ((double)curBytes * 8.0) / (elapsed * 1000000.0);
                }
                finalUpMbps = avgMbps;

                double frac = std::min(1.0, elapsed / durSec);
                std::lock_guard<std::mutex> lk(mu_);
                snap_.upMbps = finalUpMbps;
                snap_.upPeakMbps = peakUpMbps;
                snap_.upCurve.push_back(instMbps);
                snap_.progress = 60 + (int)(frac * 40);
            }
            prevBytes = curBytes;
            prevT = now;

            if (elapsed >= durSec) break;
        }

        ulDone = true;
        for (auto& w : workers) {
            if (w.joinable()) w.join();
        }

        if (stopFlag_.load()) {
            WinHttpCloseHandle(hSession);
            std::lock_guard<std::mutex> lk(mu_);
            snap_.running = false;
            snap_.phase = "stopped";
            snap_.phaseText = "已停止测速";
            running_ = false;
            return;
        }
    }

    WinHttpCloseHandle(hSession);

    {
        std::lock_guard<std::mutex> lk(mu_);
        snap_.running = false;
        snap_.phase = "done";
        snap_.phaseText = "测速完成";
        snap_.progress = 100;
        snap_.downMbps = finalDownMbps;
        snap_.downPeakMbps = peakDownMbps;
        snap_.upMbps = finalUpMbps;
        snap_.upPeakMbps = peakUpMbps;

        SpeedHistoryItem item;
        item.timeStr = currentTimeStr();
        item.nodeName = node.name;
        item.pingMs = pingMs;
        item.jitterMs = jitterMs;
        item.lossPct = lossPct;
        item.downMbps = finalDownMbps;
        item.upMbps = finalUpMbps;
        item.hasUpload = hasUp;
        history_.insert(history_.begin(), item);
        if (history_.size() > 8) history_.resize(8);
    }

    running_ = false;
}

std::string SpeedTester::getSnapshotJson() {
    std::lock_guard<std::mutex> lk(mu_);
    std::string out;
    out.reserve(4096);
    char numBuf[64];

    out += "{";
    out += "\"running\":" + std::string(snap_.running ? "true" : "false");
    out += ",\"discovering\":" + std::string(snap_.discovering ? "true" : "false");
    out += ",\"connTesting\":" + std::string(connTesting_.load() ? "true" : "false");
    out += ",\"nodesLoaded\":" + std::string(nodesLoaded_ ? "true" : "false");
    out += ",\"phase\":\"" + jsonEscape(snap_.phase) + "\"";
    out += ",\"phaseText\":\"" + jsonEscape(snap_.phaseText) + "\"";
    out += ",\"nodeId\":\"" + jsonEscape(snap_.nodeId) + "\"";
    out += ",\"nodeName\":\"" + jsonEscape(snap_.nodeName) + "\"";
    out += ",\"ispInfo\":\"" + jsonEscape(snap_.ispInfo) + "\"";
    out += ",\"progress\":" + std::to_string(snap_.progress);
    out += ",\"hasUpload\":" + std::string(snap_.hasUpload ? "true" : "false");

    auto appendDbl = [&](const char* key, double v) {
        if (!std::isfinite(v) || v < 0.0) v = 0.0;
        std::snprintf(numBuf, sizeof(numBuf), "%.2f", v);
        out += std::string(",\"") + key + "\":" + numBuf;
    };

    appendDbl("pingMs", snap_.pingMs);
    appendDbl("jitterMs", snap_.jitterMs);
    appendDbl("lossPct", snap_.lossPct);
    appendDbl("downMbps", snap_.downMbps);
    appendDbl("downPeakMbps", snap_.downPeakMbps);
    appendDbl("upMbps", snap_.upMbps);
    appendDbl("upPeakMbps", snap_.upPeakMbps);

    out += ",\"nodes\":[";
    for (size_t i = 0; i < nodes_.size(); ++i) {
        if (i) out += ",";
        out += "{\"id\":\"" + jsonEscape(nodes_[i].id) + "\",\"name\":\"" + jsonEscape(nodes_[i].name) + "\",\"pingMs\":" + std::to_string(nodes_[i].pingMs) + "}";
    }
    out += "]";

    out += ",\"connSites\":[";
    for (size_t i = 0; i < connSites_.size(); ++i) {
        if (i) out += ",";
        out += "{\"name\":\"" + jsonEscape(connSites_[i].name) + "\",\"host\":\"" + jsonEscape(connSites_[i].host) + "\",\"pingMs\":" + std::to_string(connSites_[i].pingMs) + "}";
    }
    out += "]";

    out += ",\"downCurve\":[";
    for (size_t i = 0; i < snap_.downCurve.size(); ++i) {
        if (i) out += ",";
        double v = snap_.downCurve[i];
        if (!std::isfinite(v) || v < 0.0) v = 0.0;
        std::snprintf(numBuf, sizeof(numBuf), "%.1f", v);
        out += numBuf;
    }
    out += "]";

    out += ",\"upCurve\":[";
    for (size_t i = 0; i < snap_.upCurve.size(); ++i) {
        if (i) out += ",";
        double v = snap_.upCurve[i];
        if (!std::isfinite(v) || v < 0.0) v = 0.0;
        std::snprintf(numBuf, sizeof(numBuf), "%.1f", v);
        out += numBuf;
    }
    out += "]";

    out += ",\"errMsg\":\"" + jsonEscape(snap_.errMsg) + "\"";

    out += ",\"history\":[";
    for (size_t i = 0; i < history_.size(); ++i) {
        if (i) out += ",";
        const auto& h = history_[i];
        out += "{";
        out += "\"time\":\"" + jsonEscape(h.timeStr) + "\"";
        out += ",\"node\":\"" + jsonEscape(h.nodeName) + "\"";
        out += ",\"hasUpload\":" + std::string(h.hasUpload ? "true" : "false");
        std::snprintf(numBuf, sizeof(numBuf), "%.1f", h.pingMs);
        out += std::string(",\"ping\":") + numBuf;
        std::snprintf(numBuf, sizeof(numBuf), "%.1f", h.jitterMs);
        out += std::string(",\"jitter\":") + numBuf;
        std::snprintf(numBuf, sizeof(numBuf), "%.1f", h.downMbps);
        out += std::string(",\"down\":") + numBuf;
        std::snprintf(numBuf, sizeof(numBuf), "%.1f", h.upMbps);
        out += std::string(",\"up\":") + numBuf;
        out += "}";
    }
    out += "]}";
    return out;
}
