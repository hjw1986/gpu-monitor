#pragma once
#include <string>

std::string flushDnsCacheJson();
std::string scanLanFreeIpsJson();
std::string scanLanIpsJson(const std::string& targets);
std::string cancelLanScanJson();
std::string networkScanStatusJson();
std::string hostsListJson();
std::string hostsAddJson(const std::string& ip, const std::string& domain);
std::string hostsRemoveJson(const std::string& domain);
std::string networkInfoJson();
std::string setDnsServersJson(const std::string& adapter, const std::string& primary, const std::string& secondary);
std::string resetHostsDefaultJson();
std::string startupListJson();
std::string startupAddJson(const std::string& name, const std::string& command);
std::string startupRemoveJson(const std::string& id, const std::string& source, const std::string& scope);
std::string startupSetStateJson(const std::string& id, const std::string& source, const std::string& scope, bool enabled);
std::string setDnsDhcpJson(const std::string& adapter);
std::string setAdapterStateJson(const std::string& adapter, bool enable);
std::string renewAdapterIpJson(const std::string& adapter);
std::string resolveHostIpJson(const std::string& host);
