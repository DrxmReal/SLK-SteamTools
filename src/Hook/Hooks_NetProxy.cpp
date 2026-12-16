#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "Hooks_NetProxy.h"
#include "OSTPlatform/include/Detour.h"
#include "Utils/Logging/Log.h"

#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

    // -------------------------------------------------------------------------
    // Originals
    // -------------------------------------------------------------------------
    using connect_t = int (WSAAPI*)(SOCKET, const struct sockaddr*, int);
    using WSAConnect_t = int (WSAAPI*)(SOCKET, const struct sockaddr*, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS);
    using getaddrinfo_t = int (WSAAPI*)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*);
    using GetAddrInfoW_t = int (WSAAPI*)(PCWSTR, PCWSTR, const ADDRINFOW*, PADDRINFOW*);
    using CreateProcessW_t = BOOL (WINAPI*)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
    using CreateProcessA_t = BOOL (WINAPI*)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);

    connect_t oConnect = nullptr;
    WSAConnect_t oWSAConnect = nullptr;
    getaddrinfo_t oGetAddrInfo = nullptr;
    GetAddrInfoW_t oGetAddrInfoW = nullptr;
    CreateProcessW_t oCreateProcessW = nullptr;
    CreateProcessA_t oCreateProcessA = nullptr;

    // -------------------------------------------------------------------------
    // Proxy endpoint discovery (%LOCALAPPDATA%\SLKUnlocker\warp_proxy.txt)
    // -------------------------------------------------------------------------
    std::mutex g_cfgMutex;
    ULONGLONG g_lastCfgCheckMs = 0;
    ULONGLONG g_proxyDeadUntilMs = 0;
    bool g_proxyActive = false;
    uint32_t g_proxyIpNet = 0;   // network byte order
    uint16_t g_proxyPortNet = 0; // network byte order
    std::string g_proxyAddrStr;  // e.g. "127.0.0.1:11110"

    bool ProbeProxyAlive(uint32_t ipNet, uint16_t portNet) {
        if (!oConnect) return false;
        SOCKET probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (probe == INVALID_SOCKET) return false;

        u_long nb = 1;
        ioctlsocket(probe, FIONBIO, &nb);

        sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = ipNet;
        addr.sin_port = portNet;

        bool alive = false;
        int rc = oConnect(probe, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
        if (rc == 0) {
            alive = true;
        } else {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
                fd_set wfds, efds;
                FD_ZERO(&wfds);
                FD_ZERO(&efds);
                FD_SET(probe, &wfds);
                FD_SET(probe, &efds);
                timeval tv = { 0, 150000 }; // 150ms localhost probe
                int sel = select(0, nullptr, &wfds, &efds, &tv);
                if (sel > 0 && FD_ISSET(probe, &wfds) && !FD_ISSET(probe, &efds)) {
                    int soErr = 0;
                    int soLen = sizeof(soErr);
                    if (getsockopt(probe, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &soLen) == 0 && soErr == 0) {
                        alive = true;
                    }
                }
            }
        }
        closesocket(probe);
        return alive;
    }

    void MarkProxyDead() {
        std::lock_guard<std::mutex> lock(g_cfgMutex);
        g_proxyActive = false;
        ULONGLONG now = GetTickCount64();
        g_lastCfgCheckMs = now;
        g_proxyDeadUntilMs = now + 5000;
    }

    bool GetProxyEndpoint(uint32_t& outIpNet, uint16_t& outPortNet, std::string& outStr) {
        std::lock_guard<std::mutex> lock(g_cfgMutex);
        ULONGLONG now = GetTickCount64();
        if (now < g_proxyDeadUntilMs) {
            return false;
        }
        if (now - g_lastCfgCheckMs < 2500) {
            outIpNet = g_proxyIpNet;
            outPortNet = g_proxyPortNet;
            outStr = g_proxyAddrStr;
            return g_proxyActive;
        }
        g_lastCfgCheckMs = now;
        g_proxyActive = false;

        char localAppData[MAX_PATH] = {};
        DWORD len = GetEnvironmentVariableA("LOCALAPPDATA", localAppData, MAX_PATH);
        if (len == 0 || len >= MAX_PATH) {
            return false;
        }

        std::string path = std::string(localAppData) + "\\SLKUnlocker\\warp_proxy.txt";
        std::ifstream ifs(path);
        if (!ifs.is_open()) {
            return false;
        }

        std::string line;
        std::getline(ifs, line);
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) {
            line.pop_back();
        }
        auto colon = line.rfind(':');
        if (colon == std::string::npos) {
            return false;
        }

        std::string host = line.substr(0, colon);
        int port = std::atoi(line.substr(colon + 1).c_str());
        if (port <= 0 || port > 65535) {
            return false;
        }

        IN_ADDR addr = {};
        if (inet_pton(AF_INET, host.c_str(), &addr) != 1) {
            return false;
        }

        uint32_t candIp = addr.s_addr;
        uint16_t candPort = htons(static_cast<uint16_t>(port));

        // Fail-safe: verify localhost proxy port is actually accepting connections
        // so a stale warp_proxy.txt left after an app crash never locks Steam offline.
        if (!ProbeProxyAlive(candIp, candPort)) {
            g_proxyDeadUntilMs = now + 4000;
            return false;
        }

        g_proxyIpNet = candIp;
        g_proxyPortNet = candPort;
        g_proxyAddrStr = host + ":" + std::to_string(port);
        g_proxyActive = true;

        outIpNet = g_proxyIpNet;
        outPortNet = g_proxyPortNet;
        outStr = g_proxyAddrStr;
        return true;
    }

    // -------------------------------------------------------------------------
    // Virtual IP (198.18.0.0/15) <-> Hostname map for DNS-over-SOCKS5
    // -------------------------------------------------------------------------
    std::mutex g_dnsMutex;
    std::unordered_map<std::string, uint32_t> g_hostToVip; // host (lowercase) -> host-order IPv4
    std::unordered_map<uint32_t, std::string> g_vipToHost; // host-order IPv4 -> original host
    uint32_t g_nextVipOffset = 1;

    constexpr uint32_t kVipBase = 0xC6120000u; // 198.18.0.0
    constexpr uint32_t kVipMask = 0xFFFE0000u; // 198.18.0.0/15 (198.18.0.0 - 198.19.255.255)

    bool IsVirtualIp(uint32_t ipHost) {
        return (ipHost & kVipMask) == kVipBase;
    }

    bool IsLocalOrPrivateIp(uint32_t ipHost) {
        if (ipHost == 0) return true;                          // 0.0.0.0
        if ((ipHost & 0xFF000000u) == 0x7F000000u) return true; // 127.0.0.0/8
        if ((ipHost & 0xFF000000u) == 0x0A000000u) return true; // 10.0.0.0/8
        if ((ipHost & 0xFFF00000u) == 0xAC100000u) return true; // 172.16.0.0/12
        if ((ipHost & 0xFFFF0000u) == 0xC0A80000u) return true; // 192.168.0.0/16
        if ((ipHost & 0xFFFF0000u) == 0xA9FE0000u) return true; // 169.254.0.0/16
        if (ipHost >= 0xE0000000u) return true;                 // multicast/reserved >= 224.0.0.0
        return false;
    }

    std::string ToLowerAscii(const std::string& s) {
        std::string out = s;
        for (char& c : out) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        return out;
    }

    bool IsIpLiteralOrLocalhost(const char* node) {
        if (!node || !*node) return true;
        std::string lower = ToLowerAscii(node);
        if (lower == "localhost" || lower == "localhost.localdomain" ||
            lower == "steamloopback.host" ||
            lower.ends_with(".millennium.app") ||
            lower == "millennium.app") {
            return true;
        }
        IN_ADDR v4 = {};
        if (inet_pton(AF_INET, node, &v4) == 1) return true;
        IN6_ADDR v6 = {};
        if (inet_pton(AF_INET6, node, &v6) == 1) return true;
        return false;
    }

    uint32_t AllocateVipForHost(const std::string& host) {
        std::string key = ToLowerAscii(host);
        std::lock_guard<std::mutex> lock(g_dnsMutex);
        auto it = g_hostToVip.find(key);
        if (it != g_hostToVip.end()) {
            return it->second;
        }
        uint32_t offset = g_nextVipOffset++;
        if (g_nextVipOffset >= 0x0001FFFEu) {
            g_nextVipOffset = 1;
        }
        uint32_t vip = kVipBase + offset;
        g_hostToVip[key] = vip;
        g_vipToHost[vip] = host;
        return vip;
    }

    bool LookupHostByVip(uint32_t ipHost, std::string& outHost) {
        if (!IsVirtualIp(ipHost)) return false;
        std::lock_guard<std::mutex> lock(g_dnsMutex);
        auto it = g_vipToHost.find(ipHost);
        if (it == g_vipToHost.end()) return false;
        outHost = it->second;
        return true;
    }

    // -------------------------------------------------------------------------
    // Non-blocking-safe SOCKS5 helpers
    // -------------------------------------------------------------------------
    bool WaitSocket(SOCKET s, bool forWrite, int timeoutMs) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(s, &fds);
        timeval tv = {};
        tv.tv_sec = timeoutMs / 1000;
        tv.tv_usec = (timeoutMs % 1000) * 1000;
        int rc = select(0, forWrite ? nullptr : &fds, forWrite ? &fds : nullptr, nullptr, &tv);
        return rc > 0;
    }

    bool SendAll(SOCKET s, const uint8_t* data, int len) {
        int sent = 0;
        while (sent < len) {
            int n = send(s, reinterpret_cast<const char*>(data + sent), len - sent, 0);
            if (n > 0) {
                sent += n;
                continue;
            }
            if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
                if (!WaitSocket(s, true, 5000)) return false;
                continue;
            }
            return false;
        }
        return true;
    }

    bool RecvAll(SOCKET s, uint8_t* data, int len) {
        int recvd = 0;
        while (recvd < len) {
            int n = recv(s, reinterpret_cast<char*>(data + recvd), len - recvd, 0);
            if (n > 0) {
                recvd += n;
                continue;
            }
            if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
                if (!WaitSocket(s, false, 8000)) return false;
                continue;
            }
            return false;
        }
        return true;
    }

    constexpr int kProxyUnreachableFallback = -2;

    int ConnectViaSocks5(SOCKET s, uint32_t proxyIpNet, uint16_t proxyPortNet,
                         uint32_t dstIpNet, uint16_t dstPortNet) {
        uint32_t dstIpHost = ntohl(dstIpNet);
        std::string hostname;
        bool hasHostname = LookupHostByVip(dstIpHost, hostname);

        sockaddr_in proxyAddr = {};
        proxyAddr.sin_family = AF_INET;
        proxyAddr.sin_addr.s_addr = proxyIpNet;
        proxyAddr.sin_port = proxyPortNet;

        int rc = oConnect(s, reinterpret_cast<const sockaddr*>(&proxyAddr), sizeof(proxyAddr));
        if (rc == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
                MarkProxyDead();
                return hasHostname ? SOCKET_ERROR : kProxyUnreachableFallback;
            }
            fd_set writeFds, errFds;
            FD_ZERO(&writeFds);
            FD_ZERO(&errFds);
            FD_SET(s, &writeFds);
            FD_SET(s, &errFds);
            timeval tv = { 3, 0 };
            int sel = select(0, nullptr, &writeFds, &errFds, &tv);
            if (sel <= 0 || FD_ISSET(s, &errFds)) {
                MarkProxyDead();
                if (!hasHostname) return kProxyUnreachableFallback;
                WSASetLastError(WSAECONNREFUSED);
                return SOCKET_ERROR;
            }
        }

        // SOCKS5 greeting: version 5, 1 method, no-auth (0x00)
        const uint8_t greeting[3] = { 0x05, 0x01, 0x00 };
        uint8_t methodResp[2] = {};
        if (!SendAll(s, greeting, 3) || !RecvAll(s, methodResp, 2)) {
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
        if (methodResp[0] != 0x05 || methodResp[1] != 0x00) {
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }

        // SOCKS5 CONNECT request
        std::vector<uint8_t> req;
        req.push_back(0x05); // VER
        req.push_back(0x01); // CMD = CONNECT
        req.push_back(0x00); // RSV
        if (hasHostname && hostname.size() <= 255) {
            req.push_back(0x03); // ATYP = DOMAINNAME
            req.push_back(static_cast<uint8_t>(hostname.size()));
            req.insert(req.end(), hostname.begin(), hostname.end());
        } else {
            req.push_back(0x01); // ATYP = IPv4
            const uint8_t* ipBytes = reinterpret_cast<const uint8_t*>(&dstIpNet);
            req.insert(req.end(), ipBytes, ipBytes + 4);
        }
        const uint8_t* portBytes = reinterpret_cast<const uint8_t*>(&dstPortNet);
        req.push_back(portBytes[0]);
        req.push_back(portBytes[1]);

        uint8_t hdr[4] = {};
        if (!SendAll(s, req.data(), static_cast<int>(req.size())) || !RecvAll(s, hdr, 4)) {
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
        if (hdr[0] != 0x05 || hdr[1] != 0x00) {
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }

        // Consume bound address from reply
        if (hdr[3] == 0x01) {
            uint8_t skip[6];
            if (!RecvAll(s, skip, 6)) { WSASetLastError(WSAECONNREFUSED); return SOCKET_ERROR; }
        } else if (hdr[3] == 0x04) {
            uint8_t skip[18];
            if (!RecvAll(s, skip, 18)) { WSASetLastError(WSAECONNREFUSED); return SOCKET_ERROR; }
        } else if (hdr[3] == 0x03) {
            uint8_t dlen = 0;
            if (!RecvAll(s, &dlen, 1)) { WSASetLastError(WSAECONNREFUSED); return SOCKET_ERROR; }
            std::vector<uint8_t> skip(dlen + 2);
            if (!RecvAll(s, skip.data(), static_cast<int>(skip.size()))) { WSASetLastError(WSAECONNREFUSED); return SOCKET_ERROR; }
        }

        return 0;
    }

    // -------------------------------------------------------------------------
    // Detour hooks
    // -------------------------------------------------------------------------
    int WSAAPI hkConnect(SOCKET s, const struct sockaddr* name, int namelen) {
        uint32_t proxyIpNet = 0;
        uint16_t proxyPortNet = 0;
        std::string proxyStr;
        if (name && name->sa_family == AF_INET && namelen >= static_cast<int>(sizeof(sockaddr_in)) &&
            GetProxyEndpoint(proxyIpNet, proxyPortNet, proxyStr)) {
            int sockType = 0;
            int optLen = sizeof(sockType);
            if (getsockopt(s, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&sockType), &optLen) == 0 &&
                sockType == SOCK_STREAM) {
                const auto* sin = reinterpret_cast<const sockaddr_in*>(name);
                uint32_t dstIpHost = ntohl(sin->sin_addr.s_addr);
                if (!IsLocalOrPrivateIp(dstIpHost)) {
                    int prc = ConnectViaSocks5(s, proxyIpNet, proxyPortNet, sin->sin_addr.s_addr, sin->sin_port);
                    if (prc != kProxyUnreachableFallback) return prc;
                }
            }
        }
        return oConnect(s, name, namelen);
    }

    int WSAAPI hkWSAConnect(SOCKET s, const struct sockaddr* name, int namelen,
                            LPWSABUF lpCallerData, LPWSABUF lpCalleeData, LPQOS lpSQOS, LPQOS lpGQOS) {
        uint32_t proxyIpNet = 0;
        uint16_t proxyPortNet = 0;
        std::string proxyStr;
        if (name && name->sa_family == AF_INET && namelen >= static_cast<int>(sizeof(sockaddr_in)) &&
            GetProxyEndpoint(proxyIpNet, proxyPortNet, proxyStr)) {
            int sockType = 0;
            int optLen = sizeof(sockType);
            if (getsockopt(s, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&sockType), &optLen) == 0 &&
                sockType == SOCK_STREAM) {
                const auto* sin = reinterpret_cast<const sockaddr_in*>(name);
                uint32_t dstIpHost = ntohl(sin->sin_addr.s_addr);
                if (!IsLocalOrPrivateIp(dstIpHost)) {
                    int prc = ConnectViaSocks5(s, proxyIpNet, proxyPortNet, sin->sin_addr.s_addr, sin->sin_port);
                    if (prc != kProxyUnreachableFallback) return prc;
                }
            }
        }
        return oWSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
    }

    int WSAAPI hkGetAddrInfo(PCSTR pNodeName, PCSTR pServiceName, const ADDRINFOA* pHints, PADDRINFOA* ppResult) {
        uint32_t proxyIpNet = 0;
        uint16_t proxyPortNet = 0;
        std::string proxyStr;
        if (pNodeName && ppResult && !IsIpLiteralOrLocalhost(pNodeName) &&
            (!pHints || pHints->ai_family == AF_UNSPEC || pHints->ai_family == AF_INET) &&
            GetProxyEndpoint(proxyIpNet, proxyPortNet, proxyStr)) {
            ADDRINFOA localHints = {};
            if (pHints) localHints = *pHints;
            localHints.ai_family = AF_INET;
            localHints.ai_flags &= ~AI_CANONNAME;
            int rc = oGetAddrInfo("127.0.0.1", pServiceName, &localHints, ppResult);
            if (rc == 0 && *ppResult) {
                uint32_t vip = AllocateVipForHost(pNodeName);
                for (ADDRINFOA* cur = *ppResult; cur != nullptr; cur = cur->ai_next) {
                    if (cur->ai_family == AF_INET && cur->ai_addr && cur->ai_addrlen >= sizeof(sockaddr_in)) {
                        reinterpret_cast<sockaddr_in*>(cur->ai_addr)->sin_addr.s_addr = htonl(vip);
                    }
                }
                return 0;
            }
        }
        return oGetAddrInfo(pNodeName, pServiceName, pHints, ppResult);
    }

    int WSAAPI hkGetAddrInfoW(PCWSTR pNodeName, PCWSTR pServiceName, const ADDRINFOW* pHints, PADDRINFOW* ppResult) {
        uint32_t proxyIpNet = 0;
        uint16_t proxyPortNet = 0;
        std::string proxyStr;
        if (pNodeName && ppResult &&
            (!pHints || pHints->ai_family == AF_UNSPEC || pHints->ai_family == AF_INET) &&
            GetProxyEndpoint(proxyIpNet, proxyPortNet, proxyStr)) {
            int utf8Len = WideCharToMultiByte(CP_UTF8, 0, pNodeName, -1, nullptr, 0, nullptr, nullptr);
            if (utf8Len > 1) {
                std::string hostUtf8(utf8Len - 1, '\0');
                WideCharToMultiByte(CP_UTF8, 0, pNodeName, -1, hostUtf8.data(), utf8Len, nullptr, nullptr);
                if (!IsIpLiteralOrLocalhost(hostUtf8.c_str())) {
                    ADDRINFOW localHints = {};
                    if (pHints) localHints = *pHints;
                    localHints.ai_family = AF_INET;
                    localHints.ai_flags &= ~AI_CANONNAME;
                    int rc = oGetAddrInfoW(L"127.0.0.1", pServiceName, &localHints, ppResult);
                    if (rc == 0 && *ppResult) {
                        uint32_t vip = AllocateVipForHost(hostUtf8);
                        for (ADDRINFOW* cur = *ppResult; cur != nullptr; cur = cur->ai_next) {
                            if (cur->ai_family == AF_INET && cur->ai_addr && cur->ai_addrlen >= sizeof(sockaddr_in)) {
                                reinterpret_cast<sockaddr_in*>(cur->ai_addr)->sin_addr.s_addr = htonl(vip);
                            }
                        }
                        return 0;
                    }
                }
            }
        }
        return oGetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
    }

    bool ContainsCaseInsensitive(const std::wstring& hay, const std::wstring& needle) {
        if (needle.empty() || hay.size() < needle.size()) return false;
        for (size_t i = 0; i <= hay.size() - needle.size(); ++i) {
            bool match = true;
            for (size_t j = 0; j < needle.size(); ++j) {
                if (towlower(hay[i + j]) != towlower(needle[j])) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
        return false;
    }

    bool ContainsCaseInsensitiveA(const std::string& hay, const std::string& needle) {
        if (needle.empty() || hay.size() < needle.size()) return false;
        for (size_t i = 0; i <= hay.size() - needle.size(); ++i) {
            bool match = true;
            for (size_t j = 0; j < needle.size(); ++j) {
                if (std::tolower(static_cast<unsigned char>(hay[i + j])) !=
                    std::tolower(static_cast<unsigned char>(needle[j]))) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
        return false;
    }

    BOOL WINAPI hkCreateProcessW(LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
                                 LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
                                 BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
                                 LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo,
                                 LPPROCESS_INFORMATION lpProcessInformation) {
        uint32_t proxyIpNet = 0;
        uint16_t proxyPortNet = 0;
        std::string proxyStr;
        if (GetProxyEndpoint(proxyIpNet, proxyPortNet, proxyStr)) {
            std::wstring appStr = lpApplicationName ? lpApplicationName : L"";
            std::wstring cmdStr = lpCommandLine ? lpCommandLine : L"";
            if ((ContainsCaseInsensitive(appStr, L"steamwebhelper.exe") ||
                 ContainsCaseInsensitive(cmdStr, L"steamwebhelper.exe")) &&
                !ContainsCaseInsensitive(cmdStr, L"--proxy-server")) {
                std::wstring proxyW(proxyStr.begin(), proxyStr.end());
                std::wstring patched = cmdStr +
                    L" --proxy-server=socks5://" + proxyW +
                    L" --proxy-bypass-list=\"localhost;127.0.0.1;steamloopback.host;*.millennium.app\"";
                std::vector<wchar_t> buf(patched.begin(), patched.end());
                buf.push_back(L'\0');
                return oCreateProcessW(lpApplicationName, buf.data(), lpProcessAttributes, lpThreadAttributes,
                                       bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory,
                                       lpStartupInfo, lpProcessInformation);
            }
        }
        return oCreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
                               bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory,
                               lpStartupInfo, lpProcessInformation);
    }

    BOOL WINAPI hkCreateProcessA(LPCSTR lpApplicationName, LPSTR lpCommandLine,
                                 LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
                                 BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
                                 LPCSTR lpCurrentDirectory, LPSTARTUPINFOA lpStartupInfo,
                                 LPPROCESS_INFORMATION lpProcessInformation) {
        uint32_t proxyIpNet = 0;
        uint16_t proxyPortNet = 0;
        std::string proxyStr;
        if (GetProxyEndpoint(proxyIpNet, proxyPortNet, proxyStr)) {
            std::string appStr = lpApplicationName ? lpApplicationName : "";
            std::string cmdStr = lpCommandLine ? lpCommandLine : "";
            if ((ContainsCaseInsensitiveA(appStr, "steamwebhelper.exe") ||
                 ContainsCaseInsensitiveA(cmdStr, "steamwebhelper.exe")) &&
                !ContainsCaseInsensitiveA(cmdStr, "--proxy-server")) {
                std::string patched = cmdStr +
                    " --proxy-server=socks5://" + proxyStr +
                    " --proxy-bypass-list=\"localhost;127.0.0.1;steamloopback.host;*.millennium.app\"";
                std::vector<char> buf(patched.begin(), patched.end());
                buf.push_back('\0');
                return oCreateProcessA(lpApplicationName, buf.data(), lpProcessAttributes, lpThreadAttributes,
                                       bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory,
                                       lpStartupInfo, lpProcessInformation);
            }
        }
        return oCreateProcessA(lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
                               bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory,
                               lpStartupInfo, lpProcessInformation);
    }

    bool g_installed = false;

} // namespace

namespace Hooks_NetProxy {

    void Install() {
        if (g_installed) return;

        HMODULE ws2 = GetModuleHandleW(L"ws2_32.dll");
        if (!ws2) ws2 = LoadLibraryW(L"ws2_32.dll");
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");

        if (ws2) {
            oConnect = reinterpret_cast<connect_t>(GetProcAddress(ws2, "connect"));
            oWSAConnect = reinterpret_cast<WSAConnect_t>(GetProcAddress(ws2, "WSAConnect"));
            oGetAddrInfo = reinterpret_cast<getaddrinfo_t>(GetProcAddress(ws2, "getaddrinfo"));
            oGetAddrInfoW = reinterpret_cast<GetAddrInfoW_t>(GetProcAddress(ws2, "GetAddrInfoW"));
        }
        if (k32) {
            oCreateProcessW = reinterpret_cast<CreateProcessW_t>(GetProcAddress(k32, "CreateProcessW"));
            oCreateProcessA = reinterpret_cast<CreateProcessA_t>(GetProcAddress(k32, "CreateProcessA"));
        }

        if (!OSTPlatform::Detour::BeginTransaction()) return;
        if (oConnect) OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oConnect), reinterpret_cast<void*>(hkConnect));
        if (oWSAConnect) OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oWSAConnect), reinterpret_cast<void*>(hkWSAConnect));
        if (oGetAddrInfo) OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oGetAddrInfo), reinterpret_cast<void*>(hkGetAddrInfo));
        if (oGetAddrInfoW) OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oGetAddrInfoW), reinterpret_cast<void*>(hkGetAddrInfoW));
        if (oCreateProcessW) OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oCreateProcessW), reinterpret_cast<void*>(hkCreateProcessW));
        if (oCreateProcessA) OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oCreateProcessA), reinterpret_cast<void*>(hkCreateProcessA));
        if (OSTPlatform::Detour::CommitTransaction()) {
            g_installed = true;
        }
    }

    void Uninstall() {
        if (!g_installed) return;
        if (!OSTPlatform::Detour::BeginTransaction()) return;
        if (oConnect) OSTPlatform::Detour::Detach(reinterpret_cast<void**>(&oConnect), reinterpret_cast<void*>(hkConnect));
        if (oWSAConnect) OSTPlatform::Detour::Detach(reinterpret_cast<void**>(&oWSAConnect), reinterpret_cast<void*>(hkWSAConnect));
        if (oGetAddrInfo) OSTPlatform::Detour::Detach(reinterpret_cast<void**>(&oGetAddrInfo), reinterpret_cast<void*>(hkGetAddrInfo));
        if (oGetAddrInfoW) OSTPlatform::Detour::Detach(reinterpret_cast<void**>(&oGetAddrInfoW), reinterpret_cast<void*>(hkGetAddrInfoW));
        if (oCreateProcessW) OSTPlatform::Detour::Detach(reinterpret_cast<void**>(&oCreateProcessW), reinterpret_cast<void*>(hkCreateProcessW));
        if (oCreateProcessA) OSTPlatform::Detour::Detach(reinterpret_cast<void**>(&oCreateProcessA), reinterpret_cast<void*>(hkCreateProcessA));
        OSTPlatform::Detour::CommitTransaction();
        g_installed = false;
    }

} // namespace Hooks_NetProxy
