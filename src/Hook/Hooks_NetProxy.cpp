#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "Hooks_NetProxy.h"
#include "OSTPlatform/include/Detour.h"

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <string>
#include <vector>

namespace {

    // -------------------------------------------------------------------------
    // Originals (ONLY CreateProcessW/A — never hook steam.exe ws2_32 sockets,
    // so Steam CM login, UDP relays, and game downloads stay 100% direct).
    // -------------------------------------------------------------------------
    using CreateProcessW_t = BOOL (WINAPI*)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
    using CreateProcessA_t = BOOL (WINAPI*)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);

    CreateProcessW_t oCreateProcessW = nullptr;
    CreateProcessA_t oCreateProcessA = nullptr;

    // -------------------------------------------------------------------------
    // Proxy endpoint discovery (%LOCALAPPDATA%\SLKUnlocker\warp_proxy.txt)
    // -------------------------------------------------------------------------
    std::mutex g_cfgMutex;
    ULONGLONG g_lastCfgCheckMs = 0;
    ULONGLONG g_proxyDeadUntilMs = 0;
    bool g_proxyActive = false;
    std::string g_proxyAddrStr; // e.g. "127.0.0.1:11110"

    bool ProbeProxyAlive(uint32_t ipNet, uint16_t portNet) {
        SOCKET probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (probe == INVALID_SOCKET) return false;

        u_long nb = 1;
        ioctlsocket(probe, FIONBIO, &nb);

        sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = ipNet;
        addr.sin_port = portNet;

        bool alive = false;
        int rc = connect(probe, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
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

    bool GetProxyEndpoint(std::string& outStr) {
        std::lock_guard<std::mutex> lock(g_cfgMutex);
        ULONGLONG now = GetTickCount64();
        if (now < g_proxyDeadUntilMs) {
            return false;
        }
        if (now - g_lastCfgCheckMs < 2500) {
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
        // so a stale warp_proxy.txt never breaks steamwebhelper.exe.
        if (!ProbeProxyAlive(candIp, candPort)) {
            g_proxyDeadUntilMs = now + 4000;
            return false;
        }

        g_proxyAddrStr = host + ":" + std::to_string(port);
        g_proxyActive = true;
        outStr = g_proxyAddrStr;
        return true;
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
        std::string proxyStr;
        if (GetProxyEndpoint(proxyStr)) {
            std::wstring appStr = lpApplicationName ? lpApplicationName : L"";
            std::wstring cmdStr = lpCommandLine ? lpCommandLine : L"";
            if ((ContainsCaseInsensitive(appStr, L"steamwebhelper.exe") ||
                 ContainsCaseInsensitive(cmdStr, L"steamwebhelper.exe")) &&
                !ContainsCaseInsensitive(cmdStr, L"--proxy-server")) {
                std::wstring proxyW(proxyStr.begin(), proxyStr.end());
                std::wstring patched = cmdStr +
                    L" --proxy-server=socks5://" + proxyW +
                    L" --proxy-bypass-list=\"localhost;127.0.0.1;steamloopback.host;*.millennium.app;*.steamcontent.com\"";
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
        std::string proxyStr;
        if (GetProxyEndpoint(proxyStr)) {
            std::string appStr = lpApplicationName ? lpApplicationName : "";
            std::string cmdStr = lpCommandLine ? lpCommandLine : "";
            if ((ContainsCaseInsensitiveA(appStr, "steamwebhelper.exe") ||
                 ContainsCaseInsensitiveA(cmdStr, "steamwebhelper.exe")) &&
                !ContainsCaseInsensitiveA(cmdStr, "--proxy-server")) {
                std::string patched = cmdStr +
                    " --proxy-server=socks5://" + proxyStr +
                    " --proxy-bypass-list=\"localhost;127.0.0.1;steamloopback.host;*.millennium.app;*.steamcontent.com\"";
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

        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (k32) {
            oCreateProcessW = reinterpret_cast<CreateProcessW_t>(GetProcAddress(k32, "CreateProcessW"));
            oCreateProcessA = reinterpret_cast<CreateProcessA_t>(GetProcAddress(k32, "CreateProcessA"));
        }

        if (!OSTPlatform::Detour::BeginTransaction()) return;
        if (oCreateProcessW) OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oCreateProcessW), reinterpret_cast<void*>(hkCreateProcessW));
        if (oCreateProcessA) OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oCreateProcessA), reinterpret_cast<void*>(hkCreateProcessA));
        if (OSTPlatform::Detour::CommitTransaction()) {
            g_installed = true;
        }
    }

    void Uninstall() {
        if (!g_installed) return;
        if (!OSTPlatform::Detour::BeginTransaction()) return;
        if (oCreateProcessW) OSTPlatform::Detour::Detach(reinterpret_cast<void**>(&oCreateProcessW), reinterpret_cast<void*>(hkCreateProcessW));
        if (oCreateProcessA) OSTPlatform::Detour::Detach(reinterpret_cast<void**>(&oCreateProcessA), reinterpret_cast<void*>(hkCreateProcessA));
        OSTPlatform::Detour::CommitTransaction();
        g_installed = false;
    }

} // namespace Hooks_NetProxy
