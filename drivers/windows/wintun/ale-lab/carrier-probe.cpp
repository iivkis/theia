// Independent native Winsock probe for fixed Gate C documentation endpoints.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <objbase.h>
#include <array>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ole32.lib")

void require(bool ok, const char* msg) {
    if (!ok) {
        std::cerr << msg << " WSA=" << WSAGetLastError() << "\n";
        throw std::runtime_error(msg);
    }
}
struct Winsock {
    Winsock() { WSADATA data{}; require(WSAStartup(MAKEWORD(2, 2), &data) == 0, "WSAStartup"); }
    ~Winsock() { WSACleanup(); }
};
struct Socket {
    SOCKET s;
    Socket(int family, bool tcp) : s(socket(family, tcp ? SOCK_STREAM : SOCK_DGRAM, tcp ? IPPROTO_TCP : IPPROTO_UDP)) {
        require(s != INVALID_SOCKET, "socket");
    }
    ~Socket() { closesocket(s); }
    Socket(const Socket&) = delete;
};
int wmain(int argc, wchar_t** argv) {
    try {
        require(argc == 5 && std::wstring(argv[1]) == L"--isolated-fixture",
            "usage: carrier-probe --isolated-fixture 4|6 {interface-guid} tcp|udp");
        Winsock w;
        std::wstring family(argv[2]), protocol(argv[4]);
        require(family == L"4" || family == L"6", "family");
        require(protocol == L"tcp" || protocol == L"udp", "protocol");
        bool v4 = family == L"4", tcp = protocol == L"tcp";
        int af = v4 ? AF_INET : AF_INET6;
        GUID guid{};
        require(SUCCEEDED(CLSIDFromString(argv[3], &guid)), "interface GUID");
        NET_LUID luid{};
        NET_IFINDEX index = 0;
        require(ConvertInterfaceGuidToLuid(&guid, &luid) == NO_ERROR
            && ConvertInterfaceLuidToIndex(&luid, &index) == NO_ERROR && index != 0, "interface identity");
        MIB_IF_ROW2 iface{};
        iface.InterfaceLuid = luid;
        require(GetIfEntry2(&iface) == NO_ERROR && iface.Type != IF_TYPE_SOFTWARE_LOOPBACK
            && InlineIsEqualGUID(iface.InterfaceGuid, guid), "physical fixture interface");
        SOCKADDR_INET remote{}, source{};
        remote.si_family = static_cast<ADDRESS_FAMILY>(af);
        if (v4) {
            require(InetPtonW(af, L"192.0.2.10", &remote.Ipv4.sin_addr) == 1, "fixture IPv4");
            remote.Ipv4.sin_port = htons(49003);
        } else {
            require(InetPtonW(af, L"2001:db8:7468:6569::10", &remote.Ipv6.sin6_addr) == 1, "fixture IPv6");
            remote.Ipv6.sin6_port = htons(49003);
        }
        MIB_IPFORWARD_ROW2 route{};
        require(GetBestRoute2(&luid, 0, nullptr, &remote, 0, &route, &source) == NO_ERROR
            && route.InterfaceLuid.Value == luid.Value && route.InterfaceIndex == index
            && source.si_family == af, "explicit interface route");
        int addrlen = static_cast<int>(v4 ? sizeof(sockaddr_in) : sizeof(sockaddr_in6));
        Socket socket(af, tcp);
        DWORD one = 1, pin = v4 ? htonl(index) : index, readback = 0;
        require(setsockopt(socket.s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&one), sizeof(one)) == 0,
            "exclusive endpoint");
        require(setsockopt(socket.s, v4 ? IPPROTO_IP : IPPROTO_IPV6, v4 ? IP_UNICAST_IF : IPV6_UNICAST_IF,
            reinterpret_cast<const char*>(&pin), sizeof(pin)) == 0, "bind egress interface");
        int len = sizeof(readback);
        require(getsockopt(socket.s, v4 ? IPPROTO_IP : IPPROTO_IPV6, v4 ? IP_UNICAST_IF : IPV6_UNICAST_IF,
            reinterpret_cast<char*>(&readback), &len) == 0 && readback == pin, "interface readback");
        require(bind(socket.s, reinterpret_cast<sockaddr*>(&source), addrlen) == 0, "bind pinned source");
        u_long nb = 1;
        require(ioctlsocket(socket.s, FIONBIO, &nb) == 0, "nonblocking connect");
        int result = connect(socket.s, reinterpret_cast<sockaddr*>(&remote), addrlen);
        if (result != 0) {
            require(WSAGetLastError() == WSAEWOULDBLOCK, "connect refused");
            fd_set writable, errors;
            FD_ZERO(&writable); FD_ZERO(&errors);
            FD_SET(socket.s, &writable); FD_SET(socket.s, &errors);
            timeval timeout{3, 0};
            require(select(0, nullptr, &writable, &errors, &timeout) > 0, "connect timeout");
            int error = 0; len = sizeof(error);
            require(getsockopt(socket.s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &len) == 0
                && error == 0 && FD_ISSET(socket.s, &writable), "connect error");
        }
        nb = 0;
        require(ioctlsocket(socket.s, FIONBIO, &nb) == 0, "blocking bounded probe");
        DWORD ms = 2000;
        for (int option : {SO_SNDTIMEO, SO_RCVTIMEO}) {
            require(setsockopt(socket.s, SOL_SOCKET, option, reinterpret_cast<const char*>(&ms), sizeof(ms)) == 0,
                "probe deadline");
        }
        // Keep the same socket across permit revocation. No reconnect, replay,
        // new route, or unscoped fallback on error.
        for (int round = 0; round < 15; ++round) {
            GUID nonce{};
            require(SUCCEEDED(CoCreateGuid(&nonce)), "nonce");
            require(send(socket.s, reinterpret_cast<const char*>(&nonce), sizeof(nonce), 0) == sizeof(nonce), "send");
            std::array<char, 16> reply{};
            size_t received = 0;
            do {
                int n = recv(socket.s, reply.data() + received, static_cast<int>(reply.size() - received), 0);
                require(n > 0, "no complete peer reply");
                received += static_cast<size_t>(n);
            } while (tcp && received < reply.size());
            require(received == sizeof(nonce) && std::memcmp(reply.data(), &nonce, sizeof(nonce)) == 0, "peer mismatch");
            std::cout << "observed fixture reply round " << round << std::endl;
            Sleep(1000);
        }
        return 0;
    } catch (const std::exception&) {
        return 1;
    }
}
