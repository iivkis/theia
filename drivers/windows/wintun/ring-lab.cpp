// Isolated Gate B primitive test, NOT a production ingress or Guard proof.
// Only documentation prefixes on a newly created adapter; no default routes,
// DNS settings, foreign adapters, remote egress or policy bypass.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <objbase.h>
#include <wintun.h>
#include <array>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

static void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

struct Driver {
    HMODULE dll;
    WINTUN_CREATE_ADAPTER_FUNC* create;
    WINTUN_CLOSE_ADAPTER_FUNC* close;
    WINTUN_GET_ADAPTER_LUID_FUNC* luid;
    WINTUN_START_SESSION_FUNC* start;
    WINTUN_END_SESSION_FUNC* end;
    WINTUN_GET_READ_WAIT_EVENT_FUNC* event;
    WINTUN_RECEIVE_PACKET_FUNC* receive;
    WINTUN_RELEASE_RECEIVE_PACKET_FUNC* release;
    WINTUN_ALLOCATE_SEND_PACKET_FUNC* allocate;
    WINTUN_SEND_PACKET_FUNC* send;
    template<class T> T* symbol(const char* name) {
        auto p = reinterpret_cast<T*>(GetProcAddress(dll, name));
        require(p != nullptr, "missing pinned Wintun ABI export");
        return p;
    }
    explicit Driver(const wchar_t* path) {
        // Caller verifies the absolute package path and Authenticode.
        dll = LoadLibraryExW(path, nullptr,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        require(dll != nullptr, "LoadLibraryExW failed");
        try {
            create = symbol<WINTUN_CREATE_ADAPTER_FUNC>("WintunCreateAdapter");
            close = symbol<WINTUN_CLOSE_ADAPTER_FUNC>("WintunCloseAdapter");
            luid = symbol<WINTUN_GET_ADAPTER_LUID_FUNC>("WintunGetAdapterLUID");
            start = symbol<WINTUN_START_SESSION_FUNC>("WintunStartSession");
            end = symbol<WINTUN_END_SESSION_FUNC>("WintunEndSession");
            event = symbol<WINTUN_GET_READ_WAIT_EVENT_FUNC>("WintunGetReadWaitEvent");
            receive = symbol<WINTUN_RECEIVE_PACKET_FUNC>("WintunReceivePacket");
            release = symbol<WINTUN_RELEASE_RECEIVE_PACKET_FUNC>("WintunReleaseReceivePacket");
            allocate = symbol<WINTUN_ALLOCATE_SEND_PACKET_FUNC>("WintunAllocateSendPacket");
            send = symbol<WINTUN_SEND_PACKET_FUNC>("WintunSendPacket");
        } catch (...) { FreeLibrary(dll); throw; }
    }
    ~Driver() { FreeLibrary(dll); }
    Driver(const Driver&) = delete;
};
struct Adapter {
    Driver& d;
    WINTUN_ADAPTER_HANDLE handle;
    NET_LUID luid{};
    GUID guid{};
    explicit Adapter(Driver& driver) : d(driver) {
        require(SUCCEEDED(CoCreateGuid(&guid)), "adapter GUID");
        wchar_t name[40]{};
        require(StringFromGUID2(guid, name, 40) != 0, "adapter name");
        handle = d.create(name, L"TheiaGateB", &guid);
        require(handle != nullptr, "WintunCreateAdapter");
        d.luid(handle, &luid);
        GUID actual{};
        if (luid.Value == 0 || ConvertInterfaceLuidToGuid(&luid, &actual) != NO_ERROR
            || !InlineIsEqualGUID(guid, actual)) {
            d.close(handle);
            throw std::runtime_error("created adapter GUID/LUID mismatch");
        }
    }
    ~Adapter() { d.close(handle); }
    Adapter(const Adapter&) = delete;
};
struct Session {
    Driver& d;
    WINTUN_SESSION_HANDLE handle;
    explicit Session(Adapter& a) : d(a.d), handle(d.start(a.handle, 0x200000)) {
        require(handle != nullptr, "WintunStartSession");
    }
    ~Session() { d.end(handle); }
    Session(const Session&) = delete;
};
struct Address {
    MIB_UNICASTIPADDRESS_ROW row{};
    Address(Adapter& a, SOCKADDR_INET ip, UINT8 prefix) {
        InitializeUnicastIpAddressEntry(&row);
        row.InterfaceLuid = a.luid;
        row.Address = ip;
        row.OnLinkPrefixLength = prefix;
        require(CreateUnicastIpAddressEntry(&row) == NO_ERROR, "create lab address");
        try {
            const auto deadline = GetTickCount64() + 10000;
            for (;;) {
                require(GetUnicastIpAddressEntry(&row) == NO_ERROR, "read lab address");
                if (row.DadState == IpDadStatePreferred) break;
                require(row.DadState == IpDadStateTentative && GetTickCount64() < deadline,
                    "lab address DAD failed or timed out");
                Sleep(100);
            }
        } catch (...) { DeleteUnicastIpAddressEntry(&row); throw; }
    }
    ~Address() { DeleteUnicastIpAddressEntry(&row); }
    Address(const Address&) = delete;
};
struct Socket {
    SOCKET s;
    explicit Socket(int family, int type = SOCK_DGRAM) : s(socket(family, type, type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP)) {
        require(s != INVALID_SOCKET, "socket");
    }
    ~Socket() { closesocket(s); }
    Socket(const Socket&) = delete;
};
struct Winsock {
    Winsock() {
        WSADATA data{};
        require(WSAStartup(MAKEWORD(2, 2), &data) == 0, "WSAStartup");
    }
    ~Winsock() { WSACleanup(); }
};

static SOCKADDR_INET ip(int family, const wchar_t* value) {
    SOCKADDR_INET result{};
    result.si_family = static_cast<ADDRESS_FAMILY>(family);
    void* dest = family == AF_INET ? static_cast<void*>(&result.Ipv4.sin_addr)
                                  : static_cast<void*>(&result.Ipv6.sin6_addr);
    require(InetPtonW(family, value, dest) == 1, "invalid fixture address");
    return result;
}
static void check_unused(SOCKADDR_INET target) {
    MIB_IPFORWARD_ROW2 route{};
    SOCKADDR_INET source{};
    auto result = GetBestRoute2(nullptr, 0, nullptr, &target, 0, &route, &source);
    require(result == ERROR_NOT_FOUND ||
            (result == NO_ERROR && route.DestinationPrefix.PrefixLength == 0),
            "fixture prefix already routed or route state unknown");
}
// Native scoped route and DNS operations on a freshly created adapter.
#include "capture-lab.hpp"
static unsigned read16(const uint8_t* p) { return (unsigned(p[0]) << 8) | p[1]; }
static void put16(uint8_t* p, unsigned n) {
    p[0] = static_cast<uint8_t>(n >> 8); p[1] = static_cast<uint8_t>(n);
}
static unsigned words(const uint8_t* p, size_t n) {
    unsigned sum = 0;
    for (; n >= 2; n -= 2, p += 2) sum += read16(p);
    if (n) sum += unsigned(*p) << 8;
    return sum;
}
static unsigned checksum(unsigned sum) {
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return ~sum & 0xffff;
}

static void udp_roundtrip(Adapter& adapter, Session& session, int family,
    SOCKADDR_INET local, SOCKADDR_INET remote) {
    const bool v4 = family == AF_INET;
    const int addrlen = static_cast<int>(v4 ? sizeof(sockaddr_in) : sizeof(sockaddr_in6));
    Address owned(adapter, local, v4 ? 30 : 126);
    MIB_IPFORWARD_ROW2 route{};
    SOCKADDR_INET source{};
    require(GetBestRoute2(nullptr, 0, &local, &remote, 0, &route, &source) == NO_ERROR
        && route.InterfaceLuid.Value == adapter.luid.Value, "fixture route not owned");
    NET_IFINDEX ifindex = 0;
    require(ConvertInterfaceLuidToIndex(&adapter.luid, &ifindex) == NO_ERROR, "ifindex");
    Socket app(family);
    DWORD pinned = v4 ? htonl(ifindex) : ifindex;
    require(setsockopt(app.s, v4 ? IPPROTO_IP : IPPROTO_IPV6,
        v4 ? IP_UNICAST_IF : IPV6_UNICAST_IF,
        reinterpret_cast<const char*>(&pinned), sizeof(pinned)) == 0, "pin fixture interface");
    require(bind(app.s, reinterpret_cast<sockaddr*>(&local), addrlen) == 0, "bind app");
    int boundlen = addrlen;
    require(getsockname(app.s, reinterpret_cast<sockaddr*>(&local), &boundlen) == 0, "getsockname");
    unsigned port = ntohs(v4 ? local.Ipv4.sin_port : local.Ipv6.sin6_port);
    if (v4) remote.Ipv4.sin_port = htons(49001);
    else remote.Ipv6.sin6_port = htons(49001);
    require(connect(app.s, reinterpret_cast<sockaddr*>(&remote), addrlen) == 0, "connect app");
    GUID nonce{};
    require(SUCCEEDED(CoCreateGuid(&nonce)), "fixture nonce");
    require(::send(app.s, reinterpret_cast<const char*>(&nonce), sizeof(nonce), 0)
        == sizeof(nonce), "send fixture");
    const size_t h = v4 ? 20 : 40, size = h + 8 + sizeof(nonce);
    const auto* src = v4 ? reinterpret_cast<const uint8_t*>(&local.Ipv4.sin_addr)
                         : reinterpret_cast<const uint8_t*>(&local.Ipv6.sin6_addr);
    const auto* dst = v4 ? reinterpret_cast<const uint8_t*>(&remote.Ipv4.sin_addr)
                         : reinterpret_cast<const uint8_t*>(&remote.Ipv6.sin6_addr);
    const size_t a = v4 ? 12 : 8, alen = v4 ? 4 : 16;
    std::vector<uint8_t> packet;
    auto& d = adapter.d;
    const auto deadline = GetTickCount64() + 5000;
    while (GetTickCount64() < deadline) {
        DWORD len = 0;
        BYTE* received = d.receive(session.handle, &len);
        if (!received) {
            require(GetLastError() == ERROR_NO_MORE_ITEMS, "receive ring failure");
            const auto now = GetTickCount64();
            if (now >= deadline) break;
            auto wait = WaitForSingleObject(d.event(session.handle), static_cast<DWORD>(deadline - now));
            require(wait == WAIT_OBJECT_0 || wait == WAIT_TIMEOUT, "read wait failure");
            continue;
        }
        // Copy only the one exact expected datagram; always release the ring.
        bool matches = len == size && (!v4 || received[0] == 0x45)
            && (received[0] >> 4) == (v4 ? 4 : 6)
            && received[v4 ? 9 : 6] == 17
            && std::memcmp(received + a, src, alen) == 0
            && std::memcmp(received + a + alen, dst, alen) == 0
            && read16(received + h) == port
            && read16(received + h + 2) == 49001
            && read16(received + h + 4) == 8 + sizeof(nonce)
            && std::memcmp(received + h + 8, &nonce, sizeof(nonce)) == 0;
        // Fixed storage avoids allocating while owning the receive buffer.
        std::array<uint8_t, 64> copy{};
        if (matches) std::copy_n(received, size, copy.begin());
        d.release(session.handle, received);
        if (matches) { packet.assign(copy.begin(), copy.begin() + size); break; }
    }
    require(packet.size() == size, "expected application packet absent from Wintun RX");
    std::swap_ranges(packet.begin() + a, packet.begin() + a + alen,
        packet.begin() + a + alen);
    put16(packet.data() + h, 49001);
    put16(packet.data() + h + 2, port);
    put16(packet.data() + h + 6, 0);
    const unsigned udp_len = static_cast<unsigned>(size - h);
    const unsigned pseudo = words(packet.data() + a, 2 * alen) + 17 + udp_len;
    unsigned udp_check = checksum(pseudo + words(packet.data() + h, udp_len));
    put16(packet.data() + h + 6, udp_check ? udp_check : 0xffff);
    if (v4) {
        put16(packet.data() + 10, 0);
        put16(packet.data() + 10, checksum(words(packet.data(), h)));
    }
    BYTE* output = d.allocate(session.handle, static_cast<DWORD>(size));
    require(output != nullptr, "send ring allocation failure");
    std::copy(packet.begin(), packet.end(), output);
    d.send(session.handle, output);
    DWORD ms = 5000;
    require(setsockopt(app.s, SOL_SOCKET, SO_RCVTIMEO,
        reinterpret_cast<const char*>(&ms), sizeof(ms)) == 0, "receive timeout");
    std::array<uint8_t, 64> response{};
    require(recv(app.s, reinterpret_cast<char*>(response.data()),
        static_cast<int>(response.size()), 0) == sizeof(nonce)
        && std::memcmp(response.data(), &nonce, sizeof(nonce)) == 0,
        "application did not receive exact injected UDP reply");
    std::cout << (v4 ? "IPv4" : "IPv6") << " Wintun UDP application roundtrip PASS\n";
}


#ifdef THEIA_STACK_LAB
// Native Winsock is the independent peer; only the remote fixture endpoint
// is implemented by the candidate stack. All ring buffers are released
// before inspecting the candidate result. No physical socket is opened.
struct StackDll {
    HMODULE dll;
    using New = void* (__cdecl*)(uint32_t, uint64_t);
    using Free = void (__cdecl*)(void*);
    using Input = int (__cdecl*)(void*, const uint8_t*, size_t);
    using Poll = int (__cdecl*)(void*, int64_t);
    using Output = int (__cdecl*)(void*, uint8_t*, size_t);
    using Commit = int (__cdecl*)(void*);
    New create; Free destroy; Input input; Poll poll; Output output; Commit commit;
    template<class T> T symbol(const char* name) {
        auto p = reinterpret_cast<T>(GetProcAddress(dll, name));
        require(p != nullptr, "missing stack fixture ABI");
        return p;
    }
    explicit StackDll(const wchar_t* path) {
        dll = LoadLibraryExW(path, nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        require(dll != nullptr, "load local stack fixture");
        try {
            create = symbol<New>("theia_lab_new");
            destroy = symbol<Free>("theia_lab_free");
            input = symbol<Input>("theia_lab_input");
            poll = symbol<Poll>("theia_lab_poll");
            output = symbol<Output>("theia_lab_output");
            commit = symbol<Commit>("theia_lab_output_commit");
        } catch (...) { FreeLibrary(dll); throw; }
    }
    ~StackDll() { FreeLibrary(dll); }
    StackDll(const StackDll&) = delete;
};
struct StackInstance {
    StackDll& api;
    void* handle;
    StackInstance(StackDll& api, uint32_t family) : api(api), handle(nullptr) {
        GUID seed{};
        require(SUCCEEDED(CoCreateGuid(&seed)), "stack seed");
        uint64_t value = 0;
        std::memcpy(&value, &seed, sizeof(value));
        handle = api.create(family, value);
        require(handle != nullptr, "stack fixture creation");
    }
    ~StackInstance() { api.destroy(handle); }
};
static void pump(Session& session, StackInstance& stack, ULONGLONG start) {
    auto& d = session.d;
    for (unsigned i = 0; i < 32; ++i) {
        DWORD n = 0;
        BYTE* p = d.receive(session.handle, &n);
        if (!p) {
            require(GetLastError() == ERROR_NO_MORE_ITEMS, "stack ring RX failure");
            break;
        }
        std::array<uint8_t, 1500> copy{};
        if (n <= copy.size()) std::copy_n(p, n, copy.data());
        d.release(session.handle, p);
        require(n > 0 && n <= copy.size(), "stack fixture MTU exceeded");
        require(stack.api.input(stack.handle, copy.data(), n) >= 0, "stack RX queue exhausted");
    }
    require(stack.api.poll(stack.handle, static_cast<int64_t>(GetTickCount64() - start)) == 1,
        "stack poll failure");
    for (unsigned i = 0; i < 32; ++i) {
        std::array<uint8_t, 1500> copy{};
        int n = stack.api.output(stack.handle, copy.data(), copy.size());
        require(n >= 0 && static_cast<size_t>(n) <= copy.size(), "stack TX failure");
        if (!n) break;
        BYTE* p = d.allocate(session.handle, static_cast<DWORD>(n));
        if (!p) {
            // ERROR_BUFFER_OVERFLOW means no buffer was allocated and no
            // packet was emitted. Keep the same ticket, yield to the next
            // bounded pump tick. All other failures are terminal.
            require(GetLastError() == ERROR_BUFFER_OVERFLOW, "stack TX allocation failed");
            break;
        }
        std::copy_n(copy.data(), n, p);
        d.send(session.handle, p);
        require(stack.api.commit(stack.handle) == 1, "stack output ticket commit");
    }
}
static void stack_roundtrip(Adapter& adapter, Session& session, StackDll& api, int family,
    SOCKADDR_INET local, SOCKADDR_INET remote) {
    const bool v4 = family == AF_INET;
    const int addrlen = static_cast<int>(v4 ? sizeof(sockaddr_in) : sizeof(sockaddr_in6));
    Address owned(adapter, local, v4 ? 30 : 126);
    MIB_IPFORWARD_ROW2 route{};
    SOCKADDR_INET source{};
    require(GetBestRoute2(nullptr, 0, &local, &remote, 0, &route, &source) == NO_ERROR
        && route.InterfaceLuid.Value == adapter.luid.Value, "stack fixture route not owned");
    NET_IFINDEX ifindex = 0;
    require(ConvertInterfaceLuidToIndex(&adapter.luid, &ifindex) == NO_ERROR, "stack ifindex");
    DWORD pinned = v4 ? htonl(ifindex) : ifindex;
    if (v4) remote.Ipv4.sin_port = htons(49002);
    else remote.Ipv6.sin6_port = htons(49002);
    // The Wintun adapter is ours; never change MTU on any other interface.
    MIB_IPINTERFACE_ROW iface{};
    InitializeIpInterfaceEntry(&iface);
    iface.Family = static_cast<ADDRESS_FAMILY>(family);
    iface.InterfaceLuid = adapter.luid;
    require(GetIpInterfaceEntry(&iface) == NO_ERROR, "read owned interface MTU");
    iface.NlMtu = 1500;
    require(SetIpInterfaceEntry(&iface) == NO_ERROR, "set owned fixture MTU");
    require(GetIpInterfaceEntry(&iface) == NO_ERROR && iface.NlMtu == 1500,
        "owned fixture MTU readback");
    StackInstance stack(api, v4 ? 4 : 6);
    Socket tcp(family, SOCK_STREAM), udp(family);
    for (SOCKET s : {tcp.s, udp.s}) {
        require(setsockopt(s, v4 ? IPPROTO_IP : IPPROTO_IPV6,
            v4 ? IP_UNICAST_IF : IPV6_UNICAST_IF,
            reinterpret_cast<const char*>(&pinned), sizeof(pinned)) == 0, "pin stack interface");
        require(bind(s, reinterpret_cast<sockaddr*>(&local), addrlen) == 0, "bind stack app");
        u_long nonblocking = 1;
        require(ioctlsocket(s, FIONBIO, &nonblocking) == 0, "nonblocking stack app");
    }
    int result = connect(tcp.s, reinterpret_cast<sockaddr*>(&remote), addrlen);
    bool connected = result == 0;
    require(connected || WSAGetLastError() == WSAEWOULDBLOCK, "start native TCP");
    require(connect(udp.s, reinterpret_cast<sockaddr*>(&remote), addrlen) == 0, "connect native UDP");
    GUID nonce{};
    require(SUCCEEDED(CoCreateGuid(&nonce)), "stack fixture nonce");
    std::array<char, 8192> request{}, reply{};
    for (size_t i = 0; i < request.size(); ++i)
        request[i] = reinterpret_cast<const char*>(&nonce)[i % sizeof(nonce)] ^ static_cast<char>(i / sizeof(nonce));
    require(::send(udp.s, request.data(), 16, 0) == 16, "native UDP fixture send");
    size_t sent = 0, received = 0;
    bool fin_sent = false, fin_received = false, udp_received = false;
    const auto start = GetTickCount64();
    while (GetTickCount64() - start < 10000) {
        pump(session, stack, start);
        if (!connected) {
            fd_set writable, errors;
            FD_ZERO(&writable); FD_ZERO(&errors);
            FD_SET(tcp.s, &writable); FD_SET(tcp.s, &errors);
            timeval timeout{};
            int ready = select(0, nullptr, &writable, &errors, &timeout);
            require(ready >= 0, "native connect select");
            if (ready) {
                int err = 0, len = sizeof(err);
                require(getsockopt(tcp.s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len) == 0
                    && err == 0 && FD_ISSET(tcp.s, &writable), "native TCP connect refused");
                connected = true;
            }
        }
        if (connected && sent < request.size()) {
            int n = ::send(tcp.s, request.data() + sent, static_cast<int>(request.size() - sent), 0);
            if (n > 0) sent += static_cast<size_t>(n);
            else require(n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "native TCP send");
        }
        if (sent == request.size() && !fin_sent) {
            require(shutdown(tcp.s, SD_SEND) == 0, "native TCP half-close");
            fin_sent = true;
        }
        if (connected && !fin_received) {
            char byte = 0;
            int n = received < reply.size()
                ? recv(tcp.s, reply.data() + received, static_cast<int>(reply.size() - received), 0)
                : recv(tcp.s, &byte, 1, 0);
            if (n > 0) {
                require(received < reply.size(), "extra TCP echo bytes");
                received += static_cast<size_t>(n);
            } else if (n == 0) fin_received = true;
            else require(WSAGetLastError() == WSAEWOULDBLOCK, "native TCP recv");
        }
        if (!udp_received) {
            std::array<char, 32> datagram{};
            int n = recv(udp.s, datagram.data(), static_cast<int>(datagram.size()), 0);
            if (n >= 0) {
                require(n == 16 && std::memcmp(datagram.data(), request.data(), 16) == 0,
                    "native UDP echo mismatch");
                udp_received = true;
            } else require(WSAGetLastError() == WSAEWOULDBLOCK, "native UDP recv");
        }
        if (fin_received && udp_received) break;
        Sleep(1);
    }
    require(fin_sent && fin_received && received == request.size() && reply == request && udp_received,
        "native TCP/UDP echo or half-close failed");
    // Process the final native ACK before discarding the isolated instance.
    pump(session, stack, start);
    std::cout << (v4 ? "IPv4" : "IPv6") << " Wintun smoltcp TCP/UDP + half-close PASS\n";
}
#endif

int wmain(int argc, wchar_t** argv) {
    try {
        #ifdef THEIA_STACK_LAB
        require(argc == 4 && std::wstring(argv[2]) == L"--isolated-vm",
#else
        require((argc == 3 || (argc == 4 && std::wstring(argv[3]) == L"--capture-settings"))
                && std::wstring(argv[2]) == L"--isolated-vm",
#endif
            "explicit isolated VM acknowledgment and verified absolute DLL required");
        Winsock winsock;
        auto local4 = ip(AF_INET, L"192.0.2.1");
        auto remote4 = ip(AF_INET, L"192.0.2.2");
        auto local6 = ip(AF_INET6, L"2001:db8:7468:6569::1");
        auto remote6 = ip(AF_INET6, L"2001:db8:7468:6569::2");
        check_unused(local4); check_unused(remote4);
        check_unused(local6); check_unused(remote6);
        Driver d(argv[1]);
        NET_LUID owned{};
        {
            Adapter adapter(d);
            owned = adapter.luid;
            Session session(adapter);
#ifdef THEIA_STACK_LAB
            StackDll stack(argv[3]);
            stack_roundtrip(adapter, session, stack, AF_INET, local4, remote4);
            stack_roundtrip(adapter, session, stack, AF_INET6, local6, remote6);
#else
            if (argc == 4) {
                capture_settings_fixture(adapter, local4, local6);
            } else {
                udp_roundtrip(adapter, session, AF_INET, local4, remote4);
                udp_roundtrip(adapter, session, AF_INET6, local6, remote6);
            }
#endif
        }
        // Closing a created adapter must remove it; never remove a foreign one.
        auto deadline = GetTickCount64() + 10000;
        NET_IFINDEX remaining = 0;
        while (ConvertInterfaceLuidToIndex(&owned, &remaining) == NO_ERROR
            && GetTickCount64() < deadline) Sleep(100);
        require(ConvertInterfaceLuidToIndex(&owned, &remaining) == ERROR_FILE_NOT_FOUND,
            "owned adapter removal not confirmed; inspect VM");
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Gate B primitive FAIL: " << e.what() << "\n";
        return 1;
    }
}
