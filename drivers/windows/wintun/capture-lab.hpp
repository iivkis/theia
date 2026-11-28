// Included by ring-lab.cpp. Windows IP Helper operations on the newly
// created, GUID/LUID-verified adapter only. No default route, foreign DNS
// mutation or product readiness claim. Explicit isolated VM fixture.
static bool same_address(const SOCKADDR_INET& a, const SOCKADDR_INET& b) {
    if (a.si_family != b.si_family) return false;
    if (a.si_family == AF_INET)
        return a.Ipv4.sin_addr.S_un.S_addr == b.Ipv4.sin_addr.S_un.S_addr
            && a.Ipv4.sin_port == b.Ipv4.sin_port;
    return a.si_family == AF_INET6
        && std::memcmp(&a.Ipv6.sin6_addr, &b.Ipv6.sin6_addr, sizeof(IN6_ADDR)) == 0
        && a.Ipv6.sin6_scope_id == b.Ipv6.sin6_scope_id
        && a.Ipv6.sin6_port == b.Ipv6.sin6_port;
}
static void verify_adapter(const Adapter& a) {
    GUID current{};
    require(a.luid.Value != 0 && ConvertInterfaceLuidToGuid(&a.luid, &current) == NO_ERROR
        && InlineIsEqualGUID(current, a.guid), "adapter identity changed");
    NET_LUID reverse{};
    require(ConvertInterfaceGuidToLuid(&a.guid, &reverse) == NO_ERROR
        && reverse.Value == a.luid.Value, "adapter GUID reused");
}
struct RouteTable {
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    RouteTable() { require(GetIpForwardTable2(AF_UNSPEC, &table) == NO_ERROR && table, "route inventory"); }
    ~RouteTable() { if (table) FreeMibTable(table); }
    RouteTable(const RouteTable&) = delete;
};
static bool prefix_contains(const IP_ADDRESS_PREFIX& prefix, const SOCKADDR_INET& addr) {
    if (prefix.Prefix.si_family != addr.si_family) return false;
    const bool v4 = addr.si_family == AF_INET;
    require(v4 || addr.si_family == AF_INET6, "unsupported route family");
    const unsigned max = v4 ? 32u : 128u;
    require(prefix.PrefixLength <= max, "invalid route prefix");
    const auto* a = v4 ? reinterpret_cast<const uint8_t*>(&prefix.Prefix.Ipv4.sin_addr)
                      : reinterpret_cast<const uint8_t*>(&prefix.Prefix.Ipv6.sin6_addr);
    const auto* b = v4 ? reinterpret_cast<const uint8_t*>(&addr.Ipv4.sin_addr)
                      : reinterpret_cast<const uint8_t*>(&addr.Ipv6.sin6_addr);
    const unsigned bytes = prefix.PrefixLength / 8;
    const unsigned bits = prefix.PrefixLength % 8;
    if (std::memcmp(a, b, bytes) != 0) return false;
    return bits == 0 || ((a[bytes] ^ b[bytes]) & (0xffu << (8 - bits))) == 0;
}
static void no_conflicting_route(const Adapter& adapter, const SOCKADDR_INET& address) {
    verify_adapter(adapter);
    RouteTable snapshot;
    require(snapshot.table->NumEntries <= 65536, "route inventory too large");
    for (ULONG i = 0; i < snapshot.table->NumEntries; ++i) {
        const auto& row = snapshot.table->Table[i];
        if (row.DestinationPrefix.PrefixLength != 0 && prefix_contains(row.DestinationPrefix, address)) {
            require(row.InterfaceLuid.Value == adapter.luid.Value, "foreign more-specific route");
        }
    }
}
static bool same_route(const MIB_IPFORWARD_ROW2& a, const MIB_IPFORWARD_ROW2& b) {
    // Age is volatile; the route key and semantic state must remain exact.
    return a.InterfaceLuid.Value == b.InterfaceLuid.Value
        && a.InterfaceIndex == b.InterfaceIndex
        && a.DestinationPrefix.PrefixLength == b.DestinationPrefix.PrefixLength
        && same_address(a.DestinationPrefix.Prefix, b.DestinationPrefix.Prefix)
        && same_address(a.NextHop, b.NextHop)
        && a.SitePrefixLength == b.SitePrefixLength && a.Metric == b.Metric
        && a.Protocol == b.Protocol && a.Loopback == b.Loopback
        && a.AutoconfigureAddress == b.AutoconfigureAddress && a.Publish == b.Publish
        && a.Immortal == b.Immortal && a.Origin == b.Origin
        && a.ValidLifetime == b.ValidLifetime && a.PreferredLifetime == b.PreferredLifetime;
}
struct OwnedRoute {
    Adapter& adapter;
    MIB_IPFORWARD_ROW2 expected{};
    bool installed = false;
    explicit OwnedRoute(Adapter& a, SOCKADDR_INET address) : adapter(a) {
        verify_adapter(a);
        no_conflicting_route(a, address);
        InitializeIpForwardEntry(&expected);
        expected.InterfaceLuid = a.luid;
        require(ConvertInterfaceLuidToIndex(&a.luid, &expected.InterfaceIndex) == NO_ERROR
            && expected.InterfaceIndex != 0, "route interface index");
        expected.DestinationPrefix.Prefix = address;
        expected.DestinationPrefix.PrefixLength = address.si_family == AF_INET ? 32 : 128;
        expected.NextHop.si_family = address.si_family;
        expected.SitePrefixLength = expected.DestinationPrefix.PrefixLength;
        expected.ValidLifetime = MAXULONG;
        expected.PreferredLifetime = MAXULONG;
        expected.Metric = 5;
        expected.Protocol = MIB_IPPROTO_NETMGMT;
        expected.Origin = NlroManual;
        expected.Immortal = TRUE;
    }
    void install() {
        verify_adapter(adapter);
        auto observed = expected;
        require(GetIpForwardEntry2(&observed) == ERROR_NOT_FOUND, "route already present or observation failed");
        require(CreateIpForwardEntry2(&expected) == NO_ERROR, "create exact owned host route");
        installed = true;
        // Never learn an arbitrary post-write route as the owned value.
        verify();
    }
    void verify() const {
        verify_adapter(adapter);
        auto observed = expected;
        require(installed && GetIpForwardEntry2(&observed) == NO_ERROR
            && same_route(expected, observed), "owned route readback conflict");
        no_conflicting_route(adapter, expected.DestinationPrefix.Prefix);
        MIB_IPFORWARD_ROW2 best{};
        SOCKADDR_INET source{};
        require(GetBestRoute2(nullptr, 0, nullptr, &expected.DestinationPrefix.Prefix,
            0, &best, &source) == NO_ERROR && same_route(best, expected),
            "unconstrained route does not select exact owned route");
    }
    void remove() {
        verify();
        require(DeleteIpForwardEntry2(&expected) == NO_ERROR, "delete exact owned route");
        installed = false;
        auto observed = expected;
        require(GetIpForwardEntry2(&observed) == ERROR_NOT_FOUND, "owned route removal uncertain");
    }
    // IP Helper read+delete is not atomic CAS against arbitrary privileged
    // writers. The fixture owns the fresh adapter; on conflict no explicit
    // route deletion is attempted. Adapter teardown remains lab-only.
    OwnedRoute(const OwnedRoute&) = delete;
};

struct DnsApi {
    HMODULE module = nullptr;
    decltype(&GetInterfaceDnsSettings) get = nullptr;
    decltype(&SetInterfaceDnsSettings) set = nullptr;
    decltype(&FreeInterfaceDnsSettings) free_settings = nullptr;
    DnsApi() {
        module = LoadLibraryExW(L"iphlpapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        require(module != nullptr, "load system IP Helper");
        get = reinterpret_cast<decltype(get)>(GetProcAddress(module, "GetInterfaceDnsSettings"));
        set = reinterpret_cast<decltype(set)>(GetProcAddress(module, "SetInterfaceDnsSettings"));
        free_settings = reinterpret_cast<decltype(free_settings)>(GetProcAddress(module, "FreeInterfaceDnsSettings"));
        if (!get || !set || !free_settings) {
            FreeLibrary(module);
            throw std::runtime_error("native DNS API unavailable (requires supported Windows build)");
        }
    }
    ~DnsApi() { FreeLibrary(module); }
    DnsApi(const DnsApi&) = delete;
};
struct DnsReadback {
    DnsApi& api;
    DNS_INTERFACE_SETTINGS value{};
    explicit DnsReadback(DnsApi& d, const Adapter& adapter) : api(d) {
        verify_adapter(adapter);
        value.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        const auto status = api.get(adapter.guid, &value);
        if (status != NO_ERROR) {
            api.free_settings(&value);
            throw std::runtime_error("read interface DNS settings");
        }
    }
    ~DnsReadback() { api.free_settings(&value); }
    DnsReadback(const DnsReadback&) = delete;
};
static std::vector<SOCKADDR_INET> effective_dns(const Adapter& adapter) {
    verify_adapter(adapter);
    ULONG size = 16384;
    std::vector<uint8_t> bytes(size);
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        auto* list = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(bytes.data());
        auto status = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
            nullptr, list, &size);
        if (status == ERROR_BUFFER_OVERFLOW) {
            require(size <= 4 * 1024 * 1024, "DNS adapter inventory too large");
            bytes.resize(size);
            continue;
        }
        require(status == NO_ERROR, "read effective adapter DNS");
        for (auto* item = list; item; item = item->Next) {
            if (item->Luid.Value != adapter.luid.Value) continue;
            std::vector<SOCKADDR_INET> result;
            for (auto* d = item->FirstDnsServerAddress; d; d = d->Next) {
                require(result.size() < 32 && d->Address.lpSockaddr, "invalid adapter DNS inventory");
                SOCKADDR_INET addr{};
                const auto* raw = d->Address.lpSockaddr;
                if (raw->sa_family == AF_INET && d->Address.iSockaddrLength == sizeof(sockaddr_in))
                    std::memcpy(&addr.Ipv4, raw, sizeof(sockaddr_in));
                else if (raw->sa_family == AF_INET6 && d->Address.iSockaddrLength == sizeof(sockaddr_in6))
                    std::memcpy(&addr.Ipv6, raw, sizeof(sockaddr_in6));
                else throw std::runtime_error("unsupported DNS server family");
                if (addr.si_family == AF_INET) addr.Ipv4.sin_port = 0;
                else addr.Ipv6.sin6_port = 0;
                result.push_back(addr);
            }
            return result;
        }
        throw std::runtime_error("owned adapter absent from DNS inventory");
    }
    throw std::runtime_error("unstable adapter DNS inventory");
}
static void set_fixture_dns(DnsApi& api, const Adapter& adapter, bool v6, const wchar_t* server) {
    verify_adapter(adapter);
    DNS_INTERFACE_SETTINGS settings{};
    settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    settings.Flags = DNS_SETTING_NAMESERVER | DNS_SETTING_REGISTRATION_ENABLED;
    if (v6) settings.Flags |= DNS_SETTING_IPV6;
    settings.NameServer = const_cast<PWSTR>(server);
    settings.RegistrationEnabled = FALSE;
    require(api.set(adapter.guid, &settings) == NO_ERROR, "set only owned adapter DNS");
    verify_adapter(adapter);
}
static void capture_settings_fixture(Adapter& adapter, SOCKADDR_INET local4, SOCKADDR_INET local6) {
    // Fixed documentation-only DNS endpoints, no application resolution or
    // physical egress. This establishes OS configuration, not interception.
    auto dns4 = ip(AF_INET, L"192.0.2.53");
    auto dns6 = ip(AF_INET6, L"2001:db8:7468:6569::53");
    check_unused(dns4); check_unused(dns6);
    Address a4(adapter, local4, 30), a6(adapter, local6, 126);
    DnsApi api;
    DnsReadback initial(api, adapter);
    require(!initial.value.NameServer || !*initial.value.NameServer, "unexpected pre-existing adapter DNS");
    OwnedRoute r4(adapter, dns4), r6(adapter, dns6);
    r4.install();
    r6.install();
    set_fixture_dns(api, adapter, false, L"192.0.2.53");
    set_fixture_dns(api, adapter, true, L"2001:db8:7468:6569::53");
    const auto deadline = GetTickCount64() + 5000;
    for (;;) {
        const auto dns = effective_dns(adapter);
        if (dns.size() == 2 && std::any_of(dns.begin(), dns.end(), [&](const auto& a) { return same_address(a, dns4); })
            && std::any_of(dns.begin(), dns.end(), [&](const auto& a) { return same_address(a, dns6); })) break;
        require(GetTickCount64() < deadline, "effective dual-stack DNS readback mismatch");
        Sleep(100);
    }
    r4.verify(); r6.verify();
    const auto current = effective_dns(adapter);
    require(current.size() == 2 && std::any_of(current.begin(), current.end(), [&](const auto& a) { return same_address(a, dns4); })
        && std::any_of(current.begin(), current.end(), [&](const auto& a) { return same_address(a, dns6); }),
        "DNS changed before cleanup; no explicit DNS restore");
    // Fresh adapter only: its prior DNS was not configured by a third
    // party. Never restore settings of a physical or pre-existing adapter.
    set_fixture_dns(api, adapter, true, L"");
    set_fixture_dns(api, adapter, false, L"");
    r6.remove();
    r4.remove();
    std::cout << "Wintun owned IPv4/IPv6 host route and interface DNS readback PASS (configuration only)" << std::endl;
}
