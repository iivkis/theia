// Gate C scoped ALE arbitration candidate, not product WFP Guard.
// Dynamic objects only; exact documentation-prefix target and one test port.
// Requires a disposable VM, a second controlled host and a local console.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <rpc.h>
#include <initguid.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <aclapi.h>
#include <sddl.h>
#include <objbase.h>
#include <array>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "uuid.lib")

namespace {
void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}
void check(DWORD status, const char* operation) {
    if (status != ERROR_SUCCESS) {
        std::cerr << operation << " error=" << status << "\n";
        throw std::runtime_error(operation);
    }
}
GUID fresh() {
    GUID key{};
    require(SUCCEEDED(CoCreateGuid(&key)), "create key");
    return key;
}
struct Engine {
    HANDLE value = nullptr;
    Engine() {
        FWPM_SESSION0 session{};
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.txnWaitTimeoutInMSec = 5000;
        check(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &value), "open dynamic BFE session");
    }
    ~Engine() { if (value) FwpmEngineClose0(value); }
    Engine(const Engine&) = delete;
};
struct Transaction {
    HANDLE engine;
    bool active = true;
    explicit Transaction(HANDLE e) : engine(e) { check(FwpmTransactionBegin0(e, 0), "begin transaction"); }
    ~Transaction() { if (active) FwpmTransactionAbort0(engine); }
    void commit() { check(FwpmTransactionCommit0(engine), "commit"); active = false; }
    Transaction(const Transaction&) = delete;
};
struct Local {
    void* value = nullptr;
    ~Local() { if (value) LocalFree(value); }
    Local() = default;
    Local(const Local&) = delete;
};
struct Identity {
    FWP_BYTE_BLOB* app = nullptr;
    Local descriptor;
    FWP_BYTE_BLOB user{};
    Identity(const wchar_t* path, const wchar_t* sid) {
        // App ID is a path identity, NOT a hash. The operator must stage
        // the executable in a protected directory; this test is not a
        // proof of production service identity or image immutability.
        Local account;
        PSID raw = nullptr;
        require(ConvertStringSidToSidW(sid, &raw) != 0, "test account SID");
        account.value = raw;
        require(IsValidSid(raw) != 0, "invalid SID");
        EXPLICIT_ACCESS_W access{};
        access.grfAccessPermissions = FWP_ACTRL_MATCH_FILTER;
        access.grfAccessMode = GRANT_ACCESS;
        access.grfInheritance = NO_INHERITANCE;
        BuildTrusteeWithSidW(&access.Trustee, raw);
        ULONG size = 0;
        PSECURITY_DESCRIPTOR sd = nullptr;
        check(BuildSecurityDescriptorW(nullptr, nullptr, 1, &access, 0, nullptr,
            nullptr, &size, &sd), "build SID condition");
        descriptor.value = sd;
        user.size = size;
        user.data = static_cast<UINT8*>(sd);
        check(FwpmGetAppIdFromFileName0(path, &app), "resolve test executable app ID");
    }
    ~Identity() { if (app) { void* p = app; FwpmFreeMemory0(&p); } }
    Identity(const Identity&) = delete;
};
struct Scope {
    bool v4;
    UINT32 ipv4 = 0;
    FWP_BYTE_ARRAY16 ipv6{};
    UINT64 luid = 0;
    UINT16 port = 49003;
    explicit Scope(const wchar_t* family, const wchar_t* interface_guid) {
        const std::wstring f(family);
        require(f == L"4" || f == L"6", "family must be 4 or 6");
        v4 = f == L"4";
        // Fixed, non-public documentation addresses. Never use real Internet
        // targets for first WFP arbitration experiments.
        if (v4) {
            IN_ADDR addr{};
            require(InetPtonW(AF_INET, L"192.0.2.10", &addr) == 1, "fixture IPv4");
            ipv4 = ntohl(addr.S_un.S_addr);
        } else {
            IN6_ADDR addr{};
            require(InetPtonW(AF_INET6, L"2001:db8:7468:6569::10", &addr) == 1, "fixture IPv6");
            std::memcpy(ipv6.byteArray16, &addr, 16);
        }
        GUID guid{};
        require(SUCCEEDED(CLSIDFromString(interface_guid, &guid)), "explicit interface GUID");
        NET_LUID l{};
        check(ConvertInterfaceGuidToLuid(&guid, &l), "resolve interface");
        MIB_IF_ROW2 row{};
        row.InterfaceLuid = l;
        check(GetIfEntry2(&row), "read interface");
        require(InlineIsEqualGUID(row.InterfaceGuid, guid) && row.Type != IF_TYPE_SOFTWARE_LOOPBACK
            && row.OperStatus == IfOperStatusUp && l.Value != 0, "unusable test interface");
        luid = l.Value;
    }
};
GUID sublayer(Engine& engine, UINT16 weight) {
    FWPM_SUBLAYER0 sub{};
    sub.subLayerKey = fresh();
    sub.displayData.name = const_cast<wchar_t*>(L"Theia isolated ALE test");
    sub.weight = weight;
    check(FwpmSubLayerAdd0(engine.value, &sub, nullptr), "add fixture sublayer");
    return sub.subLayerKey;
}
void rules(Engine& engine, Scope& s, const GUID& sub, Identity* identity) {
    UINT64 weight = identity ? 0x9000000000000000ULL : 0x1000000000000000ULL;
    for (bool inbound : {false, true}) {
        for (UINT8 protocol : {static_cast<UINT8>(IPPROTO_TCP), static_cast<UINT8>(IPPROTO_UDP)}) {
            std::array<FWPM_FILTER_CONDITION0, 6> conditions{};
            UINT32 count = 0;
            auto next = [&](const GUID& key, FWP_DATA_TYPE type) -> FWP_CONDITION_VALUE0& {
                auto& c = conditions[count++];
                c.fieldKey = key;
                c.matchType = FWP_MATCH_EQUAL;
                c.conditionValue.type = type;
                return c.conditionValue;
            };
            if (s.v4) next(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32).uint32 = s.ipv4;
            else next(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_BYTE_ARRAY16_TYPE).byteArray16 = &s.ipv6;
            next(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16).uint16 = s.port;
            next(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8).uint8 = protocol;
            // Baseline deliberately applies on ALL interfaces for this one
            // fixture endpoint. Unknown local-interface evidence cannot
            // turn an unauthorized route into a permit.
            if (identity) {
                next(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64).uint64 = &s.luid;
                next(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE).byteBlob = identity->app;
                next(FWPM_CONDITION_ALE_USER_ID, FWP_SECURITY_DESCRIPTOR_TYPE).sd = &identity->user;
            }
            FWPM_FILTER0 filter{};
            filter.filterKey = fresh();
            filter.displayData.name = const_cast<wchar_t*>(L"Theia isolated ALE test");
            filter.layerKey = s.v4
                ? (inbound ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 : FWPM_LAYER_ALE_AUTH_CONNECT_V4)
                : (inbound ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 : FWPM_LAYER_ALE_AUTH_CONNECT_V6);
            filter.subLayerKey = sub;
            filter.weight.type = FWP_UINT64;
            filter.weight.uint64 = &weight;
            filter.action.type = identity ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
            // No hard permit, callout, or foreign rule mutation.
            filter.numFilterConditions = count;
            filter.filterCondition = conditions.data();
            check(FwpmFilterAdd0(engine.value, &filter, nullptr, nullptr), "add ALE fixture filter");
        }
    }
}
} // namespace
int wmain(int argc, wchar_t** argv) {
    try {
        require(argc == 6 && std::wstring(argv[1]) == L"--isolated-vm",
            "usage: ale-guard-lab --isolated-vm 4|6 {interface-guid} absolute-worker-exe account-sid");
        Scope scope(argv[2], argv[3]);
        Identity identity(argv[4], argv[5]);
        Engine baseline;
        GUID sub{};
        {
            Transaction t(baseline.value);
            sub = sublayer(baseline, 0x8000);
            rules(baseline, scope, sub, nullptr);
            t.commit();
        }
        std::cout << "BASELINE: exact fixture target TCP/UDP blocked; validate via independent peer\n";
        std::unique_ptr<Engine> permit, foreign;
        std::string command;
        while (std::getline(std::cin, command)) {
            if (command == "permit" && !permit) {
                auto candidate = std::make_unique<Engine>();
                Transaction t(candidate->value);
                rules(*candidate, scope, sub, &identity);
                t.commit();
                permit = std::move(candidate);
                std::cout << "PERMIT installed; validate exact app + SID + interface, not readback\n";
            } else if (command == "revoke" && permit) {
                permit.reset();
                std::cout << "PERMIT session closed; baseline remains, validate existing sockets\n";
            } else if (command == "foreign-block" && !foreign) {
                auto candidate = std::make_unique<Engine>();
                Transaction t(candidate->value);
                auto other = sublayer(*candidate, 0x7000);
                rules(*candidate, scope, other, nullptr);
                t.commit();
                foreign = std::move(candidate);
                std::cout << "Independent sublayer BLOCK installed; permitted worker must fail\n";
            } else if (command == "foreign-remove" && foreign) {
                foreign.reset();
                std::cout << "Independent fixture session closed\n";
            } else if (command == "quit") {
                break;
            } else {
                std::cout << "Commands: permit, revoke, foreign-block, foreign-remove, quit\n";
            }
        }
        foreign.reset();
        permit.reset();
        // Baseline is dynamic in this candidate; full controller death
        // intentionally is NOT represented as fail-closed persistence.
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Gate C candidate FAIL: " << e.what() << "\n";
        return 1;
    }
}
