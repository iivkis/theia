// Gate C scoped ALE arbitration candidate, not product WFP Guard.
// Dynamic arbitration and durable scoped baseline; fixed documentation endpoints.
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
#include <cwchar>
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
    explicit Engine(bool dynamic = true) {
        FWPM_SESSION0 session{};
        session.flags = dynamic ? FWPM_SESSION_FLAG_DYNAMIC : 0;
        session.txnWaitTimeoutInMSec = 5000;
        check(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &value), "open BFE session");
    }
    ~Engine() { if (value) FwpmEngineClose0(value); }
    Engine(const Engine&) = delete;
};
struct Transaction {
    HANDLE engine;
    bool active = true;
    explicit Transaction(HANDLE e, bool read_only = false) : engine(e) {
        check(FwpmTransactionBegin0(e, read_only ? FWPM_TXN_READ_ONLY : 0), "begin transaction");
    }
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
    explicit Scope(bool ipv4_family) : v4(ipv4_family) {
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
    }
    Scope(const wchar_t* family, const wchar_t* interface_guid) : Scope(std::wstring(family) == L"4") {
        require(std::wstring(family) == L"4" || std::wstring(family) == L"6", "family must be 4 or 6");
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
#include "persistent-ale.hpp"
// The helper is an independent process. If its journal-owning wrapper
// disappears, force this process to exit and let BFE retire dynamic
// permits. Persistent BLOCK objects are never removed by this path.
ULONGLONG parse_parent_number(const wchar_t* text) {
    ULONGLONG value = 0;
    require(*text != 0, "missing owner identity");
    for (const wchar_t* p = text; *p; ++p) {
        require(*p >= L'0' && *p <= L'9', "invalid owner identity");
        const auto digit = static_cast<ULONGLONG>(*p - L'0');
        require(value <= (~ULONGLONG{0} - digit) / 10, "owner identity overflow");
        value = value * 10 + digit;
    }
    return value;
}
DWORD WINAPI watch_parent(void* context) {
    HANDLE parent = static_cast<HANDLE>(context);
    (void)WaitForSingleObject(parent, INFINITE);
    CloseHandle(parent);
    // No graceful cleanup dependency: BFE dynamic session rundown is
    // the mechanism under test. Never release the persistent baseline.
    TerminateProcess(GetCurrentProcess(), ERROR_PROCESS_ABORTED);
    return 0;
}
void bind_parent(const wchar_t* pid_text, const wchar_t* creation_text) {
    const auto pid = parse_parent_number(pid_text);
    require(pid > 0 && pid <= MAXDWORD && pid != GetCurrentProcessId(), "invalid owner PID");
    HANDLE parent = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
        FALSE, static_cast<DWORD>(pid));
    require(parent != nullptr, "owner not live");
    FILETIME creation{}, exit{}, kernel{}, user{};
    if (!GetProcessTimes(parent, &creation, &exit, &kernel, &user)
        || ((static_cast<ULONGLONG>(creation.dwHighDateTime) << 32) | creation.dwLowDateTime)
            != parse_parent_number(creation_text)
        || WaitForSingleObject(parent, 0) != WAIT_TIMEOUT) {
        CloseHandle(parent);
        throw std::runtime_error("owner creation identity changed");
    }
    HANDLE watcher = CreateThread(nullptr, 0, watch_parent, parent, 0, nullptr);
    if (!watcher) {
        CloseHandle(parent);
        throw std::runtime_error("owner watcher unavailable");
    }
    CloseHandle(watcher);
}
} // namespace
int wmain(int argc, wchar_t** argv) {
    try {
        if (argc >= 2 && std::wstring(argv[1]) == L"--persistent-self-test") {
            require(argc == 4 && std::wstring(argv[2]) == L"--isolated-vm", "isolated VM required");
            const std::wstring variant(argv[3]);
            require(variant == L"persistent" || variant == L"boot" || variant == L"machine-boot",
                "unknown abort-only plan");
            persistent_self_test(variant != L"persistent", variant == L"machine-boot");
            return 0;
        }
        if (argc >= 2 && (std::wstring(argv[1]) == L"--persistent-install"
            || std::wstring(argv[1]) == L"--persistent-inspect"
            || std::wstring(argv[1]) == L"--persistent-release")) {
            return persistent_command(argc, argv);
        }
        const bool durable = argc >= 4 && std::wstring(argv[1]) == L"--persistent-run"
            && std::wstring(argv[2]) == L"--isolated-vm";
        const bool boot = durable && std::wstring(argv[3]) == L"boot";
        const int parent_index = boot ? 26 : 18;
        if (durable) require((boot || std::wstring(argv[3]) == L"persistent")
            && argc == parent_index + 2, "invalid persistent run plan");
        require(durable || (argc == 6 && std::wstring(argv[1]) == L"--isolated-vm"),
            "usage: isolated VM dynamic or journal-pinned persistent fixture");
        const int offset = durable ? 4 : 2;
        if (durable) bind_parent(argv[parent_index], argv[parent_index + 1]);
        Scope scope(argv[offset], argv[offset + 1]);
        Identity identity(argv[offset + 2], argv[offset + 3]);
        Engine baseline(!durable);
        PersistentPlan plan{};
        GUID sub{};
        if (durable) {
            plan = parse_persistent_plan(argv + 8, boot);
            sub = plan.sub;
            require(persistent_observe(baseline.value, plan) == PersistentState::Exact,
                "persistent baseline not exact; retain journal");
        } else {
            Transaction t(baseline.value);
            sub = sublayer(baseline, 0x8000);
            rules(baseline, scope, sub, nullptr);
            t.commit();
        }
        std::cout << "BASELINE configured; verify enforcement with independent peer" << std::endl;
        std::unique_ptr<Engine> permit, foreign;
        std::string command;
        while (std::getline(std::cin, command)) {
            if (command == "permit" && !permit) {
                auto candidate = std::make_unique<Engine>();
                Transaction t(candidate->value);
                if (durable) {
                    require(persistent_inspect(candidate->value, plan) == PersistentState::Exact,
                        "persistent baseline changed; no permit");
                    const Scope current(argv[offset], argv[offset + 1]);
                    require(current.luid == scope.luid, "interface changed; no permit");
                }
                rules(*candidate, scope, sub, &identity);
                t.commit();
                permit = std::move(candidate);
                std::cout << "PERMIT installed; validate exact app + SID + interface, not readback" << std::endl;
            } else if (command == "revoke" && permit) {
                permit.reset();
                if (durable) require(persistent_observe(baseline.value, plan) == PersistentState::Exact,
                    "baseline changed during revoke; retain journal");
                std::cout << "PERMIT session closed; validate baseline and existing sockets" << std::endl;
            } else if (command == "foreign-block" && !foreign) {
                auto candidate = std::make_unique<Engine>();
                Transaction t(candidate->value);
                auto other = sublayer(*candidate, 0x7000);
                rules(*candidate, scope, other, nullptr);
                t.commit();
                foreign = std::move(candidate);
                std::cout << "Independent sublayer BLOCK installed; permitted worker must fail" << std::endl;
            } else if (command == "foreign-remove" && foreign) {
                foreign.reset();
                std::cout << "Independent fixture session closed" << std::endl;
            } else if (command == "quit") {
                break;
            } else {
                std::cout << "Commands: permit, revoke, foreign-block, foreign-remove, quit" << std::endl;
            }
        }
        foreign.reset();
        permit.reset();
        // In durable mode, even normal exit only revokes the dynamic
        // permits. Explicit journal-pinned release is a separate command.
        if (durable) require(persistent_observe(baseline.value, plan) == PersistentState::Exact,
            "persistent baseline changed; retain journal");
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Gate C candidate FAIL: " << e.what() << "\n";
        return 1;
    }
}
