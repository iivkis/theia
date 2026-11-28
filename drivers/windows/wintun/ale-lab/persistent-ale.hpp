// Included by ale-guard-lab.cpp inside its private namespace.
// Native persistent ALE candidate: dual-stack, fixed documentation endpoints
// only. No global firewall changes, boot-time claim or product activation.
// Security readback mirrors the existing isolated WFP transaction fixture.
template<class T> struct BfeObject {
    T* value=nullptr;
    ~BfeObject(){ if(value) { void* mem=value; FwpmFreeMemory0(&mem); } }
    BfeObject()=default;
    BfeObject(const BfeObject&)=delete;
    BfeObject& operator=(const BfeObject&)=delete;
};
struct Security {
    PSECURITY_DESCRIPTOR value=nullptr;
    Security() {
        if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)",SDDL_REVISION_1,&value,nullptr))
            throw std::runtime_error("create protected WFP security descriptor");
    }
    ~Security(){ if(value) LocalFree(value); }
};
// A changed owner or access-control list is also a CAS conflict.
bool exact_security(HANDLE e,const GUID& key,bool sublayer) {
    PSID owner=nullptr,group=nullptr;
    PACL dacl=nullptr;
    BfeObject<void> descriptor;
    constexpr SECURITY_INFORMATION info=OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;
    const DWORD status=sublayer
        ? FwpmSubLayerGetSecurityInfoByKey0(e,&key,info,&owner,&group,&dacl,nullptr,&descriptor.value)
        : FwpmFilterGetSecurityInfoByKey0(e,&key,info,&owner,&group,&dacl,nullptr,&descriptor.value);
    check(status, "read protected WFP security");
    if(!descriptor.value || !owner || !group || !dacl ||
        !IsWellKnownSid(owner,WinBuiltinAdministratorsSid) ||
        !IsWellKnownSid(group,WinBuiltinAdministratorsSid) || !IsValidAcl(dacl)) return false;
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision=0;
    if(!GetSecurityDescriptorControl(descriptor.value,&control,&revision) ||
        (control&SE_DACL_PROTECTED)==0 || dacl->AceCount!=2) return false;
    bool system=false,admins=false;
    for(DWORD i=0;i<dacl->AceCount;++i) {
        void* raw=nullptr;
        if(!GetAce(dacl,i,&raw) || !raw) return false;
        const auto* ace=static_cast<const ACCESS_ALLOWED_ACE*>(raw);
        if(ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags!=0 ||
            (ace->Mask!=GENERIC_ALL && ace->Mask!=FWPM_GENERIC_ALL)) return false;
        PSID sid=const_cast<DWORD*>(&ace->SidStart);
        if(IsWellKnownSid(sid,WinLocalSystemSid) && !system) system=true;
        else if(IsWellKnownSid(sid,WinBuiltinAdministratorsSid) && !admins) admins=true;
        else return false;
    }
    return system && admins;
}

constexpr wchar_t persistent_name[] = L"Theia isolated persistent ALE v1";
constexpr UINT64 persistent_weight = 0x1000000000000000ULL;
struct PersistentPlan {
    GUID sub{};
    GUID marker{};
    std::array<GUID, 16> filters{};
    bool boot = false;
    bool machine = false; // abort-only, never parsed from an install command
    size_t count() const { return boot ? 16 : 8; }
};
bool same_guid(const GUID& a, const GUID& b) { return InlineIsEqualGUID(a, b) != 0; }
GUID parse_key(const wchar_t* text) {
    GUID value{};
    require(wcslen(text) == 38 && text[0] == L'{' && text[37] == L'}'
        && CLSIDFromString(text, &value) == S_OK && !same_guid(value, GUID{}), "invalid journal GUID");
    return value;
}
PersistentPlan parse_persistent_plan(wchar_t** fields, bool boot) {
    PersistentPlan p{};
    p.boot = boot;
    p.sub = parse_key(fields[0]);
    p.marker = parse_key(fields[1]);
    require(!same_guid(p.sub, p.marker), "duplicate journal key");
    for (size_t i = 0; i < p.count(); ++i) {
        p.filters[i] = parse_key(fields[i + 2]);
        require(!same_guid(p.filters[i], p.sub) && !same_guid(p.filters[i], p.marker), "duplicate filter key");
        for (size_t j = 0; j < i; ++j)
            require(!same_guid(p.filters[i], p.filters[j]), "duplicate filter key");
    }
    return p;
}
UINT16 persistent_sub_weight(const PersistentPlan& p) {
    return static_cast<UINT16>(0x8000 + (p.sub.Data1 & 0x0fff));
}
FWP_BYTE_BLOB persistent_marker(PersistentPlan& p) {
    static_assert(sizeof(GUID) == 16);
    return FWP_BYTE_BLOB{16, reinterpret_cast<UINT8*>(&p.marker)};
}
bool same_marker(const FWP_BYTE_BLOB& blob, const PersistentPlan& p) {
    return blob.size == sizeof(GUID) && blob.data
        && std::memcmp(blob.data, &p.marker, sizeof(GUID)) == 0;
}
bool persistent_v4(size_t index) { return index % 8 < 4; }
const GUID& persistent_layer(size_t index) {
    if (index < 4)
        return index < 2 ? FWPM_LAYER_ALE_AUTH_CONNECT_V4 : FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
    if (index < 8)
        return index < 6 ? FWPM_LAYER_ALE_AUTH_CONNECT_V6 : FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
    // Boot protection is independent of the runtime ALE policy. At boot
    // use transport layers and the built-in universal sublayer; never
    // leave a persistent transport BLOCK that shadows ALE permits.
    if (index < 12)
        return index < 10 ? FWPM_LAYER_OUTBOUND_TRANSPORT_V4 : FWPM_LAYER_INBOUND_TRANSPORT_V4;
    return index < 14 ? FWPM_LAYER_OUTBOUND_TRANSPORT_V6 : FWPM_LAYER_INBOUND_TRANSPORT_V6;
}
const GUID& persistent_filter_sub(const PersistentPlan& p, size_t index) {
    return index < 8 ? p.sub : FWPM_SUBLAYER_UNIVERSAL;
}
UINT32 persistent_flags(size_t index) {
    return index < 8 ? FWPM_FILTER_FLAG_PERSISTENT : FWPM_FILTER_FLAG_BOOTTIME;
}
bool persistent_flags_match(UINT32 flags, size_t index) {
    const auto expected = persistent_flags(index);
    return flags == expected || (index >= 8 && flags == (expected | FWPM_FILTER_FLAG_DISABLED));
}
UINT8 persistent_protocol(size_t index) {
    return static_cast<UINT8>(index % 2 == 0 ? IPPROTO_TCP : IPPROTO_UDP);
}
bool same_name(const FWPM_DISPLAY_DATA0& data) {
    return data.name && wcscmp(data.name, persistent_name) == 0 && !data.description;
}
bool persistent_same_sub(const FWPM_SUBLAYER0& s, const PersistentPlan& p) {
    return same_guid(s.subLayerKey, p.sub) && s.flags == FWPM_SUBLAYER_FLAG_PERSISTENT
        && !s.providerKey && same_marker(s.providerData, p) && s.weight == persistent_sub_weight(p)
        && same_name(s.displayData);
}
bool persistent_same_filter(const FWPM_FILTER0& f, const PersistentPlan& p, size_t i) {
    if (!same_guid(f.filterKey, p.filters[i]) || !same_guid(f.layerKey, persistent_layer(i))
        || !same_guid(f.subLayerKey, persistent_filter_sub(p, i)) || !persistent_flags_match(f.flags, i)
        || f.providerKey || !same_marker(f.providerData, p) || f.action.type != FWP_ACTION_BLOCK
        || f.rawContext != 0 || f.reserved || !same_name(f.displayData)
        || f.weight.type != FWP_UINT64 || !f.weight.uint64 || *f.weight.uint64 != persistent_weight
        || f.numFilterConditions != (p.machine ? 1u : 3u) || !f.filterCondition) return false;
    Scope s(persistent_v4(i));
    bool address = p.machine, port = p.machine, protocol = false;
    // Do not assume BFE preserves the condition ordering.
    for (UINT32 n = 0; n < f.numFilterConditions; ++n) {
        const auto& c = f.filterCondition[n];
        const auto& v = c.conditionValue;
        if (c.matchType != FWP_MATCH_EQUAL) return false;
        if (!address && same_guid(c.fieldKey, FWPM_CONDITION_IP_REMOTE_ADDRESS)) {
            address = s.v4 ? v.type == FWP_UINT32 && v.uint32 == s.ipv4
                : v.type == FWP_BYTE_ARRAY16_TYPE && v.byteArray16
                    && std::memcmp(v.byteArray16, &s.ipv6, sizeof(s.ipv6)) == 0;
            if (!address) return false;
        } else if (!port && same_guid(c.fieldKey, FWPM_CONDITION_IP_REMOTE_PORT)) {
            port = v.type == FWP_UINT16 && v.uint16 == s.port;
            if (!port) return false;
        } else if (!protocol && same_guid(c.fieldKey, FWPM_CONDITION_IP_PROTOCOL)) {
            protocol = v.type == FWP_UINT8 && v.uint8 == persistent_protocol(i);
            if (!protocol) return false;
        } else return false;
    }
    return address && port && protocol;
}
enum class PersistentState { Absent, Exact, Conflict };
PersistentState persistent_inspect(HANDLE e, const PersistentPlan& p) {
    BfeObject<FWPM_SUBLAYER0> s;
    DWORD status = FwpmSubLayerGetByKey0(e, &p.sub, &s.value);
    const bool present = status != static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND);
    if (present) { check(status, "read persistent sublayer"); require(s.value != nullptr, "missing sublayer"); }
    bool any = present;
    bool exact = present && persistent_same_sub(*s.value, p) && exact_security(e, p.sub, true);
    for (size_t i = 0; i < p.count(); ++i) {
        BfeObject<FWPM_FILTER0> f;
        status = FwpmFilterGetByKey0(e, &p.filters[i], &f.value);
        if (status == static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND)) { exact = false; continue; }
        check(status, "read persistent filter");
        require(f.value != nullptr, "missing filter object");
        any = true;
        exact = exact && persistent_same_filter(*f.value, p, i) && exact_security(e, p.filters[i], false);
    }
    return !any ? PersistentState::Absent : exact ? PersistentState::Exact : PersistentState::Conflict;
}
PersistentState persistent_observe(HANDLE e, const PersistentPlan& p) {
    Transaction tx(e, true);
    const auto state = persistent_inspect(e, p);
    tx.commit();
    return state;
}
void persistent_install(HANDLE e, PersistentPlan& p) {
    Security security;
    FWPM_SUBLAYER0 sub{};
    sub.subLayerKey = p.sub;
    sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    sub.displayData.name = const_cast<wchar_t*>(persistent_name);
    sub.providerData = persistent_marker(p);
    sub.weight = persistent_sub_weight(p);
    check(FwpmSubLayerAdd0(e, &sub, security.value), "add persistent sublayer");
    for (size_t i = 0; i < p.count(); ++i) {
        Scope s(persistent_v4(i));
        std::array<FWPM_FILTER_CONDITION0, 3> conditions{};
        conditions[0].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        conditions[0].matchType = FWP_MATCH_EQUAL;
        if (s.v4) {
            conditions[0].conditionValue.type = FWP_UINT32;
            conditions[0].conditionValue.uint32 = s.ipv4;
        } else {
            conditions[0].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
            conditions[0].conditionValue.byteArray16 = &s.ipv6;
        }
        conditions[1].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        conditions[1].matchType = FWP_MATCH_EQUAL;
        conditions[1].conditionValue.type = FWP_UINT16;
        conditions[1].conditionValue.uint16 = s.port;
        conditions[2].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        conditions[2].matchType = FWP_MATCH_EQUAL;
        conditions[2].conditionValue.type = FWP_UINT8;
        conditions[2].conditionValue.uint8 = persistent_protocol(i);
        UINT64 weight = persistent_weight;
        FWPM_FILTER0 f{};
        f.filterKey = p.filters[i];
        f.displayData.name = const_cast<wchar_t*>(persistent_name);
        f.flags = persistent_flags(i);
        f.providerData = persistent_marker(p);
        f.layerKey = persistent_layer(i);
        f.subLayerKey = persistent_filter_sub(p, i);
        f.weight.type = FWP_UINT64;
        f.weight.uint64 = &weight;
        f.action.type = FWP_ACTION_BLOCK;
        f.numFilterConditions = p.machine ? 1u : static_cast<UINT32>(conditions.size());
        f.filterCondition = p.machine ? &conditions[2] : conditions.data();
        check(FwpmFilterAdd0(e, &f, security.value, nullptr), "add persistent ALE filter");
    }
}
void persistent_remove(HANDLE e, const PersistentPlan& p) {
    for (size_t i = 0; i < p.count(); ++i)
        check(FwpmFilterDeleteByKey0(e, &p.filters[i]), "remove exact persistent filter");
    // Active permit or a foreign reference makes BFE refuse deletion;
    // abort rolls back the entire set. Never remove unrelated filters.
    check(FwpmSubLayerDeleteByKey0(e, &p.sub), "remove exact persistent sublayer");
}
int persistent_command(int argc, wchar_t** argv) {
    const std::wstring mode(argv[1]);
    const bool release = mode == L"--persistent-release";
    require(argc >= 4 && std::wstring(argv[2]) == L"--isolated-vm",
        "persistent fixture requires explicit isolated VM and journal plan");
    const bool boot = std::wstring(argv[3]) == L"boot";
    require(boot || std::wstring(argv[3]) == L"persistent", "invalid plan kind");
    const int end = boot ? 22 : 14;
    require(argc == end + (release ? 1 : 0), "invalid plan size");
    if (release) require(std::wstring(argv[end]) == L"--confirm-release", "explicit release required");
    auto p = parse_persistent_plan(argv + 4, boot);
    Engine e(false);
    {
        Transaction tx(e.value, mode == L"--persistent-inspect");
        const auto before = persistent_inspect(e.value, p);
        if (mode == L"--persistent-install") {
            require(before == PersistentState::Absent, "existing or partial plan; no mutation");
            persistent_install(e.value, p);
            require(persistent_inspect(e.value, p) == PersistentState::Exact, "persistent readback mismatch");
        } else if (release) {
            require(before != PersistentState::Conflict, "foreign or partial plan; retain journal");
            if (before == PersistentState::Exact) persistent_remove(e.value, p);
            require(persistent_inspect(e.value, p) == PersistentState::Absent, "persistent removal mismatch");
        }
        tx.commit();
    }
    const auto after = persistent_observe(e.value, p);
    if (mode == L"--persistent-install") require(after == PersistentState::Exact, "committed baseline mismatch");
    if (release) require(after == PersistentState::Absent, "committed cleanup mismatch");
    std::cout << (after == PersistentState::Exact ? "exact" :
        after == PersistentState::Absent ? "absent" : "conflict") << std::endl;
    return after == PersistentState::Conflict ? 2 : 0;
}
void persistent_self_test(bool boot, bool machine) {
    PersistentPlan p{};
    p.boot = boot;
    p.machine = machine;
    p.sub = fresh(); p.marker = fresh();
    for (size_t i = 0; i < p.count(); ++i) p.filters[i] = fresh();
    Engine e(false);
    {
        Transaction tx(e.value);
        require(persistent_inspect(e.value, p) == PersistentState::Absent, "test keys already present");
        persistent_install(e.value, p);
        require(persistent_inspect(e.value, p) == PersistentState::Exact, "test install mismatch");
        // A runtime plan must not silently match a boot or machine plan.
        auto different = p;
        different.machine = !p.machine;
        require(persistent_inspect(e.value, different) == PersistentState::Conflict, "scope conflict missed");
        different = p;
        different.marker.Data1 ^= 1;
        require(persistent_inspect(e.value, different) == PersistentState::Conflict, "marker conflict missed");
        check(FwpmFilterDeleteByKey0(e.value, &p.filters[0]), "test partial plan");
        require(persistent_inspect(e.value, p) == PersistentState::Conflict, "partial plan missed");
        // Always abort. This test never commits protection.
    }
    require(persistent_observe(e.value, p) == PersistentState::Absent, "abort failed");
    std::cout << "persistent ALE transaction self-test passed (abort only), boot="
        << boot << " machine=" << machine << std::endl;
}
