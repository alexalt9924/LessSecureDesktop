#include "audit_watch.h"

#include <aclapi.h>
#include <ntsecapi.h>
#include <vector>

#include "log.h"
#include "sddl_util.h"
#include "win_util.h"

namespace lsd {
namespace {

// Audit subcategory "Kernel Object" {0CCE921F-69AE-11D9-BED3-505054503030}.
constexpr GUID kKernelObjectSubcategory = {
    0x0cce921f, 0x69ae, 0x11d9, {0xbe, 0xd3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}};

// Value of <Data Name="name">...</Data> in rendered event XML.
std::wstring Field(const std::wstring& xml, const wchar_t* name) {
    std::wstring key = std::wstring(L"Name='") + name + L"'>";
    size_t p = xml.find(key);
    if (p == std::wstring::npos) {
        key = std::wstring(L"Name=\"") + name + L"\">";
        p = xml.find(key);
    }
    if (p == std::wstring::npos) return L"";
    p += key.size();
    size_t e = xml.find(L"</Data>", p);
    return e == std::wstring::npos ? L"" : xml.substr(p, e - p);
}

bool EndsWithI(const std::wstring& s, const std::wstring& suffix) {
    return s.size() >= suffix.size() &&
           _wcsicmp(s.c_str() + s.size() - suffix.size(), suffix.c_str()) == 0;
}

}  // namespace

bool EnableSecurityPrivilege() {
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &raw))
        return false;
    UniqueHandle tok(raw);
    TOKEN_PRIVILEGES tp{1};
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    return LookupPrivilegeValueW(nullptr, SE_SECURITY_NAME, &tp.Privileges[0].Luid) &&
           AdjustTokenPrivileges(tok.get(), FALSE, &tp, 0, nullptr, nullptr) &&
           GetLastError() == ERROR_SUCCESS;
}

bool AuditOwnProcess(std::wstring& error) {
    // Audit opens asking for anything beyond querying (memory, threads, handles,
    // termination, suspension, information changes).
    SddlAttributes sa(L"S:(AU;SAFA;0xA7B;;;WD)");
    BOOL present = FALSE, defaulted = FALSE;
    PACL sacl = nullptr;
    if (!sa.ok() || !GetSecurityDescriptorSacl(sa.descriptor(), &present, &sacl, &defaulted)) {
        error = L"bad SACL";
        return false;
    }
    UniqueHandle self(OpenProcess(ACCESS_SYSTEM_SECURITY, FALSE, GetCurrentProcessId()));
    if (!self) {
        error = L"cannot open own process for SACL: " + ErrorString(GetLastError());
        return false;
    }
    DWORD err = SetSecurityInfo(self.get(), SE_KERNEL_OBJECT, SACL_SECURITY_INFORMATION, nullptr,
                                nullptr, nullptr, sacl);
    if (err != ERROR_SUCCESS) {
        error = L"cannot set process SACL: " + ErrorString(err);
        return false;
    }
    return true;
}

bool KernelObjectAuditingEnabled() {
    PAUDIT_POLICY_INFORMATION info = nullptr;
    if (!AuditQuerySystemPolicy(&kKernelObjectSubcategory, 1, &info)) return false;
    bool on = (info->AuditingInformation & (POLICY_AUDIT_EVENT_SUCCESS | POLICY_AUDIT_EVENT_FAILURE)) != 0;
    AuditFree(info);
    return on;
}

bool AuditWatch::Start(DWORD ignorePid1, DWORD ignorePid2, const std::wstring& desktopName,
                       std::function<void(const AuditHit&)> onHit, std::wstring& why) {
    if (!KernelObjectAuditingEnabled()) {
        why = L"Kernel Object auditing is off (enable it with `LsdService.exe register --audit`)";
        return false;
    }
    ignore1_ = ignorePid1;
    ignore2_ = ignorePid2;
    desktopName_ = desktopName;
    onHit_ = std::move(onHit);
    sub_ = EvtSubscribe(nullptr, nullptr, L"Security", L"*[System[(EventID=4656)]]", nullptr, this,
                        &AuditWatch::Callback, EvtSubscribeToFutureEvents);
    if (!sub_) {
        why = L"cannot subscribe to the Security log: " + ErrorString(GetLastError());
        return false;
    }
    return true;
}

void AuditWatch::Stop() {
    if (sub_) EvtClose(sub_);  // waits for any running callback
    sub_ = nullptr;
}

DWORD WINAPI AuditWatch::Callback(EVT_SUBSCRIBE_NOTIFY_ACTION action, PVOID ctx, EVT_HANDLE ev) {
    if (action == EvtSubscribeActionDeliver) static_cast<AuditWatch*>(ctx)->Handle(ev);
    return 0;
}

void AuditWatch::Handle(EVT_HANDLE ev) {
    DWORD used = 0, props = 0;
    EvtRender(nullptr, ev, EvtRenderEventXml, 0, nullptr, &used, &props);
    std::vector<wchar_t> buf(used / sizeof(wchar_t) + 1);
    if (!EvtRender(nullptr, ev, EvtRenderEventXml, static_cast<DWORD>(buf.size() * sizeof(wchar_t)),
                   buf.data(), &used, &props))
        return;
    std::wstring xml(buf.data());

    std::wstring type = Field(xml, L"ObjectType");
    std::wstring object = Field(xml, L"ObjectName");
    bool ours = (type == L"Process" && EndsWithI(object, L"\\LsdSecureHost.exe")) ||
                (type == L"Desktop" && object.find(desktopName_) != std::wstring::npos);
    if (!ours) return;

    AuditHit hit;
    hit.pid = static_cast<DWORD>(wcstoul(Field(xml, L"ProcessId").c_str(), nullptr, 16));
    if (hit.pid == ignore1_ || hit.pid == ignore2_) return;
    hit.image = Field(xml, L"ProcessName");
    hit.objectType = type;
    hit.access = Field(xml, L"AccessMask");
    // Audit Failure events carry keyword bit 0x0010000000000000.
    hit.denied = xml.find(L"<Keywords>0x8010000000000000</Keywords>") != std::wstring::npos;
    onHit_(hit);
}

}  // namespace lsd
