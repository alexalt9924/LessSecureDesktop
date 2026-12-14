// Reports attempts — successful or denied — to open this process or the secure
// desktop, using Windows object-access auditing:
//  * the process and desktop carry SACLs that audit risky opens by Everyone;
//  * Windows writes event 4656 to the Security log for each such attempt, but only
//    while the "Kernel Object" audit subcategory is enabled (machine-wide setting,
//    opt-in: `LsdService.exe register --audit`);
//  * we subscribe to the Security log and report events about our objects.
#pragma once

#include <windows.h>
#include <winevt.h>
#include <functional>
#include <string>

namespace lsd {

// SACL for the desktop, used at creation time (needs SeSecurityPrivilege enabled).
inline constexpr wchar_t kDesktopSddlWithAudit[] = L"D:P(A;;GA;;;SY)S:(AU;SAFA;GA;;;WD)";

// Enables SeSecurityPrivilege for this process (SYSTEM holds it, disabled).
bool EnableSecurityPrivilege();
// Adds an audit ACE to this process for risky access by Everyone.
bool AuditOwnProcess(std::wstring& error);
bool KernelObjectAuditingEnabled();

struct AuditHit {
    DWORD pid = 0;          // who tried
    std::wstring image;     // their executable path
    std::wstring objectType;  // "Process" / "Desktop"
    std::wstring access;    // requested access mask, as logged
    bool denied = false;
};

class AuditWatch {
public:
    ~AuditWatch() { Stop(); }
    // ignorePid*: our own process and the service. why explains a false return.
    bool Start(DWORD ignorePid1, DWORD ignorePid2, const std::wstring& desktopName,
               std::function<void(const AuditHit&)> onHit, std::wstring& why);
    void Stop();

private:
    static DWORD WINAPI Callback(EVT_SUBSCRIBE_NOTIFY_ACTION action, PVOID ctx, EVT_HANDLE ev);
    void Handle(EVT_HANDLE ev);

    EVT_HANDLE sub_ = nullptr;
    DWORD ignore1_ = 0, ignore2_ = 0;
    std::wstring desktopName_;
    std::function<void(const AuditHit&)> onHit_;
};

}  // namespace lsd
