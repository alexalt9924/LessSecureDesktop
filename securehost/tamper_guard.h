// Non-invasive self-protection for the secure host.
//
// Hardening (prevention, applied to this process only):
//  * process DACL: SYSTEM only, so non-SYSTEM callers without SeDebugPrivilege
//    cannot open the host at all;
//  * mitigation policies: no legacy injection points (AppInit/global hooks/LSPs),
//    no images from remote shares or low-integrity files, strict handle checks, and,
//    once the UI is up, Microsoft-signed DLLs only.
//
// Detection (while a prompt is showing), every 250 ms:
//  * handle scan: other processes holding handles to the host process (with
//    memory/thread/handle/control rights) or to the secure desktop;
//  * window audit: windows on the secure desktop that belong to another process;
//  * audit log: attempts to open the host or desktop, even denied ones (opt-in,
//    see audit_watch.h).
// Anything that is not a known part of Windows is reported as tampering.
#pragma once

#include <windows.h>
#include <atomic>
#include <mutex>
#include <set>
#include <string>
#include <thread>

#include "audit_watch.h"
#include "handle_scanner.h"
#include "secure_desktop.h"

namespace lsd {

void HardenProcess();
// Call once everything the UI needs is loaded: later DLL loads must be Microsoft-signed.
void RestrictImageLoadsToMicrosoft();

struct GuardEvent {
    bool tamper = false;    // false = noted in the log only
    std::wstring source;    // "handle scan" / "window audit" / "security audit log"
    std::wstring who;       // "evil.exe (pid 123)"
    std::wstring what;      // human-readable description of the interference
};

class TamperGuard {
public:
    // Posts `msg` with LPARAM = new GuardEvent* (receiver deletes it) for tampering.
    TamperGuard(const SecureDesktop& desk, DWORD servicePid, HWND notify, UINT msg);
    ~TamperGuard();
    void Start();
    void Stop();

private:
    void Run();
    void ScanHandles();
    void AuditWindows();
    void Report(bool tamper, const std::wstring& key, GuardEvent ev);

    const SecureDesktop& desk_;
    DWORD servicePid_;
    HWND notify_;
    UINT msg_;
    HandleScanner scanner_;
    bool scannerOk_ = false;
    AuditWatch audit_;
    UniqueHandle stop_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    std::thread thread_;
    std::mutex mu_;
    std::set<std::wstring> reported_;  // report each finding once
};

}  // namespace lsd
