#include "tamper_guard.h"

#include <aclapi.h>
#include <vector>

#include "log.h"
#include "sddl_util.h"
#include "win_util.h"

namespace lsd {
namespace {

constexpr DWORD kScanIntervalMs = 250;

bool IsAnyOf(const std::wstring& image, std::initializer_list<const wchar_t*> names);

// Parts of Windows that routinely hold handles to every process.
bool IsWindowsCore(const std::wstring& image) {
    return IsAnyOf(image, {L"csrss.exe", L"lsass.exe", L"System", L"MsMpEng.exe", L"MsSense.exe",
                           L"services.exe", L"wininit.exe"});
}

bool IsAnyOf(const std::wstring& image, std::initializer_list<const wchar_t*> names) {
    for (const wchar_t* n : names)
        if (_wcsicmp(image.c_str(), n) == 0) return true;
    return false;
}

std::wstring Who(const std::wstring& image, DWORD pid) {
    return image + L" (pid " + std::to_wstring(pid) + L")";
}

std::wstring Hex(ULONG v) {
    wchar_t b[16];
    swprintf_s(b, L"0x%lX", v);
    return b;
}

}  // namespace

void HardenProcess() {
    // 1. Only SYSTEM may open this process. (Handles granted before this — e.g. the
    //    service's handle from CreateProcess — keep working.)
    SddlAttributes sa(L"D:P(A;;GA;;;SY)");
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    if (sa.ok() && GetSecurityDescriptorDacl(sa.descriptor(), &present, &dacl, &defaulted)) {
        DWORD err = SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT,
                                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                    nullptr, nullptr, dacl, nullptr);
        if (err != ERROR_SUCCESS) LSD_WARN(L"Process DACL not applied: %s", ErrorString(err).c_str());
    }

    // 2. Close the classic injection doors.
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY ext{};
    ext.DisableExtensionPoints = 1;
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY img{};
    img.NoRemoteImages = 1;
    img.NoLowMandatoryLabelImages = 1;
    img.PreferSystem32Images = 1;
    struct { PROCESS_MITIGATION_POLICY p; void* v; size_t n; const wchar_t* name; } policies[] = {
        {ProcessExtensionPointDisablePolicy, &ext, sizeof(ext), L"extension points"},
        {ProcessImageLoadPolicy, &img, sizeof(img), L"image load"},
    };
    for (auto& pol : policies)
        if (!SetProcessMitigationPolicy(pol.p, pol.v, pol.n))
            LSD_WARN(L"Mitigation '%s' not applied: %s", pol.name, ErrorString(GetLastError()).c_str());
    LSD_INFO(L"Process hardened (SYSTEM-only DACL, injection mitigations).");
}

void RestrictImageLoadsToMicrosoft() {
    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY sig{};
    sig.MicrosoftSignedOnly = 1;
    if (!SetProcessMitigationPolicy(ProcessSignaturePolicy, &sig, sizeof(sig)))
        LSD_WARN(L"Signature policy not applied: %s", ErrorString(GetLastError()).c_str());
    else
        LSD_INFO(L"From now on only Microsoft-signed DLLs can load into this process.");
}

TamperGuard::TamperGuard(const SecureDesktop& desk, DWORD servicePid, HWND notify, UINT msg)
    : desk_(desk), servicePid_(servicePid), notify_(notify), msg_(msg) {}

TamperGuard::~TamperGuard() { Stop(); }

void TamperGuard::Start() {
    std::wstring err;
    scannerOk_ = scanner_.Init(desk_.handle(), err);
    if (!err.empty()) LSD_WARN(L"Handle scanner: %s", err.c_str());

    std::wstring why;
    if (audit_.Start(GetCurrentProcessId(), servicePid_, desk_.name(),
                     [this](const AuditHit& h) {
                         std::wstring image = h.image.substr(h.image.find_last_of(L'\\') + 1);
                         if (IsWindowsCore(image)) return;
                         GuardEvent ev;
                         ev.source = L"security audit log";
                         ev.who = Who(image, h.pid);
                         ev.what = std::wstring(h.denied ? L"tried (and was denied)" : L"managed") +
                                   L" to open this prompt's " +
                                   (h.objectType == L"Desktop" ? L"private desktop" : L"process") +
                                   L" with access " + h.access;
                         Report(true, L"audit|" + std::to_wstring(h.pid) + L"|" + h.objectType, ev);
                     },
                     why))
        LSD_INFO(L"Audit watch active (Security log, event 4656).");
    else
        LSD_INFO(L"Audit watch inactive: %s", why.c_str());

    ResetEvent(stop_.get());
    thread_ = std::thread(&TamperGuard::Run, this);
}

void TamperGuard::Stop() {
    SetEvent(stop_.get());
    if (thread_.joinable()) thread_.join();
    audit_.Stop();
}

void TamperGuard::Report(bool tamper, const std::wstring& key, GuardEvent ev) {
    {
        std::lock_guard lock(mu_);
        if (!reported_.insert(key).second) return;
    }
    ev.tamper = tamper;
    if (tamper)
        LSD_WARN(L"TAMPER (%s): %s %s", ev.source.c_str(), ev.who.c_str(), ev.what.c_str());
    else
        LSD_INFO(L"Noted (%s): %s %s", ev.source.c_str(), ev.who.c_str(), ev.what.c_str());
    if (!tamper) return;
    auto* p = new GuardEvent(std::move(ev));
    if (!PostMessageW(notify_, msg_, 0, reinterpret_cast<LPARAM>(p))) delete p;
}

void TamperGuard::ScanHandles() {
    std::vector<ForeignHandle> found;
    std::wstring err;
    if (!scanner_.Scan(found, err)) {
        Report(false, L"scanerr", {false, L"handle scan", L"", L"failed: " + err});
        return;
    }
    for (const ForeignHandle& h : found) {
        if (h.pid == servicePid_) continue;  // our own service launched us
        std::wstring key = L"h|" + std::to_wstring(h.pid) + (h.toDesktop ? L"|d|" : L"|p|") + Hex(h.access);
        GuardEvent ev{false, L"handle scan", Who(h.image, h.pid), L""};
        if (h.toDesktop) {
            // Only SYSTEM can open the desktop; Windows' own session processes may.
            bool windows = IsAnyOf(h.image, {L"csrss.exe", L"dwm.exe", L"winlogon.exe"});
            ev.what = L"holds a handle to this prompt's private desktop (access " + Hex(h.access) + L")";
            Report(!windows, key, ev);
        } else {
            bool risky = (h.access & kDangerousProcessAccess) != 0;
            bool windows = IsWindowsCore(h.image);
            ev.what = L"holds a handle to this prompt's process (access " + Hex(h.access) + L")" +
                      (risky ? L" that allows reading or changing its memory, running code in it, "
                               L"or controlling it" : L"");
            Report(risky && !windows, key, ev);
        }
    }
}

void TamperGuard::AuditWindows() {
    struct Ctx { DWORD me; std::vector<std::pair<DWORD, std::wstring>> foreign; } ctx{GetCurrentProcessId(), {}};
    EnumDesktopWindows(desk_.handle(), [](HWND w, LPARAM lp) -> BOOL {
        auto* c = reinterpret_cast<Ctx*>(lp);
        DWORD pid = 0;
        GetWindowThreadProcessId(w, &pid);
        if (pid != c->me) {
            wchar_t cls[64] = {};
            GetClassNameW(w, cls, ARRAYSIZE(cls));
            c->foreign.emplace_back(pid, cls);
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));
    for (auto& [pid, cls] : ctx.foreign) {
        UniqueHandle p(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
        wchar_t path[MAX_PATH * 2] = L"<unknown>";
        DWORD len = ARRAYSIZE(path);
        if (p) QueryFullProcessImageNameW(p.get(), 0, path, &len);
        std::wstring image(path);
        image = image.substr(image.find_last_of(L'\\') + 1);
        Report(true, L"w|" + std::to_wstring(pid),
               {true, L"window audit", Who(image, pid),
                L"put a window (class \"" + cls + L"\") on this prompt's private desktop"});
    }
}

void TamperGuard::Run() {
    do {
        if (scannerOk_) ScanHandles();
        AuditWindows();
    } while (WaitForSingleObject(stop_.get(), kScanIntervalMs) == WAIT_TIMEOUT);
}

}  // namespace lsd
