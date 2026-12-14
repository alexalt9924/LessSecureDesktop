#include "secure_desktop.h"

#include <bcrypt.h>

#include "audit_watch.h"
#include "log.h"
#include "sddl_util.h"
#include "win_util.h"

namespace lsd {
namespace {
HDESK g_default = nullptr;  // for EmergencyReturn (crash handler)
}

void SecureDesktop::EmergencyReturn() {
    if (g_default) SwitchDesktop(g_default);
}

bool SecureDesktop::ReturnToDefault() const {
    if (!IsInputDesktop()) {
        // Not on our desktop: only fine if it is Default (or another real desktop).
        std::wstring in = InputDesktopName();
        if (!in.empty() && _wcsicmp(in.c_str(), L"Winlogon") != 0) return true;
        SetLastError(ERROR_BUSY);
        return false;
    }
    return SwitchToDefault() && !IsInputDesktop();
}

void SecureDesktop::WaitAndReturnToDefault() const {
    // While locked, the input desktop is Winlogon (or cannot be opened). On unlock
    // Windows goes back to the desktop that was active before: ours. Catch that.
    ULONGLONG lastLog = 0;
    for (;;) {
        std::wstring in = InputDesktopName();
        if (in == name_) {
            if (SwitchToDefault() && !IsInputDesktop()) {
                LSD_INFO(L"Screen returned to Default after Windows gave it back.");
                return;
            }
        } else if (!in.empty() && _wcsicmp(in.c_str(), L"Winlogon") != 0 &&
                   _wcsicmp(in.c_str(), L"Screen-saver") != 0) {
            LSD_INFO(L"Input desktop is '%s'; nothing to return.", in.c_str());
            return;
        }
        if (GetTickCount64() - lastLog > 60'000) {
            LSD_INFO(L"Waiting for Windows' secure screen to close before returning the screen...");
            lastLog = GetTickCount64();
        }
        Sleep(50);
    }
}

SecureDesktop::~SecureDesktop() {
    if (secure_ && IsInputDesktop()) WaitAndReturnToDefault();
    if (secure_) CloseDesktop(secure_);
    if (default_) CloseDesktop(default_);
}

bool SecureDesktop::Create(std::wstring& error) {
    default_ = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_SWITCHDESKTOP);
    if (!default_) {
        error = L"OpenDesktop(Default): " + ErrorString(GetLastError());
        return false;
    }
    g_default = default_;
    // SYSTEM-only DACL, plus an audit SACL when we may set one (SeSecurityPrivilege).
    SddlAttributes audited(kDesktopSddlWithAudit), plain(L"D:P(A;;GA;;;SY)");
    bool withAudit = EnableSecurityPrivilege() && audited.ok();
    SddlAttributes& sa = withAudit ? audited : plain;
    BYTE rnd[8];
    BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    name_ = L"LessSecureDesktop-" + ToHex(rnd, sizeof(rnd));

    secure_ = CreateDesktopW(name_.c_str(), nullptr, nullptr, 0, GENERIC_ALL, sa.get());
    if (!secure_ && withAudit)  // fall back to no SACL rather than no prompt
        secure_ = CreateDesktopW(name_.c_str(), nullptr, nullptr, 0, GENERIC_ALL, plain.get());
    if (!secure_) {
        error = L"CreateDesktop: " + ErrorString(GetLastError());
        return false;
    }
    LSD_INFO(L"Secure desktop '%s' created (SYSTEM-only DACL%s).", name_.c_str(), withAudit ? L", audited" : L"");
    return true;
}

std::wstring SecureDesktop::InputDesktopName() {
    HDESK h = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!h) return L"";
    wchar_t name[256] = {};
    DWORD needed = 0;
    GetUserObjectInformationW(h, UOI_NAME, name, sizeof(name), &needed);
    CloseDesktop(h);
    return name;
}

}  // namespace lsd
