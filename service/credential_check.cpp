#include "credential_check.h"

#include <windows.h>

#include "log.h"
#include "win_util.h"

namespace lsd {

bool VerifyWindowsPassword(const ClientIdentity& who, const wchar_t* password,
                           std::wstring& detail) {
    HANDLE raw = nullptr;
    if (!LogonUserW(who.userName.c_str(), who.domain.c_str(), password,
                    LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &raw)) {
        DWORD err = GetLastError();
        switch (err) {
        case ERROR_LOGON_FAILURE:
            detail = L"The password is incorrect. Try again.";
            break;
        case ERROR_ACCOUNT_RESTRICTION:
            detail = L"This account has no password, or blank passwords are not allowed here.";
            break;
        case ERROR_ACCOUNT_LOCKED_OUT:
            detail = L"The account is locked out.";
            break;
        case ERROR_PASSWORD_EXPIRED:
        case ERROR_PASSWORD_MUST_CHANGE:
            detail = L"The password has expired and must be changed first.";
            break;
        case ERROR_ACCOUNT_DISABLED:
            detail = L"The account is disabled.";
            break;
        default:
            detail = L"The password could not be checked (" + std::to_wstring(err) + L").";
            break;
        }
        LSD_INFO(L"Password check for %s\\%s failed: %s", who.domain.c_str(),
                 who.userName.c_str(), ErrorString(err).c_str());
        return false;
    }
    UniqueHandle tok(raw);

    // Make sure the name resolved to the same account that asked.
    alignas(TOKEN_USER) BYTE buf[SECURITY_MAX_SID_SIZE + sizeof(TOKEN_USER)];
    DWORD len = 0;
    if (!GetTokenInformation(tok.get(), TokenUser, buf, sizeof(buf), &len) ||
        SidToString(reinterpret_cast<TOKEN_USER*>(buf)->User.Sid) != who.userSid) {
        detail = L"The password belongs to a different account.";
        LSD_WARN(L"Logon for %s\\%s produced a different SID than %s", who.domain.c_str(),
                 who.userName.c_str(), who.userSid.c_str());
        return false;
    }
    return true;
}

}  // namespace lsd
