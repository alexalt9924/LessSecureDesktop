#include "paths.h"

#include <windows.h>
#include <aclapi.h>
#include <shlobj.h>

#include "sddl_util.h"
#include "win_util.h"

namespace lsd {

std::wstring ProgramDataRoot() {
    PWSTR p = nullptr;
    std::wstring root = L"C:\\ProgramData";
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &p))) root = p;
    CoTaskMemFree(p);
    return root + L"\\LessSecureDesktop";
}
std::wstring BinDir() { return ProgramDataRoot() + L"\\bin"; }
std::wstring LogsDir() { return ProgramDataRoot() + L"\\logs"; }
std::wstring DataDir() { return ProgramDataRoot() + L"\\data"; }

std::wstring SelfDir() {
    std::wstring path(MAX_PATH, L'\0');
    for (;;) {
        DWORD n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (n < path.size()) {
            path.resize(n);
            break;
        }
        path.resize(path.size() * 2);
    }
    return path.substr(0, path.find_last_of(L'\\'));
}

bool EnsureSecureDir(const std::wstring& dir, const wchar_t* sddl, std::wstring& error) {
    SddlAttributes sa(sddl);
    if (!sa.ok()) {
        error = L"bad SDDL: " + ErrorString(sa.error());
        return false;
    }
    if (CreateDirectoryW(dir.c_str(), sa.get())) return true;
    DWORD err = GetLastError();
    if (err != ERROR_ALREADY_EXISTS) {
        error = L"cannot create " + dir + L": " + ErrorString(err);
        return false;
    }

    DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY) ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        error = dir + L" exists but is not a plain directory (possible junction attack); "
                      L"refusing to use it.";
        return false;
    }

    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    err = GetNamedSecurityInfoW(dir.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner,
                                nullptr, nullptr, nullptr, &sd);
    if (err != ERROR_SUCCESS) {
        error = L"cannot read owner of " + dir + L": " + ErrorString(err);
        return false;
    }
    bool trusted = IsWellKnownSid(owner, WinLocalSystemSid) ||
                   IsWellKnownSid(owner, WinBuiltinAdministratorsSid);
    std::wstring ownerSid = SidToString(owner);
    LocalFree(sd);
    if (!trusted) {
        error = dir + L" already exists and is owned by " + ownerSid +
                L", not SYSTEM/Administrators. Someone may have pre-created it to hijack the "
                L"daemon. Delete it as an administrator and try again.";
        return false;
    }

    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    GetSecurityDescriptorDacl(sa.descriptor(), &present, &dacl, &defaulted);
    err = SetNamedSecurityInfoW(const_cast<LPWSTR>(dir.c_str()), SE_FILE_OBJECT,
                                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                nullptr, nullptr, dacl, nullptr);
    if (err != ERROR_SUCCESS) {
        error = L"cannot secure " + dir + L": " + ErrorString(err);
        return false;
    }
    return true;
}

}  // namespace lsd
