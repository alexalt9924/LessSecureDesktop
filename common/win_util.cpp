#include "win_util.h"

#include <sddl.h>

#include "protocol.h"

namespace lsd {

const wchar_t* ToString(AuthStatus s) {
    switch (s) {
    case AuthStatus::Ok: return L"Ok";
    case AuthStatus::Denied: return L"Denied";
    case AuthStatus::Cancelled: return L"Cancelled";
    case AuthStatus::Tampered: return L"Tampered";
    case AuthStatus::Busy: return L"Busy";
    case AuthStatus::Timeout: return L"Timeout";
    case AuthStatus::Error: return L"Error";
    }
    return L"Unknown";
}

std::wstring ErrorString(DWORD err) {
    wchar_t* buf = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                 FORMAT_MESSAGE_IGNORE_INSERTS,
                             nullptr, err, 0, reinterpret_cast<wchar_t*>(&buf), 0, nullptr);
    std::wstring msg = n ? std::wstring(buf, n) : L"Unknown error";
    LocalFree(buf);
    while (!msg.empty() && (msg.back() == L'\n' || msg.back() == L'\r' || msg.back() == L'.'))
        msg.pop_back();
    return msg + L" (" + std::to_wstring(err) + L")";
}

std::wstring ToHex(const void* data, size_t len) {
    static constexpr wchar_t kDigits[] = L"0123456789abcdef";
    const auto* p = static_cast<const unsigned char*>(data);
    std::wstring out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kDigits[p[i] >> 4]);
        out.push_back(kDigits[p[i] & 0xF]);
    }
    return out;
}

std::wstring SidToString(PSID sid) {
    LPWSTR s = nullptr;
    if (!ConvertSidToStringSidW(sid, &s)) return L"";
    std::wstring out = s;
    LocalFree(s);
    return out;
}

std::wstring CurrentUserSid() {
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) return L"";
    UniqueHandle tok(raw);
    alignas(TOKEN_USER) BYTE buf[SECURITY_MAX_SID_SIZE + sizeof(TOKEN_USER)];
    DWORD len = 0;
    if (!GetTokenInformation(tok.get(), TokenUser, buf, sizeof(buf), &len)) return L"";
    return SidToString(reinterpret_cast<TOKEN_USER*>(buf)->User.Sid);
}

bool IsRunningAsSystem() { return CurrentUserSid() == L"S-1-5-18"; }

}  // namespace lsd
