#include "secret_store.h"

#include <windows.h>
#include <bcrypt.h>
#include <dpapi.h>
#include <vector>

#include "sddl_util.h"
#include "win_util.h"

namespace lsd {
namespace {

// Extra DPAPI entropy so other machine-scope DPAPI users cannot open our blob by accident.
constexpr char kEntropy[] = "LessSecureDesktop/secrets/v1";

DATA_BLOB EntropyBlob() {
    return {static_cast<DWORD>(sizeof(kEntropy) - 1),
            reinterpret_cast<BYTE*>(const_cast<char*>(kEntropy))};
}

void Wipe(std::wstring& s) { SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t)); }

}  // namespace

bool SecretStore::Load(Map& out, std::wstring& error) {
    UniqueHandle f(CreateFileW(path_.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!f) {
        if (GetLastError() == ERROR_FILE_NOT_FOUND) return true;  // nothing stored yet
        error = L"cannot open the secret store: " + ErrorString(GetLastError());
        return false;
    }
    LARGE_INTEGER size{};
    GetFileSizeEx(f.get(), &size);
    if (size.QuadPart > 16 * 1024 * 1024) {
        error = L"the secret store is unreasonably large";
        return false;
    }
    std::vector<BYTE> enc(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    if (!enc.empty() && (!ReadFile(f.get(), enc.data(), static_cast<DWORD>(enc.size()), &read,
                                   nullptr) || read != enc.size())) {
        error = L"cannot read the secret store: " + ErrorString(GetLastError());
        return false;
    }
    if (enc.empty()) return true;

    DATA_BLOB in{static_cast<DWORD>(enc.size()), enc.data()}, ent = EntropyBlob(), plain{};
    if (!CryptUnprotectData(&in, nullptr, &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                            &plain)) {
        error = L"cannot decrypt the secret store: " + ErrorString(GetLastError());
        return false;
    }
    std::wstring text(reinterpret_cast<wchar_t*>(plain.pbData), plain.cbData / sizeof(wchar_t));
    SecureZeroMemory(plain.pbData, plain.cbData);
    LocalFree(plain.pbData);

    // One "key\tvalue\n" per entry.
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find(L'\n', pos);
        if (nl == std::wstring::npos) nl = text.size();
        size_t tab = text.find(L'\t', pos);
        if (tab != std::wstring::npos && tab < nl)
            out[text.substr(pos, tab - pos)] = text.substr(tab + 1, nl - tab - 1);
        pos = nl + 1;
    }
    Wipe(text);
    return true;
}

bool SecretStore::Save(const Map& in, std::wstring& error) {
    std::wstring text;
    for (const auto& [k, v] : in) text += k + L"\t" + v + L"\n";
    DATA_BLOB plain{static_cast<DWORD>(text.size() * sizeof(wchar_t)),
                    reinterpret_cast<BYTE*>(text.data())};
    DATA_BLOB ent = EntropyBlob(), enc{};
    BOOL ok = CryptProtectData(&plain, L"LessSecureDesktop secrets", &ent, nullptr, nullptr,
                               CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &enc);
    Wipe(text);
    if (!ok) {
        error = L"cannot encrypt the secret store: " + ErrorString(GetLastError());
        return false;
    }

    // Write a SYSTEM-only temp file, then atomically replace the old store.
    std::wstring tmp = path_ + L".tmp";
    SddlAttributes sa(L"D:P(A;;FA;;;SY)");
    bool written = false;
    {
        UniqueHandle f(CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, sa.get(), CREATE_ALWAYS,
                                   FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr));
        DWORD wrote = 0;
        written = f && WriteFile(f.get(), enc.pbData, enc.cbData, &wrote, nullptr) &&
                  wrote == enc.cbData && FlushFileBuffers(f.get());
        if (!written) error = L"cannot write the secret store: " + ErrorString(GetLastError());
    }
    LocalFree(enc.pbData);
    if (!written) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    if (!MoveFileExW(tmp.c_str(), path_.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        error = L"cannot replace the secret store: " + ErrorString(GetLastError());
        DeleteFileW(tmp.c_str());
        return false;
    }
    return true;
}

std::wstring SecretStore::GetOrCreate(const std::wstring& userSid, const std::wstring& name,
                                      std::wstring& error) {
    std::lock_guard lock(mu_);
    Map map;
    if (!Load(map, error)) return L"";
    std::wstring key = userSid + L"|" + name;
    auto it = map.find(key);
    std::wstring result;
    if (it != map.end()) {
        result = it->second;
    } else {
        BYTE secret[32];
        if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, secret, sizeof(secret),
                                            BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
            error = L"cannot generate a secret";
            return L"";
        }
        result = ToHex(secret, sizeof(secret));
        SecureZeroMemory(secret, sizeof(secret));
        map[key] = result;
        if (!Save(map, error)) result.clear();
    }
    for (auto& [k, v] : map) Wipe(v);
    return result;
}

}  // namespace lsd
