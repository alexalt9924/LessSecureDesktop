// Small RAII helpers and string utilities shared by every component.
#pragma once

#include <windows.h>
#include <cstddef>
#include <string>
#include <utility>

namespace lsd {

// Owns a kernel HANDLE (CloseHandle). Treats both nullptr and INVALID_HANDLE_VALUE as empty.
class UniqueHandle {
public:
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE h) : h_(h) {}
    ~UniqueHandle() { reset(); }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& o) noexcept : h_(std::exchange(o.h_, nullptr)) {}
    UniqueHandle& operator=(UniqueHandle&& o) noexcept {
        if (this != &o) reset(std::exchange(o.h_, nullptr));
        return *this;
    }
    HANDLE get() const { return h_; }
    HANDLE release() { return std::exchange(h_, nullptr); }
    explicit operator bool() const { return h_ && h_ != INVALID_HANDLE_VALUE; }
    void reset(HANDLE h = nullptr) {
        if (*this) CloseHandle(h_);
        h_ = h;
    }

private:
    HANDLE h_ = nullptr;
};

// Copies src into a fixed wchar_t array, truncating and always NUL-terminating.
template <size_t N>
void CopyFixed(wchar_t (&dst)[N], const std::wstring& src) {
    wcsncpy_s(dst, src.c_str(), _TRUNCATE);
}

// Returns a fixed wchar_t array as a string, never reading past the array.
template <size_t N>
std::wstring FromFixed(const wchar_t (&src)[N]) {
    return std::wstring(src, wcsnlen(src, N));
}

std::wstring ErrorString(DWORD err);
std::wstring ToHex(const void* data, size_t len);
std::wstring SidToString(PSID sid);
// SID of the current process's token user (e.g. S-1-5-18 for SYSTEM).
std::wstring CurrentUserSid();
bool IsRunningAsSystem();

}  // namespace lsd
