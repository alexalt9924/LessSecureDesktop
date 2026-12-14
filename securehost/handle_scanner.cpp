#include "handle_scanner.h"

#include <map>

namespace lsd {
namespace {

constexpr ULONG kSystemExtendedHandleInformation = 64;
constexpr LONG kStatusInfoLengthMismatch = static_cast<LONG>(0xC0000004);

struct HandleEntryEx {
    PVOID object;
    ULONG_PTR pid;
    ULONG_PTR handle;
    ULONG grantedAccess;
    USHORT creatorBackTraceIndex;
    USHORT objectTypeIndex;
    ULONG handleAttributes;
    ULONG reserved;
};
struct HandleInfoEx {
    ULONG_PTR count;
    ULONG_PTR reserved;
    HandleEntryEx handles[1];
};

using NtQuerySystemInformationFn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);

NtQuerySystemInformationFn NtQsi() {
    static auto fn = reinterpret_cast<NtQuerySystemInformationFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    return fn;
}

bool EnablePrivilege(const wchar_t* name) {
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &raw))
        return false;
    UniqueHandle tok(raw);
    TOKEN_PRIVILEGES tp{1};
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!LookupPrivilegeValueW(nullptr, name, &tp.Privileges[0].Luid)) return false;
    return AdjustTokenPrivileges(tok.get(), FALSE, &tp, 0, nullptr, nullptr) &&
           GetLastError() == ERROR_SUCCESS;
}

std::wstring ImageName(DWORD pid) {
    if (pid == 4) return L"System";
    UniqueHandle p(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    wchar_t path[MAX_PATH * 2];
    DWORD len = ARRAYSIZE(path);
    if (!p || !QueryFullProcessImageNameW(p.get(), 0, path, &len)) return L"<unknown>";
    std::wstring s(path, len);
    return s.substr(s.find_last_of(L'\\') + 1);
}

}  // namespace

bool HandleScanner::Init(HDESK desk, std::wstring& error) {
    desk_ = desk;
    if (!NtQsi()) {
        error = L"NtQuerySystemInformation is unavailable";
        return false;
    }
    if (!EnablePrivilege(SE_DEBUG_NAME))
        error = L"SeDebugPrivilege could not be enabled; object addresses may be hidden";
    self_.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId()));
    if (!self_) {
        error = L"cannot open own process: " + ErrorString(GetLastError());
        return false;
    }
    return true;
}

bool HandleScanner::Scan(std::vector<ForeignHandle>& out, std::wstring& error) {
    out.clear();
    if (buf_.empty()) buf_.resize(4 << 20);
    ULONG needed = 0;
    LONG st;
    for (int tries = 0; tries < 6; ++tries) {
        st = NtQsi()(kSystemExtendedHandleInformation, buf_.data(),
                     static_cast<ULONG>(buf_.size()), &needed);
        if (st != kStatusInfoLengthMismatch) break;
        buf_.resize(std::max<size_t>(buf_.size() * 2, needed + (1 << 20)));
    }
    if (st < 0) {
        error = L"NtQuerySystemInformation failed: 0x" + ToHex(&st, sizeof(st));
        return false;
    }

    const auto* info = reinterpret_cast<const HandleInfoEx*>(buf_.data());
    const ULONG_PTR me = GetCurrentProcessId();
    PVOID selfObj = nullptr, deskObj = nullptr;
    for (ULONG_PTR i = 0; i < info->count; ++i) {
        const HandleEntryEx& e = info->handles[i];
        if (e.pid != me) continue;
        if (e.handle == reinterpret_cast<ULONG_PTR>(self_.get())) selfObj = e.object;
        if (e.handle == reinterpret_cast<ULONG_PTR>(desk_)) deskObj = e.object;
    }
    if (!selfObj || !deskObj) {
        error = L"own handles not found in the handle table (object addresses hidden?)";
        return false;
    }

    std::map<DWORD, std::wstring> names;
    for (ULONG_PTR i = 0; i < info->count; ++i) {
        const HandleEntryEx& e = info->handles[i];
        if (e.pid == me || (e.object != selfObj && e.object != deskObj)) continue;
        ForeignHandle f;
        f.pid = static_cast<DWORD>(e.pid);
        f.access = e.grantedAccess;
        f.toDesktop = e.object == deskObj;
        auto it = names.find(f.pid);
        f.image = it != names.end() ? it->second : (names[f.pid] = ImageName(f.pid));
        out.push_back(std::move(f));
    }
    return true;
}

}  // namespace lsd
