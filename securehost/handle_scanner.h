// Finds other processes holding handles to this process or to the secure desktop,
// using the system-wide handle table (NtQuerySystemInformation /
// SystemExtendedHandleInformation). Purely observational: nothing is touched.
#pragma once

#include <windows.h>
#include <string>
#include <vector>

#include "win_util.h"

namespace lsd {

struct ForeignHandle {
    DWORD pid = 0;
    std::wstring image;      // file name of the holder, e.g. "csrss.exe"
    ULONG access = 0;        // GrantedAccess of the handle
    bool toDesktop = false;  // false = handle to our process
};

class HandleScanner {
public:
    // desk: our secure desktop handle. Enables SeDebugPrivilege (needed on newer
    // Windows to see kernel object addresses).
    bool Init(HDESK desk, std::wstring& error);
    // One snapshot of every foreign handle to our process or desktop.
    bool Scan(std::vector<ForeignHandle>& out, std::wstring& error);

private:
    HDESK desk_ = nullptr;
    UniqueHandle self_;  // a real handle to our own process, to find its object address
    std::vector<BYTE> buf_;
};

// Process access rights that let the holder read/alter memory, run code, steal
// handles or control the process.
inline constexpr ULONG kDangerousProcessAccess =
    PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE |
    PROCESS_SET_INFORMATION | PROCESS_SUSPEND_RESUME | PROCESS_TERMINATE | PROCESS_VM_READ;

}  // namespace lsd
