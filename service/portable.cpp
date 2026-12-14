#include "portable.h"

#include <windows.h>
#include <ntsecapi.h>
#include <cstdio>
#include <string>

#include "paths.h"
#include "protocol.h"
#include "win_util.h"

namespace lsd {
namespace {

constexpr wchar_t kServiceExe[] = L"LsdService.exe";
constexpr wchar_t kHostExe[] = L"LsdSecureHost.exe";

// NAMED_PIPE_EVENT_GUID {1F81D131-3FAC-4537-9E0C-7E7B0C2F4B55}: fires when a client
// tries to open the named pipe given as the trigger's data item.
constexpr GUID kNamedPipeEventGuid = {
    0x1f81d131, 0x3fac, 0x4537, {0x9e, 0x0c, 0x7e, 0x7b, 0x0c, 0x2f, 0x4b, 0x55}};

struct ScHandle {
    SC_HANDLE h = nullptr;
    ~ScHandle() { if (h) CloseServiceHandle(h); }
    explicit operator bool() const { return h != nullptr; }
};

void Say(const std::wstring& s) { fwprintf(stdout, L"%s\n", s.c_str()); }
int Fail(const std::wstring& s) {
    fwprintf(stderr, L"error: %s\n", s.c_str());
    return 1;
}

bool IsElevatedAdmin() {
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(sid);
    BOOL member = FALSE;
    return CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &size) &&
           CheckTokenMembership(nullptr, sid, &member) && member;
}

bool Exists(const std::wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }

// Finds a sibling binary: next to us (portable folder) or in the Meson build tree.
std::wstring FindBinary(const wchar_t* name, const wchar_t* buildSubdir) {
    std::wstring self = SelfDir();
    std::wstring candidates[] = {self + L"\\" + name,
                                 self + L"\\..\\" + buildSubdir + L"\\" + name};
    for (auto& c : candidates)
        if (Exists(c)) {
            wchar_t full[MAX_PATH * 2];
            GetFullPathNameW(c.c_str(), ARRAYSIZE(full), full, nullptr);
            return full;
        }
    return L"";
}

bool QueryState(SC_HANDLE svc, SERVICE_STATUS_PROCESS& st) {
    DWORD needed = 0;
    return QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&st),
                                sizeof(st), &needed) != FALSE;
}

bool WaitForStopped(SC_HANDLE svc, DWORD timeoutMs) {
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    SERVICE_STATUS_PROCESS st{};
    while (QueryState(svc, st)) {
        if (st.dwCurrentState == SERVICE_STOPPED) return true;
        if (GetTickCount64() >= deadline) return false;
        Sleep(200);
    }
    return false;
}

// Stops and deletes the service registration if present.
bool RemoveService(SC_HANDLE scm, std::wstring& error) {
    ScHandle svc{OpenServiceW(scm, kServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE)};
    if (!svc) {
        if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) return true;
        error = L"cannot open service: " + ErrorString(GetLastError());
        return false;
    }
    // Delete first so the pipe trigger cannot restart it while we stop it.
    if (!DeleteService(svc.h) && GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE) {
        error = L"cannot delete service: " + ErrorString(GetLastError());
        return false;
    }
    SERVICE_STATUS ss{};
    if (ControlService(svc.h, SERVICE_CONTROL_STOP, &ss)) Say(L"Stopping the running helper...");
    if (!WaitForStopped(svc.h, 20'000)) {
        error = L"the service did not stop within 20 s";
        return false;
    }
    return true;
}

void DeleteTree(const std::wstring& dir) {
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            std::wstring n = fd.cFileName;
            if (n == L"." || n == L"..") continue;
            std::wstring p = dir + L"\\" + n;
            // Never follow junctions/symlinks out of our tree.
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
                DeleteTree(p);
            else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                RemoveDirectoryW(p.c_str());
            else
                DeleteFileW(p.c_str());
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    RemoveDirectoryW(dir.c_str());
}

// --- opt-in object-access auditing ("Kernel Object" subcategory) -------------------
// Machine-wide, so it is only changed on request and the previous value is restored.
constexpr GUID kKernelObjectSubcategory = {
    0x0cce921f, 0x69ae, 0x11d9, {0xbe, 0xd3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}};

std::wstring AuditBackupPath() { return ProgramDataRoot() + L"\\audit-previous.txt"; }

bool EnableSecurityPrivilege() {
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &raw))
        return false;
    UniqueHandle tok(raw);
    TOKEN_PRIVILEGES tp{1};
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    return LookupPrivilegeValueW(nullptr, SE_SECURITY_NAME, &tp.Privileges[0].Luid) &&
           AdjustTokenPrivileges(tok.get(), FALSE, &tp, 0, nullptr, nullptr) &&
           GetLastError() == ERROR_SUCCESS;
}

bool SetKernelObjectAuditing(ULONG value, std::wstring& error) {
    AUDIT_POLICY_INFORMATION info{};
    info.AuditSubCategoryGuid = kKernelObjectSubcategory;
    info.AuditingInformation = value == 0 ? POLICY_AUDIT_EVENT_NONE : value;
    if (!EnableSecurityPrivilege() || !AuditSetSystemPolicy(&info, 1)) {
        error = L"cannot change the audit policy: " + ErrorString(GetLastError());
        return false;
    }
    return true;
}

bool EnableAuditing(std::wstring& error) {
    PAUDIT_POLICY_INFORMATION cur = nullptr;
    EnableSecurityPrivilege();
    if (!AuditQuerySystemPolicy(&kKernelObjectSubcategory, 1, &cur)) {
        error = L"cannot read the audit policy: " + ErrorString(GetLastError());
        return false;
    }
    ULONG previous = cur->AuditingInformation;
    AuditFree(cur);
    // Remember the original value once (do not overwrite it on a second register).
    if (GetFileAttributesW(AuditBackupPath().c_str()) == INVALID_FILE_ATTRIBUTES) {
        FILE* f = nullptr;
        if (_wfopen_s(&f, AuditBackupPath().c_str(), L"w") == 0 && f) {
            fwprintf(f, L"%lu\n", previous);
            fclose(f);
        }
    }
    return SetKernelObjectAuditing(POLICY_AUDIT_EVENT_SUCCESS | POLICY_AUDIT_EVENT_FAILURE, error);
}

// Restores the value saved by EnableAuditing, if any. Returns true if it did.
bool RestoreAuditing() {
    FILE* f = nullptr;
    if (_wfopen_s(&f, AuditBackupPath().c_str(), L"r") != 0 || !f) return false;
    unsigned long previous = 0;
    int n = fwscanf_s(f, L"%lu", &previous);
    fclose(f);
    std::wstring err;
    if (n == 1 && SetKernelObjectAuditing(previous, err)) {
        DeleteFileW(AuditBackupPath().c_str());
        return true;
    }
    fwprintf(stderr, L"warning: could not restore the audit policy: %s\n", err.c_str());
    return false;
}

bool AddPipeTrigger(SC_HANDLE svc, std::wstring& error) {
    // Data item: the pipe name without the \\.\pipe\ prefix.
    std::wstring pipe = std::wstring(kPipeName).substr(wcslen(L"\\\\.\\pipe\\"));
    SERVICE_TRIGGER_SPECIFIC_DATA_ITEM data{};
    data.dwDataType = SERVICE_TRIGGER_DATA_TYPE_STRING;
    data.cbData = static_cast<DWORD>((pipe.size() + 1) * sizeof(wchar_t));
    data.pData = reinterpret_cast<PBYTE>(pipe.data());

    GUID subtype = kNamedPipeEventGuid;
    SERVICE_TRIGGER trigger{};
    trigger.dwTriggerType = SERVICE_TRIGGER_TYPE_NETWORK_ENDPOINT;
    trigger.dwAction = SERVICE_TRIGGER_ACTION_SERVICE_START;
    trigger.pTriggerSubtype = &subtype;
    trigger.cDataItems = 1;
    trigger.pDataItems = &data;

    SERVICE_TRIGGER_INFO info{};
    info.cTriggers = 1;
    info.pTriggers = &trigger;
    if (!ChangeServiceConfig2W(svc, SERVICE_CONFIG_TRIGGER_INFO, &info)) {
        error = L"cannot add the named-pipe start trigger: " + ErrorString(GetLastError());
        return false;
    }
    return true;
}

}  // namespace

int PortableRegister(bool audit) {
    if (!IsElevatedAdmin())
        return Fail(L"`register` must be run from an elevated (Administrator) terminal.");

    std::wstring srcService = FindBinary(kServiceExe, L"service");
    std::wstring srcHost = FindBinary(kHostExe, L"securehost");
    if (srcService.empty() || srcHost.empty())
        return Fail(std::wstring(L"cannot find ") + (srcService.empty() ? kServiceExe : kHostExe) +
                    L" next to this program.");

    ScHandle scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)};
    if (!scm) return Fail(L"cannot open the service manager: " + ErrorString(GetLastError()));
    std::wstring err;
    if (!RemoveService(scm.h, err)) return Fail(L"removing the previous registration: " + err);

    // Stage binaries where standard users cannot replace them.
    if (!EnsureSecureDir(ProgramDataRoot(), kAdminDirSddl, err) ||
        !EnsureSecureDir(BinDir(), kAdminDirSddl, err) ||
        !EnsureSecureDir(LogsDir(), kAdminDirSddl, err) ||
        !EnsureSecureDir(DataDir(), kSystemDirSddl, err))
        return Fail(err);
    std::wstring dstService = BinDir() + L"\\" + kServiceExe;
    std::wstring dstHost = BinDir() + L"\\" + kHostExe;
    if (!CopyFileW(srcService.c_str(), dstService.c_str(), FALSE) ||
        !CopyFileW(srcHost.c_str(), dstHost.c_str(), FALSE))
        return Fail(L"cannot stage binaries: " + ErrorString(GetLastError()));
    Say(L"Staged binaries in " + BinDir());

    std::wstring binPath = L"\"" + dstService + L"\" --service";
    ScHandle svc{CreateServiceW(scm.h, kServiceName, L"Less Secure Desktop (on demand)",
                                SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS,
                                SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                                SERVICE_ERROR_NORMAL, binPath.c_str(), nullptr, nullptr, nullptr,
                                nullptr /* LocalSystem */, nullptr)};
    if (!svc) return Fail(L"cannot register the service: " + ErrorString(GetLastError()));
    SERVICE_DESCRIPTIONW desc{const_cast<LPWSTR>(
        L"On-demand SYSTEM helper for the Less Secure Desktop demo. Started automatically "
        L"when an app asks for a secure login; exits when idle. Remove with "
        L"`LsdService.exe unregister`.")};
    ChangeServiceConfig2W(svc.h, SERVICE_CONFIG_DESCRIPTION, &desc);
    if (!AddPipeTrigger(svc.h, err)) {
        ScHandle del{OpenServiceW(scm.h, kServiceName, DELETE)};
        if (del) DeleteService(del.h);
        return Fail(err);
    }

    if (audit) {
        if (!EnableAuditing(err)) return Fail(err);
        Say(L"Enabled 'Kernel Object' auditing so open attempts on the secure prompt are logged");
        Say(L"(the previous setting is restored by `unregister`).");
    }
    Say(L"Registered. Nothing is running: the helper starts automatically when an app asks");
    Say(L"for a secure login, and exits again after it has been idle.");
    Say(L"Logs: " + LogsDir());
    return 0;
}

int PortableUnregister(bool purge) {
    if (!IsElevatedAdmin())
        return Fail(L"`unregister` must be run from an elevated (Administrator) terminal.");
    ScHandle scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!scm) return Fail(L"cannot open the service manager: " + ErrorString(GetLastError()));
    std::wstring err;
    if (!RemoveService(scm.h, err)) return Fail(err);
    DeleteTree(BinDir());
    if (RestoreAuditing()) Say(L"Restored the previous 'Kernel Object' audit setting.");
    if (purge) {
        DeleteTree(ProgramDataRoot());
        Say(L"Unregistered; removed " + ProgramDataRoot() + L" (logs and secrets).");
    } else {
        Say(L"Unregistered; staged binaries removed. Logs and secrets are kept in " +
            ProgramDataRoot() + L" (use `unregister --purge` to delete them).");
    }
    return 0;
}

int PortableStatus() {
    ScHandle scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    ScHandle svc{scm ? OpenServiceW(scm.h, kServiceName, SERVICE_QUERY_STATUS) : nullptr};
    if (!svc) {
        Say(L"Not registered.");
        return 1;
    }
    SERVICE_STATUS_PROCESS st{};
    QueryState(svc.h, st);
    if (st.dwCurrentState == SERVICE_RUNNING)
        Say(L"Registered; the helper is running right now (pid " +
            std::to_wstring(st.dwProcessId) + L").");
    else if (st.dwCurrentState == SERVICE_STOPPED)
        Say(L"Registered; idle (nothing running).");
    else
        Say(L"Registered; state " + std::to_wstring(st.dwCurrentState) + L".");
    return 0;
}

}  // namespace lsd
