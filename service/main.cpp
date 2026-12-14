// LsdService — the on-demand SYSTEM broker, and the portable installer for it.
//
//   LsdService.exe register | unregister [--purge] | status   (portable lifecycle)
//   LsdService.exe --console    run the broker in this console (development; as SYSTEM
//                               via PsExec it also shows real prompts)
//   LsdService.exe --service    entry point used by the Service Control Manager. Started
//                               by the named-pipe trigger; exits after kIdleExitMs idle.

#include <windows.h>
#include <cstdio>
#include <cwchar>
#include <fcntl.h>
#include <io.h>
#include <memory>

#include "auth_broker.h"
#include "host_manager.h"
#include "log.h"
#include "paths.h"
#include "pipe_server.h"
#include "portable.h"
#include "secret_store.h"
#include "win_util.h"

namespace {

using namespace lsd;

constexpr wchar_t kHostExe[] = L"LsdSecureHost.exe";
constexpr ULONGLONG kIdleExitMs = 30'000;
HANDLE g_stop = nullptr;

// Runs the broker until g_stop is set or, if idleExitMs != 0, until no client has
// been connected for that long. onRunning is called once the pipe is listening.
int RunBroker(ULONGLONG idleExitMs, void (*onRunning)()) {
    std::unique_ptr<HostLauncher> hosts;
    std::unique_ptr<SecretStore> store;
    if (IsRunningAsSystem()) {
        std::wstring err;
        if (!EnsureSecureDir(ProgramDataRoot(), kAdminDirSddl, err) ||
            !EnsureSecureDir(LogsDir(), kAdminDirSddl, err) ||
            !EnsureSecureDir(DataDir(), kSystemDirSddl, err)) {
            LSD_ERROR(L"Cannot prepare %s: %s", ProgramDataRoot().c_str(), err.c_str());
            return 1;
        }
        std::wstring hostExe = SelfDir() + L"\\" + kHostExe;
        if (GetFileAttributesW(hostExe.c_str()) == INVALID_FILE_ATTRIBUTES)
            hostExe = SelfDir() + L"\\..\\securehost\\" + kHostExe;  // dev build tree
        hosts = std::make_unique<HostLauncher>();
        if (!hosts->Init(hostExe, LogsDir())) return 1;
        store = std::make_unique<SecretStore>(DataDir() + L"\\secrets.dat");
    } else {
        LSD_WARN(L"Not running as SYSTEM: the secure desktop is disabled and requests are "
                 L"auto-approved by the development stub.");
    }

    AuthBroker broker(hosts.get(), store.get());
    PipeServer server(broker);
    if (!server.Start()) return 1;
    if (onRunning) onRunning();

    while (WaitForSingleObject(g_stop, 1000) == WAIT_TIMEOUT) {
        if (idleExitMs && server.IdleMs() >= idleExitMs) {
            LSD_INFO(L"Idle for %llu s; exiting until the next request.", idleExitMs / 1000);
            break;
        }
    }
    LSD_INFO(L"Stopping...");
    if (hosts) hosts->CancelAll();
    server.Stop();
    LSD_INFO(L"Stopped.");
    return 0;
}

// ---- console mode -----------------------------------------------------------
BOOL WINAPI CtrlHandler(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT || type == CTRL_CLOSE_EVENT) {
        SetEvent(g_stop);
        return TRUE;
    }
    return FALSE;
}

int RunConsole() {
    LogInit(L"service", true, L"");
    LSD_INFO(L"LsdService console mode, running as %s%s", CurrentUserSid().c_str(),
             IsRunningAsSystem() ? L" (SYSTEM)" : L"");
    UniqueHandle stop(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    g_stop = stop.get();
    SetConsoleCtrlHandler(CtrlHandler, TRUE);
    return RunBroker(0, [] { LSD_INFO(L"Ready. Press Ctrl+C to stop."); });
}

// ---- service mode -----------------------------------------------------------
SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
SERVICE_STATUS g_status{};

void ReportStatus(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHint = 0) {
    static DWORD checkpoint = 1;
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = exitCode;
    g_status.dwWaitHint = waitHint;
    g_status.dwControlsAccepted =
        state == SERVICE_START_PENDING ? 0 : SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_status.dwCheckPoint =
        (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : checkpoint++;
    SetServiceStatus(g_statusHandle, &g_status);
}

DWORD WINAPI ServiceHandler(DWORD control, DWORD, LPVOID, LPVOID) {
    switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        ReportStatus(SERVICE_STOP_PENDING, NO_ERROR, 15'000);
        SetEvent(g_stop);
        return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
    g_statusHandle = RegisterServiceCtrlHandlerExW(kServiceName, ServiceHandler, nullptr);
    if (!g_statusHandle) return;
    ReportStatus(SERVICE_START_PENDING, NO_ERROR, 10'000);

    std::wstring err;
    bool logsOk = EnsureSecureDir(ProgramDataRoot(), kAdminDirSddl, err) &&
                  EnsureSecureDir(LogsDir(), kAdminDirSddl, err);
    LogInit(L"service", false, logsOk ? LogsDir() + L"\\service.log" : L"");
    LSD_INFO(L"=== LsdService started on demand (pid %lu) ===", GetCurrentProcessId());

    UniqueHandle stop(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    g_stop = stop.get();
    int rc = RunBroker(kIdleExitMs, [] { ReportStatus(SERVICE_RUNNING); });
    ReportStatus(SERVICE_STOPPED, rc == 0 ? NO_ERROR : ERROR_SERVICE_SPECIFIC_ERROR);
}

int RunService() {
    SERVICE_TABLE_ENTRYW table[] = {{const_cast<LPWSTR>(kServiceName), ServiceMain},
                                    {nullptr, nullptr}};
    return StartServiceCtrlDispatcherW(table) ? 0 : 1;
}

int Usage() {
    fwprintf(stderr,
             L"Less Secure Desktop (daemonless)\n\n"
             L"  LsdService.exe register [--audit]     one-time setup (admin terminal); nothing\n"
             L"                                        runs until an app asks for a login.\n"
             L"                                        --audit also logs open attempts on the\n"
             L"                                        prompt (machine-wide audit setting)\n"
             L"  LsdService.exe unregister [--purge]   remove it; --purge also deletes logs and\n"
             L"                                        secrets\n"
             L"  LsdService.exe status                 registered? running right now?\n"
             L"  LsdService.exe --console              run the broker in this console (dev)\n");
    return 2;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) return Usage();
    std::wstring cmd = argv[1];
    if (cmd == L"--service") return RunService();
    if (cmd == L"--console") return RunConsole();

    _setmode(_fileno(stdout), _O_U8TEXT);
    _setmode(_fileno(stderr), _O_U8TEXT);
    bool purge = argc >= 3 && _wcsicmp(argv[2], L"--purge") == 0;
    bool audit = argc >= 3 && _wcsicmp(argv[2], L"--audit") == 0;
    if (cmd == L"register") return PortableRegister(audit);
    if (cmd == L"unregister") return PortableUnregister(purge);
    if (cmd == L"status") return PortableStatus();
    return Usage();
}
