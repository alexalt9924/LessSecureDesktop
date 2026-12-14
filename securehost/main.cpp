// LsdSecureHost — runs as SYSTEM in the user's session for the duration of one
// prompt: creates a fresh secure desktop, shows the prompt, reports the answer and
// exits when the service closes the channel.
//
// Started only by LsdService:  LsdSecureHost.exe --channel <handle> --log <dir>
// The channel handle is the inherited client end of a private SYSTEM-only pipe.

#include <windows.h>
#include <shellapi.h>
#include <thread>

#include "consent_ui.h"
#include "log.h"
#include "pipe.h"
#include "secure_desktop.h"
#include "tamper_guard.h"
#include "win_util.h"

namespace {

using namespace lsd;

// Asks the service to verify a password; blocks for the verdict. The service does
// the actual LogonUser check — this process never decides on its own.
PasswordVerdict CheckWithService(HANDLE channel, uint64_t requestId, const std::wstring& password,
                                 HANDLE abort) {
    PasswordVerdict v{};
    v.requestId = requestId;
    CheckPassword req{};
    req.requestId = requestId;
    CopyFixed(req.password, password);
    bool ok = WriteStruct(channel, MsgType::CheckPassword, req, 5'000, abort);
    SecureZeroMemory(&req, sizeof(req));
    Message msg;
    // Generous timeout: the service deliberately delays after wrong passwords.
    if (!ok || !ReadMessage(channel, msg, 30'000, abort) || msg.type != MsgType::PasswordVerdict ||
        !msg.As(v) || v.requestId != requestId) {
        CopyFixed(v.detail, L"The password could not be checked.");
        v.ok = 0;
        v.attemptsLeft = 0;
    }
    return v;
}

// Shows one prompt on its own thread (a thread can only switch desktops before it
// owns windows), and always returns the screen to Default afterwards.
PromptResult RunPrompt(SecureDesktop& desk, HANDLE channel, DWORD servicePid, const ShowPrompt& prompt,
                       HANDLE cancel) {
    PromptResult result{};
    result.requestId = prompt.requestId;
    ConsentOutcome outcome;

    // This thread is still on the user's desktop: photograph it for the backdrop.
    ScreenShot shot = CaptureVirtualScreen();
    if (!shot.valid()) LSD_WARN(L"Could not capture the desktop; using a plain backdrop.");

    PasswordCheck check = [&](const std::wstring& pwd, HANDLE abort) {
        return CheckWithService(channel, prompt.requestId, pwd, abort);
    };
    std::thread ui([&] {
        if (!SetThreadDesktop(desk.handle())) {
            outcome = {AuthStatus::Error, L"SetThreadDesktop: " + ErrorString(GetLastError())};
            return;
        }
        outcome = RunConsentUi(prompt, shot, cancel, desk, servicePid, check);
    });
    ui.join();
    SecureZeroMemory(shot.bgra.data(), shot.bgra.size());

    if (!desk.ReturnToDefault()) {
        LSD_WARN(L"Could not switch back to Default yet (%s); will wait for Windows' secure "
                 L"screen to close.", ErrorString(GetLastError()).c_str());
        result.screenPending = 1;
    }
    result.status = outcome.status;
    CopyFixed(result.detail, outcome.detail);
    LSD_INFO(L"Request %llu finished: %s — %s", prompt.requestId, ToString(outcome.status),
             outcome.detail.c_str());
    return result;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR, int) {
    HANDLE channel = nullptr;
    std::wstring logDir;
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    for (int i = 1; argv && i + 1 < argc; ++i) {
        if (_wcsicmp(argv[i], L"--channel") == 0)
            channel = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(_wcstoui64(argv[++i], nullptr, 10)));
        else if (_wcsicmp(argv[i], L"--log") == 0)
            logDir = argv[++i];
    }
    LocalFree(argv);

    LogInit(L"host", false, logDir.empty() ? L"" : logDir + L"\\host.log");
    DWORD session = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    LSD_INFO(L"=== LsdSecureHost starting (pid %lu, session %lu) ===", GetCurrentProcessId(), session);

    if (!IsRunningAsSystem()) {
        LSD_ERROR(L"Must run as SYSTEM (started by LsdService). Exiting.");
        return 3;
    }
    // Whatever happens, never leave the user stuck on our (empty) desktop.
    SetUnhandledExceptionFilter([](EXCEPTION_POINTERS*) -> LONG {
        SecureDesktop::EmergencyReturn();
        return EXCEPTION_CONTINUE_SEARCH;
    });
    HardenProcess();
    // Audit opens of this process (reported only if Kernel Object auditing is on).
    std::wstring auditErr;
    if (!EnableSecurityPrivilege() || !AuditOwnProcess(auditErr))
        LSD_WARN(L"Process audit SACL not applied: %s", auditErr.c_str());
    if (!channel || GetFileType(channel) != FILE_TYPE_PIPE) {
        LSD_ERROR(L"No valid --channel handle; this program is started by LsdService only.");
        return 3;
    }

    // Abort any prompt immediately if the service process goes away.
    ULONG servicePid = 0;
    GetNamedPipeServerProcessId(channel, &servicePid);
    UniqueHandle service(OpenProcess(SYNCHRONIZE, FALSE, servicePid));
    if (!service) {
        LSD_ERROR(L"Cannot open the service process %lu: %s", servicePid,
                  ErrorString(GetLastError()).c_str());
        return 3;
    }

    SecureDesktop desk;
    std::wstring err;
    if (!desk.Create(err)) {
        LSD_ERROR(L"Cannot create the secure desktop: %s", err.c_str());
        return 4;
    }

    HostHello hello{GetCurrentProcessId(), session};
    if (!WriteStruct(channel, MsgType::HostHello, hello, 5'000, service.get())) {
        LSD_ERROR(L"Handshake failed: %s", ErrorString(GetLastError()).c_str());
        return 5;
    }

    for (;;) {
        Message msg;
        if (!ReadMessage(channel, msg, INFINITE, service.get())) {
            LSD_INFO(L"Channel closed (%s); exiting.", ErrorString(GetLastError()).c_str());
            break;
        }
        ShowPrompt prompt{};
        if (msg.type != MsgType::ShowPrompt || !msg.As(prompt)) {
            LSD_WARN(L"Ignoring unexpected message type %u", static_cast<unsigned>(msg.type));
            continue;
        }
        LSD_INFO(L"Request %llu: prompt for %s\\%s from pid %lu", prompt.requestId,
                 FromFixed(prompt.domain).c_str(), FromFixed(prompt.userName).c_str(),
                 prompt.clientPid);
        PromptResult result = RunPrompt(desk, channel, servicePid, prompt, service.get());
        bool sent = WriteStruct(channel, MsgType::PromptResult, result, 5'000, service.get());
        if (!sent) LSD_ERROR(L"Cannot send the result: %s", ErrorString(GetLastError()).c_str());
        if (result.screenPending) desk.WaitAndReturnToDefault();
        if (!sent) break;
    }
    CloseHandle(channel);
    return 0;
}
