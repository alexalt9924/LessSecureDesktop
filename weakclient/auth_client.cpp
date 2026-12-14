#include "auth_client.h"

#include "paths.h"
#include "pipe.h"
#include "win_util.h"

namespace lsd {
namespace {

// Includes the time Windows needs to start the on-demand service.
constexpr DWORD kConnectTimeoutMs = 15'000;
constexpr DWORD kSendTimeoutMs = 5'000;
// The prompt itself times out after 2 minutes; allow slack on top.
constexpr DWORD kReplyTimeoutMs = kPromptTimeoutMs + 60'000;
// A connection that breaks this soon was most likely caught by the service's idle exit.
constexpr ULONGLONG kRetryWindowMs = 3'000;

AuthResult Fail(AuthStatus s, const std::wstring& detail) { return {s, detail, L""}; }

struct ScHandle {
    SC_HANDLE h = nullptr;
    ~ScHandle() { if (h) CloseServiceHandle(h); }
};

// The pipe name is free whenever the service is idle, so anyone could create it.
// Only trust it if it is served by the registered LessSecureDesktop service: same
// process id, running as LocalSystem, from the protected bin folder.
bool IsGenuineService(HANDLE pipe, std::wstring& why) {
    ULONG serverPid = 0;
    if (!GetNamedPipeServerProcessId(pipe, &serverPid)) {
        why = L"cannot identify the pipe server: " + ErrorString(GetLastError());
        return false;
    }
    ScHandle scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    ScHandle svc{scm.h ? OpenServiceW(scm.h, kServiceName, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)
                       : nullptr};
    if (!svc.h) {
        why = L"the Less Secure Desktop service is not registered (run `LsdService.exe register` "
              L"as administrator), yet something is serving its pipe";
        return false;
    }
    SERVICE_STATUS_PROCESS st{};
    DWORD needed = 0;
    if (!QueryServiceStatusEx(svc.h, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&st),
                              sizeof(st), &needed) ||
        st.dwProcessId != serverPid) {
        why = L"the pipe is served by pid " + std::to_wstring(serverPid) +
              L", which is not the Less Secure Desktop service (pid " +
              std::to_wstring(st.dwProcessId) + L")";
        return false;
    }
    BYTE buf[8192];
    auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buf);
    if (!QueryServiceConfigW(svc.h, cfg, sizeof(buf), &needed)) {
        why = L"cannot read the service configuration: " + ErrorString(GetLastError());
        return false;
    }
    std::wstring account = cfg->lpServiceStartName ? cfg->lpServiceStartName : L"";
    std::wstring binary = cfg->lpBinaryPathName ? cfg->lpBinaryPathName : L"";
    std::wstring expected = L"\"" + BinDir() + L"\\LsdService.exe\"";
    if (_wcsicmp(account.c_str(), L"LocalSystem") != 0 ||
        _wcsnicmp(binary.c_str(), expected.c_str(), expected.size()) != 0) {
        why = L"the registered service is not configured as expected (" + account + L", " +
              binary + L")";
        return false;
    }
    return true;
}

}  // namespace

AuthResult RequestSecureLogin(const std::wstring& reason, const std::wstring& secretName,
                              bool allowDevServer) {
    for (int attempt = 0;; ++attempt) {
        const ULONGLONG started = GetTickCount64();
        UniqueHandle pipe = ConnectToServicePipe(kConnectTimeoutMs);
        if (!pipe) {
            DWORD err = GetLastError();
            return Fail(AuthStatus::Error,
                        err == ERROR_FILE_NOT_FOUND
                            ? L"The Less Secure Desktop service did not start. Is it registered? "
                              L"(LsdService.exe register, as administrator)"
                            : L"Cannot connect to the service: " + ErrorString(err));
        }

        // Make sure we are talking to the real service before sending anything
        // (--dev skips this so a broker started with LsdService --console works).
        if (!allowDevServer) {
            std::wstring why;
            if (!IsGenuineService(pipe.get(), why))
                return Fail(AuthStatus::Error, L"Refusing to talk to the pipe server: " + why + L".");
        }

        AuthRequest req{};
        CopyFixed(req.reason, reason);
        CopyFixed(req.secretName, secretName);
        Message msg;
        AuthResponse resp{};
        bool sent = WriteStruct(pipe.get(), MsgType::AuthRequest, req, kSendTimeoutMs);
        bool got = sent && ReadMessage(pipe.get(), msg, kReplyTimeoutMs) &&
                   msg.type == MsgType::AuthResponse && msg.As(resp);
        if (!got) {
            DWORD err = GetLastError();
            // The service may have been exiting for idleness just as we connected:
            // it will be restarted by our next open attempt.
            if (attempt == 0 && GetTickCount64() - started < kRetryWindowMs) continue;
            return Fail(AuthStatus::Error, L"No valid answer from the service: " + ErrorString(err));
        }

        AuthResult out{resp.status, FromFixed(resp.detail),
                       resp.status == AuthStatus::Ok ? FromFixed(resp.secretHex) : L""};
        SecureZeroMemory(&resp, sizeof(resp));
        SecureZeroMemory(msg.payload.data(), msg.payload.size());
        return out;
    }
}

}  // namespace lsd
