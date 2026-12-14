#include "host_manager.h"

#include <bcrypt.h>
#include <vector>

#include "log.h"
#include "pipe.h"
#include "sddl_util.h"

namespace lsd {
namespace {

constexpr DWORD kHelloTimeoutMs = 10'000;
constexpr DWORD kRetireGraceMs = 3'000;

}  // namespace

bool HostLauncher::Init(const std::wstring& hostExe, const std::wstring& logDir) {
    hostExe_ = hostExe;
    logDir_ = logDir;
    if (GetFileAttributesW(hostExe_.c_str()) == INVALID_FILE_ATTRIBUTES) {
        LSD_ERROR(L"Secure host not found at %s", hostExe_.c_str());
        return false;
    }
    return true;
}

void HostLauncher::CancelAll() {
    std::lock_guard lock(mu_);
    stopping_ = true;
    for (auto& h : active_) SetEvent(h->dead.get());
}

PromptOutcome HostLauncher::RunPrompt(ULONG session, const ShowPrompt& prompt,
                                      const PasswordChecker& checker, PromptResult& result,
                                      bool& passwordVerified, std::wstring& error) {
    passwordVerified = false;
    auto host = Launch(session, error);
    if (!host) return PromptOutcome::LaunchFailed;
    {
        std::lock_guard lock(mu_);
        if (stopping_) {
            Retire(*host);
            error = L"the service is stopping";
            return PromptOutcome::Interrupted;
        }
        active_.insert(host);
    }

    PromptOutcome outcome = PromptOutcome::Interrupted;
    if (!WriteStruct(host->channel.get(), MsgType::ShowPrompt, prompt, 5'000, host->dead.get())) {
        error = L"cannot reach the secure desktop host: " + ErrorString(GetLastError());
    } else {
        // Abort if the host process dies or we are cancelled; both are "interrupted".
        for (;;) {
            Message msg;
            if (!ReadMessage(host->channel.get(), msg, prompt.timeoutMs + 15'000, host->dead.get())) {
                DWORD err = GetLastError();
                error = err == ERROR_CANCELLED ? L"the prompt was cancelled"
                        : err == ERROR_TIMEOUT ? L"the secure desktop host stopped responding"
                                               : L"the secure desktop host died (" +
                                                     ErrorString(err) + L")";
                break;
            }
            if (msg.type == MsgType::PromptResult && msg.As(result) &&
                result.requestId == prompt.requestId) {
                outcome = PromptOutcome::Answered;
                break;
            }
            CheckPassword check{};
            if (msg.type == MsgType::CheckPassword && msg.As(check) &&
                check.requestId == prompt.requestId) {
                check.password[ARRAYSIZE(check.password) - 1] = L'\0';
                PasswordVerdict verdict = checker(check.password);
                SecureZeroMemory(&check, sizeof(check));
                SecureZeroMemory(msg.payload.data(), msg.payload.size());
                verdict.requestId = prompt.requestId;
                if (verdict.ok) passwordVerified = true;
                if (!WriteStruct(host->channel.get(), MsgType::PasswordVerdict, verdict, 5'000,
                                 host->dead.get())) {
                    error = L"cannot answer the secure desktop host: " +
                            ErrorString(GetLastError());
                    break;
                }
                continue;
            }
            SecureZeroMemory(msg.payload.data(), msg.payload.size());
            LSD_WARN(L"Host %lu sent unexpected message type %u", host->pid,
                     static_cast<unsigned>(msg.type));
        }
    }

    {
        std::lock_guard lock(mu_);
        active_.erase(host);
    }
    Retire(*host, outcome == PromptOutcome::Answered && result.screenPending);
    return outcome;
}

void HostLauncher::Retire(HostInstance& host, bool screenPending) {
    SetEvent(host.dead.get());
    CancelIoEx(host.channel.get(), nullptr);
    DisconnectNamedPipe(host.channel.get());  // host sees a broken pipe and exits
    if (screenPending) {
        // Windows' lock screen is up. Killing the host now would strand the user on an
        // empty desktop when they unlock; it exits by itself once it has switched back.
        LSD_INFO(L"Host pid %lu is waiting to give the screen back after unlock; leaving it running.",
                 host.pid);
        return;
    }
    if (WaitForSingleObject(host.process.get(), kRetireGraceMs) != WAIT_OBJECT_0) {
        LSD_WARN(L"Host pid %lu did not exit in time; terminating it", host.pid);
        TerminateProcess(host.process.get(), 1);
        WaitForSingleObject(host.process.get(), kRetireGraceMs);
    }
    DWORD code = 0;
    GetExitCodeProcess(host.process.get(), &code);
    LSD_INFO(L"Secure host pid %lu exited (code %lu)", host.pid, code);
}

std::shared_ptr<HostInstance> HostLauncher::Launch(ULONG session, std::wstring& error) {
    auto fail = [&](const std::wstring& what) -> std::shared_ptr<HostInstance> {
        error = what + L": " + ErrorString(GetLastError());
        LSD_ERROR(L"Host launch failed: %s", error.c_str());
        return nullptr;
    };

    // 1. Private pipe: random name, SYSTEM-only DACL, single instance, connected
    //    immediately by us so nobody else can ever open it.
    BYTE rnd[16];
    BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    std::wstring name = L"\\\\.\\pipe\\LessSecureDesktop-host-" + ToHex(rnd, sizeof(rnd));
    SddlAttributes sa(L"D:P(A;;GA;;;SY)");
    auto host = std::make_shared<HostInstance>();
    host->session = session;
    host->dead.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    host->channel.reset(CreateNamedPipeW(
        name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 4096,
        4096, 0, sa.get()));
    if (!host->channel) return fail(L"cannot create host channel");
    SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
    UniqueHandle clientEnd(CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, &inherit,
                                       OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr));
    if (!clientEnd) return fail(L"cannot open host channel");
    {
        OVERLAPPED ov{};
        UniqueHandle ev(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        ov.hEvent = ev.get();
        if (!ConnectNamedPipe(host->channel.get(), &ov) && GetLastError() != ERROR_PIPE_CONNECTED)
            return fail(L"host channel connect failed");
    }

    // 2. SYSTEM primary token moved into the user's session.
    HANDLE rawSelf = nullptr, rawTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &rawSelf))
        return fail(L"OpenProcessToken");
    UniqueHandle selfTok(rawSelf);
    if (!DuplicateTokenEx(selfTok.get(), MAXIMUM_ALLOWED, nullptr, SecurityIdentification,
                          TokenPrimary, &rawTok))
        return fail(L"DuplicateTokenEx");
    UniqueHandle tok(rawTok);
    DWORD sessionId = session;
    if (!SetTokenInformation(tok.get(), TokenSessionId, &sessionId, sizeof(sessionId)))
        return fail(L"SetTokenInformation(TokenSessionId) (needs SYSTEM)");

    // 3. Launch, inheriting only the channel handle.
    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
    std::vector<BYTE> attrBuf(attrSize);
    auto* attrs = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
    InitializeProcThreadAttributeList(attrs, 1, 0, &attrSize);
    HANDLE inheritList[] = {clientEnd.get()};
    UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inheritList,
                              sizeof(inheritList), nullptr, nullptr);

    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    wchar_t desktop[] = L"WinSta0\\Default";
    si.StartupInfo.lpDesktop = desktop;
    si.lpAttributeList = attrs;
    std::wstring cmd = L"\"" + hostExe_ + L"\" --channel " +
                       std::to_wstring(reinterpret_cast<ULONG_PTR>(clientEnd.get())) +
                       L" --log \"" + logDir_ + L"\"";
    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessAsUserW(tok.get(), hostExe_.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                                   EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr,
                                   &si.StartupInfo, &pi);
    DWORD launchErr = GetLastError();
    DeleteProcThreadAttributeList(attrs);
    if (!ok) {
        SetLastError(launchErr);
        return fail(L"CreateProcessAsUser(" + hostExe_ + L")");
    }
    CloseHandle(pi.hThread);
    host->process.reset(pi.hProcess);
    host->pid = pi.dwProcessId;
    clientEnd.reset();  // only the host holds the client end now

    // 4. The host must say hello from the process we launched.
    Message msg;
    HostHello hello{};
    if (!ReadMessage(host->channel.get(), msg, kHelloTimeoutMs, host->process.get()) ||
        msg.type != MsgType::HostHello || !msg.As(hello) || hello.pid != host->pid) {
        error = L"the secure desktop host did not start correctly";
        LSD_ERROR(L"Host pid %lu failed its handshake (%s)", host->pid,
                  ErrorString(GetLastError()).c_str());
        TerminateProcess(host->process.get(), 1);
        return nullptr;
    }
    LSD_INFO(L"Secure host pid %lu started in session %lu", host->pid, hello.session);
    return host;
}

}  // namespace lsd
