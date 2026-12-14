#include "pipe_server.h"

#include "client_identity.h"
#include "log.h"
#include "pipe.h"
#include "sddl_util.h"

namespace lsd {
namespace {

constexpr DWORD kRequestReadTimeoutMs = 10'000;
constexpr DWORD kWriteTimeoutMs = 10'000;

}  // namespace

HANDLE PipeServer::CreateInstance(bool first) {
    SddlAttributes sa(ServicePipeSddl());
    if (!sa.ok()) {
        LSD_ERROR(L"Bad pipe SDDL: %s", ErrorString(sa.error()).c_str());
        return INVALID_HANDLE_VALUE;
    }
    DWORD openMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    // FIRST_PIPE_INSTANCE: if anyone else already created this pipe name we fail
    // instead of silently joining their pipe (anti-squatting).
    if (first) openMode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    return CreateNamedPipeW(kPipeName, openMode,
                            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
                                PIPE_REJECT_REMOTE_CLIENTS,
                            PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, sa.get());
}

bool PipeServer::Start() {
    stop_.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    HANDLE first = CreateInstance(true);
    if (first == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        LSD_ERROR(L"Cannot create %s: %s%s", kPipeName, ErrorString(err).c_str(),
                  err == ERROR_ACCESS_DENIED
                      ? L" — another process already owns this pipe name (is the service "
                        L"already running?)"
                      : L"");
        return false;
    }
    LSD_INFO(L"Listening on %s", kPipeName);
    acceptThread_ = std::thread(&PipeServer::AcceptLoop, this, first);
    return true;
}

void PipeServer::Stop() {
    if (!stop_) return;
    SetEvent(stop_.get());
    if (acceptThread_.joinable()) acceptThread_.join();
    std::unique_lock lock(mu_);
    idle_.wait(lock, [this] { return activeClients_ == 0; });
}

ULONGLONG PipeServer::IdleMs() {
    std::lock_guard lock(mu_);
    return activeClients_ > 0 ? 0 : GetTickCount64() - lastActivity_;
}

void PipeServer::AcceptLoop(HANDLE firstInstance) {
    UniqueHandle ev(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    HANDLE pipe = firstInstance;
    while (pipe != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov{};
        ov.hEvent = ev.get();
        ResetEvent(ev.get());
        bool connected = ConnectNamedPipe(pipe, &ov) != FALSE;
        DWORD err = GetLastError();
        if (!connected && err == ERROR_IO_PENDING) {
            HANDLE waits[2] = {ev.get(), stop_.get()};
            if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &ov);
                DWORD ignored;
                GetOverlappedResult(pipe, &ov, &ignored, TRUE);
                CloseHandle(pipe);
                return;
            }
            DWORD ignored;
            connected = GetOverlappedResult(pipe, &ov, &ignored, FALSE) != FALSE;
        } else if (!connected && err == ERROR_PIPE_CONNECTED) {
            connected = true;  // client raced in between Create and Connect
        }

        if (connected) {
            {
                std::lock_guard lock(mu_);
                ++activeClients_;
            }
            std::thread(&PipeServer::HandleClient, this, pipe).detach();
        } else {
            LSD_WARN(L"ConnectNamedPipe failed: %s", ErrorString(GetLastError()).c_str());
            CloseHandle(pipe);
        }

        if (WaitForSingleObject(stop_.get(), 0) == WAIT_OBJECT_0) return;
        pipe = CreateInstance(false);
        if (pipe == INVALID_HANDLE_VALUE)
            LSD_ERROR(L"Cannot create next pipe instance: %s",
                      ErrorString(GetLastError()).c_str());
    }
}

void PipeServer::HandleClient(HANDLE rawPipe) {
    UniqueHandle pipe(rawPipe);
    struct Done {
        PipeServer* s;
        ~Done() {
            std::lock_guard lock(s->mu_);
            s->lastActivity_ = GetTickCount64();
            if (--s->activeClients_ == 0) s->idle_.notify_all();
        }
    } done{this};

    ClientIdentity who;
    std::wstring err;
    if (!IdentifyPipeClient(pipe.get(), who, err)) {
        LSD_WARN(L"Rejected client: %s", err.c_str());
        return;
    }
    LSD_INFO(L"Client connected: %s", who.Describe().c_str());

    Message msg;
    AuthRequest req{};
    if (!ReadMessage(pipe.get(), msg, kRequestReadTimeoutMs, stop_.get())) {
        LSD_WARN(L"No request from pid %lu: %s", who.pid, ErrorString(GetLastError()).c_str());
        return;
    }
    AuthResponse resp{};
    if (msg.type != MsgType::AuthRequest || !msg.As(req)) {
        resp.status = AuthStatus::Error;
        CopyFixed(resp.detail, L"Malformed request.");
    } else {
        resp = broker_.Authenticate(who, req, stop_.get());
    }

    LSD_INFO(L"Result for pid %lu: %s — %s", who.pid, ToString(resp.status),
             FromFixed(resp.detail).c_str());
    if (!WriteStruct(pipe.get(), MsgType::AuthResponse, resp, kWriteTimeoutMs, stop_.get()))
        LSD_WARN(L"Could not send result to pid %lu: %s", who.pid,
                 ErrorString(GetLastError()).c_str());
    SecureZeroMemory(&resp, sizeof(resp));

    // Give the client a moment to read before we tear the pipe down: wait for it
    // to close its end (the read then fails with ERROR_BROKEN_PIPE).
    Message ignored;
    ReadMessage(pipe.get(), ignored, 2000, stop_.get());
    DisconnectNamedPipe(pipe.get());
}

}  // namespace lsd
