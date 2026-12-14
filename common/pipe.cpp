#include "pipe.h"

namespace lsd {
namespace {

// Transfers exactly len bytes, or fails. Works on overlapped handles.
bool IoExact(HANDLE pipe, bool write, void* buf, DWORD len, DWORD timeoutMs, HANDLE cancel) {
    auto* p = static_cast<uint8_t*>(buf);
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    UniqueHandle ev(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!ev) return false;

    while (len > 0) {
        OVERLAPPED ov{};
        ov.hEvent = ev.get();
        ResetEvent(ev.get());
        DWORD done = 0;
        BOOL ok = write ? WriteFile(pipe, p, len, &done, &ov) : ReadFile(pipe, p, len, &done, &ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) {
                SetLastError(err);
                return false;
            }
            ULONGLONG now = GetTickCount64();
            DWORD wait = timeoutMs == INFINITE ? INFINITE
                         : now >= deadline     ? 0
                                               : static_cast<DWORD>(deadline - now);
            HANDLE handles[2] = {ev.get(), cancel};
            DWORD r = WaitForMultipleObjects(cancel ? 2 : 1, handles, FALSE, wait);
            if (r != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &ov);
                GetOverlappedResult(pipe, &ov, &done, TRUE);
                SetLastError(r == WAIT_TIMEOUT ? ERROR_TIMEOUT : ERROR_CANCELLED);
                return false;
            }
            if (!GetOverlappedResult(pipe, &ov, &done, FALSE)) return false;
        }
        if (done == 0) {
            SetLastError(ERROR_BROKEN_PIPE);
            return false;
        }
        p += done;
        len -= done;
    }
    return true;
}

}  // namespace

bool WriteMessage(HANDLE pipe, MsgType type, const void* payload, uint32_t size,
                  DWORD timeoutMs, HANDLE cancelEvent) {
    if (size > kMaxPayload) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }
    std::vector<uint8_t> buf(sizeof(MsgHeader) + size);
    MsgHeader hdr{kMagic, kProtocolVersion, static_cast<uint16_t>(type), size};
    std::memcpy(buf.data(), &hdr, sizeof(hdr));
    if (size) std::memcpy(buf.data() + sizeof(hdr), payload, size);
    return IoExact(pipe, true, buf.data(), static_cast<DWORD>(buf.size()), timeoutMs, cancelEvent);
}

bool ReadMessage(HANDLE pipe, Message& out, DWORD timeoutMs, HANDLE cancelEvent) {
    MsgHeader hdr{};
    if (!IoExact(pipe, false, &hdr, sizeof(hdr), timeoutMs, cancelEvent)) return false;
    if (hdr.magic != kMagic || hdr.version != kProtocolVersion || hdr.size > kMaxPayload) {
        SetLastError(ERROR_INVALID_DATA);
        return false;
    }
    out.type = static_cast<MsgType>(hdr.type);
    out.payload.resize(hdr.size);
    if (hdr.size == 0) return true;
    return IoExact(pipe, false, out.payload.data(), hdr.size, timeoutMs, cancelEvent);
}

UniqueHandle ConnectToServicePipe(DWORD timeoutMs) {
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    for (;;) {
        HANDLE h = CreateFileW(kPipeName, GENERIC_READ | FILE_WRITE_DATA, 0, nullptr,
                               OPEN_EXISTING,
                               FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT |
                                   SECURITY_IDENTIFICATION,
                               nullptr);
        if (h != INVALID_HANDLE_VALUE) return UniqueHandle(h);
        DWORD err = GetLastError();
        ULONGLONG now = GetTickCount64();
        if (now >= deadline) {
            SetLastError(err);
            return {};
        }
        if (err == ERROR_PIPE_BUSY) {
            WaitNamedPipeW(kPipeName, static_cast<DWORD>(deadline - now));
        } else if (err == ERROR_FILE_NOT_FOUND) {
            // Daemonless: our open attempt fires the service's named-pipe trigger;
            // give the Service Control Manager a moment to start it, then retry.
            Sleep(100);
        } else {
            SetLastError(err);
            return {};
        }
    }
}

bool GetServerSession(HANDLE pipe, ULONG& session) {
    return GetNamedPipeServerSessionId(pipe, &session) != FALSE;
}

}  // namespace lsd
