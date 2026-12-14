// Framed message I/O over overlapped named-pipe handles, with timeouts and cancellation.
#pragma once

#include <windows.h>
#include <cstdint>
#include <cstring>
#include <vector>

#include "protocol.h"
#include "win_util.h"

namespace lsd {

struct Message {
    MsgType type{};
    std::vector<uint8_t> payload;

    // True if the payload is exactly one T; copies it into out.
    template <typename T>
    bool As(T& out) const {
        if (payload.size() != sizeof(T)) return false;
        std::memcpy(&out, payload.data(), sizeof(T));
        return true;
    }
};

// Both return false on error, timeout (ERROR_TIMEOUT) or cancel (ERROR_CANCELLED);
// GetLastError() says which. cancelEvent may be nullptr.
bool WriteMessage(HANDLE pipe, MsgType type, const void* payload, uint32_t size,
                  DWORD timeoutMs, HANDLE cancelEvent = nullptr);
bool ReadMessage(HANDLE pipe, Message& out, DWORD timeoutMs, HANDLE cancelEvent = nullptr);

template <typename T>
bool WriteStruct(HANDLE pipe, MsgType type, const T& value, DWORD timeoutMs,
                 HANDLE cancelEvent = nullptr) {
    return WriteMessage(pipe, type, &value, sizeof(T), timeoutMs, cancelEvent);
}

// Client side: connects to \\.\pipe\LessSecureDesktop. Opens with read +
// FILE_WRITE_DATA only (what the pipe DACL grants users) and identification-level
// impersonation, so the service can read our identity but never act as us.
UniqueHandle ConnectToServicePipe(DWORD timeoutMs);

// Session id of the process serving the pipe. The real service always runs in
// session 0, where ordinary users cannot start processes, so a server in any
// other session is an impostor (or a developer running --console).
bool GetServerSession(HANDLE pipe, ULONG& session);

}  // namespace lsd
