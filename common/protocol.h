// Wire protocol shared by WeakClient <-> LsdService (and later LsdService <-> LsdSecureHost).
//
// Every message is a fixed header followed by a payload of exactly header.size bytes.
// Payloads are plain fixed-size structs; strings are NUL-padded UTF-16 arrays and
// are always re-terminated by the receiver before use.
#pragma once

#include <cstdint>

namespace lsd {

inline constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\LessSecureDesktop";
inline constexpr wchar_t kServiceName[] = L"LessSecureDesktop";
inline constexpr uint32_t kMagic = 0x4C534450;  // 'LSDP'
inline constexpr uint16_t kProtocolVersion = 1;
inline constexpr uint32_t kMaxPayload = 64 * 1024;

// Prompt timeout shown to the user; the service waits a little longer than this.
inline constexpr uint32_t kPromptTimeoutMs = 2 * 60 * 1000;

enum class MsgType : uint16_t {
    AuthRequest = 1,   // client -> service
    AuthResponse = 2,  // service -> client

    // Private service <-> secure host channel (inherited pipe handle, SYSTEM only).
    HostHello = 10,        // host -> service, once at startup
    ShowPrompt = 11,       // service -> host
    PromptResult = 12,     // host -> service
    CheckPassword = 13,    // host -> service, each time the user submits a password
    PasswordVerdict = 14,  // service -> host
};

// Wrong passwords allowed per prompt before it is denied.
inline constexpr uint32_t kMaxPasswordAttempts = 5;

enum class AuthStatus : uint32_t {
    Ok = 0,        // user authenticated; secretHex is filled in
    Denied = 1,    // user clicked No or failed the password too many times
    Cancelled = 2, // prompt cancelled (session lock, logoff, service stop)
    Tampered = 3,  // the secure desktop was interfered with; nothing released
    Busy = 4,      // another prompt is already showing in this session
    Timeout = 5,   // nobody answered the prompt in time
    Error = 6,     // internal error; see detail
};

#pragma pack(push, 1)
struct MsgHeader {
    uint32_t magic;
    uint16_t version;
    uint16_t type;  // MsgType
    uint32_t size;  // payload bytes that follow
};

struct AuthRequest {
    wchar_t reason[256];     // shown on the prompt, e.g. "Unlock the demo vault"
    wchar_t secretName[64];  // which of the user's secrets; empty = "default"
};

struct AuthResponse {
    AuthStatus status;
    wchar_t detail[256];     // human-readable explanation
    wchar_t secretHex[130];  // 64-byte max secret as hex + NUL, only when status == Ok
};

struct HostHello {
    uint32_t pid;
    uint32_t session;
};

struct ShowPrompt {
    uint64_t requestId;
    uint32_t clientPid;
    uint32_t timeoutMs;
    wchar_t userName[128];
    wchar_t domain[128];
    wchar_t userSid[96];     // for the user's theme, accent colour and account picture
    wchar_t appPath[520];
    wchar_t publisher[128];  // Authenticode signer of appPath; empty = unknown
    wchar_t reason[256];
    wchar_t secretName[64];
};

struct PromptResult {
    uint64_t requestId;
    AuthStatus status;
    wchar_t detail[256];
    // 1 = the host could not give the screen back yet (Windows' lock screen is up);
    // it stays alive until it can, and must not be terminated meanwhile.
    uint32_t screenPending;
};

struct CheckPassword {
    uint64_t requestId;
    wchar_t password[256];
};

struct PasswordVerdict {
    uint64_t requestId;
    uint32_t ok;            // 1 = correct password
    uint32_t attemptsLeft;  // 0 with ok == 0 means the prompt must end as Denied
    wchar_t detail[128];
};
#pragma pack(pop)

const wchar_t* ToString(AuthStatus s);

}  // namespace lsd
