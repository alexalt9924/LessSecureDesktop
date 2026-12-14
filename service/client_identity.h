// Who is on the other end of a pipe connection — taken from the kernel, never from the message.
#pragma once

#include <windows.h>
#include <string>

namespace lsd {

struct ClientIdentity {
    ULONG pid = 0;
    ULONG session = 0;
    std::wstring imagePath;  // full path of the client executable
    std::wstring userSid;
    std::wstring userName;
    std::wstring domain;
    DWORD integrityRid = 0;  // SECURITY_MANDATORY_*_RID
    std::wstring publisher;  // verified Authenticode signer of imagePath; empty = unknown
    std::wstring Describe() const;
};

// Requires the client to have connected with at least SECURITY_IDENTIFICATION.
bool IdentifyPipeClient(HANDLE pipe, ClientIdentity& out, std::wstring& error);

const wchar_t* IntegrityName(DWORD rid);

// Subject name of the certificate that validly signs `path` (embedded signature
// only, no network revocation checks), or "" if unsigned / invalid.
std::wstring VerifiedPublisher(const std::wstring& path);

}  // namespace lsd
