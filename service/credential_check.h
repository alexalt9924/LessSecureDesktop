// Verifies a password against the requesting user's Windows account.
#pragma once

#include <string>

#include "client_identity.h"

namespace lsd {

// True if `password` is the Windows password of exactly the account in `who`
// (the logon token's SID must match who.userSid). `detail` is a user-facing
// explanation on failure. Note: failures count towards the account lockout policy.
bool VerifyWindowsPassword(const ClientIdentity& who, const wchar_t* password,
                           std::wstring& detail);

}  // namespace lsd
