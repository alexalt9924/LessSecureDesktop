// WeakClient's only privileged operation: ask LsdService for a secure login.
#pragma once

#include <string>

#include "protocol.h"

namespace lsd {

struct AuthResult {
    AuthStatus status = AuthStatus::Error;
    std::wstring detail;
    std::wstring secretHex;
};

// Blocks until the service answers (the user may take a while on the prompt).
// allowDevServer: accept a broker that is not running in session 0, i.e. one
// started with LsdService --console during development.
AuthResult RequestSecureLogin(const std::wstring& reason, const std::wstring& secretName,
                              bool allowDevServer);

}  // namespace lsd
