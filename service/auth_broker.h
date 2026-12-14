// Decides the outcome of an authentication request.
//
// Service (SYSTEM): a fresh LsdSecureHost shows the prompt on a secure desktop in the
// caller's session, and secrets come from the persisted SecretStore.
// Development (LsdService --console as a normal admin): a stub auto-approves and
// secrets live in memory only.
#pragma once

#include <windows.h>
#include <atomic>
#include <map>
#include <mutex>
#include <set>
#include <string>

#include "client_identity.h"
#include "host_manager.h"
#include "protocol.h"
#include "secret_store.h"

namespace lsd {

class AuthBroker {
public:
    // Either both or neither of hosts/store are given.
    AuthBroker(HostLauncher* hosts, SecretStore* store) : hosts_(hosts), store_(store) {}

    // Blocks until the request is decided. cancelEvent is signalled on service stop.
    AuthResponse Authenticate(const ClientIdentity& client, const AuthRequest& request,
                              HANDLE cancelEvent);

private:
    std::wstring SecretFor(const std::wstring& userSid, const std::wstring& name,
                           std::wstring& error);

    HostLauncher* hosts_;
    SecretStore* store_;
    std::atomic<uint64_t> nextRequestId_{1};
    std::mutex mu_;
    std::set<ULONG> activeSessions_;                // one prompt per session at a time
    std::map<std::wstring, std::wstring> devSecrets_;  // dev stub only
};

}  // namespace lsd
