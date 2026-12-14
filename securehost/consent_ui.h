// The UAC-style credential prompt shown on the secure desktop.
#pragma once

#include <windows.h>
#include <functional>
#include <string>

#include "protocol.h"
#include "secure_desktop.h"
#include "ui_resources.h"

namespace lsd {

struct ConsentOutcome {
    AuthStatus status = AuthStatus::Error;
    std::wstring detail;
};

// Sends a password to the service and blocks for its verdict. Runs on a worker
// thread; must return promptly (with ok = 0) once `abort` is signalled.
using PasswordCheck = std::function<PasswordVerdict(const std::wstring& password, HANDLE abort)>;

// Must be called on a thread already attached to `desk` (SetThreadDesktop). Builds
// the prompt over a dimmed copy of `backdrop`, starts the desktop-switch monitor,
// switches the screen to `desk`, and runs until the user is verified, declines,
// runs out of attempts, the prompt times out, cancelEvent is signalled, Windows
// takes the screen (lock / Ctrl+Alt+Del -> Cancelled), or another program switches
// the screen away (-> tamper warning, then Tampered once the user dismisses it).
// servicePid: the broker's process, which legitimately holds a handle to us.
ConsentOutcome RunConsentUi(const ShowPrompt& prompt, const ScreenShot& backdrop,
                            HANDLE cancelEvent, const SecureDesktop& desk, DWORD servicePid,
                            const PasswordCheck& checkPassword);

}  // namespace lsd
