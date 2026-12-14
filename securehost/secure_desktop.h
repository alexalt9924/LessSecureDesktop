// The secure desktop for one prompt: created with a random name and a DACL that
// admits only SYSTEM, and destroyed when the host exits.
//
// A random name means nobody can pre-create "our" desktop with a weaker DACL and
// have us reuse it, and nobody can guess the name to wait for it.
#pragma once

#include <windows.h>
#include <string>

namespace lsd {

class SecureDesktop {
public:
    ~SecureDesktop();
    bool Create(std::wstring& error);

    HDESK handle() const { return secure_; }
    const std::wstring& name() const { return name_; }
    bool SwitchToSecure() const { return SwitchDesktop(secure_) != FALSE; }
    bool SwitchToDefault() const { return SwitchDesktop(default_) != FALSE; }
    bool IsInputDesktop() const { return InputDesktopName() == name_; }
    // Switches to Default and confirms it took. Fails while Windows' own secure
    // screen (lock / Ctrl+Alt+Del) is up.
    bool ReturnToDefault() const;
    // Waits until the screen can be given back (e.g. the user unlocked, and Windows
    // returned to *our* desktop), then switches to Default. Returns when the user is
    // no longer on our desktop. Never leave the user stranded on an empty desktop.
    void WaitAndReturnToDefault() const;
    // Last-resort: called from the crash handler.
    static void EmergencyReturn();

    // Name of the desktop currently receiving input, or "" if it cannot be opened.
    static std::wstring InputDesktopName();

private:
    std::wstring name_;
    HDESK secure_ = nullptr;
    HDESK default_ = nullptr;
};

}  // namespace lsd
