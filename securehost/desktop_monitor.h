// Watches the input desktop while a prompt is showing.
//
// A time-critical thread polls the input desktop about every millisecond. If it
// stops being our secure desktop:
//  * to Winlogon / Screen-saver (lock, Ctrl+Alt+Del, secure screen saver) or to a
//    desktop we cannot open (session disconnected): that is Windows itself, so the
//    prompt is cancelled and we do not fight it;
//  * to any other desktop (e.g. a program calling SwitchDesktop(Default) to show a
//    fake prompt): that is tampering. The screen is switched straight back and the
//    window is told so it can warn the user. It keeps fighting repeated switches.
#pragma once

#include <windows.h>
#include <atomic>
#include <string>
#include <thread>

#include "secure_desktop.h"

namespace lsd {

struct DesktopSwitchEvent {
    bool benign = false;     // Windows' own secure desktop / session change -> cancel
    std::wstring toDesktop;  // where the screen went ("" if unknown)
    double detectMs = 0;     // upper bound: time since we last saw our desktop as input
    double reclaimMs = 0;    // how long switching back took
    bool reclaimed = false;
    std::wstring suspect;    // best guess at the program behind it (top window there)
};

class DesktopMonitor {
public:
    // Posts `msg` with LPARAM = new DesktopSwitchEvent* (receiver deletes it) to `notify`.
    DesktopMonitor(const SecureDesktop& desk, HWND notify, UINT msg);
    ~DesktopMonitor();
    // Starts watching once our desktop has been seen as the input desktop.
    void Start();
    // Stops treating switches as events (call before switching back ourselves).
    void Stop();

private:
    void Run();

    const SecureDesktop& desk_;
    HWND notify_;
    UINT msg_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

}  // namespace lsd
