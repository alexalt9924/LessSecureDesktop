#include "desktop_monitor.h"

#include <timeapi.h>

#include "log.h"
#include "win_util.h"

namespace lsd {
namespace {

double NowMs() {
    static LARGE_INTEGER freq = [] {
        LARGE_INTEGER f;
        QueryPerformanceFrequency(&f);
        return f;
    }();
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return 1000.0 * static_cast<double>(t.QuadPart) / static_cast<double>(freq.QuadPart);
}

std::wstring DesktopName(HDESK d) {
    wchar_t name[256] = {};
    DWORD needed = 0;
    GetUserObjectInformationW(d, UOI_NAME, name, sizeof(name), &needed);
    return name;
}

std::wstring ImageOfPid(DWORD pid) {
    UniqueHandle p(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    wchar_t path[MAX_PATH * 2];
    DWORD len = ARRAYSIZE(path);
    if (!p || !QueryFullProcessImageNameW(p.get(), 0, path, &len)) return L"pid " + std::to_wstring(pid);
    std::wstring s(path, len);
    return s.substr(s.find_last_of(L'\\') + 1) + L" (pid " + std::to_wstring(pid) + L")";
}

// Best guess at who is behind the switch: the topmost visible window on the desktop
// the screen was switched to, skipping the shell.
std::wstring TopWindowOwner(HDESK desk) {
    struct Ctx { std::wstring found; } ctx;
    EnumDesktopWindows(desk, [](HWND w, LPARAM lp) -> BOOL {
        auto* c = reinterpret_cast<Ctx*>(lp);
        if (!IsWindowVisible(w)) return TRUE;
        wchar_t cls[64] = {};
        GetClassNameW(w, cls, ARRAYSIZE(cls));
        if (!wcscmp(cls, L"Shell_TrayWnd") || !wcscmp(cls, L"Progman") ||
            !wcscmp(cls, L"WorkerW") || !wcscmp(cls, L"Shell_SecondaryTrayWnd"))
            return TRUE;
        RECT r;
        if (!GetWindowRect(w, &r) || r.right - r.left < 50 || r.bottom - r.top < 50) return TRUE;
        DWORD pid = 0;
        GetWindowThreadProcessId(w, &pid);
        wchar_t title[128] = {};
        GetWindowTextW(w, title, ARRAYSIZE(title));
        c->found = ImageOfPid(pid) + (title[0] ? L", window \"" + std::wstring(title) + L"\"" : L"");
        return FALSE;  // z-order: the first match is the topmost
    }, reinterpret_cast<LPARAM>(&ctx));
    return ctx.found;
}

}  // namespace

DesktopMonitor::DesktopMonitor(const SecureDesktop& desk, HWND notify, UINT msg)
    : desk_(desk), notify_(notify), msg_(msg) {}

DesktopMonitor::~DesktopMonitor() { Stop(); }

void DesktopMonitor::Start() {
    if (thread_.joinable()) return;
    stop_ = false;
    thread_ = std::thread(&DesktopMonitor::Run, this);
}

void DesktopMonitor::Stop() {
    stop_ = true;
    if (thread_.joinable()) thread_.join();
}

void DesktopMonitor::Run() {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    timeBeginPeriod(1);
    bool armed = false;     // only after we have seen our own desktop as input
    bool reported = false;  // one event per incident; reset once the screen is ours again
    double lastOurs = NowMs();
    const std::wstring& ours = desk_.name();

    while (!stop_) {
        // Cheapest possible check on the hot path: read-only open + name.
        HDESK input = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
        std::wstring name = input ? DesktopName(input) : L"";
        double now = NowMs();
        if (name == ours) {
            armed = true;
            reported = false;
            lastOurs = now;
        } else if (armed && reported) {
            desk_.SwitchToSecure();  // still away: keep trying to take it back, quietly
        } else if (armed) {
            reported = true;
            auto* ev = new DesktopSwitchEvent;
            ev->toDesktop = name;
            ev->detectMs = now - lastOurs;
            ev->benign = name.empty() || _wcsicmp(name.c_str(), L"Winlogon") == 0 ||
                         _wcsicmp(name.c_str(), L"Screen-saver") == 0;
            if (ev->benign) {
                armed = false;  // Windows owns the screen now; don't fight it
                LSD_INFO(L"Input desktop changed to '%s' (Windows); cancelling the prompt.",
                         name.empty() ? L"<unavailable>" : name.c_str());
            } else {
                // Take the screen back first, investigate second.
                ev->reclaimed = desk_.SwitchToSecure();
                ev->reclaimMs = NowMs() - now;
                lastOurs = NowMs();
                // Now investigate, with enumeration rights, off the hot path.
                if (HDESK other = OpenDesktopW(name.c_str(), 0, FALSE, DESKTOP_READOBJECTS | DESKTOP_ENUMERATE)) {
                    ev->suspect = TopWindowOwner(other);
                    CloseDesktop(other);
                }
                LSD_WARN(L"TAMPER: input desktop switched to '%s' (detected within %.2f ms); "
                         L"reclaimed=%d in %.2f ms; top window there: %s",
                         name.c_str(), ev->detectMs, ev->reclaimed, ev->reclaimMs,
                         ev->suspect.empty() ? L"none" : ev->suspect.c_str());
            }
            if (!PostMessageW(notify_, msg_, 0, reinterpret_cast<LPARAM>(ev))) delete ev;
        }
        if (input) CloseDesktop(input);
        Sleep(1);
    }
    timeEndPeriod(1);
}

}  // namespace lsd
