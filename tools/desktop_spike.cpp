// DesktopSpike — milestone 1 feasibility test.
//
// Run as SYSTEM in the interactive session:   PsExec64 -s -i <session> DesktopSpike.exe
//
// 1. Creates "LessSecureDesktop" with DACL D:P(A;;GA;;;SY) (SYSTEM only).
// 2. Creates a window on it and switches the screen to it.
// 3. A 1 ms poll thread watches the input desktop; if anything switches away it
//    logs the detection latency and switches straight back.
//    Press T in the window to simulate an attacker switching to Default.
// 4. Esc / Enter / click "Done" / 20 s timeout ends the test; a watchdog always
//    returns the screen to Default after 30 s no matter what.
// Results are written to spike.log next to the exe.

#include <windows.h>
#include <sddl.h>
#include <timeapi.h>
#include <atomic>
#include <cstdio>
#include <cwchar>
#include <string>

namespace {

constexpr wchar_t kDesktopName[] = L"LessSecureDesktop";
FILE* g_log = nullptr;
HDESK g_secure = nullptr;
HDESK g_default = nullptr;
std::atomic<bool> g_stop{false};
std::atomic<LONGLONG> g_tamperAt{0};
std::atomic<int> g_detections{0};
std::wstring g_lastEvent = L"No desktop switches detected yet.";
CRITICAL_SECTION g_eventLock;
HWND g_wnd = nullptr;
LARGE_INTEGER g_freq;

double NowMs() {
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return 1000.0 * static_cast<double>(t.QuadPart) / static_cast<double>(g_freq.QuadPart);
}

void Log(const wchar_t* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    wchar_t buf[1024];
    vswprintf_s(buf, fmt, ap);
    va_end(ap);
    SYSTEMTIME st;
    GetLocalTime(&st);
    if (g_log) {
        fwprintf(g_log, L"[%02u:%02u:%02u.%03u] %s\n", st.wHour, st.wMinute, st.wSecond,
                 st.wMilliseconds, buf);
        fflush(g_log);
    }
    wprintf(L"%s\n", buf);
}

std::wstring InputDesktopName() {
    HDESK h = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!h) return L"<no access: " + std::to_wstring(GetLastError()) + L">";
    wchar_t name[256] = {};
    DWORD needed = 0;
    GetUserObjectInformationW(h, UOI_NAME, name, sizeof(name), &needed);
    CloseDesktop(h);
    return name;
}

std::wstring WhoAmI() {
    HANDLE tok = nullptr;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
    BYTE buf[256];
    DWORD len = 0;
    std::wstring out = L"?";
    if (GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &len)) {
        LPWSTR sid = nullptr;
        ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf)->User.Sid, &sid);
        out = sid ? sid : L"?";
        LocalFree(sid);
    }
    CloseHandle(tok);
    DWORD session = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    return out + L" in session " + std::to_wstring(session);
}

// --- Detector: tight poll of the input desktop -----------------------------
DWORD WINAPI MonitorThread(LPVOID) {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    bool wasOurs = false;
    while (!g_stop.load()) {
        std::wstring name = InputDesktopName();
        bool ours = (name == kDesktopName);
        if (wasOurs && !ours) {
            double detected = NowMs();
            LONGLONG t0 = g_tamperAt.exchange(0);
            double latency = t0 ? detected - 1000.0 * static_cast<double>(t0) /
                                                 static_cast<double>(g_freq.QuadPart)
                                : -1.0;
            BOOL back = SwitchDesktop(g_secure);
            double restored = NowMs();
            ++g_detections;
            wchar_t msg[256];
            if (latency >= 0)
                swprintf_s(msg, L"Switch to '%s' detected %.2f ms after it happened; "
                                L"took the screen back in %.2f ms more (%s).",
                           name.c_str(), latency, restored - detected, back ? L"ok" : L"FAILED");
            else
                swprintf_s(msg, L"External switch to '%s' detected; took the screen back "
                                L"in %.2f ms (%s).",
                           name.c_str(), restored - detected, back ? L"ok" : L"FAILED");
            Log(L"TAMPER: %s", msg);
            EnterCriticalSection(&g_eventLock);
            g_lastEvent = msg;
            LeaveCriticalSection(&g_eventLock);
            if (g_wnd) InvalidateRect(g_wnd, nullptr, TRUE);
            ours = back != FALSE;
        }
        wasOurs = ours;
        Sleep(1);
    }
    return 0;
}

// --- Simulated attacker: switch to Default from another thread --------------
DWORD WINAPI AttackThread(LPVOID) {
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    g_tamperAt = t.QuadPart;
    BOOL ok = SwitchDesktop(g_default);
    Log(L"Simulated attacker SwitchDesktop(Default) -> %s (err %lu)", ok ? L"ok" : L"failed",
        ok ? 0 : GetLastError());
    return 0;
}

// --- Watchdog: never leave the user stranded ---------------------------------
DWORD WINAPI WatchdogThread(LPVOID) {
    Sleep(30000);
    Log(L"WATCHDOG: 30 s elapsed, forcing the screen back to Default.");
    g_stop = true;
    SwitchDesktop(g_default);
    ExitProcess(2);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_KEYDOWN:
        if (wp == VK_ESCAPE || wp == VK_RETURN) { Log(L"Input OK: key %#x received.", (unsigned)wp); DestroyWindow(hwnd); }
        else if (wp == 'T') { Log(L"Input OK: T pressed, simulating tamper."); CloseHandle(CreateThread(nullptr, 0, AttackThread, nullptr, 0, nullptr)); }
        return 0;
    case WM_LBUTTONDOWN:
        Log(L"Input OK: mouse click received.");
        DestroyWindow(hwnd);
        return 0;
    case WM_TIMER:
        Log(L"20 s timeout reached.");
        DestroyWindow(hwnd);
        return 0;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        HBRUSH bg = CreateSolidBrush(RGB(0, 51, 102));
        FillRect(dc, &rc, bg);
        DeleteObject(bg);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(255, 255, 255));
        HFONT big = CreateFontW(-40, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0,
                                CLEARTYPE_QUALITY, 0, L"Segoe UI");
        HFONT small = CreateFontW(-22, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0,
                                  CLEARTYPE_QUALITY, 0, L"Segoe UI");
        HGDIOBJ old = SelectObject(dc, big);
        RECT r = rc;
        r.top = rc.bottom / 3;
        DrawTextW(dc, L"Less Secure Desktop — spike test", -1, &r, DT_CENTER | DT_SINGLELINE);
        SelectObject(dc, small);
        r.top += 80;
        std::wstring info = L"Running as " + WhoAmI() +
            L"\n\nPress T to simulate an attacker switching desktops."
            L"\nPress Esc / Enter or click anywhere to finish (auto-closes in 20 s).\n\n";
        EnterCriticalSection(&g_eventLock);
        info += g_lastEvent;
        LeaveCriticalSection(&g_eventLock);
        DrawTextW(dc, info.c_str(), -1, &r, DT_CENTER);
        SelectObject(dc, old);
        DeleteObject(big);
        DeleteObject(small);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

DWORD WINAPI UiThread(LPVOID) {
    // A thread may only change desktop before it owns any windows or hooks.
    if (!SetThreadDesktop(g_secure)) {
        Log(L"FAIL: SetThreadDesktop -> %lu", GetLastError());
        return 1;
    }
    WNDCLASSW wc = {};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = L"LsdSpikeWindow";
    RegisterClassW(&wc);
    int w = GetSystemMetrics(SM_CXSCREEN), h = GetSystemMetrics(SM_CYSCREEN);
    g_wnd = CreateWindowExW(WS_EX_TOPMOST, wc.lpszClassName, L"LSD spike", WS_POPUP | WS_VISIBLE,
                            0, 0, w, h, nullptr, nullptr, wc.hInstance, nullptr);
    if (!g_wnd) {
        Log(L"FAIL: CreateWindowEx -> %lu", GetLastError());
        return 1;
    }
    Log(L"Window created on the secure desktop (%dx%d).", w, h);

    if (!SwitchDesktop(g_secure)) {
        Log(L"FAIL: SwitchDesktop(secure) -> %lu", GetLastError());
        DestroyWindow(g_wnd);
        return 1;
    }
    Log(L"Switched to secure desktop. Input desktop is now '%s'.", InputDesktopName().c_str());
    SetForegroundWindow(g_wnd);
    SetFocus(g_wnd);
    SetTimer(g_wnd, 1, 20000, nullptr);

    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    g_wnd = nullptr;
    return 0;
}

}  // namespace

int wmain() {
    QueryPerformanceFrequency(&g_freq);
    InitializeCriticalSection(&g_eventLock);

    wchar_t path[MAX_PATH];
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring logPath = path;
    logPath = logPath.substr(0, logPath.find_last_of(L'\\') + 1) + L"spike.log";
    _wfopen_s(&g_log, logPath.c_str(), L"w, ccs=UTF-8");

    Log(L"DesktopSpike starting as %s", WhoAmI().c_str());
    Log(L"Current input desktop: '%s'", InputDesktopName().c_str());

    g_default = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_SWITCHDESKTOP);
    if (!g_default) {
        Log(L"FAIL: OpenDesktop(Default) -> %lu", GetLastError());
        return 1;
    }

    SECURITY_ATTRIBUTES sa = {sizeof(sa), nullptr, FALSE};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)", SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr)) {
        Log(L"FAIL: SDDL -> %lu", GetLastError());
        return 1;
    }
    g_secure = CreateDesktopW(kDesktopName, nullptr, nullptr, 0, GENERIC_ALL, &sa);
    LocalFree(sa.lpSecurityDescriptor);
    if (!g_secure) {
        Log(L"FAIL: CreateDesktop -> %lu", GetLastError());
        return 1;
    }
    Log(L"Created desktop '%s' with DACL D:P(A;;GA;;;SY).", kDesktopName);

    CloseHandle(CreateThread(nullptr, 0, WatchdogThread, nullptr, 0, nullptr));
    timeBeginPeriod(1);
    HANDLE mon = CreateThread(nullptr, 0, MonitorThread, nullptr, 0, nullptr);
    HANDLE ui = CreateThread(nullptr, 0, UiThread, nullptr, 0, nullptr);
    WaitForSingleObject(ui, INFINITE);
    DWORD uiExit = 1;
    GetExitCodeThread(ui, &uiExit);
    CloseHandle(ui);

    g_stop = true;
    WaitForSingleObject(mon, 2000);
    CloseHandle(mon);
    timeEndPeriod(1);

    BOOL back = SwitchDesktop(g_default);
    Log(L"Switched back to Default -> %s. Input desktop is now '%s'.", back ? L"ok" : L"FAILED",
        InputDesktopName().c_str());
    Log(L"Tamper detections: %d", g_detections.load());
    Log(uiExit == 0 ? L"RESULT: PASS (desktop rendered; see input lines above)"
                    : L"RESULT: FAIL");
    CloseDesktop(g_secure);
    CloseDesktop(g_default);
    if (g_log) fclose(g_log);
    return static_cast<int>(uiExit);
}
