// TamperTest — simulates attacks on a Less Secure Desktop prompt, for testing.
// Run it while a prompt is open. [--wait <ms>] delays the attack (default 3000).
//
//   --switch <delayMs> [--repeat n] [--interval ms] [--fake-prompt]
//       Switch the screen back to the Default desktop (what malware does to show a
//       fake password prompt); --fake-prompt first puts a fake window there.
//   --open-desktop [--hold ms]
//       Find the secure desktop by name and try to open it with full access.
//       Expected: access denied for anything but SYSTEM; as SYSTEM, the handle scan
//       (and audit log, if enabled) reports it.
//   --open-host [--hold ms]
//       Enable SeDebugPrivilege if we have it and open LsdSecureHost.exe with
//       memory read/write rights. Expected: denied without SeDebug; with it (admin),
//       the handle scan reports it.
//   --inject-window [--hold ms]
//       (SYSTEM only, e.g. via PsExec -s -i) put a window on the secure desktop.
//       Expected: the window audit reports it.

#include <windows.h>
#include <cstdio>
#include <cwchar>
#include <fcntl.h>
#include <io.h>
#include <string>
#include <tlhelp32.h>

namespace {

double NowMs() {
    LARGE_INTEGER f, t;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t);
    return 1000.0 * static_cast<double>(t.QuadPart) / static_cast<double>(f.QuadPart);
}

std::wstring InputDesktop() {
    HDESK h = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!h) return L"<cannot open input desktop: " + std::to_wstring(GetLastError()) + L">";
    wchar_t n[256] = {};
    DWORD need = 0;
    GetUserObjectInformationW(h, UOI_NAME, n, sizeof(n), &need);
    CloseDesktop(h);
    return n;
}

HWND MakeFakePrompt() {
    WNDCLASSW wc{};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hbrBackground = CreateSolidBrush(RGB(196, 43, 28));
    wc.lpszClassName = L"TamperTestFakePrompt";
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(WS_EX_TOPMOST, wc.lpszClassName,
                             L"FAKE password prompt (TamperTest)", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             200, 200, 600, 300, nullptr, nullptr, wc.hInstance, nullptr);
    UpdateWindow(w);
    return w;
}

void Pump(DWORD ms) {
    ULONGLONG end = GetTickCount64() + ms;
    while (GetTickCount64() < end) {
        MSG m;
        while (PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        Sleep(10);
    }
}

std::wstring FindSecureDesktop() {
    std::wstring found;
    EnumDesktopsW(GetProcessWindowStation(), [](LPWSTR name, LPARAM lp) -> BOOL {
        if (wcsncmp(name, L"LessSecureDesktop-", 18) == 0) {
            *reinterpret_cast<std::wstring*>(lp) = name;
            return FALSE;
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&found));
    return found;
}

DWORD FindHostPid() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe{sizeof(pe)};
    DWORD pid = 0;
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe))
        if (_wcsicmp(pe.szExeFile, L"LsdSecureHost.exe") == 0) pid = pe.th32ProcessID;
    CloseHandle(snap);
    return pid;
}

bool EnableDebugPrivilege() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return false;
    TOKEN_PRIVILEGES tp{1};
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    bool ok = LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &tp.Privileges[0].Luid) &&
              AdjustTokenPrivileges(tok, FALSE, &tp, 0, nullptr, nullptr) &&
              GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return ok;
}

int OpenDesktopAttack(DWORD hold) {
    std::wstring name = FindSecureDesktop();
    if (name.empty()) { wprintf(L"No LessSecureDesktop-* desktop found (is a prompt open?)\n"); return 1; }
    HDESK d = OpenDesktopW(name.c_str(), 0, FALSE, GENERIC_ALL);
    if (!d) { wprintf(L"OpenDesktop('%s', GENERIC_ALL) -> DENIED (error %lu)\n", name.c_str(), GetLastError()); return 0; }
    wprintf(L"OpenDesktop('%s', GENERIC_ALL) -> GRANTED; holding the handle %lu ms\n", name.c_str(), hold);
    Sleep(hold);
    CloseDesktop(d);
    return 0;
}

int OpenHostAttack(DWORD hold) {
    DWORD pid = FindHostPid();
    if (!pid) { wprintf(L"LsdSecureHost.exe is not running (is a prompt open?)\n"); return 1; }
    bool debug = EnableDebugPrivilege();
    wprintf(L"Host pid %lu; SeDebugPrivilege %s\n", pid, debug ? L"enabled" : L"not available");
    HANDLE p = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                           PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!p) { wprintf(L"OpenProcess(VM read/write) -> DENIED (error %lu)\n", GetLastError()); return 0; }
    wprintf(L"OpenProcess(VM read/write) -> GRANTED; holding the handle %lu ms\n", hold);
    Sleep(hold);
    CloseHandle(p);
    return 0;
}

int InjectWindowAttack(DWORD hold) {
    std::wstring name = FindSecureDesktop();
    if (name.empty()) { wprintf(L"No LessSecureDesktop-* desktop found (is a prompt open?)\n"); return 1; }
    HDESK d = OpenDesktopW(name.c_str(), 0, FALSE, GENERIC_ALL);
    if (!d) { wprintf(L"OpenDesktop -> DENIED (error %lu); this attack needs SYSTEM\n", GetLastError()); return 0; }
    struct Ctx { HDESK d; DWORD hold; } ctx{d, hold};
    HANDLE t = CreateThread(nullptr, 0, [](LPVOID lp) -> DWORD {
        auto* c = static_cast<Ctx*>(lp);
        if (!SetThreadDesktop(c->d)) { wprintf(L"SetThreadDesktop failed: %lu\n", GetLastError()); return 1; }
        HWND w = MakeFakePrompt();
        wprintf(L"Window %p created on the secure desktop; holding %lu ms\n", static_cast<void*>(w), c->hold);
        Pump(c->hold);
        DestroyWindow(w);
        return 0;
    }, &ctx, 0, nullptr);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    CloseDesktop(d);
    return 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    _setmode(_fileno(stdout), _O_U8TEXT);
    int delay = -1, repeat = 1, interval = 500, wait = 3000, hold = 3000;
    bool fake = false;
    const wchar_t* mode = nullptr;
    for (int i = 1; i < argc; ++i) {
        if (!_wcsicmp(argv[i], L"--switch") && i + 1 < argc) delay = _wtoi(argv[++i]);
        else if (!_wcsicmp(argv[i], L"--open-desktop") || !_wcsicmp(argv[i], L"--open-host") ||
                 !_wcsicmp(argv[i], L"--inject-window")) mode = argv[i];
        else if (!_wcsicmp(argv[i], L"--wait") && i + 1 < argc) wait = _wtoi(argv[++i]);
        else if (!_wcsicmp(argv[i], L"--hold") && i + 1 < argc) hold = _wtoi(argv[++i]);
        else if (!_wcsicmp(argv[i], L"--repeat") && i + 1 < argc) repeat = _wtoi(argv[++i]);
        else if (!_wcsicmp(argv[i], L"--interval") && i + 1 < argc) interval = _wtoi(argv[++i]);
        else if (!_wcsicmp(argv[i], L"--fake-prompt")) fake = true;
    }
    if (mode) {
        wprintf(L"Waiting %d ms...\n", wait);
        Sleep(static_cast<DWORD>(wait));
        if (!_wcsicmp(mode, L"--open-desktop")) return OpenDesktopAttack(static_cast<DWORD>(hold));
        if (!_wcsicmp(mode, L"--open-host")) return OpenHostAttack(static_cast<DWORD>(hold));
        return InjectWindowAttack(static_cast<DWORD>(hold));
    }
    if (delay < 0) {
        fwprintf(stderr, L"usage: TamperTest.exe --switch <delayMs> [--repeat n] [--interval ms] [--fake-prompt]\n"
                         L"       TamperTest.exe --open-desktop | --open-host | --inject-window [--wait ms] [--hold ms]\n");
        return 2;
    }

    HWND fakeWnd = fake ? MakeFakePrompt() : nullptr;
    wprintf(L"Waiting %d ms...\n", delay);
    Pump(static_cast<DWORD>(delay));
    HDESK def = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_SWITCHDESKTOP);
    if (!def) {
        wprintf(L"OpenDesktop(Default) failed: %lu\n", GetLastError());
        return 1;
    }
    int stayedAway = 0;
    for (int i = 0; i < repeat; ++i) {
        std::wstring before = InputDesktop();
        double t0 = NowMs();
        BOOL ok = SwitchDesktop(def);
        DWORD err = ok ? 0 : GetLastError();
        // How long did the screen stay on Default?
        double backAt = -1;
        while (NowMs() - t0 < 1000) {
            if (InputDesktop() != L"Default") {
                backAt = NowMs() - t0;
                break;
            }
            Sleep(0);
        }
        wprintf(L"[%d] input was '%s'; SwitchDesktop(Default) -> %s%s; ", i + 1, before.c_str(),
                ok ? L"ok" : L"FAILED, error ", ok ? L"" : std::to_wstring(err).c_str());
        if (backAt >= 0) wprintf(L"screen was taken back after %.1f ms\n", backAt);
        else {
            wprintf(L"screen stayed on Default (>1 s)\n");
            ++stayedAway;
        }
        if (i + 1 < repeat) Pump(static_cast<DWORD>(interval));
    }
    CloseDesktop(def);
    if (fakeWnd) DestroyWindow(fakeWnd);
    return stayedAway ? 1 : 0;
}
