// WeakClient — an ordinary, unprivileged app that asks LsdService for a secure login.
//
//   WeakClient.exe          talk only to the real service (pipe server in session 0)
//   WeakClient.exe --dev    also accept LsdService --console running in your session

#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <memory>
#include <string>
#include <thread>

#include "auth_client.h"
#include "win_util.h"

namespace {

enum : int {
    IDC_REASON = 101,
    IDC_REQUEST,
    IDC_STATUS,
    IDC_SECRET,
    IDC_COPY,
};
constexpr UINT WM_AUTH_DONE = WM_APP + 1;

struct App {
    HWND wnd = nullptr;
    HWND reasonLabel = nullptr, reason = nullptr, request = nullptr, status = nullptr;
    HWND secretLabel = nullptr, secret = nullptr, copy = nullptr;
    HFONT font = nullptr;
    HFONT bold = nullptr;
    UINT dpi = 96;
    bool devMode = false;
    bool busy = false;
    COLORREF statusColor = RGB(0, 0, 0);
} g;

int S(int px) { return MulDiv(px, static_cast<int>(g.dpi), 96); }

void ApplyFonts() {
    if (g.font) DeleteObject(g.font);
    if (g.bold) DeleteObject(g.bold);
    NONCLIENTMETRICSW ncm{sizeof(ncm)};
    SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0, g.dpi);
    g.font = CreateFontIndirectW(&ncm.lfMessageFont);
    ncm.lfMessageFont.lfWeight = FW_SEMIBOLD;
    g.bold = CreateFontIndirectW(&ncm.lfMessageFont);
    for (HWND h : {g.reasonLabel, g.reason, g.request, g.secretLabel, g.secret, g.copy})
        SendMessageW(h, WM_SETFONT, reinterpret_cast<WPARAM>(g.font), TRUE);
    SendMessageW(g.status, WM_SETFONT, reinterpret_cast<WPARAM>(g.bold), TRUE);
}

void Layout() {
    RECT rc;
    GetClientRect(g.wnd, &rc);
    const int m = S(16), w = rc.right - 2 * m, rowH = S(24), gap = S(8);
    int y = m;
    MoveWindow(g.reasonLabel, m, y, w, S(20), TRUE);
    y += S(20);
    MoveWindow(g.reason, m, y, w, rowH, TRUE);
    y += rowH + gap * 2;
    MoveWindow(g.request, m, y, w, S(34), TRUE);
    y += S(34) + gap * 2;
    MoveWindow(g.status, m, y, w, S(40), TRUE);
    y += S(40) + gap;
    MoveWindow(g.secretLabel, m, y, w, S(20), TRUE);
    y += S(20);
    MoveWindow(g.secret, m, y, w - S(80) - gap, rowH, TRUE);
    MoveWindow(g.copy, m + w - S(80), y, S(80), rowH, TRUE);
}

void SetStatus(const std::wstring& text, COLORREF color) {
    g.statusColor = color;
    SetWindowTextW(g.status, text.c_str());
    InvalidateRect(g.status, nullptr, TRUE);
}

void StartRequest() {
    if (g.busy) return;
    g.busy = true;
    EnableWindow(g.request, FALSE);
    SetWindowTextW(g.secret, L"");
    EnableWindow(g.copy, FALSE);
    SetStatus(L"Waiting for secure authentication…", RGB(0, 90, 158));

    int len = GetWindowTextLengthW(g.reason);
    std::wstring reason(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(g.reason, reason.data(), len + 1);
    reason.resize(static_cast<size_t>(len));

    HWND wnd = g.wnd;
    bool dev = g.devMode;
    std::thread([wnd, reason, dev] {
        auto result = std::make_unique<lsd::AuthResult>(
            lsd::RequestSecureLogin(reason, L"default", dev));
        if (!PostMessageW(wnd, WM_AUTH_DONE, 0, reinterpret_cast<LPARAM>(result.get())))
            return;  // window is gone; result freed here
        result.release();
    }).detach();
}

void FinishRequest(lsd::AuthResult* raw) {
    std::unique_ptr<lsd::AuthResult> r(raw);
    g.busy = false;
    EnableWindow(g.request, TRUE);
    using lsd::AuthStatus;
    switch (r->status) {
    case AuthStatus::Ok:
        SetStatus(L"✔ Authenticated. " + r->detail, RGB(16, 124, 16));
        SetWindowTextW(g.secret, r->secretHex.c_str());
        EnableWindow(g.copy, TRUE);
        break;
    case AuthStatus::Tampered:
        SetStatus(L"⚠ Tampering detected! " + r->detail, RGB(196, 43, 28));
        break;
    case AuthStatus::Denied:
    case AuthStatus::Cancelled:
    case AuthStatus::Timeout:
    case AuthStatus::Busy:
        SetStatus(std::wstring(lsd::ToString(r->status)) + L": " + r->detail, RGB(157, 93, 0));
        break;
    default:
        SetStatus(L"Error: " + r->detail, RGB(196, 43, 28));
        break;
    }
    SecureZeroMemory(r->secretHex.data(), r->secretHex.size() * sizeof(wchar_t));
}

void CopySecret() {
    int len = GetWindowTextLengthW(g.secret);
    if (len == 0 || !OpenClipboard(g.wnd)) return;
    EmptyClipboard();
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, (static_cast<size_t>(len) + 1) * sizeof(wchar_t));
    if (mem) {
        GetWindowTextW(g.secret, static_cast<wchar_t*>(GlobalLock(mem)), len + 1);
        GlobalUnlock(mem);
        if (!SetClipboardData(CF_UNICODETEXT, mem)) GlobalFree(mem);
    }
    CloseClipboard();
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g.wnd = hwnd;
        g.dpi = GetDpiForWindow(hwnd);
        HINSTANCE inst = GetModuleHandleW(nullptr);
        auto make = [&](const wchar_t* cls, const wchar_t* text, DWORD style, int id,
                        DWORD ex = 0) {
            return CreateWindowExW(ex, cls, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0,
                                   hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), inst,
                                   nullptr);
        };
        g.reasonLabel = make(WC_STATICW, L"Reason shown on the secure prompt:", 0, 0);
        g.reason = make(WC_EDITW, L"Unlock the demo vault", WS_TABSTOP | ES_AUTOHSCROLL,
                        IDC_REASON, WS_EX_CLIENTEDGE);
        g.request = make(WC_BUTTONW, L"Request secure authentication",
                         WS_TABSTOP | BS_DEFPUSHBUTTON, IDC_REQUEST);
        g.status = make(WC_STATICW,
                        g.devMode ? L"Ready (dev mode: console brokers are accepted)." : L"Ready.",
                        SS_LEFT, IDC_STATUS);
        g.secretLabel = make(WC_STATICW, L"Secret released by the SYSTEM helper:", 0, 0);
        g.secret = make(WC_EDITW, L"", WS_TABSTOP | ES_AUTOHSCROLL | ES_READONLY, IDC_SECRET,
                        WS_EX_CLIENTEDGE);
        g.copy = make(WC_BUTTONW, L"Copy", WS_TABSTOP | WS_DISABLED, IDC_COPY);
        ApplyFonts();
        Layout();
        SetFocus(g.request);
        return 0;
    }
    case WM_SIZE:
        Layout();
        return 0;
    case WM_DPICHANGED: {
        g.dpi = HIWORD(wp);
        auto* r = reinterpret_cast<RECT*>(lp);
        SetWindowPos(hwnd, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        ApplyFonts();
        Layout();
        return 0;
    }
    case WM_CTLCOLORSTATIC:
        if (reinterpret_cast<HWND>(lp) == g.status) {
            HDC dc = reinterpret_cast<HDC>(wp);
            SetTextColor(dc, g.statusColor);
            SetBkMode(dc, TRANSPARENT);
            return reinterpret_cast<LRESULT>(GetSysColorBrush(COLOR_WINDOW));
        }
        if (reinterpret_cast<HWND>(lp) == g.secret)
            break;  // keep the read-only edit's default look
        SetBkMode(reinterpret_cast<HDC>(wp), TRANSPARENT);
        return reinterpret_cast<LRESULT>(GetSysColorBrush(COLOR_WINDOW));
    case WM_COMMAND:
        if (LOWORD(wp) == IDC_REQUEST || LOWORD(wp) == IDOK) StartRequest();
        else if (LOWORD(wp) == IDC_COPY) CopySecret();
        return 0;
    case WM_AUTH_DONE:
        FinishRequest(reinterpret_cast<lsd::AuthResult*>(lp));
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, LPWSTR, int show) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    for (int i = 1; argv && i < argc; ++i)
        if (_wcsicmp(argv[i], L"--dev") == 0) g.devMode = true;
    LocalFree(argv);

    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc{sizeof(wc)};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = GetSysColorBrush(COLOR_WINDOW);
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.lpszClassName = L"LsdWeakClient";
    RegisterClassExW(&wc);

    UINT dpi = GetDpiForSystem();
    HWND wnd = CreateWindowExW(0, wc.lpszClassName, L"Weak Client — Less Secure Desktop demo",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                               CW_USEDEFAULT, CW_USEDEFAULT, MulDiv(520, dpi, 96),
                               MulDiv(320, dpi, 96), nullptr, nullptr, inst, nullptr);
    ShowWindow(wnd, show);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (IsDialogMessageW(wnd, &msg)) continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}
