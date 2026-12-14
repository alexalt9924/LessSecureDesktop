// Credential prompt in the style of UAC (but branded as Less Secure Desktop), drawn with Direct2D/DirectWrite.
//
// One full-screen window spans the virtual screen and paints a dimmed screenshot
// of the user's desktop, with the prompt "card" centred on the primary monitor.
// Everything is custom-drawn except the password box, which is a real EDIT control
// (ES_PASSWORD) so text input, IME and caret behave like Windows.

#include "consent_ui.h"

#include <commctrl.h>
#include <d2d1.h>
#include <dwrite.h>
#include <windowsx.h>
#include <cmath>
#include <memory>
#include <thread>
#include <wtsapi32.h>

#include "desktop_monitor.h"
#include "tamper_guard.h"
#include "log.h"
#include "win_util.h"

namespace lsd {
namespace {

constexpr wchar_t kClassName[] = L"LsdConsentPrompt";
constexpr UINT WM_VERDICT = WM_APP + 1;
constexpr UINT WM_DESKTOP_EVENT = WM_APP + 2;  // from DesktopMonitor
constexpr UINT WM_GUARD_EVENT = WM_APP + 3;    // from TamperGuard
constexpr wchar_t kTamperTitle[] = L"This prompt was interfered with";
constexpr ULONGLONG kTamperWarningMs = 60'000;  // warning stays up at most this long
constexpr UINT_PTR kTickTimer = 1, kAnimTimer = 2;
constexpr int kEditId = 100;
constexpr float kCardWidth = 456.f, kPad = 24.f, kFooterHeight = 80.f;
constexpr wchar_t kBullet = 0x25CF;

D2D1_COLOR_F Rgb(COLORREF c, float a = 1.f) {
    return D2D1::ColorF(GetRValue(c) / 255.f, GetGValue(c) / 255.f, GetBValue(c) / 255.f, a);
}
COLORREF Mix(COLORREF a, COLORREF b, float t) {
    auto m = [t](int x, int y) { return static_cast<BYTE>(x + (y - x) * t); };
    return RGB(m(GetRValue(a), GetRValue(b)), m(GetGValue(a), GetGValue(b)), m(GetBValue(a), GetBValue(b)));
}
bool Inside(const D2D1_RECT_F& r, float x, float y) {
    return x >= r.left && x < r.right && y >= r.top && y < r.bottom;
}
D2D1_RECT_F Offset(D2D1_RECT_F r, float dx) { return {r.left + dx, r.top, r.right + dx, r.bottom}; }

struct Palette {
    COLORREF card, footer, border, text, secondary, fieldBg, fieldBorder, error, accent,
        accentText, neutralBtn, neutralBorder, disabledBtn, disabledText;
};

Palette MakePalette(const UserTheme& t) {
    if (t.dark)
        return {RGB(43, 43, 43),   RGB(32, 32, 32),    RGB(64, 64, 64),   RGB(255, 255, 255),
                RGB(197, 197, 197), RGB(52, 52, 52),   RGB(110, 110, 110), RGB(255, 153, 164),
                Mix(t.accent, RGB(255, 255, 255), 0.35f), RGB(0, 0, 0),   RGB(58, 58, 58),
                RGB(80, 80, 80),   RGB(60, 60, 60),    RGB(130, 130, 130)};
    return {RGB(255, 255, 255), RGB(243, 243, 243), RGB(214, 214, 214), RGB(26, 26, 26),
            RGB(93, 93, 93),    RGB(255, 255, 255), RGB(138, 138, 138), RGB(196, 43, 28),
            t.accent,           RGB(255, 255, 255), RGB(251, 251, 251), RGB(204, 204, 204),
            RGB(204, 204, 204), RGB(255, 255, 255)};
}

enum class El { None, Field, Eye, Link, Yes, No };

std::wstring FileNameOf(const std::wstring& path) {
    size_t p = path.find_last_of(L"\\/");
    return p == std::wstring::npos ? path : path.substr(p + 1);
}

class ConsentWindow {
public:
    ConsentWindow(const ShowPrompt& p, const ScreenShot& shot, const PasswordCheck& check)
        : prompt_(p), shot_(shot), check_(check) {}
    ~ConsentWindow();

    bool Create(std::wstring& error);
    void OnShown();
    bool done() const { return done_; }
    void Finish(AuthStatus s, const std::wstring& detail);
    const ConsentOutcome& outcome() const { return outcome_; }
    HWND hwnd() const { return wnd_; }
    void Deny() {
        if (tamper_) DismissTamper();
        else Finish(AuthStatus::Denied, L"The user declined on the secure desktop.");
    }
    void OnDesktopEvent(std::unique_ptr<DesktopSwitchEvent> ev);
    void OnGuardEvent(std::unique_ptr<GuardEvent> ev);
    void EnterTamperMode();
    void DismissTamper();

private:
    static LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);
    static LRESULT CALLBACK EditProc(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);
    LRESULT Handle(UINT msg, WPARAM wp, LPARAM lp);

    bool CreateDeviceIndependent();
    bool CreateDeviceResources();
    void DiscardDeviceResources();
    IDWriteTextFormat* Format(float size, DWRITE_FONT_WEIGHT weight, const wchar_t* family = nullptr);
    float TextHeight(IDWriteTextFormat* f, const std::wstring& text, float width);
    void Text(const std::wstring& s, IDWriteTextFormat* f, D2D1_RECT_F r, COLORREF c);
    void Layout();
    void PlaceEdit();
    void Paint();
    void PaintButton(El el, const D2D1_RECT_F& r, const wchar_t* label, bool primary);
    El HitTest(float x, float y) const;
    void Activate(El el);
    void SetFocusEl(El el);
    void MoveFocus(bool back);
    void Submit();
    void OnVerdict(std::unique_ptr<PasswordVerdict> v);
    bool PasswordEmpty() const { return GetWindowTextLengthW(edit_) == 0; }
    float Dip(int px) const { return px / scale_; }
    int Px(float dip) const { return static_cast<int>(std::lround(dip * scale_)); }

    const ShowPrompt& prompt_;
    const ScreenShot& shot_;
    const PasswordCheck& check_;

    HWND wnd_ = nullptr, edit_ = nullptr;
    HFONT editFont_ = nullptr;
    HBRUSH fieldBrush_ = nullptr;
    float scale_ = 1.f;
    Palette pal_{};
    std::wstring family_ = L"Segoe UI", iconFamily_ = L"Segoe MDL2 Assets";

    ComPtr<ID2D1Factory> d2d_;
    ComPtr<IDWriteFactory> dw_;
    ComPtr<IWICImagingFactory> wic_;
    ComPtr<ID2D1HwndRenderTarget> rt_;
    ComPtr<ID2D1SolidColorBrush> brush_;
    ComPtr<ID2D1Bitmap> backdrop_, appIcon_, avatar_;
    ComPtr<IWICBitmapSource> appIconSrc_, avatarSrc_;
    ComPtr<IDWriteTextFormat> fCaption_, fTitle_, fStrong_, fBody_, fSmall_, fButton_, fIcon_;

    // Layout (DIPs, client coordinates, before the shake offset).
    D2D1_RECT_F card_{}, markR_{}, captionR_{}, titleR_{}, iconR_{}, appNameR_{}, publisherR_{},
        reasonR_{}, linkR_{}, detailsR_{}, instructR_{}, avatarR_{}, nameR_{}, accountR_{},
        field_{}, eye_{}, statusR_{}, footer_{}, yes_{}, no_{};
    std::wstring details_;

    // State.
    bool expanded_ = false, checking_ = false, revealed_ = false, done_ = false;
    bool tamper_ = false;  // showing the tamper warning instead of the prompt
    int tamperCount_ = 0;
    std::wstring tamperBody_, tamperFacts_, tamperDetail_;
    D2D1_RECT_F tamperBodyR_{}, tamperFactsR_{};
    std::wstring error_;
    El hover_ = El::None, pressed_ = El::None, focus_ = El::Field;
    ULONGLONG deadline_ = 0, shakeStart_ = 0;
    float shakeDx_ = 0.f;
    UniqueHandle abort_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    std::thread worker_;
    ConsentOutcome outcome_;
};

ConsentWindow::~ConsentWindow() {
    SetEvent(abort_.get());
    if (worker_.joinable()) worker_.join();
    if (wnd_) DestroyWindow(wnd_);
    if (editFont_) DeleteObject(editFont_);
    if (fieldBrush_) DeleteObject(fieldBrush_);
}

void ConsentWindow::Finish(AuthStatus s, const std::wstring& detail) {
    if (done_) return;
    done_ = true;
    outcome_ = {s, detail};
    SetEvent(abort_.get());
}

IDWriteTextFormat* ConsentWindow::Format(float size, DWRITE_FONT_WEIGHT weight, const wchar_t* family) {
    IDWriteTextFormat* f = nullptr;
    dw_->CreateTextFormat(family ? family : family_.c_str(), nullptr, weight,
                          DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, size, L"",
                          &f);
    if (f) f->SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
    return f;
}

bool ConsentWindow::CreateDeviceIndependent() {
    if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, d2d_.GetAddressOf())) ||
        FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                                   reinterpret_cast<IUnknown**>(dw_.GetAddressOf()))) ||
        FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                                IID_PPV_ARGS(&wic_))))
        return false;

    // Prefer the Windows 11 fonts when present.
    ComPtr<IDWriteFontCollection> fonts;
    dw_->GetSystemFontCollection(&fonts);
    UINT32 idx = 0;
    BOOL exists = FALSE;
    if (fonts && SUCCEEDED(fonts->FindFamilyName(L"Segoe UI Variable Text", &idx, &exists)) && exists)
        family_ = L"Segoe UI Variable Text";
    if (fonts && SUCCEEDED(fonts->FindFamilyName(L"Segoe Fluent Icons", &idx, &exists)) && exists)
        iconFamily_ = L"Segoe Fluent Icons";

    fCaption_.Attach(Format(12.f, DWRITE_FONT_WEIGHT_NORMAL));
    fTitle_.Attach(Format(20.f, DWRITE_FONT_WEIGHT_SEMI_BOLD));
    fStrong_.Attach(Format(14.f, DWRITE_FONT_WEIGHT_SEMI_BOLD));
    fBody_.Attach(Format(14.f, DWRITE_FONT_WEIGHT_NORMAL));
    fSmall_.Attach(Format(12.f, DWRITE_FONT_WEIGHT_NORMAL));
    fButton_.Attach(Format(14.f, DWRITE_FONT_WEIGHT_NORMAL));
    fIcon_.Attach(Format(16.f, DWRITE_FONT_WEIGHT_NORMAL, iconFamily_.c_str()));
    for (auto* f : {fButton_.Get(), fIcon_.Get()}) {
        f->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER);
        f->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    }
    fCaption_->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);

    appIconSrc_ = IconForFile(wic_.Get(), FromFixed(prompt_.appPath), 64);
    avatarSrc_ = ImageFromFile(wic_.Get(), AccountPicturePath(FromFixed(prompt_.userSid)));
    return true;
}

bool ConsentWindow::CreateDeviceResources() {
    if (rt_) return true;
    RECT rc;
    GetClientRect(wnd_, &rc);
    UINT dpi = GetDpiForWindow(wnd_);
    auto props = D2D1::RenderTargetProperties(D2D1_RENDER_TARGET_TYPE_DEFAULT,
                                              D2D1::PixelFormat(), static_cast<float>(dpi),
                                              static_cast<float>(dpi));
    if (FAILED(d2d_->CreateHwndRenderTarget(
            props, D2D1::HwndRenderTargetProperties(wnd_, D2D1::SizeU(rc.right, rc.bottom)), &rt_)))
        return false;
    rt_->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
    rt_->CreateSolidColorBrush(D2D1::ColorF(0), &brush_);

    if (shot_.valid()) {
        auto bp = D2D1::BitmapProperties(
            D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE));
        rt_->CreateBitmap(D2D1::SizeU(shot_.width, shot_.height), shot_.bgra.data(),
                          shot_.width * 4, bp, &backdrop_);
    }
    if (appIconSrc_) rt_->CreateBitmapFromWicBitmap(appIconSrc_.Get(), &appIcon_);
    if (avatarSrc_) rt_->CreateBitmapFromWicBitmap(avatarSrc_.Get(), &avatar_);
    return true;
}

void ConsentWindow::DiscardDeviceResources() {
    backdrop_.Reset();
    appIcon_.Reset();
    avatar_.Reset();
    brush_.Reset();
    rt_.Reset();
}

float ConsentWindow::TextHeight(IDWriteTextFormat* f, const std::wstring& text, float width) {
    ComPtr<IDWriteTextLayout> layout;
    if (FAILED(dw_->CreateTextLayout(text.c_str(), static_cast<UINT32>(text.size()), f, width,
                                     10000.f, &layout)))
        return 0.f;
    DWRITE_TEXT_METRICS m{};
    layout->GetMetrics(&m);
    return std::ceil(m.height);
}

void ConsentWindow::Text(const std::wstring& s, IDWriteTextFormat* f, D2D1_RECT_F r, COLORREF c) {
    brush_->SetColor(Rgb(c));
    rt_->DrawTextW(s.c_str(), static_cast<UINT32>(s.size()), f, Offset(r, shakeDx_), brush_.Get(),
                   D2D1_DRAW_TEXT_OPTIONS_CLIP);
}

void ConsentWindow::Layout() {
    // Centre the card on the primary monitor (window covers the whole virtual screen).
    POINT origin{};
    ClientToScreen(wnd_, &origin);
    MONITORINFO mi{sizeof(mi)};
    GetMonitorInfoW(MonitorFromPoint({0, 0}, MONITOR_DEFAULTTOPRIMARY), &mi);
    float monL = Dip(mi.rcMonitor.left - origin.x), monT = Dip(mi.rcMonitor.top - origin.y);
    float monW = Dip(mi.rcMonitor.right - mi.rcMonitor.left);
    float monH = Dip(mi.rcMonitor.bottom - mi.rcMonitor.top);

    const float inner = kCardWidth - 2 * kPad;
    float y = 18.f;
    markR_ = {kPad, y, kPad + 16.f, y + 16.f};
    captionR_ = {kPad + 24.f, y - 2.f, kCardWidth - kPad, y + 18.f};
    y += 16.f + 14.f;

    if (tamper_) {
        // Tamper warning: title, explanation, facts, single OK button.
        float th = TextHeight(fTitle_.Get(), kTamperTitle, inner);
        titleR_ = {kPad, y, kCardWidth - kPad, y + th};
        y += th + 12.f;
        float bh = TextHeight(fBody_.Get(), tamperBody_, inner);
        tamperBodyR_ = {kPad, y, kCardWidth - kPad, y + bh};
        y += bh + 12.f;
        float fh = TextHeight(fSmall_.Get(), tamperFacts_, inner);
        tamperFactsR_ = {kPad, y, kCardWidth - kPad, y + fh};
        y += fh + 20.f;
        footer_ = {0.f, y, kCardWidth, y + kFooterHeight};
        float by = y + (kFooterHeight - 32.f) / 2.f;
        yes_ = {kPad, by, kCardWidth - kPad, by + 32.f};
        no_ = {};
    } else {
    const std::wstring title = L"Do you want to allow this app to access your secret?";
    float th = TextHeight(fTitle_.Get(), title, inner);
    titleR_ = {kPad, y, kCardWidth - kPad, y + th};
    y += th + 18.f;

    const float textX = kPad + 48.f, textW = kCardWidth - kPad - textX;
    iconR_ = {kPad, y + 2.f, kPad + 36.f, y + 38.f};
    appNameR_ = {textX, y, textX + textW, y + 20.f};
    publisherR_ = {textX, y + 20.f, textX + textW, y + 38.f};
    std::wstring reason = L"Reason: " + FromFixed(prompt_.reason);
    float rh = TextHeight(fSmall_.Get(), reason, textW);
    reasonR_ = {textX, y + 38.f, textX + textW, y + 38.f + rh};
    y = std::max(iconR_.bottom, reasonR_.bottom) + 10.f;

    linkR_ = {kPad, y, kPad + 140.f, y + 20.f};
    y += 20.f + 6.f;
    if (expanded_) {
        details_ = L"Program location: " + FromFixed(prompt_.appPath) + L"\nProcess ID: " +
                   std::to_wstring(prompt_.clientPid) + L"\nSecret requested: " +
                   FromFixed(prompt_.secretName);
        float dh = TextHeight(fSmall_.Get(), details_, inner);
        detailsR_ = {kPad, y, kCardWidth - kPad, y + dh};
        y += dh + 8.f;
    }
    y += 6.f;
    instructR_ = {kPad, y, kCardWidth - kPad, y + 20.f};
    y += 20.f + 12.f;

    avatarR_ = {kPad, y, kPad + 40.f, y + 40.f};
    nameR_ = {kPad + 52.f, y + 1.f, kCardWidth - kPad, y + 21.f};
    accountR_ = {kPad + 52.f, y + 21.f, kCardWidth - kPad, y + 39.f};
    y += 40.f + 14.f;

    field_ = {kPad, y, kCardWidth - kPad, y + 32.f};
    eye_ = {field_.right - 34.f, y + 2.f, field_.right - 2.f, y + 30.f};
    y += 32.f + 6.f;
    statusR_ = {kPad, y, kCardWidth - kPad, y + 36.f};
    y += 36.f + 10.f;

    footer_ = {0.f, y, kCardWidth, y + kFooterHeight};
    float bw = (inner - 8.f) / 2.f, by = y + (kFooterHeight - 32.f) / 2.f;
    yes_ = {kPad, by, kPad + bw, by + 32.f};
    no_ = {kPad + bw + 8.f, by, kCardWidth - kPad, by + 32.f};
    }
    float height = footer_.bottom;

    // Translate everything into place.
    float left = std::floor(monL + (monW - kCardWidth) / 2.f);
    float top = std::floor(monT + (monH - height) / 2.f);
    card_ = {left, top, left + kCardWidth, top + height};
    for (D2D1_RECT_F* r : {&markR_, &captionR_, &titleR_, &iconR_, &appNameR_, &publisherR_,
                           &reasonR_, &linkR_, &detailsR_, &instructR_, &avatarR_, &nameR_,
                           &accountR_, &field_, &eye_, &statusR_, &footer_, &yes_, &no_,
                           &tamperBodyR_, &tamperFactsR_}) {
        r->left += left;
        r->right += left;
        r->top += top;
        r->bottom += top;
    }
    PlaceEdit();
    InvalidateRect(wnd_, nullptr, FALSE);
}

void ConsentWindow::PlaceEdit() {
    // Vertically centre the single-line edit inside the drawn field.
    int h = Px(20.f);
    int x = Px(field_.left + 10.f + shakeDx_);
    int y = Px((field_.top + field_.bottom) / 2.f) - h / 2;
    int w = Px(eye_.left - field_.left - 12.f);
    SetWindowPos(edit_, nullptr, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
}

void ConsentWindow::PaintButton(El el, const D2D1_RECT_F& r0, const wchar_t* label, bool primary) {
    D2D1_RECT_F r = Offset(r0, shakeDx_);
    bool enabled = tamper_ || !(primary && (checking_ || PasswordEmpty()));
    COLORREF fill, text, border;
    if (!enabled) {
        fill = pal_.disabledBtn;
        text = pal_.disabledText;
        border = fill;
    } else if (primary) {
        fill = pal_.accent;
        if (pressed_ == el) fill = Mix(fill, pal_.card, 0.25f);
        else if (hover_ == el) fill = Mix(fill, pal_.card, 0.12f);
        text = pal_.accentText;
        border = fill;
    } else {
        fill = pal_.neutralBtn;
        if (pressed_ == el) fill = Mix(fill, pal_.text, 0.10f);
        else if (hover_ == el) fill = Mix(fill, pal_.text, 0.05f);
        text = pal_.text;
        border = pal_.neutralBorder;
    }
    D2D1_ROUNDED_RECT rr{r, 4.f, 4.f};
    brush_->SetColor(Rgb(fill));
    rt_->FillRoundedRectangle(rr, brush_.Get());
    brush_->SetColor(Rgb(border));
    rt_->DrawRoundedRectangle(D2D1_ROUNDED_RECT{{r.left + .5f, r.top + .5f, r.right - .5f, r.bottom - .5f}, 4.f, 4.f}, brush_.Get());
    brush_->SetColor(Rgb(text));
    rt_->DrawTextW(label, static_cast<UINT32>(wcslen(label)), fButton_.Get(), r, brush_.Get());
    if (focus_ == el && GetFocus() == wnd_) {
        brush_->SetColor(Rgb(pal_.text));
        rt_->DrawRoundedRectangle(D2D1_ROUNDED_RECT{{r.left - 3.f, r.top - 3.f, r.right + 3.f, r.bottom + 3.f}, 6.f, 6.f},
                                  brush_.Get(), 2.f);
    }
}

void ConsentWindow::Paint() {
    if (!CreateDeviceResources()) return;
    rt_->BeginDraw();
    rt_->Clear(D2D1::ColorF(0, 0, 0));
    D2D1_SIZE_F size = rt_->GetSize();

    if (backdrop_) rt_->DrawBitmap(backdrop_.Get(), D2D1::RectF(0, 0, size.width, size.height));
    brush_->SetColor(D2D1::ColorF(0, 0, 0, 0.55f));
    rt_->FillRectangle(D2D1::RectF(0, 0, size.width, size.height), brush_.Get());

    D2D1_RECT_F card = Offset(card_, shakeDx_);
    // Soft shadow.
    for (int i = 1; i <= 6; ++i) {
        brush_->SetColor(D2D1::ColorF(0, 0, 0, 0.05f));
        float g = static_cast<float>(i) * 2.f;
        rt_->FillRoundedRectangle(D2D1_ROUNDED_RECT{{card.left - g, card.top - g + 4.f, card.right + g, card.bottom + g + 4.f}, 8.f + g, 8.f + g},
                                  brush_.Get());
    }
    // Card body + footer band, clipped to the rounded card shape.
    ComPtr<ID2D1RoundedRectangleGeometry> shape;
    d2d_->CreateRoundedRectangleGeometry(D2D1_ROUNDED_RECT{card, 8.f, 8.f}, &shape);
    rt_->PushLayer(D2D1::LayerParameters(D2D1::InfiniteRect(), shape.Get()), nullptr);
    brush_->SetColor(Rgb(pal_.card));
    rt_->FillRectangle(card, brush_.Get());
    brush_->SetColor(Rgb(pal_.footer));
    rt_->FillRectangle(Offset(footer_, shakeDx_), brush_.Get());
    if (tamper_) {  // red alert strip along the top edge
        brush_->SetColor(Rgb(pal_.error));
        rt_->FillRectangle(D2D1::RectF(card.left, card.top, card.right, card.top + 5.f), brush_.Get());
    }
    rt_->PopLayer();
    brush_->SetColor(Rgb(pal_.border));
    rt_->DrawRoundedRectangle(D2D1_ROUNDED_RECT{{card.left + .5f, card.top + .5f, card.right - .5f, card.bottom - .5f}, 8.f, 8.f}, brush_.Get());

    // Caption + title.
    // Product mark: a lock glyph in the accent colour, deliberately not the Windows UAC shield.
    brush_->SetColor(Rgb(tamper_ ? pal_.error : pal_.accent));
    rt_->DrawTextW(tamper_ ? L"\xE7BA" : L"\xE72E", 1, fIcon_.Get(), Offset(markR_, shakeDx_),
                   brush_.Get());
    Text(L"Less Secure Desktop", fCaption_.Get(), captionR_, pal_.text);

    if (tamper_) {
        Text(kTamperTitle, fTitle_.Get(), titleR_, pal_.error);
        Text(tamperBody_, fBody_.Get(), tamperBodyR_, pal_.text);
        Text(tamperFacts_, fSmall_.Get(), tamperFactsR_, pal_.secondary);
        PaintButton(El::Yes, yes_, L"OK", true);
        if (rt_->EndDraw() == D2DERR_RECREATE_TARGET) DiscardDeviceResources();
        return;
    }
    Text(L"Do you want to allow this app to access your secret?", fTitle_.Get(), titleR_, pal_.text);

    // App block.
    if (appIcon_) rt_->DrawBitmap(appIcon_.Get(), Offset(iconR_, shakeDx_));
    Text(FileNameOf(FromFixed(prompt_.appPath)), fStrong_.Get(), appNameR_, pal_.text);
    std::wstring pub = FromFixed(prompt_.publisher);
    Text(pub.empty() ? L"Publisher: Unknown" : L"Verified publisher: " + pub, fSmall_.Get(),
         publisherR_, pal_.secondary);
    Text(L"Reason: " + FromFixed(prompt_.reason), fSmall_.Get(), reasonR_, pal_.secondary);

    {
        const wchar_t* link = expanded_ ? L"Hide details" : L"Show more details";
        D2D1_RECT_F l = Offset(linkR_, shakeDx_);
        ComPtr<IDWriteTextLayout> tl;
        if (SUCCEEDED(dw_->CreateTextLayout(link, static_cast<UINT32>(wcslen(link)), fBody_.Get(),
                                            l.right - l.left, l.bottom - l.top, &tl))) {
            bool underline = hover_ == El::Link || (focus_ == El::Link && GetFocus() == wnd_);
            tl->SetUnderline(underline, {0, static_cast<UINT32>(wcslen(link))});
            brush_->SetColor(Rgb(pal_.accent));
            rt_->DrawTextLayout({l.left, l.top}, tl.Get(), brush_.Get());
        }
    }
    if (expanded_) Text(details_, fSmall_.Get(), detailsR_, pal_.secondary);

    Text(L"To continue, enter your password.", fBody_.Get(), instructR_, pal_.text);

    // User tile.
    D2D1_RECT_F av = Offset(avatarR_, shakeDx_);
    D2D1_ELLIPSE circle{{(av.left + av.right) / 2, (av.top + av.bottom) / 2}, 20.f, 20.f};
    if (avatar_) {
        ComPtr<ID2D1BitmapBrush> bb;
        rt_->CreateBitmapBrush(avatar_.Get(), &bb);
        D2D1_SIZE_F bs = avatar_->GetSize();
        bb->SetTransform(D2D1::Matrix3x2F::Scale(40.f / bs.width, 40.f / bs.height) *
                         D2D1::Matrix3x2F::Translation(av.left, av.top));
        rt_->FillEllipse(circle, bb.Get());
    } else {
        brush_->SetColor(Rgb(pal_.neutralBorder));
        rt_->FillEllipse(circle, brush_.Get());
    }
    Text(FromFixed(prompt_.userName), fStrong_.Get(), nameR_, pal_.text);
    Text(FromFixed(prompt_.domain) + L"\\" + FromFixed(prompt_.userName), fSmall_.Get(), accountR_,
         pal_.secondary);

    // Password field (the EDIT child draws the text itself).
    bool fieldFocused = GetFocus() == edit_;
    D2D1_RECT_F f = Offset(field_, shakeDx_);
    brush_->SetColor(Rgb(pal_.fieldBg));
    rt_->FillRoundedRectangle(D2D1_ROUNDED_RECT{f, 4.f, 4.f}, brush_.Get());
    brush_->SetColor(Rgb(error_.empty() ? pal_.border : pal_.error));
    rt_->DrawRoundedRectangle(D2D1_ROUNDED_RECT{{f.left + .5f, f.top + .5f, f.right - .5f, f.bottom - .5f}, 4.f, 4.f}, brush_.Get());
    brush_->SetColor(Rgb(fieldFocused ? pal_.accent : pal_.fieldBorder));
    float lw = fieldFocused ? 2.f : 1.f;
    rt_->FillRectangle(D2D1::RectF(f.left + 3.f, f.bottom - lw, f.right - 3.f, f.bottom), brush_.Get());
    // Reveal ("eye") button.
    D2D1_RECT_F eye = Offset(eye_, shakeDx_);
    if (hover_ == El::Eye || revealed_) {
        brush_->SetColor(Rgb(Mix(pal_.fieldBg, pal_.text, 0.08f)));
        rt_->FillRoundedRectangle(D2D1_ROUNDED_RECT{eye, 4.f, 4.f}, brush_.Get());
    }
    if (focus_ == El::Eye && GetFocus() == wnd_) {
        brush_->SetColor(Rgb(pal_.text));
        rt_->DrawRoundedRectangle(D2D1_ROUNDED_RECT{eye, 4.f, 4.f}, brush_.Get(), 1.5f);
    }
    brush_->SetColor(Rgb(revealed_ ? pal_.accent : pal_.secondary));
    rt_->DrawTextW(L"\xE7B3", 1, fIcon_.Get(), eye, brush_.Get());

    // Status line: checking / error / countdown.
    std::wstring status;
    COLORREF statusColor = pal_.secondary;
    if (checking_) {
        status = L"Checking your passwordâ€¦";
    } else if (!error_.empty()) {
        status = error_;
        statusColor = pal_.error;
    } else {
        ULONGLONG now = GetTickCount64();
        ULONGLONG left = deadline_ > now ? (deadline_ - now + 999) / 1000 : 0;
        wchar_t buf[96];
        swprintf_s(buf, L"This request will be denied automatically in %llu:%02llu.", left / 60, left % 60);
        status = buf;
    }
    Text(status, fSmall_.Get(), statusR_, statusColor);

    PaintButton(El::Yes, yes_, L"Yes", true);
    PaintButton(El::No, no_, L"No", false);

    if (rt_->EndDraw() == D2DERR_RECREATE_TARGET) DiscardDeviceResources();
}

El ConsentWindow::HitTest(float x, float y) const {
    x -= shakeDx_;
    if (tamper_) return Inside(yes_, x, y) ? El::Yes : El::None;
    if (Inside(eye_, x, y)) return El::Eye;
    if (Inside(field_, x, y)) return El::Field;
    if (Inside(linkR_, x, y)) return El::Link;
    if (Inside(yes_, x, y)) return El::Yes;
    if (Inside(no_, x, y)) return El::No;
    return El::None;
}

void ConsentWindow::SetFocusEl(El el) {
    focus_ = el;
    SetFocus(el == El::Field ? edit_ : wnd_);
    InvalidateRect(wnd_, nullptr, FALSE);
}

void ConsentWindow::MoveFocus(bool back) {
    static constexpr El order[] = {El::Field, El::Eye, El::Yes, El::No, El::Link};
    int n = static_cast<int>(std::size(order)), i = 0;
    while (i < n && order[i] != focus_) ++i;
    i = (i + (back ? n - 1 : 1)) % n;
    SetFocusEl(order[i]);
}

void ConsentWindow::Activate(El el) {
    if (tamper_) {
        if (el == El::Yes) DismissTamper();
        return;
    }
    switch (el) {
    case El::Yes: Submit(); break;
    case El::No: Deny(); break;
    case El::Field: SetFocusEl(El::Field); break;
    case El::Link:
        expanded_ = !expanded_;
        Layout();
        break;
    case El::Eye:
        revealed_ = !revealed_;
        SendMessageW(edit_, EM_SETPASSWORDCHAR, revealed_ ? 0 : kBullet, 0);
        InvalidateRect(edit_, nullptr, TRUE);
        InvalidateRect(wnd_, nullptr, FALSE);
        break;
    case El::None: break;
    }
}

void ConsentWindow::Submit() {
    if (checking_ || done_ || tamper_ || PasswordEmpty()) return;
    int len = GetWindowTextLengthW(edit_);
    std::wstring pwd(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(edit_, pwd.data(), len + 1);
    pwd.resize(static_cast<size_t>(len));

    checking_ = true;
    error_.clear();
    SendMessageW(edit_, EM_SETREADONLY, TRUE, 0);
    InvalidateRect(wnd_, nullptr, FALSE);

    if (worker_.joinable()) worker_.join();
    HWND wnd = wnd_;
    HANDLE abort = abort_.get();
    const PasswordCheck& check = check_;
    worker_ = std::thread([wnd, abort, &check, pwd = std::move(pwd)]() mutable {
        auto v = std::make_unique<PasswordVerdict>(check(pwd, abort));
        SecureZeroMemory(pwd.data(), pwd.size() * sizeof(wchar_t));
        if (PostMessageW(wnd, WM_VERDICT, 0, reinterpret_cast<LPARAM>(v.get()))) v.release();
    });
}

void ConsentWindow::OnVerdict(std::unique_ptr<PasswordVerdict> v) {
    checking_ = false;
    if (done_ || tamper_) return;  // a tamper event voids any verdict
    if (v->ok) {
        Finish(AuthStatus::Ok, L"Verified on the secure desktop.");
        return;
    }
    if (v->attemptsLeft == 0) {
        Finish(AuthStatus::Denied, FromFixed(v->detail));
        return;
    }
    error_ = FromFixed(v->detail);
    if (v->attemptsLeft <= 2)
        error_ += L" " + std::to_wstring(v->attemptsLeft) +
                  (v->attemptsLeft == 1 ? L" attempt left." : L" attempts left.");
    SetWindowTextW(edit_, L"");
    SendMessageW(edit_, EM_SETREADONLY, FALSE, 0);
    SetFocusEl(El::Field);
    shakeStart_ = GetTickCount64();
    SetTimer(wnd_, kAnimTimer, 16, nullptr);
    MessageBeep(MB_ICONHAND);
}

void ConsentWindow::OnDesktopEvent(std::unique_ptr<DesktopSwitchEvent> ev) {
    if (done_) return;
    if (ev->benign) {
        // Lock, Ctrl+Alt+Del, secure screen saver or disconnect: Windows itself.
        Finish(tamper_ ? AuthStatus::Tampered : AuthStatus::Cancelled,
               tamper_ ? tamperDetail_
                       : L"Windows switched to its own secure screen; the prompt was cancelled.");
        return;
    }
    ++tamperCount_;
    EnterTamperMode();
    const std::wstring to = ev->toDesktop;
    tamperBody_ = L"Another program switched the screen away from this prompt (to the desktop \"" +
                  to + L"\"). Less Secure Desktop took the screen back and cancelled the request.\n\n"
                  L"Nothing you typed was sent, and no secret was released. If you did not expect "
                  L"this, a program on this PC may be trying to capture your password.";
    wchar_t facts[512];
    swprintf_s(facts, L"Detected within %.1f ms; screen %s in %.1f ms.%s", ev->detectMs,
               ev->reclaimed ? L"taken back" : L"NOT taken back", ev->reclaimMs,
               tamperCount_ > 1 ? (L" Switch attempts: " + std::to_wstring(tamperCount_) + L".").c_str() : L"");
    tamperFacts_ = facts;
    if (!ev->suspect.empty()) tamperFacts_ += L"\nTop window on the other desktop: " + ev->suspect;
    tamperDetail_ = L"The screen was switched to the desktop '" + to + L"' during the prompt (" +
                    std::to_wstring(tamperCount_) + (tamperCount_ == 1 ? L" time" : L" times") +
                    L"); the request was cancelled and nothing was released.";
    Layout();
}

void ConsentWindow::EnterTamperMode() {
    if (tamper_) return;
    tamper_ = true;
    // Abandon any password check in flight and wipe what was typed.
    SetEvent(abort_.get());
    if (worker_.joinable()) worker_.join();
    checking_ = false;
    SetWindowTextW(edit_, L"");
    ShowWindow(edit_, SW_HIDE);
    KillTimer(wnd_, kAnimTimer);
    shakeDx_ = 0.f;
    hover_ = pressed_ = El::None;
    // Keep within the service's patience (prompt timeout + 15 s) so the warning is
    // never torn down by the service retiring us.
    deadline_ = std::min(GetTickCount64() + kTamperWarningMs, deadline_ + 10'000);
    SetFocusEl(El::Yes);
    MessageBeep(MB_ICONHAND);
}

void ConsentWindow::OnGuardEvent(std::unique_ptr<GuardEvent> ev) {
    if (done_ || !ev->tamper) return;
    const std::wstring finding = ev->who + L" " + ev->what + L".";
    if (tamper_) {  // already warning: add it to the facts
        tamperFacts_ += L"\nAlso (" + ev->source + L"): " + finding;
        Layout();
        return;
    }
    EnterTamperMode();
    tamperBody_ = L"Another program interfered with this prompt: " + finding +
                  L"\n\nLess Secure Desktop cancelled the request. Nothing you typed was sent, and "
                  L"no secret was released. If you did not expect this, a program on this PC may be "
                  L"trying to capture your password.";
    tamperFacts_ = L"Detected by: " + ev->source + L".";
    tamperDetail_ = L"Interference detected by the " + ev->source + L": " + finding +
                    L" The request was cancelled and nothing was released.";
    Layout();
}

void ConsentWindow::DismissTamper() { Finish(AuthStatus::Tampered, tamperDetail_); }

LRESULT CALLBACK ConsentWindow::EditProc(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR,
                                         DWORD_PTR ref) {
    auto* self = reinterpret_cast<ConsentWindow*>(ref);
    switch (msg) {
    case WM_KEYDOWN:
        if (wp == VK_RETURN) { self->Submit(); return 0; }
        if (wp == VK_ESCAPE) { self->Deny(); return 0; }
        if (wp == VK_TAB) { self->MoveFocus(GetKeyState(VK_SHIFT) < 0); return 0; }
        break;
    case WM_CHAR:
        if (wp == L'\r' || wp == L'\t' || wp == 27) return 0;  // no beeps
        break;
    case WM_SYSCHAR:
        if (wp == L'y' || wp == L'Y') { self->Submit(); return 0; }
        if (wp == L'n' || wp == L'N') { self->Deny(); return 0; }
        break;
    case WM_SETFOCUS:
        self->focus_ = El::Field;
        InvalidateRect(self->wnd_, nullptr, FALSE);
        break;
    case WM_KILLFOCUS:
        InvalidateRect(self->wnd_, nullptr, FALSE);
        break;
    }
    return DefSubclassProc(h, msg, wp, lp);
}

LRESULT CALLBACK ConsentWindow::WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_NCCREATE) {
        auto* self = static_cast<ConsentWindow*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        self->wnd_ = hwnd;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    auto* self = reinterpret_cast<ConsentWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    return self ? self->Handle(msg, wp, lp) : DefWindowProcW(hwnd, msg, wp, lp);
}

LRESULT ConsentWindow::Handle(UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        BeginPaint(wnd_, &ps);
        Paint();
        EndPaint(wnd_, &ps);
        return 0;
    }
    case WM_SIZE:
        if (rt_) rt_->Resize(D2D1::SizeU(LOWORD(lp), HIWORD(lp)));
        return 0;
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORSTATIC: {
        HDC dc = reinterpret_cast<HDC>(wp);
        SetTextColor(dc, pal_.text);
        SetBkColor(dc, pal_.fieldBg);
        return reinterpret_cast<LRESULT>(fieldBrush_);
    }
    case WM_COMMAND:
        if (LOWORD(wp) == kEditId && HIWORD(wp) == EN_CHANGE) {
            if (!checking_) error_.clear();
            InvalidateRect(wnd_, nullptr, FALSE);
        }
        return 0;
    case WM_MOUSEMOVE: {
        El h = HitTest(Dip(GET_X_LPARAM(lp)), Dip(GET_Y_LPARAM(lp)));
        if (h != hover_) {
            hover_ = h;
            InvalidateRect(wnd_, nullptr, FALSE);
        }
        return 0;
    }
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT) {
            bool hand = hover_ == El::Link || hover_ == El::Yes || hover_ == El::No || hover_ == El::Eye;
            SetCursor(LoadCursorW(nullptr, hover_ == El::Field ? IDC_IBEAM : hand ? IDC_HAND : IDC_ARROW));
            return TRUE;
        }
        break;
    case WM_LBUTTONDOWN:
        pressed_ = HitTest(Dip(GET_X_LPARAM(lp)), Dip(GET_Y_LPARAM(lp)));
        if (pressed_ == El::Field) SetFocusEl(El::Field);
        SetCapture(wnd_);
        InvalidateRect(wnd_, nullptr, FALSE);
        return 0;
    case WM_LBUTTONUP: {
        ReleaseCapture();
        El up = HitTest(Dip(GET_X_LPARAM(lp)), Dip(GET_Y_LPARAM(lp)));
        El was = std::exchange(pressed_, El::None);
        if (up == was && up != El::Field) Activate(up);
        InvalidateRect(wnd_, nullptr, FALSE);
        return 0;
    }
    case WM_KEYDOWN:
        if (tamper_) {
            if (wp == VK_RETURN || wp == VK_SPACE || wp == VK_ESCAPE) DismissTamper();
            return 0;
        }
        if (wp == VK_TAB) MoveFocus(GetKeyState(VK_SHIFT) < 0);
        else if (wp == VK_ESCAPE) Deny();
        else if (wp == VK_RETURN || wp == VK_SPACE) Activate(focus_);
        return 0;
    case WM_SYSCHAR:
        if (wp == L'y' || wp == L'Y') Submit();
        else if (wp == L'n' || wp == L'N') Deny();
        return 0;
    case WM_SETFOCUS:
    case WM_KILLFOCUS:
        InvalidateRect(wnd_, nullptr, FALSE);
        return 0;
    case WM_TIMER:
        if (wp == kTickTimer) {
            if (GetTickCount64() >= deadline_) {
                if (tamper_) DismissTamper();
                else Finish(AuthStatus::Timeout, L"Nobody answered the secure prompt in time.");
            }
            InvalidateRect(wnd_, nullptr, FALSE);
        } else if (wp == kAnimTimer) {
            float t = (GetTickCount64() - shakeStart_) / 400.f;
            if (t >= 1.f) {
                shakeDx_ = 0.f;
                KillTimer(wnd_, kAnimTimer);
            } else {
                shakeDx_ = 10.f * std::sin(t * 6.2832f * 4.f) * (1.f - t);
            }
            PlaceEdit();
            InvalidateRect(wnd_, nullptr, FALSE);
        }
        return 0;
    case WM_GUARD_EVENT:
        OnGuardEvent(std::unique_ptr<GuardEvent>(reinterpret_cast<GuardEvent*>(lp)));
        return 0;
    case WM_DESKTOP_EVENT:
        OnDesktopEvent(std::unique_ptr<DesktopSwitchEvent>(reinterpret_cast<DesktopSwitchEvent*>(lp)));
        return 0;
    case WM_WTSSESSION_CHANGE:
        if (wp == WTS_SESSION_LOCK || wp == WTS_CONSOLE_DISCONNECT || wp == WTS_REMOTE_DISCONNECT ||
            wp == WTS_SESSION_LOGOFF)
            Finish(tamper_ ? AuthStatus::Tampered : AuthStatus::Cancelled,
                   tamper_ ? tamperDetail_ : L"The session was locked or disconnected; the prompt was cancelled.");
        return 0;
    case WM_VERDICT:
        OnVerdict(std::unique_ptr<PasswordVerdict>(reinterpret_cast<PasswordVerdict*>(lp)));
        return 0;
    case WM_CLOSE:
        Deny();
        return 0;
    }
    return DefWindowProcW(wnd_, msg, wp, lp);
}

bool ConsentWindow::Create(std::wstring& error) {
    if (!CreateDeviceIndependent()) {
        error = L"cannot initialise Direct2D/DirectWrite/WIC";
        return false;
    }
    pal_ = MakePalette(ReadUserTheme(FromFixed(prompt_.userSid)));
    fieldBrush_ = CreateSolidBrush(pal_.fieldBg);
    deadline_ = GetTickCount64() + prompt_.timeoutMs;

    HINSTANCE inst = GetModuleHandleW(nullptr);
    WNDCLASSEXW wc{sizeof(wc)};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = kClassName;
    RegisterClassExW(&wc);

    int vx = GetSystemMetrics(SM_XVIRTUALSCREEN), vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN), vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (!CreateWindowExW(WS_EX_TOPMOST, kClassName, L"Less Secure Desktop",
                         WS_POPUP | WS_CLIPCHILDREN, vx, vy, vw, vh, nullptr, nullptr, inst, this)) {
        error = L"cannot create the prompt window: " + ErrorString(GetLastError());
        return false;
    }
    scale_ = GetDpiForWindow(wnd_) / 96.f;

    edit_ = CreateWindowExW(0, WC_EDITW, L"",
                            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL, 0, 0,
                            0, 0, wnd_, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kEditId)), inst,
                            nullptr);
    editFont_ = CreateFontW(-Px(14.f), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0,
                            CLEARTYPE_QUALITY, 0, family_.c_str());
    SendMessageW(edit_, WM_SETFONT, reinterpret_cast<WPARAM>(editFont_), FALSE);
    SendMessageW(edit_, EM_SETPASSWORDCHAR, kBullet, 0);
    SendMessageW(edit_, EM_LIMITTEXT, 255, 0);
    SendMessageW(edit_, EM_SETCUEBANNER, TRUE, reinterpret_cast<LPARAM>(L"Password"));
    SetWindowSubclass(edit_, EditProc, 1, reinterpret_cast<DWORD_PTR>(this));

    Layout();
    ShowWindow(wnd_, SW_SHOW);
    UpdateWindow(wnd_);
    return true;
}

void ConsentWindow::OnShown() {
    SetForegroundWindow(wnd_);
    SetFocusEl(El::Field);
    SetTimer(wnd_, kTickTimer, 250, nullptr);
}

}  // namespace

ConsentOutcome RunConsentUi(const ShowPrompt& prompt, const ScreenShot& backdrop,
                            HANDLE cancelEvent, const SecureDesktop& desk, DWORD servicePid,
                            const PasswordCheck& checkPassword) {
    HRESULT co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    ConsentOutcome result;
    {
        ConsentWindow w(prompt, backdrop, checkPassword);
        std::wstring err;
        if (!w.Create(err)) {
            result = {AuthStatus::Error, err};
        } else {
            WTSRegisterSessionNotification(w.hwnd(), NOTIFY_FOR_THIS_SESSION);
            // Watch before switching, so there is no unguarded moment.
            // Everything the UI needs (GPU driver, fonts, icons) is loaded by now.
            RestrictImageLoadsToMicrosoft();
            DesktopMonitor monitor(desk, w.hwnd(), WM_DESKTOP_EVENT);
            TamperGuard guard(desk, servicePid, w.hwnd(), WM_GUARD_EVENT);
            monitor.Start();
            guard.Start();
            if (!desk.SwitchToSecure()) {
                result = {AuthStatus::Error,
                          L"Could not switch to the secure desktop: " + ErrorString(GetLastError())};
            } else {
                w.OnShown();
                while (!w.done()) {
                    DWORD r = MsgWaitForMultipleObjectsEx(1, &cancelEvent, 500, QS_ALLINPUT,
                                                          MWMO_INPUTAVAILABLE);
                    if (r == WAIT_OBJECT_0) {
                        w.Finish(AuthStatus::Cancelled, L"The prompt was cancelled.");
                        break;
                    }
                    MSG msg;
                    while (!w.done() && PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }
                result = w.outcome();
            }
            guard.Stop();
            monitor.Stop();  // before anyone switches back to Default
            WTSUnRegisterSessionNotification(w.hwnd());
        }
    }
    if (SUCCEEDED(co)) CoUninitialize();
    return result;
}

}  // namespace lsd
