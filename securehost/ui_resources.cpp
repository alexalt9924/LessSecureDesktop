#include "ui_resources.h"

#include <shellapi.h>
#include <shlobj.h>

namespace lsd {
namespace {

bool ReadUserDword(const std::wstring& userSid, const wchar_t* subkey, const wchar_t* value,
                   DWORD& out) {
    std::wstring key = userSid + L"\\" + subkey;
    DWORD size = sizeof(out);
    return RegGetValueW(HKEY_USERS, key.c_str(), value, RRF_RT_REG_DWORD, nullptr, &out, &size) ==
           ERROR_SUCCESS;
}

ComPtr<IWICBitmapSource> ToPbgra(IWICImagingFactory* wic, IWICBitmapSource* src) {
    if (!src) return nullptr;
    ComPtr<IWICFormatConverter> conv;
    if (FAILED(wic->CreateFormatConverter(&conv)) ||
        FAILED(conv->Initialize(src, GUID_WICPixelFormat32bppPBGRA, WICBitmapDitherTypeNone,
                                nullptr, 0.0, WICBitmapPaletteTypeCustom)))
        return nullptr;
    return conv;
}

ComPtr<IWICBitmapSource> FromHicon(IWICImagingFactory* wic, HICON icon) {
    if (!icon) return nullptr;
    ComPtr<IWICBitmap> bmp;
    HRESULT hr = wic->CreateBitmapFromHICON(icon, &bmp);
    DestroyIcon(icon);
    return SUCCEEDED(hr) ? ToPbgra(wic, bmp.Get()) : nullptr;
}

HICON ExtractSized(const wchar_t* path, int index, int size) {
    HICON icon = nullptr;
    if (SHDefExtractIconW(path, index, 0, &icon, nullptr, MAKELONG(size, 16)) != S_OK) return nullptr;
    return icon;
}

}  // namespace

UserTheme ReadUserTheme(const std::wstring& userSid) {
    UserTheme t;
    DWORD light = 1;
    if (ReadUserDword(userSid, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                      L"AppsUseLightTheme", light))
        t.dark = light == 0;
    DWORD abgr = 0;
    if (ReadUserDword(userSid, L"Software\\Microsoft\\Windows\\DWM", L"AccentColor", abgr))
        t.accent = RGB(abgr & 0xFF, (abgr >> 8) & 0xFF, (abgr >> 16) & 0xFF);
    return t;
}

std::wstring AccountPicturePath(const std::wstring& userSid) {
    const wchar_t* sizes[] = {L"Image192", L"Image96", L"Image448", L"Image240"};
    std::wstring key =
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AccountPicture\\Users\\" + userSid;
    for (const wchar_t* v : sizes) {
        wchar_t path[MAX_PATH * 2];
        DWORD size = sizeof(path);
        if (RegGetValueW(HKEY_LOCAL_MACHINE, key.c_str(), v, RRF_RT_REG_SZ, nullptr, path, &size) ==
                ERROR_SUCCESS &&
            GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES)
            return path;
    }
    PWSTR pd = nullptr;
    std::wstring fallback;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &pd)))
        fallback = std::wstring(pd) + L"\\Microsoft\\User Account Pictures\\user-192.png";
    CoTaskMemFree(pd);
    return GetFileAttributesW(fallback.c_str()) != INVALID_FILE_ATTRIBUTES ? fallback : L"";
}

ScreenShot CaptureVirtualScreen() {
    ScreenShot s;
    s.x = GetSystemMetrics(SM_XVIRTUALSCREEN);
    s.y = GetSystemMetrics(SM_YVIRTUALSCREEN);
    s.width = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    s.height = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (s.width <= 0 || s.height <= 0) return s;

    HDC screen = GetDC(nullptr);
    HDC mem = CreateCompatibleDC(screen);
    HBITMAP bmp = CreateCompatibleBitmap(screen, s.width, s.height);
    HGDIOBJ old = SelectObject(mem, bmp);
    BOOL ok = BitBlt(mem, 0, 0, s.width, s.height, screen, s.x, s.y, SRCCOPY | CAPTUREBLT);
    SelectObject(mem, old);
    if (ok) {
        BITMAPINFO bi{};
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        bi.bmiHeader.biWidth = s.width;
        bi.bmiHeader.biHeight = -s.height;  // top-down
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        s.bgra.resize(static_cast<size_t>(s.width) * s.height * 4);
        if (!GetDIBits(mem, bmp, 0, s.height, s.bgra.data(), &bi, DIB_RGB_COLORS)) s.bgra.clear();
    }
    DeleteObject(bmp);
    DeleteDC(mem);
    ReleaseDC(nullptr, screen);
    return s;
}

ComPtr<IWICBitmapSource> IconForFile(IWICImagingFactory* wic, const std::wstring& path, int size) {
    HICON icon = ExtractSized(path.c_str(), 0, size);
    if (!icon) {
        SHSTOCKICONINFO sii{sizeof(sii)};
        if (SUCCEEDED(SHGetStockIconInfo(SIID_APPLICATION, SHGSI_ICONLOCATION, &sii)))
            icon = ExtractSized(sii.szPath, sii.iIcon, size);
    }
    return FromHicon(wic, icon);
}

ComPtr<IWICBitmapSource> ImageFromFile(IWICImagingFactory* wic, const std::wstring& path) {
    if (path.empty()) return nullptr;
    ComPtr<IWICBitmapDecoder> dec;
    ComPtr<IWICBitmapFrameDecode> frame;
    if (FAILED(wic->CreateDecoderFromFilename(path.c_str(), nullptr, GENERIC_READ,
                                              WICDecodeMetadataCacheOnDemand, &dec)) ||
        FAILED(dec->GetFrame(0, &frame)))
        return nullptr;
    return ToPbgra(wic, frame.Get());
}

}  // namespace lsd
