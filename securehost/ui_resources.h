// Things the consent prompt borrows from the user's world: their theme, accent
// colour and account picture, a screenshot of their desktop, and program icons.
#pragma once

#include <windows.h>
#include <wincodec.h>
#include <wrl/client.h>
#include <string>
#include <vector>

namespace lsd {

using Microsoft::WRL::ComPtr;

struct UserTheme {
    bool dark = false;
    COLORREF accent = RGB(0, 95, 184);  // Windows 11 default blue
};

// Reads HKEY_USERS\<sid>\... (the user's hive is loaded while they are logged on).
UserTheme ReadUserTheme(const std::wstring& userSid);

// The user's account picture if they set one, else the Windows default silhouette,
// else "".
std::wstring AccountPicturePath(const std::wstring& userSid);

// A copy of the whole virtual screen (all monitors) as top-down BGRA pixels.
struct ScreenShot {
    int x = 0, y = 0, width = 0, height = 0;  // virtual-screen rectangle, physical pixels
    std::vector<BYTE> bgra;
    bool valid() const { return !bgra.empty(); }
};
// Must be called on a thread attached to the desktop being captured.
ScreenShot CaptureVirtualScreen();

// Icons as WIC bitmaps (32bpp premultiplied BGRA), ready for Direct2D.
ComPtr<IWICBitmapSource> IconForFile(IWICImagingFactory* wic, const std::wstring& path, int size);
ComPtr<IWICBitmapSource> ImageFromFile(IWICImagingFactory* wic, const std::wstring& path);

}  // namespace lsd
