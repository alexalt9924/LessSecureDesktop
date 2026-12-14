#include "log.h"

#include <windows.h>
#include <cstdarg>
#include <cstdio>
#include <fcntl.h>
#include <io.h>
#include <mutex>

namespace lsd {
namespace {

std::mutex g_mu;
std::wstring g_component = L"lsd";
bool g_console = false;
FILE* g_file = nullptr;

const wchar_t* LevelName(LogLevel l) {
    switch (l) {
    case LogLevel::Info: return L"INFO ";
    case LogLevel::Warn: return L"WARN ";
    case LogLevel::Error: return L"ERROR";
    }
    return L"?";
}

}  // namespace

void LogInit(const std::wstring& component, bool toConsole, const std::wstring& filePath) {
    std::lock_guard lock(g_mu);
    g_component = component;
    g_console = toConsole;
    if (toConsole) {
        // UTF-8 so non-ASCII text (paths, user names, dashes) is not truncated.
        _setmode(_fileno(stdout), _O_U8TEXT);
        _setmode(_fileno(stderr), _O_U8TEXT);
    }
    if (g_file) fclose(g_file);
    g_file = nullptr;
    // Shared read so the logs can be tailed while the daemon is running.
    if (!filePath.empty()) g_file = _wfsopen(filePath.c_str(), L"a, ccs=UTF-8", _SH_DENYWR);
}

void Log(LogLevel level, const wchar_t* fmt, ...) {
    wchar_t msg[2048];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(msg, _TRUNCATE, fmt, ap);
    va_end(ap);

    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t line[2300];
    swprintf_s(line, L"[%02u:%02u:%02u.%03u] %s %s [%lu] %s\n", st.wHour, st.wMinute,
               st.wSecond, st.wMilliseconds, LevelName(level), g_component.c_str(),
               GetCurrentThreadId(), msg);

    std::lock_guard lock(g_mu);
    OutputDebugStringW(line);
    if (g_console) {
        fputws(line, level == LogLevel::Info ? stdout : stderr);
        fflush(level == LogLevel::Info ? stdout : stderr);
    }
    if (g_file) {
        fputws(line, g_file);
        fflush(g_file);
    }
}

}  // namespace lsd
