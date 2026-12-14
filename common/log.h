// Minimal logger: debugger output always, plus optional console and file.
#pragma once

#include <string>

namespace lsd {

enum class LogLevel { Info, Warn, Error };

// component: short name shown in each line. filePath: empty = no file.
void LogInit(const std::wstring& component, bool toConsole, const std::wstring& filePath);
void Log(LogLevel level, const wchar_t* fmt, ...);

#define LSD_INFO(...) ::lsd::Log(::lsd::LogLevel::Info, __VA_ARGS__)
#define LSD_WARN(...) ::lsd::Log(::lsd::LogLevel::Warn, __VA_ARGS__)
#define LSD_ERROR(...) ::lsd::Log(::lsd::LogLevel::Error, __VA_ARGS__)

}  // namespace lsd
