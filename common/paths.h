// Where the portable daemon keeps its files while it is "up".
//
//   %ProgramData%\LessSecureDesktop\         root   (SYSTEM + Administrators)
//       bin\    staged copies of LsdService.exe / LsdSecureHost.exe (removed by `down`)
//       logs\   service.log, host.log                                (removed by `down --purge`)
//       data\   secrets (SYSTEM only, milestone 4)                    (removed by `down --purge`)
#pragma once

#include <string>

namespace lsd {

std::wstring ProgramDataRoot();
std::wstring BinDir();
std::wstring LogsDir();
std::wstring DataDir();
// Directory containing the running executable, without a trailing backslash.
std::wstring SelfDir();

// SDDL for the root/bin/logs folders and for data.
inline constexpr wchar_t kAdminDirSddl[] = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
inline constexpr wchar_t kSystemDirSddl[] = L"D:P(A;OICI;FA;;;SY)";

// Creates dir with the given protected DACL. If it already exists it must be a
// real directory (not a junction/symlink) owned by SYSTEM or Administrators —
// otherwise a standard user could have pre-created it to control what SYSTEM
// later runs or reads. The DACL is then re-applied. error explains failures.
bool EnsureSecureDir(const std::wstring& dir, const wchar_t* sddl, std::wstring& error);

}  // namespace lsd
