project('less-secure-desktop', 'cpp',
  version : '0.1.0',
  meson_version : '>=1.3.0',
  default_options : [
    'cpp_std=c++20',
    'warning_level=3',
    'b_vscrt=static_from_buildtype',
    'buildtype=release',
    'b_ndebug=if-release',
  ])

cpp = meson.get_compiler('cpp')
if cpp.get_id() != 'msvc'
  error('Less-Secure-Desktop is built with MSVC. Run: meson setup build --vsenv')
endif

add_project_arguments(
  '-DUNICODE', '-D_UNICODE', '-DWIN32_LEAN_AND_MEAN', '-DNOMINMAX',
  '-D_WIN32_WINNT=0x0A00', '-DNTDDI_VERSION=0x0A000010',
  '/sdl', '/guard:cf', '/utf-8', '/permissive-',
  language : 'cpp')
add_project_link_arguments('/guard:cf', '/DYNAMICBASE', '/HIGHENTROPYVA', '/NXCOMPAT',
  language : 'cpp')

# Win32 system libraries
syslib = {}
foreach name : ['advapi32', 'user32', 'gdi32', 'kernel32', 'wtsapi32', 'userenv',
                'd2d1', 'dwrite', 'comctl32', 'crypt32', 'bcrypt', 'wintrust',
                'wevtapi', 'shell32', 'ole32', 'ntdll', 'winmm', 'dwmapi', 'uxtheme']
  syslib += { name : cpp.find_library(name) }
endforeach

subdir('common')
subdir('service')
subdir('securehost')
subdir('weakclient')
subdir('tools')
