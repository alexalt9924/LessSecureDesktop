common_inc = include_directories('.')

lsd_common = static_library('lsdcommon',
  'log.cpp', 'paths.cpp', 'pipe.cpp', 'sddl_util.cpp', 'win_util.cpp',
  include_directories : common_inc,
  dependencies : [syslib['advapi32'], syslib['kernel32'], syslib['shell32'], syslib['ole32']])

common_dep = declare_dependency(
  link_with : lsd_common,
  include_directories : common_inc,
  dependencies : [syslib['advapi32'], syslib['kernel32'], syslib['shell32'], syslib['ole32']])

# Shared manifest for GUI executables: per-monitor-v2 DPI, common controls v6, asInvoker.
gui_manifest_args = ['/MANIFEST:EMBED', '/MANIFESTUAC:NO',
                     '/MANIFESTINPUT:' + (meson.current_source_dir() / 'app.manifest')]
