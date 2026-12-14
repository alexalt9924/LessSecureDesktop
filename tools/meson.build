# Milestone 1 spike: proves a SYSTEM-only-DACL desktop renders and takes input.
executable('DesktopSpike', 'desktop_spike.cpp',
  dependencies : [syslib['user32'], syslib['advapi32'], syslib['gdi32'], syslib['winmm']],
  win_subsystem : 'console')

# Scripted stand-in for WeakClient's button (same client code).
executable('PipeProbe', 'pipe_probe.cpp', '../weakclient/auth_client.cpp',
  include_directories : include_directories('../weakclient'),
  dependencies : [common_dep],
  win_subsystem : 'console',
  install : true)

# Attack simulator for milestone 5+ (desktop switching, fake prompt).
executable('TamperTest', 'tamper_test.cpp',
  dependencies : [syslib['user32'], syslib['gdi32'], syslib['advapi32']],
  win_subsystem : 'console',
  install : true)
