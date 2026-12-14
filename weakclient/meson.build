executable('WeakClient',
  'main.cpp', 'auth_client.cpp',
  dependencies : [common_dep, syslib['user32'], syslib['gdi32'], syslib['comctl32'],
                  syslib['shell32']],
  link_args : gui_manifest_args,
  win_subsystem : 'windows',
  install : true)
