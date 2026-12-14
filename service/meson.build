executable('LsdService',
  'main.cpp', 'pipe_server.cpp', 'auth_broker.cpp', 'client_identity.cpp',
  'host_manager.cpp', 'portable.cpp', 'secret_store.cpp', 'credential_check.cpp',
  dependencies : [common_dep, syslib['bcrypt'], syslib['crypt32'], syslib['wintrust']],
  win_subsystem : 'console',
  install : true)
