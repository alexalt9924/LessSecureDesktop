// Portable, daemonless lifecycle.
//
//   register    (admin, once) stage binaries in %ProgramData%\LessSecureDesktop\bin and
//               register a demand-start service with a named-pipe trigger. Nothing runs:
//               Windows starts the service when a client opens \\.\pipe\LessSecureDesktop,
//               and the service exits again once it has been idle for a while.
//   unregister  (admin) remove the registration and staged binaries (--purge: also logs
//               and secrets)
//   status      registered? running right now?
//
//   register --audit additionally turns on the machine-wide "Kernel Object" audit
//   subcategory so attempts to open the secure prompt are logged and reported;
//   unregister restores the previous setting.
#pragma once

namespace lsd {

int PortableRegister(bool audit);
int PortableUnregister(bool purge);
int PortableStatus();

}  // namespace lsd
