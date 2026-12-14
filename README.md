# Less Secure Desktop

A Windows demo that imitates the UAC / Winlogon **secure desktop** without any kernel code.

An ordinary, unprivileged app asks for a "secure login". A SYSTEM helper puts a password prompt on a **private desktop that only SYSTEM can open**. It checks the password against the user's Windows account and hands the app a per-user secret. If another program interferes, for example by switching the screen away to show a fake prompt, the helper notices within milliseconds, takes the screen back, warns the user and releases nothing.

The design is **portable and daemonless**. Nothing is installed permanently, and nothing runs until an app asks for a login.

> This is a demonstration of the technique, not a security product. See [Limitations](#limitations).

---

## How it works

```
 WeakClient.exe (standard user)                LsdService.exe (LocalSystem, session 0)
 ───────────────────────────────               ─────────────────────────────────────────
 opens \\.\pipe\LessSecureDesktop  ──trigger──▶  started by the Service Control Manager
 verifies the pipe server is the                 identifies the caller from the kernel
   registered service                            (pid, path, user SID, session, signer)
 sends AuthRequest ───────────────────────────▶  launches a fresh LsdSecureHost.exe
                                                   as SYSTEM in the caller's session
                                                             │ private SYSTEM-only pipe
                                                             ▼ (inherited handle)
                                                 LsdSecureHost.exe (SYSTEM, user session)
                                                 ───────────────────────────────────────
                                                 screenshot → creates desktop
                                                   "LessSecureDesktop-<random>"
                                                   with DACL D:P(A;;GA;;;SY)
                                                 starts the desktop monitor, switches the
                                                   screen, shows the prompt
                                                 each password ─▶ service: LogonUserW check
                                                 ◀─ verdict
                                                 result ─▶ service, switches back, exits
 ◀─────────────── AuthResponse (+ secret) ─────  secret released only if the service
                                                   itself verified the password
                                                 exits after 30 s idle
```

### Components

| Component | Runs as | Lifetime | Role |
|---|---|---|---|
| `LsdService.exe` | LocalSystem service, session 0 | Started on demand by the named-pipe trigger; exits after 30 s idle | Pipe server and broker. Identifies callers, launches hosts, checks passwords, stores secrets. Also the `register`/`unregister` tool |
| `LsdSecureHost.exe` | SYSTEM, in the requesting user's session | One per prompt | Creates the secure desktop, shows the prompt, watches for desktop switches, runs TamperGuard, shows the tamper warning |
| `WeakClient.exe` | Standard user | Ordinary app | Demo app: "Request secure authentication" button, status line, released secret |
| `tools\PipeProbe.exe` | Any user | CLI | Command-line version of WeakClient's button, for scripted tests |
| `tools\TamperTest.exe` | Any user / admin / SYSTEM | CLI | Attack simulator: desktop switch (optionally behind a fake prompt), open the desktop, open the host with SeDebug, inject a window onto the secure desktop |
| `tools\DesktopSpike.exe` | SYSTEM (via PsExec) | CLI | Milestone 1 feasibility spike |

### The prompt
- **Appearance:**
  - A full-screen dimmed screenshot of all monitors behind the prompt.
  - A Windows 11-style card branded **"Less Secure Desktop"** with a lock mark. It deliberately does *not* say "User Account Control" or use the UAC shield, so users can tell it apart from real UAC.
  - It follows the user's light or dark theme and accent colour.
- **Contents:**
  - The requesting app's icon and file name.
  - Its verified publisher (Authenticode) or "Publisher: Unknown".
  - The reason the app gave.
  - "Show more details": the program location, process ID and secret requested.
  - The user's account picture and name.
  - A password box with a reveal button.
  - Yes and No buttons.
- **Keyboard:** Enter submits, Esc means No, Alt+Y and Alt+N work, and Tab moves between controls.
- **Wrong password:** a red message and a shake. The service waits longer after each failure (1 s, 2 s, 3 s…), and the prompt is denied after 5 failures.
- **Timeout:** the prompt is denied automatically after 2 minutes, with a visible countdown.

### Tamper response
A time-critical thread in the host polls the input desktop about every millisecond while the prompt is up.

| The screen switches to… | Meaning | Response |
|---|---|---|
| `Winlogon` / `Screen-saver`, or the session is locked or disconnected | Windows itself (Win+L, Ctrl+Alt+Del) | Prompt **Cancelled**. The monitor doesn't fight Windows |
| Any other desktop, e.g. `Default` | A program called `SwitchDesktop`, typically to show a fake prompt | Screen **switched straight back**. Any password in flight is discarded and the field wiped. A red **"This prompt was interfered with"** warning names the topmost window on the attacker's desktop. The client gets **Tampered** and nothing is released |

Lock (Win+L) during a prompt cancels it. Windows doesn't allow switching away from its lock screen, so the host stays alive until you unlock, then gives the screen back. It never leaves you on its empty private desktop. If the host crashes, a crash handler switches the screen back first.

### TamperGuard (self-protection)
Without a kernel driver nothing can be fully *prevented* against SYSTEM or an admin, so the host hardens what it can and **detects and reports** the rest.

- **Hardening:**
  - The host process gets a SYSTEM-only DACL.
  - Legacy injection points are disabled (AppInit, global hooks, Winsock layers), and images from remote shares or low-integrity files are blocked.
  - Once the prompt UI is up, only Microsoft-signed DLLs can load.
- **Checks every 250 ms while a prompt is open.** Any of these gives the tamper warning and a **Tampered** result:
  - **Handle scan:** another process holds a handle to the secure desktop, or a handle to the host with memory, thread, handle or control rights. Core Windows processes and our own service are allowed.
  - **Window audit:** a window owned by another process appears on the secure desktop.
  - **Audit log (opt-in):** an attempt to open the host or the desktop is logged, *even if it was denied*. This needs the machine-wide "Kernel Object" audit setting, which `register --audit` enables and `unregister` restores.

Measured on the development machine (`TamperTest --switch 4000 --repeat 3 --fake-prompt`): detected in **4–5 ms**, and the screen was back after about **20 ms**, about 15 ms of which is Windows' own `SwitchDesktop` cost. The culprit was identified as `TamperTest.exe` and its fake window.

---

## Building

Requirements:
- Windows 10/11 x64.
- Visual Studio 2022 Build Tools with the C++ workload (MSVC and the Windows SDK).
- Python 3 with `pip install meson ninja`.

```powershell
scripts\build.ps1                  # configure (first time) + compile + fill dist\   (-Clean to start over)
```

Or by hand:

```powershell
meson setup build --vsenv --prefix="$PWD\dist" --bindir=.
meson compile -C build
meson install -C build             # copies the exes into the portable folder dist\
```

The build is C++20, Unicode, with a static CRT, `/W4 /sdl /guard:cf`.

## Using it

From an **elevated** terminal, once:

```powershell
dist\LsdService.exe register       # stage binaries + register the on-demand service
                                   # add --audit to also log open attempts (machine-wide audit setting)
dist\LsdService.exe status         # "Registered; idle (nothing running)."
```

As any user:

```powershell
dist\WeakClient.exe                # click "Request secure authentication"
```

To remove everything:

```powershell
dist\LsdService.exe unregister           # removes the service and the staged binaries
dist\LsdService.exe unregister --purge   # ...also deletes logs and secrets
```

Re-run `register` after every rebuild. It replaces the staged binaries.

### Files at runtime

| Path | Contents | Permissions |
|---|---|---|
| `%ProgramData%\LessSecureDesktop\bin\` | Staged `LsdService.exe` and `LsdSecureHost.exe` (the service runs these, never the copies in `dist\`) | SYSTEM + Administrators |
| `%ProgramData%\LessSecureDesktop\logs\` | `service.log` and `host.log`. Tamper events are logged as `WARN … TAMPER:` | SYSTEM + Administrators |
| `%ProgramData%\LessSecureDesktop\data\secrets.dat` | Per-user secrets, DPAPI-encrypted with the machine key plus app entropy | SYSTEM only |

### Development modes
- **`LsdService.exe --console`** runs the broker in a terminal. If it isn't running as SYSTEM, it auto-approves through a stub and doesn't show the secure desktop. Clients need `--dev` to accept a broker like this: `WeakClient.exe --dev` or `PipeProbe.exe --dev`.
- **`PsExec64 -s -i <session> build\service\LsdService.exe --console`** runs the full flow, including real prompts, in a console.
- **`TamperTest.exe`**: run it while a prompt is open.
  - `--switch <delayMs> [--repeat n] [--interval ms] [--fake-prompt]`
  - `--open-desktop`, `--open-host`, `--inject-window`, each with `[--wait ms] [--hold ms]`
- **`scripts\tamper-tests.ps1 [-Only switch,host,...]`** (elevated): an interactive suite. Each test opens a real prompt, attacks it, and checks the client's result.
- **If you are ever stuck on a blank screen,** Ctrl+Alt+Del → Sign out always gets you out.

---

## Security model

**Who can do what**
- **Only SYSTEM can open the secure desktop.** It is created with the DACL `D:P(A;;GA;;;SY)` under a random name for each prompt, so nobody can pre-create it with weaker permissions. Even an elevated admin can't open it, or even read the input desktop's name while it's showing.
- **Passwords are checked by the service, not the host.** The service calls `LogonUserW` for the caller's own account and checks that the resulting token's SID matches the caller. If a host reports success without the service having accepted a password, the result is **Tampered**.
- **Secrets are released only after that check passes.** They are stored in a SYSTEM-only file, encrypted with machine-scope DPAPI.

**Trusting the service and the caller**
- **Callers are identified by the kernel**, never by the message: pipe client PID, image path, token user SID, session, integrity level and Authenticode signer. Clients connect with identification-level impersonation only.
- **The client checks the server before sending anything.** While the service is idle, the pipe name is free, so clients check that the pipe server's PID is the registered service's PID, that the service runs as `LocalSystem`, and that its binary is in the protected `bin` folder.

**Locking down the pipes and files**
- **Public pipe DACL:** SYSTEM has full control, and authenticated users get `0x0012008B`: read plus `FILE_WRITE_DATA` only. That deliberately excludes `FILE_CREATE_PIPE_INSTANCE`, so users can't add server instances of the pipe and pose as the service. The pipe is created with `FILE_FLAG_FIRST_PIPE_INSTANCE` and rejects remote clients.
- **Service ↔ host channel:** a randomly named, SYSTEM-only, single-instance pipe. The service connects it before launch, and only the host inherits the client end (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`). The host must send a hello from the PID that was launched.
- **Staged binaries:** before copying, `register` refuses an existing folder that is a junction or isn't owned by SYSTEM or Administrators, so a standard user can't swap in their own exe and get SYSTEM.
- **Sensitive buffers** (passwords, secrets, screenshots) are wiped with `SecureZeroMemory` after use.

## Limitations
- **No kernel component.** Anything running as **SYSTEM**, or as an **admin with SeDebug or SeTcb**, can ultimately defeat this design. It could patch or kill the host, inject into it, read the secret file, or unregister the service. The design detects and reports some of that; it doesn't prevent it. Standard users are blocked from the desktop, the host and the secrets. They *can* switch the screen away, and that is detected and reversed.
- **Pipe-name squatting is a denial of service.** While the service is idle, any process can create `\\.\pipe\LessSecureDesktop` first. Clients refuse to talk to it, so no secrets leak, but the real service can't be triggered until the squatter exits.
- **A switch can only be reversed after it happens.** Windows offers no way to block `SwitchDesktop`, so an attacker's desktop is visible for about 20 ms before it's reversed. That's too short to type a password into, but it isn't zero.
- **Password only.** A PIN or Windows Hello can't be verified with `LogonUserW`. Accounts with no usable password, such as passwordless Microsoft accounts, can't authenticate. Failed attempts count toward the account lockout policy.
- **Detection has gaps.** The handle scan runs every 250 ms, so a handle opened and closed between scans is only seen by the opt-in audit log. A hung host that the service has to force-kill could still leave the screen on the empty secure desktop (Ctrl+Alt+Del → Sign out recovers).
- **Single primary monitor.** The card is centred on the primary monitor; the dimmed backdrop covers all monitors.
- **Secrets are bound to this machine.** Machine-scope DPAPI means a copied `secrets.dat` is useless elsewhere. On this machine, the real barrier is the file's SYSTEM-only DACL.

---

## Source layout

```
meson.build                 top-level build (MSVC only)
common/                     shared static library
  protocol.h                wire format: client<->service and service<->host messages
  pipe.*                    framed overlapped pipe I/O, client connect (with trigger retry)
  sddl_util.*               SDDL -> SECURITY_ATTRIBUTES, the public pipe DACL
  paths.*                   %ProgramData% layout, EnsureSecureDir (anti-junction/owner check)
  log.*, win_util.*         logger, RAII handles, helpers
  app.manifest              PerMonitorV2 DPI, common controls v6, asInvoker
service/                    LsdService.exe
  main.cpp                  CLI, console mode, SCM service mode, idle exit
  portable.*                register / unregister / status, named-pipe trigger
  pipe_server.*             public pipe server, one thread per client
  client_identity.*         who is calling (kernel-derived) + Authenticode publisher
  auth_broker.*             request flow, attempt limits, secret release rule
  host_manager.*            per-prompt host launch (token + session), private channel
  credential_check.*        LogonUserW password verification
  secret_store.*            DPAPI-protected per-user secrets
securehost/                 LsdSecureHost.exe
  main.cpp                  channel loop, screenshot, prompt thread, password relay
  secure_desktop.*          random-name SYSTEM-only desktop
  desktop_monitor.*         ~1 ms input-desktop poll, reclaim, suspect lookup
  tamper_guard.*            process hardening + 250 ms handle/window/audit checks
  handle_scanner.*          system handle table scan for foreign handles to us
  audit_watch.*             SACLs + Security-log (4656) subscription
  consent_ui.*              Direct2D/DirectWrite prompt + tamper warning
  ui_resources.*            user theme/accent, account picture, screen capture, icons
weakclient/                 WeakClient.exe (+ auth_client.*, shared with PipeProbe)
tools/                      DesktopSpike, PipeProbe, TamperTest
scripts/                    build.ps1, tamper-tests.ps1
```

## Status
All seven milestones are implemented; see [LOG.md](LOG.md) for the history and test results.
- **Tested:** the end-to-end prompt, the password check, desktop-switch tampering, and the lock-screen fix.
- **Not yet rerun:** the TamperGuard attack tests (`scripts\tamper-tests.ps1`).
