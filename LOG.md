# Development log

All work happened on 2026-12-13 on Windows 11 (build 26300), with MSVC 17.14 (VS 2022 Build Tools), Windows SDK 10.0.26100, Meson 1.12.1 and Ninja 1.13.2.

---

## Planning
- **Goal:** a non-kernel copy of the UAC secure desktop. A SYSTEM helper holds the secrets and owns a SYSTEM-only desktop; a weak user-mode app requests a "secure login"; the prompt looks like UAC; desktop switches are detected and reported as tampering.
- **Key constraint found:** services run in session 0, and a desktop can only be shown in its own session's window station. The design copies how UAC splits AppInfo and `consent.exe`: the service launches the UI host **as SYSTEM inside the user's session** (duplicated token + `TokenSessionId`).
- **Build system:** the user chose **Meson + MSVC** over CMake.
- **Toolchain:** the machine had no compiler at first. The user installed VS Build Tools, Python, Meson, Ninja and PsTools.

## Milestone 1: Feasibility spike ✅
`tools/DesktopSpike.exe`, run as SYSTEM in session 1 through `PsExec64 -s -i`.
- **Created and drawn:** it created `LessSecureDesktop` with the DACL `D:P(A;;GA;;;SY)` and drew a full-screen 2560×1440 window on it.
- **Input:** the keyboard (T) and mouse clicks both arrived. So the main risk, whether a restrictive DACL breaks rendering or input, is ruled out.
- **Simulated attack:** pressing T switched to Default. A 1 ms poll **detected it 1.41 ms** after it happened and took the screen back about 14 ms later.
- **Safety:** a watchdog always returns the screen to Default after 30 s.

## Milestone 2: Shared code, protocol, round trip ✅
- **`common/`:**
  - Framed, overlapped pipe I/O with timeouts and cancellation.
  - The wire protocol.
  - SDDL helpers, a logger, and RAII handles.
- **Pipe DACL bug caught during design:** `GENERIC_WRITE` includes `FILE_APPEND_DATA`, which for a pipe means `FILE_CREATE_PIPE_INSTANCE`. So users are granted `0x0012008B` (read + `FILE_WRITE_DATA`) instead, which stops them from adding fake server instances.
- **Service (console mode):**
  - The pipe server, with one thread per client.
  - Caller identity read from the kernel, via `GetNamedPipeClientProcessId` and impersonation at identification level.
  - One prompt per session at a time.
  - A stub broker that approves everything.
- **WeakClient:** a Win32 GUI. The request runs on a worker thread, and the client refuses a server that isn't in session 0 unless started with `--dev`.
- **PipeProbe:** a command-line twin of the button.
- **Tests:**
  - A strict client against the console broker was refused.
  - `--dev` returned Ok with a secret, and a repeat request returned the same secret.
  - Two requests at once gave one Ok and one Busy.
  - A second broker trying to take the pipe name got access denied.
- **Fixed:** console output was truncated at non-ASCII text. The fix was to switch stdout and stderr to UTF-8.

## Milestone 3: Real service + secure host ✅
The user asked for the app to be **portable**: start and stop the helper at will.
- **First version:** `LsdService.exe up/down/status`. `up` copied the binaries into `%ProgramData%\LessSecureDesktop\bin` (SYSTEM + Admins) and registered a temporary service.
  - The copy step exists because a SYSTEM service running an exe from a user-writable folder hands out SYSTEM to anyone who can replace that exe.
  - `EnsureSecureDir` refuses a folder that is a junction or was pre-created by a non-admin.
- **Host manager:** launches `LsdSecureHost.exe` as SYSTEM in the console session over a randomly named, SYSTEM-only pipe. The pipe's client end is the only handle the host inherits (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`). The host has to send a hello from the PID that was launched.
- **Host:** shows a Yes/No consent card on the secure desktop and always switches back to Default afterwards. It cancels the prompt if the service process dies.
- **Fixed:**
  - `IDC_NO` clashed with a cursor macro in `winuser.h`; the IDs were renamed.
  - PowerShell 5 wrote UTF-8 files *with a BOM*, which Meson rejects; the BOM was stripped.
  - The log file was opened exclusively, so nobody could read it while the service ran; it's now opened with shared read.
  - A console broker left running by the user locked `LsdService.exe`; the user stopped it.
- **Tests:**
  - The service ran as SYSTEM in session 0 and the host as SYSTEM in session 1.
  - Yes returned Ok and No returned Denied. One run first looked like a bug, but the user had clicked the wrong button; the retest passed.
  - Repeat requests returned the same secret.
  - A killed host was started again about 20 ms later.

## Pivot: daemonless ✅
The user asked to get rid of the always-running daemon. Something privileged still has to be **registered** once, because otherwise a user process could obtain SYSTEM, which would be a privilege-escalation bug. But nothing has to **run**.
- **Commands:** `register` / `unregister [--purge]` / `status` replace up/down.
- **Start trigger:** the service gets a **named-pipe start trigger** (`SERVICE_TRIGGER_TYPE_NETWORK_ENDPOINT` with `NAMED_PIPE_EVENT_GUID`, data `LessSecureDesktop`). When a client tries to open the pipe, the Service Control Manager starts the service.
- **Idle exit:** the service exits after 30 s idle.
- **One host per prompt:** a fresh host is launched for each prompt and creates a **randomly named** desktop. Nothing can be pre-created or held between prompts.
- **Client side:**
  - It retries while the service starts.
  - It checks that the **pipe server PID equals the registered service's PID**, and that the service runs as LocalSystem from the protected `bin` folder.
  - It retries once if a connection breaks within 3 s, which happens when the service is exiting for idleness.
- **Secret store moved forward from milestone 4:** secrets now live in `data\secrets.dat`, encrypted with machine-scope DPAPI plus app entropy, with a SYSTEM-only DACL. The file is replaced atomically.
- **Tests:**
  - After `register`, nothing was running.
  - The first request started the service from cold.
  - The service exited after 30 s idle.
  - A second cold-started request got the **same secret from disk**.
  - A fake broker holding the free pipe name was **refused** by the client.
- **Known limitation:** a process squatting on the pipe name causes a denial of service, but it can't steal secrets.

## Milestone 4: Credential prompt ✅
- **Prompt drawing:** Direct2D and DirectWrite for all drawing. The password box is a real `EDIT` control (`ES_PASSWORD`, with a cue banner). The rest is a dimmed screenshot of the whole virtual screen; the user's theme, accent colour (from `HKU\<sid>`) and account picture; the app icon; "Show more details"; a reveal button; keyboard navigation; a countdown; and an error shake.
- **Password checks:** each submitted password goes host → service as `CheckPassword`. The service runs `LogonUserW(LOGON32_LOGON_INTERACTIVE)` and checks that the token's SID matches the caller. Wrong attempts are followed by a growing delay (1 s, 2 s, 3 s…), and the prompt is denied after 5.
- **Release rule:** the secret is released only if the **service** accepted a password during that prompt. If the host claims Ok without that, the result is Tampered.
- **Publisher:** shown from `WinVerifyTrust` plus the signer's certificate name (embedded signatures only, no network calls).
- **Built cleanly on the first compile.**
- **Tests:**
  - Wrong passwords gave error 1326 and an inline error. In the first run every attempt was mistyped, so the user confirmed the system was correct and retried.
  - The correct password returned **Ok with the persisted secret**.
  - No returned Denied.
- **Branding change at the user's request:** the caption "User Account Control" became **"Less Secure Desktop"**, and the UAC shield was replaced by a lock glyph in the accent colour, so the prompt can't be mistaken for real UAC.

## Milestone 5: Desktop-switch monitor + tamper warning ✅
- **`desktop_monitor.cpp`:** a `THREAD_PRIORITY_TIME_CRITICAL` thread with `timeBeginPeriod(1)` polls the input desktop. It starts before the switch to the secure desktop, arms once the secure desktop is seen as the input desktop, and stops before the switch back.
  - **Winlogon, Screen-saver, or a desktop that can't be opened:** Windows itself, so the prompt is cancelled.
  - **Any other desktop:** tampering. The monitor calls `SwitchDesktop(secure)` immediately, keeps fighting repeated switches (one event per incident), and identifies the topmost non-shell window on the attacker's desktop.
- **Session notifications:** lock, logoff and disconnect cancel the prompt.
- **Tamper warning:**
  - A red strip and alert glyph, with the title "This prompt was interfered with".
  - An explanation plus timings, number of attempts and the suspect.
  - A single OK button.
  - The password field is wiped, any check in flight is aborted, and any late verdict is ignored.
  - The warning's lifetime is capped so the service never tears it down mid-display.
- **`tools/TamperTest.exe`:** `--switch`, `--repeat`, `--interval` and `--fake-prompt`.
- **Test** (elevated attacker, 3 switches 500 ms apart, behind a fake prompt window):
  - Detected in **4.4–5.4 ms**.
  - Screen taken back after about **19–21 ms** as measured by the attacker (Windows' own `SwitchDesktop` takes about 15 ms).
  - Culprit identified as `TamperTest.exe (pid 10900), window "FAKE password prompt (TamperTest)"`.
  - Client result: **Tampered** (3 times), and nothing released.
  - The attacker couldn't even read the secure desktop's name (`OpenInputDesktop` → error 5).
- **Open:**
  - Lock (Win+L) during a prompt should give Cancelled. It's implemented but hasn't been tested yet; it needs the user.
  - Detection could be brought closer to the spike's 1.4 ms with a lighter poll.

## Milestone 6: TamperGuard ✅ (built; attack tests not fully confirmed)
- **Hardening when the host starts (`tamper_guard.cpp`):**
  - The process DACL becomes `D:P(A;;GA;;;SY)`.
  - Mitigation policies: extension points disabled (AppInit, global hooks, Winsock layers); no images from remote shares or low-integrity files; System32 images preferred.
  - **Microsoft-signed DLLs only** from the moment the prompt UI has loaded (GPU, fonts and icons are already in by then).
  - Strict handle checks were tried and removed: they turn any stray invalid handle inside a Windows DLL into a crash in the middle of a prompt.
- **Checks every 250 ms while a prompt is open.** Each finding is reported once. It triggers the same red warning as a desktop switch, and the client gets Tampered.
  - **Handle scan (`handle_scanner.cpp`):** `NtQuerySystemInformation(SystemExtendedHandleInformation)` with SeDebugPrivilege. It finds the kernel addresses of our own process and desktop objects and lists every other process holding a handle to them.
    - A handle to the **desktop** is tampering unless it belongs to csrss, dwm or winlogon.
    - A handle to the **process** with memory, thread, handle or control rights is tampering unless it belongs to core Windows (csrss, lsass, System, services, wininit, Defender) or our own service.
  - **Window audit:** `EnumDesktopWindows` on the secure desktop. Any window another process owns is tampering.
  - **Audit-log watch (`audit_watch.cpp`, opt-in):**
    - SACLs on the host process (`0xA7B` for Everyone) and on the desktop (`S:(AU;SAFA;GA;;;WD)`).
    - An `EvtSubscribe` on the Security log for event 4656 about our objects. This catches **denied** open attempts as well as successful ones.
    - It needs the machine-wide "Kernel Object" audit subcategory, so it is only turned on by `register --audit`. `unregister` restores the earlier setting from `audit-previous.txt`.
- **Lighter desktop poll:** the hot path opens the input desktop with `DESKTOP_READOBJECTS` only. Enumeration rights are requested only after a switch, to name the suspect.
- **TamperTest:** new `--open-desktop`, `--open-host` (with SeDebug) and `--inject-window` (SYSTEM, via PsExec) attacks, plus `--wait` and `--hold`.

## Milestone 7: Scripts, lock-screen fix, docs ✅
- **`scripts/build.ps1`:** configure (first time), compile, install to `dist\`, with an optional `-Clean`. Tested.
- **`scripts/tamper-tests.ps1`:** interactive suite that starts a real prompt for each test, runs the attack and checks the client's result. Tests: switch, desktop-denied, host, system-window, lock, password.
- **Bug found by the first suite run: stranded on an empty desktop.** In the lock test (Win+L during a prompt), the prompt cancelled correctly but `SwitchDesktop(Default)` fails while the lock screen is up. The host then exited, or the service killed it after 3 s. On unlock, Windows returned to the desktop that was active before the lock: the prompt's private desktop, now empty and openable only by SYSTEM. The user had to sign out.
  - **Fix:**
    - If the host can't give the screen back, it sets `PromptResult.screenPending`, sends the result anyway (the client isn't delayed), and waits until Windows returns to its desktop on unlock. It then switches to Default and exits.
    - The service doesn't terminate a host that is waiting like this.
    - A crash handler in the host switches back to Default before the process dies.
  - **Retest:** the user reported the lock case now works.
- **Open:**
  - The full tamper suite (switch, host, system-window, audit log) hasn't been rerun and confirmed since the fix.
  - A host that *hangs* (rather than crashing) and is force-killed by the service could still strand the user. Workaround: Ctrl+Alt+Del → Sign out. A possible fix is a small "rescue" process the service starts after a forced kill.
