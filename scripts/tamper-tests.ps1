<#
.SYNOPSIS
  Interactive tamper test suite. Each test opens a real secure prompt and attacks it.
  Run from an ELEVATED terminal after `dist\LsdService.exe register` (add --audit for
  the audit-log test). PsExec64 (Sysinternals) is needed for the SYSTEM-level tests.

  Watch the screen: when the red "This prompt was interfered with" warning appears,
  click OK. Do not type a password unless a test says so.
.EXAMPLE
  scripts\tamper-tests.ps1                    # all tests
  scripts\tamper-tests.ps1 -Only switch,host  # a subset
#>
param([string[]]$Only)
$ErrorActionPreference = 'Stop'
$root  = Split-Path -Parent $PSScriptRoot
$probe = "$root\dist\PipeProbe.exe"
$tt    = "$root\dist\TamperTest.exe"
$session = (Get-Process -Id $PID).SessionId
$results = @()

function Invoke-Test([string]$Name, [string]$Expect, [string]$Instructions, [scriptblock]$Attack) {
    if ($Only -and $Only -notcontains $Name) { return }
    Write-Host "`n=== $Name ===  expect: $Expect" -ForegroundColor Cyan
    Write-Host $Instructions -ForegroundColor Yellow
    $job = Start-Job -ScriptBlock { param($p, $r) & $p --reason $r } -ArgumentList $probe, "Tamper test: $Name"
    & $Attack
    $out = Receive-Job $job -Wait -AutoRemoveJob
    $status = ($out | Select-String '^status: (\w+)').Matches.Groups[1].Value
    $ok = $status -eq $Expect
    Write-Host ($out -join "`n")
    Write-Host ("RESULT: {0} (got {1})" -f ($(if ($ok) {'PASS'} else {'FAIL'}), $status)) -ForegroundColor $(if ($ok) {'Green'} else {'Red'})
    $script:results += [pscustomobject]@{ Test = $Name; Expected = $Expect; Got = $status; Pass = $ok }
}

Invoke-Test 'switch' 'Tampered' 'Do not type. The screen will flicker 3 times; click OK on the red warning.' {
    & $tt --switch 4000 --repeat 3 --interval 500 --fake-prompt
}
Invoke-Test 'desktop-denied' 'Denied' 'Do not type. An admin tries to open the desktop (should be denied, no warning). Then press No.' {
    & $tt --open-desktop --wait 3000
}
Invoke-Test 'host' 'Tampered' 'Do not type. An admin with SeDebugPrivilege opens the prompt process; click OK on the red warning.' {
    & $tt --open-host --wait 3000 --hold 4000
}
if (Get-Command PsExec64.exe -ErrorAction SilentlyContinue) {
    Invoke-Test 'system-window' 'Tampered' 'Do not type. A SYSTEM process puts a window on the secure desktop; click OK on the red warning.' {
        PsExec64.exe -accepteula -nobanner -s -i $session $tt --inject-window --wait 3000 --hold 4000 2>$null | Out-Null
    }
} else { Write-Host "`nPsExec64 not found: skipping system-window" -ForegroundColor DarkYellow }
Invoke-Test 'lock' 'Cancelled' 'Do not type. When the prompt appears, press Win+L, then sign back in.' { }
Invoke-Test 'password' 'Ok' 'Enter your correct Windows password (checks there are no false alarms).' { }

Write-Host "`n=== Summary ===" -ForegroundColor Cyan
$results | Format-Table -AutoSize
Write-Host "Logs: $env:ProgramData\LessSecureDesktop\logs\host.log"
