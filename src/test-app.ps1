# test-app.ps1 - app-only folders, the parts that need no admin rights: the command's answers,
# what it refuses, the stored-password encryption. verify-app.ps1 (elevated) does the real thing.
$tmp = Join-Path $env:TEMP ('guard-app-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$script:GuardConfigPath = Join-Path $tmp 'data\config.json'
. "$PSScriptRoot\guard-shell.ps1"
$ErrorActionPreference = 'Continue'
$script:User = Get-GuardUser; $script:Cfg = New-GuardConfig
$script:pass = 0; $script:fail = 0
function Check($n, $c) { if ($c) { Write-Host "  PASS  $n" -ForegroundColor Green; $script:pass++ } else { Write-Host "  FAIL  $n" -ForegroundColor Red; $script:fail++ } }
function Out-Of([string]$c) { (Invoke-GuardCommand $c 6>&1 | Out-String -Width 400) }
$A = Join-Path $tmp 'Alpha'; New-Item -ItemType Directory $A -Force | Out-Null
try {
    Check 'no folder yet: says so' ((Out-Of 'app') -match 'no folder protected yet')
    $script:Cfg.folders = @([pscustomobject]@{ path = $A; name = 'Alpha'; skip = @(); added = (Get-Date).ToString('o') })
    Check 'app: not app-only, says how' ((Out-Of 'app') -match 'not app-only.*app <program\.exe>')
    Check 'app <exe> without admin: refused' ((Out-Of 'app C:\Windows\System32\charmap.exe') -match 'needs administrator')
    $script:Cfg.folders[0] | Add-Member -NotePropertyName app -NotePropertyValue ([pscustomobject]@{ exe = 'C:\Windows\System32\charmap.exe'; account = 'guard-app-abc123' })
    Check 'app: shows the program and the account' ((Out-Of 'app') -match 'only C:\\Windows\\System32\\charmap\.exe' -and (Out-Of 'app') -match 'guard-app-abc123')
    Check 'folders: marks it' ((Out-Of 'folders') -match 'only charmap\.exe')
    Check 'move folder: refused while app-only' ((Out-Of 'move folder') -match 'app off  first')
    Check 'help app explains it' ((Out-Of 'help app') -match 'access denied' -and (Out-Of 'help app') -match 'app off')
    Check 'the shortcut name: program and folder' ((Get-GuardAppLinkName $script:Cfg.folders[0]) -match '- Alpha \(guard\)\.lnk$')
    Check 'shortcut only for the folder it was made for' ((Get-GuardAppFolder $A) -and -not (Get-GuardAppFolder "$A\other") -and (Get-GuardAppFolder "`"$A\`""))
    Check 'Program Files / Windows: a safe place for the program' ((Test-GuardAppExePlace 'C:\Windows\System32\charmap.exe') -and -not (Test-GuardAppExePlace "$env:LOCALAPPDATA\Programs\x\x.exe"))
    $e = Protect-GuardAppSecret 'Gu4!secret-pw'
    Check 'the password is stored encrypted, and comes back' ($e -notmatch 'secret' -and (Unprotect-GuardAppSecret $e) -eq 'Gu4!secret-pw')
    $p = New-GuardAppPassword
    Check 'new passwords: long, every kind of character' ($p.Length -ge 40 -and $p -cmatch '[A-Z]' -and $p -cmatch '[a-z]' -and $p -match '\d' -and $p -match '[^A-Za-z0-9]')
    Check 'only guard-app-* accounts are ever removed' ($null -eq (Remove-GuardAppAccount 'Administrator') -and (Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' }))

    Write-Host "`n== Security Vault on: the working copy (no admin: no permissions, same steps) ==" -ForegroundColor Cyan
    $env:GUARD_VAULT_ROOT = Join-Path $tmp 'sv'
    $rsa = New-Object Security.Cryptography.RSACng 2048
    $S = [pscustomobject]@{ dataPub = $rsa.ToXmlString($false); ownerSid = 'S-1-5-32-544' }
    $O = Join-Path $tmp 'Sealed'; New-Item -ItemType Directory $O -Force | Out-Null
    $V = [pscustomobject]@{ id = 'v1'; path = $O; root = $env:GUARD_VAULT_ROOT }; New-Item -ItemType Directory (Get-VaultDir $V) -Force | Out-Null
    $W = Join-Path $tmp 'Work'; New-Item -ItemType Directory "$W\sub" -Force | Out-Null
    $Elsewhere = Join-Path $tmp 'Elsewhere'; New-Item -ItemType Directory $Elsewhere -Force | Out-Null; Set-Content "$Elsewhere\c.txt" 'NOT-YOURS'
    cmd /c mklink /J "$W\link" "$Elsewhere" | Out-Null
    Set-Content "$W\a.txt" 'AAA'; Set-Content "$W\sub\b.txt" 'BBB'; Set-Content "$W\x.txt.open-0123abcd" 'half'
    # a file the program deleted: it was in the working copy at the start, and is sealed in the vault
    [void](Write-VaultFile "$W\a.txt" (Get-SecureGv $V 'gone.txt') $S.dataPub); [IO.File]::WriteAllBytes("$O\gone.txt", (New-Object byte[] 0))
    $names = @(Get-GuardAppWorkFiles $W | ForEach-Object { $_.FullName.Substring($W.Length + 1) })
    Check 'working copy: real files only (no link, no half-written file)' (($names -contains 'a.txt') -and ($names -contains 'sub\b.txt') -and -not ($names -match 'link|open-'))
    $seen = @{}
    Check 'just saved: waits (2 seconds), nothing goes in yet' ((Sync-GuardAppWork $S $V $W $script:User $seen) -eq 0 -and -not (Test-Path (Get-SecureGv $V 'a.txt')))
    $left = Sync-GuardAppWork $S $V $W $script:User $seen @('a.txt', 'gone.txt') -Final
    $priv = $rsa
    Check 'closed: every save went into the vault, checked' ($left -eq 0 -and ((Read-VaultFile (Get-SecureGv $V 'a.txt') $null $priv) -eq (Get-VaultFileHash "$W\a.txt")) -and ((Read-VaultFile (Get-SecureGv $V 'sub\b.txt') $null $priv) -eq (Get-VaultFileHash "$W\sub\b.txt")))
    Check 'a new file: an empty placeholder in the sealed folder' ((Test-Path "$O\sub\b.txt") -and (Get-Item "$O\sub\b.txt").Length -eq 0)
    Check 'a link in the working copy is never read into the vault' (-not (Test-Path (Get-SecureGv $V 'link\c.txt')) -and -not (Test-Path "$O\link"))
    Check 'deleted by the program: gone from the vault and the folder' (-not (Test-Path (Get-SecureGv $V 'gone.txt')) -and -not (Test-Path "$O\gone.txt"))
    Check 'unchanged since the last time: not written again' ((Sync-GuardAppWork $S $V $W $script:User $seen) -eq 0)
    Set-Content "$W\later.txt" 'LLL'; (Get-Item "$W\later.txt").LastWriteTime = (Get-Date).AddMinutes(-1)
    Check 'while open: a finished save goes in' ((Sync-GuardAppWork $S $V $W $script:User $seen) -eq 0 -and (Test-Path (Get-SecureGv $V 'later.txt')))
    Check 'wiped: the working copy is gone' ((Remove-GuardAppWork $W) -and -not (Test-Path $W))
    Check 'wiping never follows a link (the file it pointed at is untouched)' ((Get-Content "$Elsewhere\c.txt" -Raw) -match 'NOT-YOURS')
} finally { $env:GUARD_VAULT_ROOT = ''; Remove-Item -LiteralPath $tmp -Recurse -Force -EA SilentlyContinue }
Write-Host "`n$script:pass passed, $script:fail failed"
