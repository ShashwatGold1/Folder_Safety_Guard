# verify-app.ps1 - RUN ELEVATED. App-only folders for real, on a throwaway folder and a test
# config (never the installed guard's): hidden account, permissions, the stored key, the program
# running as the account, app off, remove. -Handover <dir>: after "app", waits (max 4 min) for
# a program WITHOUT admin rights (an AI agent, the user) to try the folder, then goes on.
param([string]$Handover = '')
$ErrorActionPreference = 'Continue'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host 'NOT ELEVATED' -ForegroundColor Red; return }
$tag = [guid]::NewGuid().ToString('N').Substring(0, 6)
$work = Join-Path $env:TEMP "guard-app-verify-$tag"
$script:GuardConfigPath = Join-Path $work 'data\config.json'
$env:GUARD_NOBROWSER = '1'
. "$PSScriptRoot\guard-shell.ps1"
$ErrorActionPreference = 'Continue'
$script:User = $id.Name; $script:Cfg = New-GuardConfig
# the Security Vault of this test only: never the PC's real one (its state file, sealed copies,
# hidden owner account, chip key, Explorer menu)
function Get-VaultRootFor([string]$Path = '') { return (Join-Path $work 'sv') }
function Get-VaultAccount { return "gv-$tag" }
function Test-VaultSoftChip { return $true }
function New-VaultRecoveryCode { return '11111-22222-33333-44444-55555-66666' }
function Set-SecureMenu([switch]$Off) { }
function Test-GuardAutoVault { return $false }   # init here: no PIN question (the vault is turned on below)
$vpin = 'test-pin-1234'
$script:GuardAppLinkDir = Join-Path $work 'links'; New-Item -ItemType Directory $script:GuardAppLinkDir -Force | Out-Null
$script:pass = 0; $script:fail = 0
function Check($n, $c) { if ($c) { Write-Host "  PASS  $n" -ForegroundColor Green; $script:pass++ } else { Write-Host "  FAIL  $n" -ForegroundColor Red; $script:fail++ } }
function Out-Of([string]$c) { (Invoke-GuardCommand $c 6>&1 | Out-String -Width 400) }
function Feed([string[]]$a) { $script:InputQueue = New-Object System.Collections.Queue; foreach ($x in $a) { $script:InputQueue.Enqueue($x) } }
function As-App($AppF, [string]$Code, [string]$WorkDir = '') {
    # the program = powershell, as the folder's account; what it saw comes back in a file it may
    # write (in "your Documents" of this test, which the account may use like you)
    $out = Join-Path $UserDocs ("r-" + [guid]::NewGuid().ToString('N').Substring(0, 6) + '.txt')
    $r = Start-GuardApp $AppF @('-NoProfile', '-NonInteractive', '-Command', "& { $Code } *>&1 | Out-File -Encoding utf8 '$out'") -WorkDir $WorkDir
    if (-not $r.Ok) { return "START FAIL: $($r.Text)" }
    [void]$r.Process.WaitForExit(30000)
    $res = ''; if (Test-Path $out) { $res = (Get-Content $out -Raw); Remove-Item $out -Force }
    return $res
}
function Size($p) { try { return (Get-Item -LiteralPath $p -Force -EA Stop).Length } catch { return -1 } }
function Plain($V, [string]$Rel, $Keys) { $t = Join-Path $work ('p-' + [guid]::NewGuid().ToString('N').Substring(0, 6)); [void](Read-VaultFile (Get-SecureGv $V $Rel) $t $Keys.Priv); $c = Get-Content $t -Raw; Remove-Item $t -Force; return $c }

$TestRoot = Join-Path $env:USERPROFILE "guard-app-test-$tag"; $Dir = Join-Path $TestRoot 'Data'   # init also locks the folder above: a throwaway one
$UserDocs = Join-Path $TestRoot 'MyDocs'; $Proj = Join-Path $UserDocs 'Proj'   # stands in for your Documents, with a protected folder in it
New-Item -ItemType Directory $Proj -Force | Out-Null; Set-Content "$UserDocs\mine.txt" 'MINE'; Set-Content "$Proj\p.txt" 'PROJ'
$script:GuardAppUserDirs = @{ Profile = $null; Dirs = @($UserDocs) }
$accts = @()
New-Item -ItemType Directory "$Dir\sub" -Force | Out-Null
Set-Content "$Dir\secret.txt" 'TOPSECRET-app'; Set-Content "$Dir\sub\deep.txt" 'TOPSECRET-deep'
Set-Content "$Dir\moved-in.txt" 'TOPSECRET-moved'; icacls "$Dir\moved-in.txt" /grant "$($script:User):F" | Out-Null   # an explicit grant, like a file moved in
$psExe = Get-GuardPowerShellExe
$acct = $null
try {
    Write-Host "== init, then app ==" -ForegroundColor Cyan
    Check 'the test sees its own vault (off), not the real one' (-not (Test-SecurityOn) -and -not (Read-VaultState))
    $o = Out-Of "init $Dir"; Check 'init: protected' ($o -cmatch 'Folder is Protected Successfully\.')
    Check 'app before: not app-only' ((Out-Of 'app') -match 'not app-only')
    Check 'app with a non-program: refused' ((Out-Of "app $Dir\secret.txt") -match "give the program's \.exe")
    $inst = Join-Path $TestRoot 'Voice Support_1.6.0_x64-setup.exe'; Copy-Item $psExe $inst
    Check 'app with an installer (x-setup.exe): refused, says to install it first' ((Out-Of "app `"$inst`"") -match 'looks like an installer')
    # another program's sandbox accounts may read it (like Codex on .claude): app must close it to them too
    New-LocalGroup -Name "gt-rd-$tag" -Description 'guard test: a sandbox readers group' | Out-Null
    icacls $Dir /grant "gt-rd-${tag}:(OI)(CI)(RX)" | Out-Null
    Check 'the readers group can read the folder (set up)' ((icacls $Dir | Out-String) -match "gt-rd-$tag")
    # a setup that fails half way: everything back exactly as it was
    # (the same entries in another order: Windows orders inherited ones as it likes, access is the same)
    $sddl = { param($p) $s = (Get-Item -LiteralPath $p -Force).GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access'); (($s -split '(?=\()') | Sort-Object) -join '' }
    $was = @{}; foreach ($p in @($Dir, "$Dir\secret.txt", "$Dir\sub", "$Dir\moved-in.txt")) { $was[$p] = & $sddl $p }
    $realOpen = ${function:Get-GuardAppOpenings}; $preAccts = @(Get-LocalUser 'guard-app-*' -EA SilentlyContinue | ForEach-Object { $_.Name })
    function Get-GuardAppOpenings { return @('forced-for-the-test') }
    $o = Out-Of "app $psExe"
    Set-Item function:Get-GuardAppOpenings $realOpen
    $same = $true; foreach ($p in $was.Keys) { if ((& $sddl $p) -ne $was[$p]) { $same = $false; Write-Host "      changed: $p`n        was $($was[$p])`n        now $(& $sddl $p)" -ForegroundColor DarkGray } }
    Check 'a setup that fails: says nothing was changed' ($o -match 'nothing was changed')
    Check 'a setup that fails: every permission exactly as before' $same
    Check 'a setup that fails: no account left' (-not @(Get-LocalUser 'guard-app-*' -EA SilentlyContinue | Where-Object { $preAccts -notcontains $_.Name }).Count)
    $o = Out-Of "app $psExe"; Write-Host $o -ForegroundColor DarkGray
    Check 'Folder is App-only.' ($o -cmatch 'Folder is App-only')
    Check 'another readers group: closed too, and said' ($o -match "also closed to.*gt-rd-$tag" -and -not ((icacls $Dir | Out-String) -match "gt-rd-$tag"))
    $cf = Cur; $acct = $cf.app.account; $accts += $acct
    $u = Get-LocalUser -Name $acct -EA SilentlyContinue
    Check 'a hidden account of its own' ($u -and $u.Enabled -and ((Get-ItemProperty $script:GuardAppHideKey -Name $acct -EA SilentlyContinue).$acct -eq 0))
    $sid = $u.SID.Value
    Check 'nothing in the folder open to anyone else (checked item by item)' (@(Get-GuardAppOpenings $Dir $script:User $sid).Count -eq 0)
    $keyAces = @((Get-Acl (Get-GuardAppKeysPath)).Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Select-Object -Unique)
    Check 'the stored password: only SYSTEM and administrators' (@($keyAces | Where-Object { @('S-1-5-18', 'S-1-5-32-544') -notcontains $_ }).Count -eq 0 -and $keyAces.Count -ge 1)
    Check 'the stored password is not plain text' (-not ((Get-Content (Get-GuardAppKeysPath) -Raw) -match [regex]::Escape('Gu4!')))
    $lnk = Get-ChildItem $script:GuardAppLinkDir -Filter '*.lnk' | Select-Object -First 1
    $sc = $null; if ($lnk) { $sc = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk.FullName) }
    Check 'a shortcut that starts guard -App for this folder' ($sc -and $sc.TargetPath -ieq $psExe -and $sc.Arguments -match [regex]::Escape("-App `"$Dir`""))
    Check 'folders shows it' ((Out-Of 'folders') -match 'only powershell\.exe')

    Write-Host "`n== the program, as the hidden account ==" -ForegroundColor Cyan
    $res = As-App $cf "[Security.Principal.WindowsIdentity]::GetCurrent().Name; Get-Content '$Dir\secret.txt'; Get-Content '$Dir\sub\deep.txt'; Get-Content '$Dir\moved-in.txt'; Set-Content '$Dir\saved-by-app.txt' 'saved'; 'SAVED-OK'; try { Get-ChildItem '$env:USERPROFILE\Documents' -EA Stop | Out-Null; 'DOCS-READABLE' } catch { 'DOCS-DENIED' }"
    Write-Host ("      " + ($res -replace "`r?`n", ' | ')) -ForegroundColor DarkGray
    Check 'runs as the hidden account' ($res -notmatch 'START FAIL' -and $res -match ('\\' + [regex]::Escape($acct)))
    Check 'reads every file, subfolders and moved-in ones too' ($res -match 'TOPSECRET-app' -and $res -match 'TOPSECRET-deep' -and $res -match 'TOPSECRET-moved')
    Check 'saves new files: works normally' ($res -match 'SAVED-OK' -and (Test-Path "$Dir\saved-by-app.txt"))
    # (programs delete with the file API: PowerShell's Remove-Item also reads the folders above, which the account can't)
    foreach ($w in @("$Dir\del-top.txt", "$Dir\sub\del-sub.txt")) {
        $d = As-App $cf "Set-Content '$w' 'x'; [IO.File]::Delete('$w'); 'DEL-OK'"
        $okDel = ($d -match 'DEL-OK') -and -not (Test-Path $w)
        Check ("deletes a file it made: " + $w.Substring($Dir.Length + 1)) $okDel
        if (-not $okDel) {
            Write-Host ("      " + ($d -replace "`r?`n", ' | ')) -ForegroundColor DarkGray
            foreach ($x in @((Split-Path $w), $w)) { if (Test-Path $x) { Write-Host "      icacls $x" -ForegroundColor DarkGray; (icacls $x) | ForEach-Object { Write-Host "        $_" -ForegroundColor DarkGray } } }
        }
    }
    Check "it can't read your own files you did not give it (the real Documents)" ($res -match 'DOCS-DENIED')
    Check 'a file the program made is closed to others too' (@(Get-GuardAppOpenings $Dir $script:User $sid).Count -eq 0)
    $res = As-App $cf "Get-Content '$UserDocs\mine.txt'; Set-Content '$UserDocs\by-app.txt' 'APPWROTE'; 'W-OK'"
    Check 'your folders: the program reads and saves there, like you' ($res -match 'MINE' -and $res -match 'W-OK' -and (Get-Content "$UserDocs\by-app.txt" -Raw) -match 'APPWROTE')
    Check 'your folders: you keep full access' ((Get-Content "$UserDocs\by-app.txt" -Raw) -match 'APPWROTE')
    $o = Out-Of "init $Proj"; Out-Of 'use 1' | Out-Null
    Check 'a protected folder in your folders (init after app)' ($o -cmatch 'Folder is Protected Successfully\.')
    $res = As-App $cf "Get-Content '$Proj\p.txt'; try { [IO.File]::Delete('$Proj\p.txt'); 'DEL-DONE' } catch { 'DEL-DENIED' }"
    Check "the program reads your protected folder, but guard's delete lock stops it too" ($res -match 'PROJ' -and $res -match 'DEL-DENIED' -and (Test-Path "$Proj\p.txt"))

    if ($Handover) {
        Write-Host "`n== handing over to a program without admin rights ==" -ForegroundColor Cyan
        Set-Content (Join-Path $Handover 'ready.txt') ("$Dir`n" + (Get-GuardAppKeysPath))
        for ($i = 0; $i -lt 480 -and -not (Test-Path (Join-Path $Handover 'agent-done.txt')); $i++) { Start-Sleep -Milliseconds 500 }
        Check 'the non-admin side finished its tries' (Test-Path (Join-Path $Handover 'agent-done.txt'))
    }

    $n = 0; foreach ($i in 1..5) { $x = As-App $cf "'START-OK'"; if ($x -match 'START-OK') { $n++ } }
    Check '5 starts in a row: every one works' ($n -eq 5)

    Write-Host "`n== a window program as the account ==" -ForegroundColor Cyan
    foreach ($g in @("$env:SystemRoot\System32\notepad.exe", "$env:SystemRoot\System32\charmap.exe")) {
        $tmpF = [pscustomobject]@{ path = $Dir; name = 'x'; app = [pscustomobject]@{ exe = $g; account = $acct } }
        $r = Start-GuardApp $tmpF
        Start-Sleep -Seconds 4
        $alive = @(Get-GuardAppProcesses $acct | Where-Object { $_.Name -ieq (Split-Path $g -Leaf) })
        Write-Host ("      {0}: started={1} still running as the account={2}" -f (Split-Path $g -Leaf), $r.Ok, $alive.Count) -ForegroundColor DarkGray
        $alive | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -EA SilentlyContinue }
        if ((Split-Path $g -Leaf) -eq 'charmap.exe') { Check 'a classic window program runs as the account' ($r.Ok -and $alive.Count -ge 1) }
    }

    Write-Host "`n== a program installed only for you (private folder, like AppData\Local) ==" -ForegroundColor Cyan
    $myDir = Join-Path $TestRoot 'MyProg'; New-Item -ItemType Directory $myDir -Force | Out-Null
    icacls $myDir /inheritance:r /grant "$($script:User):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    $myExe = Join-Path $myDir 'my-prog.exe'; Copy-Item $psExe $myExe
    $sidA = Get-GuardAppSid $acct
    $myF = [pscustomobject]@{ path = $Dir; name = 'x'; app = [pscustomobject]@{ exe = $myExe; account = $acct } }
    $x = As-App $myF "'START-OK'"
    Check 'a program in your private folder starts as the account (its folder opened to it)' ($x -match 'START-OK' -and (icacls $myDir | Out-String) -match ([regex]::Escape($sidA) + '|' + [regex]::Escape($acct)))
    Revoke-GuardAppExeDir $myExe $sidA
    Check 'app off takes that back' ((icacls $myDir | Out-String) -notmatch ([regex]::Escape($sidA) + '|' + [regex]::Escape($acct)))

    Write-Host "`n== Security Vault on, with an app-only folder ==" -ForegroundColor Cyan
    Feed @($vpin, $vpin, '11111-22222-33333-44444-55555-66666'); $o = Out-Of 'security vault on'; Write-Host $o -ForegroundColor DarkGray
    Check 'security vault on: works with an app-only folder' ($o -cmatch 'Security Vault is On\.')
    Check 'the app-only folder is sealed like the others: empty placeholders' ((Size "$Dir\secret.txt") -eq 0 -and (Size "$Dir\sub\deep.txt") -eq 0)
    $res = As-App $cf "try { [IO.File]::ReadAllBytes('$Dir\secret.txt').Length; 'READ' } catch { 'DENIED' }" $UserDocs
    Check 'the program''s account may not touch the sealed folder itself' ($res -match 'DENIED' -and $res -notmatch 'READ')
    $res = As-App $cf "try { [IO.File]::WriteAllText('$Proj\p.txt', 'OVERWRITE'); 'WROTE' } catch { 'W-DENIED' }" $UserDocs
    Check 'your other sealed folders: the program can''t write into a placeholder (it would be sealed over the real file)' ($res -match 'W-DENIED' -and (Size "$Proj\p.txt") -eq 0)
    $o = (Invoke-SecurityUnlock "$Dir\secret.txt" 6>&1 | Out-String)
    Check 'right-click Unlock: refused for an app-only folder' ($o -match 'app-only: only powershell\.exe opens it')
    Check '"app" works while the vault is on' ((Out-Of 'app') -match 'shortcut asks your PIN')

    Write-Host "`n== open: the working copy ==" -ForegroundColor Cyan
    $vs = Read-VaultState; $keys = Open-VaultKeys $vs $vpin; $V = Get-SecureVault $vs $Dir
    $w = Open-GuardAppWork $cf $keys $script:User
    $prof = Get-GuardAppProfile $sid
    Check 'working copy: in the account''s own _guard folder' ($w.Work -ieq (Join-Path $prof '_guard\Data'))
    Check 'working copy: every file, real again' ((Get-Content "$($w.Work)\secret.txt" -Raw) -match 'TOPSECRET-app' -and (Get-Content "$($w.Work)\sub\deep.txt" -Raw) -match 'TOPSECRET-deep')
    $wAces = @((Get-Acl "$($w.Work)\secret.txt").Access | Where-Object { $_.AccessControlType -eq 'Allow' } | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Select-Object -Unique)
    Check 'working copy: only the account, SYSTEM and administrators' (@($wAces | Where-Object { @('S-1-5-18', 'S-1-5-32-544', $sid) -notcontains $_ }).Count -eq 0 -and ($wAces -contains $sid))
    Check 'the open copy is written down (admin-only state)' (@((Read-VaultState).appOpen | Where-Object { $_.folder -ieq $Dir }).Count -eq 1)
    Check 'the sealed folder still holds only placeholders' ((Size "$Dir\secret.txt") -eq 0)
    $res = As-App $cf "Add-Content '.\secret.txt' 'EDITED'; Set-Content '.\new.txt' 'NEWFILE'; [IO.File]::Delete((Resolve-Path '.\sub\deep.txt').Path); 'EDIT-OK'" $w.Work
    Check 'the program works on the working copy: edit, new file, delete' ($res -match 'EDIT-OK')
    if ($Handover) {
        Write-Host "      handing over (working copy open) to a program without admin rights" -ForegroundColor Cyan
        Set-Content (Join-Path $Handover 'ready-vault.txt') ("$($w.Work)`n$Dir`n" + (Get-VaultDir $V) + "`n$Proj")
        for ($i = 0; $i -lt 480 -and -not (Test-Path (Join-Path $Handover 'agent-vault-done.txt')); $i++) { Start-Sleep -Milliseconds 500 }
        Check 'the non-admin side finished its tries (working copy open)' (Test-Path (Join-Path $Handover 'agent-vault-done.txt'))
    }
    Check '"app off" refused while it is open' ((Out-Of 'app off') -match 'open right now')
    Check '"security vault off" refused while it is open' ((Out-Of 'security vault off') -match 'open in its program right now')
    Start-Sleep -Seconds 3
    [void](Sync-GuardAppWork (Read-VaultState) $w.Vault $w.Work $script:User $w.Seen)
    Check 'while open: guard puts each save into the vault (new file + placeholder)' ((Test-Path (Get-SecureGv $V 'new.txt')) -and (Size "$Dir\new.txt") -eq 0 -and (Plain $V 'new.txt' $keys) -match 'NEWFILE')
    Check 'while open: the edit is in the vault' ((Plain $V 'secret.txt' $keys) -match 'EDITED')
    Check 'a file the program made is not in the vault as plain text' (-not ([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes((Get-SecureGv $V 'new.txt'))) -match 'NEWFILE'))
    Check 'closed: sealed again' (Close-GuardAppWork $cf $script:User $w.Seen)
    Check 'closed: the working copy is wiped' (-not (Test-Path $w.Work))
    Check 'closed: a file the program deleted is gone from the vault and the folder' (-not (Test-Path (Get-SecureGv $V 'sub\deep.txt')) -and -not (Test-Path "$Dir\sub\deep.txt"))
    Check 'closed: nothing written down as open any more' (@((Read-VaultState).appOpen).Count -eq 0)

    Write-Host "`n== a crash: the background guard finishes it ==" -ForegroundColor Cyan
    $w = Open-GuardAppWork $cf $keys $script:User
    Set-Content "$($w.Work)\after-crash.txt" 'CRASHSAVE'; (Get-Item "$($w.Work)\after-crash.txt").LastWriteTime = (Get-Date).AddMinutes(-1)
    [void](Update-VaultState { param($st) foreach ($r in @($st.appOpen)) { $r.pid = 999999 } })
    Invoke-GuardAppLeftovers -User $script:User -Cfg $script:Cfg
    Check 'its save is in the vault, the working copy wiped' ((Plain $V 'after-crash.txt' $keys) -match 'CRASHSAVE' -and -not (Test-Path $w.Work) -and @((Read-VaultState).appOpen).Count -eq 0)

    Write-Host "`n== the whole session, as the shortcut runs it ==" -ForegroundColor Cyan
    $cf.app.exe = $psExe
    $code = Invoke-GuardAppSession $cf $keys $script:User @('-NoProfile', '-Command', "Set-Content '.\session.txt' 'SESSION'; Start-Sleep -Seconds 4") -EverySec 1 -NoHide 6>&1 | Select-Object -Last 1
    Check 'session: program ran on the working copy, sealed again when it closed' ((Plain $V 'session.txt' $keys) -match 'SESSION' -and (Size "$Dir\session.txt") -eq 0 -and @((Read-VaultState).appOpen).Count -eq 0 -and -not (Test-Path (Get-GuardAppWorkDir $cf)))
    $keys.Priv.Dispose()

    Write-Host "`n== the shortcut's own path: the PIN ==" -ForegroundColor Cyan
    function Read-Host { return '' }   # (its "press Enter to close": nobody at this window)
    $cf.app.exe = "$env:SystemRoot\System32\whoami.exe"   # a program that opens and closes by itself
    $before = (Get-Item (Get-SecureGv $V 'secret.txt')).LastWriteTime
    Feed @('wrong-pin-000'); $code = Invoke-GuardAppOpen $Dir 6>$null
    Check 'wrong PIN: nothing opens, no working copy' ($code -eq 1 -and -not (Test-Path (Get-GuardAppWorkDir $cf)) -and @((Read-VaultState).appOpen).Count -eq 0)
    Feed @($vpin); $code = Invoke-GuardAppOpen $Dir 6>$null
    Check 'right PIN: the program opens on a working copy, and it is sealed again when it closes' ($code -eq 0 -and -not (Test-Path (Get-GuardAppWorkDir $cf)) -and @((Read-VaultState).appOpen).Count -eq 0 -and (Size "$Dir\secret.txt") -eq 0)
    Check 'nothing changed in the vault when nothing was saved' ((Get-Item (Get-SecureGv $V 'secret.txt')).LastWriteTime -eq $before)
    Remove-Item Function:\Read-Host
    $cf.app.exe = $psExe

    Write-Host "`n== app off and app again, while the vault is on ==" -ForegroundColor Cyan
    $old = $acct
    Check 'app off (vault on)' ((Out-Of 'app off') -cmatch 'not App-only any more' -and -not (Get-LocalUser -Name $old -EA SilentlyContinue))
    $o = Out-Of "app $psExe"; Write-Host $o -ForegroundColor DarkGray
    $cf = Cur; $acct = $cf.app.account; $accts += $acct; $sid = Get-GuardAppSid $acct
    Check 'app (vault on): set up for a working copy, asks the PIN' ($o -cmatch 'Folder is App-only' -and $o -match 'then your PIN')
    $res = As-App $cf "try { [IO.File]::ReadAllBytes('$Dir\secret.txt').Length; 'READ' } catch { 'DENIED' }" $UserDocs
    Check 'the new account may not touch the sealed folder either' ($res -match 'DENIED' -and $res -notmatch 'READ')
    $res = As-App $cf "try { [IO.File]::WriteAllText('$Proj\p.txt', 'OVERWRITE'); 'WROTE' } catch { 'W-DENIED' }" $UserDocs
    Check 'the new account: placeholders made before it are closed to it too' ($res -match 'W-DENIED' -and (Size "$Proj\p.txt") -eq 0)

    Write-Host "`n== Security Vault off ==" -ForegroundColor Cyan
    Feed @($vpin); $o = Out-Of 'security vault off'; Write-Host $o -ForegroundColor DarkGray
    Check 'security vault off: works' ($o -cmatch 'Security Vault is Off\.')
    Check 'only the program''s account opens the folder again (checked item by item)' (@(Get-GuardAppOpenings $Dir $script:User $sid).Count -eq 0)
    $res = As-App $cf "Get-Content '$Dir\secret.txt'; Get-Content '$Dir\new.txt'; Get-Content '$Dir\session.txt'; Test-Path '$Dir\sub\deep.txt'"
    Check 'every save is back in the folder, the deleted file stays deleted' ($res -match 'EDITED' -and $res -match 'NEWFILE' -and $res -match 'SESSION' -and $res -match 'False')

    Write-Host "`n== app off ==" -ForegroundColor Cyan
    $o = Out-Of 'app off'
    Check 'Folder is not App-only any more.' ($o -cmatch 'not App-only any more')
    Check 'the account, its password and the shortcut are gone' (-not (Get-LocalUser -Name $acct -EA SilentlyContinue) -and -not (Read-GuardAppKeys).ContainsKey($acct) -and -not (Get-ChildItem $script:GuardAppLinkDir -Filter '*.lnk'))
    Check 'you may read the folder again' (@((Get-Acl $Dir).Access | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -ieq $script:User }).Count -ge 1)
    Check 'still protected from deleting' (@((Get-Acl "$Dir\secret.txt").Access | Where-Object { $_.AccessControlType -eq 'Deny' -and $_.IdentityReference.Value -ieq $script:User }).Count -ge 1)

    Write-Host "`n== app again, then remove ==" -ForegroundColor Cyan
    $o = Out-Of "app $psExe"; $acct = (Cur).app.account; $accts += $acct
    Check 'app-only again, a new account' ($o -cmatch 'Folder is App-only' -and (Get-LocalUser -Name $acct -EA SilentlyContinue))
    Check 'move folder refused while app-only' ((Out-Of 'move folder') -match 'app off  first')
    Feed @('1'); $o = Out-Of 'remove'
    Check 'remove: the account and the shortcut go too' (-not (Get-LocalUser -Name $acct -EA SilentlyContinue) -and -not (Get-ChildItem $script:GuardAppLinkDir -Filter '*.lnk'))
    Check 'remove: the folder is yours again (owner you, normal permissions)' (((Get-Acl $Dir).Owner -ieq $script:User) -and ((Get-Content "$Dir\secret.txt" -Raw) -match 'TOPSECRET-app'))
} catch { Check ('the test ran to the end: ' + $_.Exception.Message + ' ' + $_.ScriptStackTrace) $false }
finally {
    foreach ($a in @(Get-LocalUser | Where-Object { $_.Description -like 'guard: opens one app-only folder*' -and $accts -contains $_.Name })) { Remove-GuardAppAccount $a.Name }
    try { if (Test-SecurityOn) { Feed @($vpin); Out-Of 'security vault off' | Out-Null } } catch { }
    try { $vs = Read-VaultState; if ($vs) { $vs.vaults = @(); Save-VaultState $vs }; Remove-GuardVaultSystem | Out-Null } catch { }
    Remove-LocalUser -Name "gv-$tag" -EA SilentlyContinue
    Remove-LocalGroup -Name "gt-rd-$tag" -EA SilentlyContinue
    if (Test-Path $TestRoot) { icacls $TestRoot /setowner $script:User /T /C *> $null; icacls $TestRoot /reset /T /C *> $null; Remove-Item $TestRoot -Recurse -Force -EA SilentlyContinue }
    Remove-Item $work -Recurse -Force -EA SilentlyContinue
}
Check 'cleaned up: no test folder, no test account, no test vault account left' (-not (Test-Path $TestRoot) -and -not @($accts | Where-Object { Get-LocalUser -Name $_ -EA SilentlyContinue }).Count -and -not (Get-LocalUser -Name "gv-$tag" -EA SilentlyContinue) -and -not (Test-Path $work))
Write-Host "`n$script:pass passed, $script:fail failed"
