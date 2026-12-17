# guard-app.ps1 - App-only folders: only one program you pick can open the folder.
#   app <program.exe>   the current folder becomes app-only. guard makes a hidden account for it
#                       (one per folder, nobody signs in with it), gives only that account access
#                       (plus SYSTEM and administrators), and puts a shortcut on your Desktop and
#                       in Start. You, Explorer and every program you run (AI agents too) get
#                       "access denied".
#   app                 shows which program, if any
#   app open            opens the program now, as that account
#   app off             your access back, the account and shortcut removed
#   shortcut            Windows asks Yes (only programs with admin rights can answer it), then
#                       guard starts the program as the hidden account with its stored password.
#   your folders        the program may also use your Desktop, Documents, Downloads, Pictures,
#                       Music and Videos, like you. Guard's delete lock covers it there too.
# With the Security Vault on, the folder stays sealed (placeholders, as for every vault folder).
# The shortcut asks Windows' Yes, then the PIN. guard opens the files into a working copy in the
# hidden account's own _guard folder (nobody else can read it), starts the program, and copies every
# save into the vault itself (never the program). When the program closes, the last saves go in
# and the working copy is wiped. A crash or a restart: the background guard finishes it.
# Honest limits: whatever that program starts (plugins, its file dialog) has the same access;
# an administrator can read anything while it is open; a program that runs only one copy hands
# over to the copy you already have open and then runs as you (denied).
Add-Type -AssemblyName System.Security

$script:GuardAppLinkDir = $null   # tests: shortcuts go here instead of Desktop and Start
$script:GuardAppHideKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'

# ---- the stored passwords: admin-only file, DPAPI (this PC) -------------------------------
function Get-GuardAppKeysPath { return (Join-Path (Split-Path $script:GuardConfigPath -Parent) 'app-keys.json') }
function Protect-GuardAppKeysFile {
    # only SYSTEM and administrators, nothing inherited (the data folder lets every user read)
    $p = Get-GuardAppKeysPath
    if (-not (Test-Path -LiteralPath $p) -or -not (Test-GuardAdmin)) { return }
    Invoke-Icacls @($p, '/setowner', '*S-1-5-32-544') | Out-Null
    Invoke-Icacls @($p, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F') | Out-Null
}
function Read-GuardAppKeys {
    $h = @{}
    $p = Get-GuardAppKeysPath
    if (-not (Test-Path -LiteralPath $p)) { return $h }
    if (-not $script:GuardConfigIsTest -and -not (Test-GuardTrustedOwner $p)) { return $h }
    try { $j = [IO.File]::ReadAllText($p) | ConvertFrom-Json; foreach ($x in $j.PSObject.Properties) { $h[$x.Name] = [string]$x.Value } } catch { }
    return $h
}
function Save-GuardAppKeys($H) {
    $p = Get-GuardAppKeysPath
    $d = Split-Path $p -Parent; if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    $o = [ordered]@{}; foreach ($k in $H.Keys) { $o[$k] = $H[$k] }
    $tmp = "$p.tmp"
    [IO.File]::WriteAllText($tmp, ([pscustomobject]$o | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tmp -Destination $p -Force
    Protect-GuardAppKeysFile
}
$script:GuardAppEntropy = [Text.Encoding]::UTF8.GetBytes('guard-app-v1')
function Protect-GuardAppSecret([string]$Text) {
    $b = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($Text), $script:GuardAppEntropy, 'LocalMachine')
    return [Convert]::ToBase64String($b)
}
function Unprotect-GuardAppSecret([string]$B64) {
    $b = [Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($B64), $script:GuardAppEntropy, 'LocalMachine')
    return [Text.Encoding]::UTF8.GetString($b)
}

# ---- the hidden account -----------------------------------------------------------------
function New-GuardAppPassword {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+-=?@'
    $b = New-Object byte[] 40; $g = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $g.GetBytes($b) } finally { $g.Dispose() }
    return ('Gu4!' + (-join ($b | ForEach-Object { $chars[$_ % $chars.Length] })))   # every kind of character, 44 long
}
function New-GuardAppAccount {
    # returns the account name. Its password is random and only in app-keys.json.
    $name = 'guard-app-' + [guid]::NewGuid().ToString('N').Substring(0, 6)
    $pw = New-GuardAppPassword
    New-LocalUser -Name $name -Password (ConvertTo-SecureString $pw -AsPlainText -Force) -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires -Description 'guard: opens one app-only folder' -ErrorAction Stop | Out-Null
    try {
        Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name -ErrorAction SilentlyContinue   # Users: may start programs on this PC
        if (-not (Test-Path $script:GuardAppHideKey)) { New-Item $script:GuardAppHideKey -Force | Out-Null }
        New-ItemProperty $script:GuardAppHideKey -Name $name -Value 0 -PropertyType DWord -Force | Out-Null   # not on the sign-in screen
        $k = Read-GuardAppKeys; $k[$name] = Protect-GuardAppSecret $pw; Save-GuardAppKeys $k
    } catch { Remove-LocalUser -Name $name -ErrorAction SilentlyContinue; throw }
    finally { $pw = $null }
    return $name
}
function Get-GuardAppSid([string]$Name) { try { return (Get-LocalUser -Name $Name -ErrorAction Stop).SID.Value } catch { return $null } }
function Get-GuardAppProcesses([string]$Name) {
    return @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { try { (Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction Stop).User -eq $Name } catch { $false } })
}
# Windows' own helpers that may run as the account a little longer: not "the program is open"
$script:GuardAppHelpers = @('conhost', 'dllhost', 'RuntimeBroker', 'backgroundTaskHost', 'ctfmon', 'sihost', 'taskhostw', 'smartscreen', 'WerFault', 'WmiPrvSE', 'TextInputHost', 'ShellExperienceHost', 'StartMenuExperienceHost', 'SearchHost', 'explorer')
function Test-GuardAppRunning([string]$Name) {
    # fast (every 5 seconds): any program of the account's still open?
    foreach ($p in @(Get-Process -IncludeUserName -ErrorAction SilentlyContinue)) {
        if ($p.UserName -and $p.UserName -like "*\$Name" -and $script:GuardAppHelpers -notcontains $p.ProcessName) { return $true }
    }
    return $false
}
function Remove-GuardAppAccount([string]$Name) {
    if (-not $Name -or $Name -notlike 'guard-app-*') { return }
    Get-GuardAppProcesses $Name | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    $sid = Get-GuardAppSid $Name
    if ($sid) {
        Start-Sleep -Milliseconds 500
        try { Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { $_.SID -eq $sid } | Remove-CimInstance -ErrorAction Stop } catch { }
    }
    Remove-LocalUser -Name $Name -ErrorAction SilentlyContinue
    Remove-ItemProperty $script:GuardAppHideKey -Name $Name -ErrorAction SilentlyContinue
    $k = Read-GuardAppKeys; if ($k.ContainsKey($Name)) { $k.Remove($Name); Save-GuardAppKeys $k }
}
function Get-GuardAppCredential([string]$Name) {
    $k = Read-GuardAppKeys
    if (-not $k.ContainsKey($Name)) { throw "guard has no key for $Name" }
    $pw = Unprotect-GuardAppSecret $k[$Name]
    try { return (New-Object Management.Automation.PSCredential("$([Environment]::MachineName)\$Name", (ConvertTo-SecureString $pw -AsPlainText -Force))) } finally { $pw = $null }
}

# ---- the folder's permissions --------------------------------------------------------------
$script:GuardAppBroad = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4', 'S-1-3-0')   # Everyone, Authenticated Users, Users, INTERACTIVE, CREATOR OWNER
function Set-GuardAppAccess([string]$Folder, [string]$User, [string]$AppSid) {
    # only the app account (and SYSTEM, administrators). Owner SYSTEM everywhere: the user's own
    # files would otherwise stay open to them through OWNER RIGHTS. Explicit grants on files
    # (moved in from elsewhere) go too.
    $rs = @()
    $rs += Invoke-Icacls @($Folder, '/setowner', '*S-1-5-18', '/T', '/C')
    $rs += Invoke-Icacls @($Folder, '/inheritance:d')
    $rs += Invoke-Icacls @($Folder, '/remove:g', $User, '/T', '/C')
    foreach ($sid in $script:GuardAppBroad) { $rs += Invoke-Icacls @($Folder, '/remove:g', "*$sid", '/T', '/C') }
    # anyone else who may read (another program's sandbox accounts, a group added by hand...)
    foreach ($sid in @(Get-GuardAppReaders $Folder $AppSid)) { $rs += Invoke-Icacls @($Folder, '/remove:g', "*$sid", '/T', '/C') }
    $rs += Invoke-Icacls @($Folder, '/grant', "*${AppSid}:(OI)(CI)M")
    return (@($rs | Where-Object { -not $_.Ok }).Count -eq 0)
}
function Get-GuardAppReaders([string]$Folder, [string]$AppSid) {
    # every account or group with an Allow that can read, on the folder or anything in it,
    # except SYSTEM, administrators, OWNER RIGHTS (the owner is SYSTEM) and the app account
    $ok = @('S-1-5-18', 'S-1-5-32-544', 'S-1-3-4', $AppSid); $found = @{}
    $items = @(Get-Item -LiteralPath $Folder -Force) + @(Get-ChildItem -LiteralPath $Folder -Recurse -Force -ErrorAction SilentlyContinue)
    foreach ($it in $items) {
        try {
            foreach ($a in (Get-Acl -LiteralPath $it.FullName -ErrorAction Stop).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                if ($a.AccessControlType -ne 'Allow' -or ([int64]$a.FileSystemRights -band 0x90000001) -eq 0) { continue }
                $s = $a.IdentityReference.Value; if ($ok -notcontains $s) { $found[$s] = $true }
            }
        } catch { }
    }
    return @($found.Keys)
}
function Save-GuardAppAcls([string]$Folder) {
    # who may do what, on the folder and everything in it: kept in memory, to put back exactly
    $m = [ordered]@{}
    $items = @(Get-Item -LiteralPath $Folder -Force) + @(Get-ChildItem -LiteralPath $Folder -Recurse -Force -ErrorAction SilentlyContinue)
    foreach ($it in $items) { try { $m[$it.FullName] = $it.GetAccessControl('Access').GetSecurityDescriptorSddlForm('Access') } catch { } }
    return $m
}
function Restore-GuardAppAcls($Saved) {
    $ok = $true
    foreach ($p in @($Saved.Keys)) {
        try {
            $it = Get-Item -LiteralPath $p -Force -ErrorAction Stop
            $sec = $it.GetAccessControl('Access'); $sec.SetSecurityDescriptorSddlForm($Saved[$p], 'Access'); $it.SetAccessControl($sec)
        } catch { $ok = $false }
    }
    return $ok
}
function Remove-GuardAppAccess([string]$Folder, [string]$User, [string]$AppSid) {
    # back to how init left it: you may read and write again
    $ok = (Invoke-Icacls @($Folder, '/grant', ($User + ':(OI)(CI)M'))).Ok
    $ok = (Invoke-Icacls @($Folder, '/setowner', '*S-1-5-18', '/T', '/C')).Ok -and $ok   # files the program made were its own
    if ($AppSid) { $ok = (Invoke-Icacls @($Folder, '/remove:g', "*$AppSid", '/T', '/C')).Ok -and $ok }
    return $ok
}
function Get-GuardAppOpenings([string]$Folder, [string]$User, [string]$AppSid) {
    # everything in the folder that someone other than the app account, SYSTEM and administrators
    # may still read: checked, not assumed. Returns the paths (empty = closed).
    $userSid = $null; try { $userSid = (New-Object Security.Principal.NTAccount($User)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
    $ok = @('S-1-5-18', 'S-1-5-32-544', $AppSid, 'S-1-3-4')   # OWNER RIGHTS: the owner is SYSTEM or the app account
    $bad = @()
    $items = @(Get-Item -LiteralPath $Folder -Force) + @(Get-ChildItem -LiteralPath $Folder -Recurse -Force -ErrorAction SilentlyContinue)
    foreach ($it in $items) {
        try {
            $acl = Get-Acl -LiteralPath $it.FullName -ErrorAction Stop
            $own = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
            if (@('S-1-5-18', 'S-1-5-32-544', $AppSid) -notcontains $own) { $bad += $it.FullName; continue }
            foreach ($a in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                if ($a.AccessControlType -ne 'Allow') { continue }
                if ($a.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }   # not on this item
                if (([int64]$a.FileSystemRights -band 0x90000001) -eq 0) { continue }   # ReadData / GENERIC_ALL / GENERIC_READ
                if ($ok -notcontains $a.IdentityReference.Value) { $bad += $it.FullName; break }
            }
        } catch { $bad += $it.FullName }
    }
    return @($bad | Select-Object -Unique)
}

# ---- your own folders: the program may use them too ----------------------------------------
$script:GuardAppUserDirs = $null   # tests: @{ Profile = ...; Dirs = @(...) } instead of the real ones
$script:GuardAppKnown = [ordered]@{ 'Desktop' = 'Desktop'; 'Personal' = 'Documents'; '{374DE290-123F-4565-9164-39C4925E467B}' = 'Downloads'; 'My Pictures' = 'Pictures'; 'My Music' = 'Music'; 'My Video' = 'Videos' }
function Get-GuardAppUserDirs([string]$User) {
    # Desktop, Documents, Downloads, Pictures, Music, Videos of the signed-in user (where they really are)
    if ($script:GuardAppUserDirs) { return $script:GuardAppUserDirs }
    $prof = $null; $dirs = @()
    try {
        $sid = (New-Object Security.Principal.NTAccount($User)).Translate([Security.Principal.SecurityIdentifier]).Value
        $prof = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -ErrorAction Stop).ProfileImagePath
        $k = [Microsoft.Win32.Registry]::Users.OpenSubKey("$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")
        foreach ($n in $script:GuardAppKnown.Keys) {
            $v = $null; if ($k) { $v = [string]$k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
            if (-not $v) { $v = '%USERPROFILE%\' + $script:GuardAppKnown[$n] }
            $dirs += ($v -replace '%USERPROFILE%', $prof.Replace('$', '$$'))
        }
        if ($k) { $k.Close() }
    } catch { }
    $dirs = @($dirs | Where-Object { $_ -and $_ -notmatch '%' -and (Test-Path -LiteralPath $_ -PathType Container) } | Select-Object -Unique)
    return @{ Profile = $prof; Dirs = $dirs }
}
function Grant-GuardAppUserDirs([string]$User, [string]$AppSid) {
    # read + save, like you (the profile folder itself: only to look into it)
    $u = Get-GuardAppUserDirs $User; $ok = $true
    if ($u.Profile -and (Test-Path -LiteralPath $u.Profile)) { $ok = (Invoke-Icacls @($u.Profile, '/grant', "*${AppSid}:(RX)")).Ok -and $ok }
    foreach ($d in @($u.Dirs)) { $ok = (Invoke-Icacls @($d, '/grant', "*${AppSid}:(OI)(CI)M")).Ok -and $ok }
    return $ok
}
function Grant-GuardAppExeDir([string]$Exe, [string]$AppSid) {
    # a program installed only for you (AppData...): its folder is private to you, so the hidden
    # account could not even start it. It may read it, and save there (settings, logs), like you.
    # Program Files and Windows: everyone may read them already.
    if (-not $Exe -or -not $AppSid -or (Test-GuardAppExePlace $Exe)) { return $true }
    $d = Split-Path $Exe -Parent
    if (-not (Test-Path -LiteralPath $d -PathType Container)) { return $false }
    return (Invoke-Icacls @($d, '/grant', "*${AppSid}:(OI)(CI)M")).Ok
}
function Revoke-GuardAppExeDir([string]$Exe, [string]$AppSid) {
    if (-not $Exe -or -not $AppSid -or (Test-GuardAppExePlace $Exe)) { return }
    $d = Split-Path $Exe -Parent
    if (Test-Path -LiteralPath $d) { Invoke-Icacls @($d, '/remove:g', "*$AppSid") | Out-Null }
}
function Revoke-GuardAppUserDirs([string]$User, [string]$AppSid) {
    if (-not $AppSid) { return }
    $u = Get-GuardAppUserDirs $User
    foreach ($d in @(@($u.Profile) + @($u.Dirs) | Where-Object { $_ })) { if (Test-Path -LiteralPath $d) { Invoke-Icacls @($d, '/remove:g', "*$AppSid") | Out-Null } }
}
function Update-GuardAppDenies($Cfg) {
    # guard's delete lock is for you; the program runs as its own account, so every protected
    # folder gets the same lock for that account too (and its own app-only folder, while sealed,
    # nothing at all: the program works on the working copy)
    $script:VaultAppSidsAt = [datetime]::MinValue   # (new placeholders: ask for the accounts again)
    $s = Read-VaultState; $sealed = @(); if ($s -and $s.on) { $sealed = @($s.vaults) }
    foreach ($a in @($Cfg.folders | Where-Object { $_.app -and $_.app.account })) {
        $sid = Get-GuardAppSid $a.app.account; if (-not $sid) { continue }
        foreach ($f in @($Cfg.folders)) {
            if (-not $f.path -or -not (Test-Path -LiteralPath $f.path) -or $f.path -ieq $a.path) { continue }
            Invoke-Icacls @($f.path, '/deny', "*${sid}:(OI)(CI)(DE,DC)") | Out-Null
            Invoke-Icacls @((Split-Path $f.path -Parent), '/deny', "*${sid}:(DC)") | Out-Null
            # sealed: nothing may be written into a placeholder (it would be sealed over the real file)
            $v = @($sealed | Where-Object { $_.path -ieq $f.path.TrimEnd('\') })[0]
            if ($v) { foreach ($x in @(Get-ChildItem -LiteralPath $f.path -Recurse -File -Force -ErrorAction SilentlyContinue)) { if (Test-SecurePlaceholder $v $x.FullName) { Invoke-Icacls @($x.FullName, '/deny', "*${sid}:(W)") | Out-Null } } }
        }
    }
}
function Remove-GuardAppDenies($Cfg, [string]$AppSid) {
    if (-not $AppSid) { return }
    foreach ($f in @($Cfg.folders)) {
        if (-not $f.path -or -not (Test-Path -LiteralPath $f.path)) { continue }
        Invoke-Icacls @($f.path, '/remove:d', "*$AppSid") | Out-Null
        Invoke-Icacls @((Split-Path $f.path -Parent), '/remove:d', "*$AppSid") | Out-Null
    }
}
function Set-GuardAppSealed([string]$Folder, [string]$User, [string]$AppSid) {
    # Security Vault on: the folder is like every sealed folder again (yours, placeholders);
    # the program's account may not touch it at all (its working copy is elsewhere)
    $ok = Remove-GuardAppAccess $Folder $User $AppSid
    return ((Invoke-Icacls @($Folder, '/deny', "*${AppSid}:(OI)(CI)F")).Ok -and $ok)
}
function Set-GuardAppInPlace([string]$Folder, [string]$User, [string]$AppSid) {
    # Security Vault off: only the program's account may open the folder itself. True = closed.
    Invoke-Icacls @($Folder, '/remove:d', "*$AppSid") | Out-Null
    $done = Set-GuardAppAccess $Folder $User $AppSid
    return ($done -and -not @(Get-GuardAppOpenings $Folder $User $AppSid).Count)
}

# ---- with the Security Vault: the working copy ------------------------------------------------
function Test-GuardAppVaultMode($F) {
    $s = Read-VaultState
    return [bool]($s -and $s.on -and (Get-SecureVault $s $F.path))
}
function Get-GuardAppProfile([string]$Sid) {
    if (-not $Sid) { return $null }
    try { return (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid" -ErrorAction Stop).ProfileImagePath } catch { return $null }
}
function Initialize-GuardAppProfile($F) {
    # the account's own folders (Documents) exist only once it ran something
    $sid = Get-GuardAppSid $F.app.account
    $p = Get-GuardAppProfile $sid
    if ($p -and (Test-Path -LiteralPath $p)) { return $p }
    $cred = Get-GuardAppCredential $F.app.account
    for ($try = 1; $try -le 4; $try++) {
        try {
            Start-Process (Join-Path (Get-GuardWindowsDir) 'System32\cmd.exe') -ArgumentList '/c exit' -Credential $cred -LoadUserProfile -WorkingDirectory (Get-GuardWindowsDir) -WindowStyle Hidden -Wait -ErrorAction Stop
            break
        } catch { Start-Sleep -Milliseconds (750 * $try) }
    }
    $p = Get-GuardAppProfile $sid
    if ($p -and (Test-Path -LiteralPath $p)) { return $p }
    return $null
}
function Get-GuardAppWorkDir($F) {
    $p = Get-GuardAppProfile (Get-GuardAppSid $F.app.account); if (-not $p) { return $null }
    # C:\Users\guard-app-xxxxxx\_guard\<folder>: on its own, first in the list (the _)
    return (Join-Path $p ('_guard\' + (Split-Path $F.path.TrimEnd('\') -Leaf)))
}
function Get-GuardAppWorkFiles([string]$Work) {
    # real files only: a link is never followed nor read (the account could point one anywhere)
    $out = @(); if (-not (Test-Path -LiteralPath $Work)) { return $out }
    $stack = New-Object System.Collections.Stack; $stack.Push($Work)
    while ($stack.Count) {
        foreach ($it in @(Get-ChildItem -LiteralPath $stack.Pop() -Force -ErrorAction SilentlyContinue)) {
            if ($it.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            if ($it.PSIsContainer) { $stack.Push($it.FullName) }
            elseif ($it.Name -notmatch '\.open-[0-9a-f]{8}$') { $out += $it }   # (guard's own half-written file)
        }
    }
    return $out
}
function Get-GuardAppStamp($It) { return ('{0}|{1}' -f $It.Length, $It.LastWriteTimeUtc.Ticks) }
function Sync-GuardAppWork($S, $V, [string]$Work, [string]$User, [hashtable]$Seen, [string[]]$Initial = @(), [switch]$Final) {
    # the program's saves -> the vault. guard does it, never the program. Returns how many could
    # not go in this time. -Final (the program closed): everything, and what it deleted or renamed
    # goes from the vault too (only files that were in the working copy from the start).
    if (-not (Test-Path -LiteralPath $Work)) { return 0 }
    if (-not (Test-VaultLinkFree $Work)) { return 1 }
    $left = 0; $here = @{}
    foreach ($it in Get-GuardAppWorkFiles $Work) {
        $rel = $it.FullName.Substring($Work.TrimEnd('\').Length + 1)
        $here[$rel.ToLower()] = $true
        $st = Get-GuardAppStamp $it
        if ($Seen[$rel] -eq $st) { continue }
        if (-not $Final) {
            $age = ((Get-Date) - $it.LastWriteTime).TotalSeconds
            if (($age -ge 0 -and $age -lt 2) -or (Test-GuardBusy $it.FullName)) { continue }   # being saved right now: next time
        }
        if (-not (Test-VaultSingleLink $it.FullName)) { $left++; continue }   # a second name elsewhere: never read
        $full = Join-Path $V.path $rel; $gv = Get-SecureGv $V $rel; $new = "$gv.check"
        try {
            $h = Get-VaultFileHash $it.FullName
            $fk = Write-VaultFile $it.FullName $new $S.dataPub
            if ((Read-VaultFile $new $null $null -FileKey $fk) -ne $h) { throw 'check' }
            Move-Item -LiteralPath $new -Destination $gv -Force
            try { Set-VaultOwner $gv $S.ownerSid } catch { }
            if (-not (Test-Path -LiteralPath $full)) {
                $pd = Split-Path $full -Parent
                if (-not (Test-VaultLinkFree $pd)) { throw 'a folder on the way is a link' }
                if (-not (Test-Path -LiteralPath $pd)) { New-Item -ItemType Directory -Path $pd -Force | Out-Null }
                Set-SecurePlaceholder $full $it.LastWriteTime $User
            } else { try { (Get-Item -LiteralPath $full -Force).LastWriteTime = $it.LastWriteTime } catch { } }
            $Seen[$rel] = $st
        } catch { Remove-Item -LiteralPath $new -Force -ErrorAction SilentlyContinue; $left++ }
    }
    if ($Final) {
        foreach ($rel in @($Initial | Where-Object { $_ })) {
            if ($here[$rel.ToLower()]) { continue }
            $full = Join-Path $V.path $rel; $gv = Get-SecureGv $V $rel
            try {
                if (Test-SecurePlaceholder $V $full) {
                    Invoke-Icacls @($full, '/remove:d', $User) | Out-Null
                    Remove-Item -LiteralPath $full -Force -ErrorAction Stop
                }
                Remove-Item -LiteralPath $gv -Force -ErrorAction SilentlyContinue
            } catch { $left++ }
        }
    }
    return $left
}
function Remove-GuardAppWork([string]$Work) {
    # wipe the working copy: every file overwritten, then gone. Links are removed, never followed.
    if (-not (Test-Path -LiteralPath $Work)) { return $true }
    $top = Get-Item -LiteralPath $Work -Force
    if ($top.Attributes -band [IO.FileAttributes]::ReparsePoint) { try { [IO.Directory]::Delete($Work, $false) } catch { }; return (-not (Test-Path -LiteralPath $Work)) }
    $dirs = New-Object System.Collections.Generic.List[string]
    $stack = New-Object System.Collections.Stack; $stack.Push($Work)
    while ($stack.Count) {
        $d = $stack.Pop(); $dirs.Add($d)
        foreach ($it in @(Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue)) {
            try {
                if ($it.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    if ($it.PSIsContainer) { [IO.Directory]::Delete($it.FullName, $false) } else { [IO.File]::Delete($it.FullName) }
                } elseif ($it.PSIsContainer) { $stack.Push($it.FullName) }
                elseif (Test-VaultSingleLink $it.FullName) { try { Remove-VaultPlain $it.FullName } catch { $it.IsReadOnly = $false; [IO.File]::Delete($it.FullName) } }
                else { [IO.File]::Delete($it.FullName) }   # a second name: only this name goes, no zeros
            } catch { }
        }
    }
    foreach ($d in @($dirs | Sort-Object Length -Descending)) { try { [IO.Directory]::Delete($d, $false) } catch { } }
    return (-not (Test-Path -LiteralPath $Work))
}
function Get-GuardAppSession($S, [string]$Folder) { return @($S.appOpen | Where-Object { $_ -and $_.folder -ieq $Folder.TrimEnd('\') })[0] }
function Test-GuardAppSessionLive($Rec) {
    # the window that opened it still runs (the same one, not a new program with its number)
    if (-not $Rec -or -not $Rec.pid) { return $false }
    try { $p = Get-Process -Id ([int]$Rec.pid) -ErrorAction Stop; return ($p.StartTime.ToUniversalTime().ToString('o') -eq [string]$Rec.pidStart) } catch { return $false }
}
function Open-GuardAppWork($F, $Keys, [string]$User) {
    # every sealed file of the folder -> the working copy, in the account's own _guard folder.
    # Returns @{ Work; Seen; Initial; Vault }. Throws on any problem (then nothing is left behind).
    $s = Read-VaultState; $v = Get-SecureVault $s $F.path
    if (-not $v) { throw 'the folder is not in the Security Vault' }
    $old = Get-GuardAppSession $s $F.path
    if ($old) { if (-not (Close-GuardAppWork $F $User)) { throw 'the last working copy could not be put away (see the background guard)' } }
    if (-not (Initialize-GuardAppProfile $F)) { throw "Windows did not make $($F.app.account)'s own folders" }
    $work = Get-GuardAppWorkDir $F
    if (Test-Path -LiteralPath $work) { if (-not (Remove-GuardAppWork $work)) { throw "an old working copy could not be removed: $work" } }
    if (-not (Test-VaultLinkFree (Split-Path $work -Parent))) { throw 'a folder on the way to the working copy is a link: refused' }
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $seen = @{}; $initial = @()
    try {
        foreach ($e in Get-VaultEntries $v) {
            $out = Join-Path $work $e.Rel
            [void](Read-VaultFile $e.Gv $out $Keys.Priv)
            $when = $null; try { $when = (Get-Item -LiteralPath (Join-Path $v.path $e.Rel) -Force -ErrorAction Stop).LastWriteTime } catch { }
            if ($when) { try { (Get-Item -LiteralPath $out -Force).LastWriteTime = $when } catch { } }
            $seen[$e.Rel] = Get-GuardAppStamp (Get-Item -LiteralPath $out -Force); $initial += $e.Rel
        }
        $me = Get-Process -Id $PID
        $rec = [pscustomobject]@{ folder = $F.path.TrimEnd('\'); vault = $v.id; work = $work; pid = $PID; pidStart = $me.StartTime.ToUniversalTime().ToString('o'); at = (Get-Date).ToString('o'); initial = @($initial) }
        [void](Update-VaultState { param($st) $st.appOpen = @(@($st.appOpen | Where-Object { $_ -and $_.folder -ine $rec.folder }) + @($rec)) })
    } catch { [void](Remove-GuardAppWork $work); throw }
    return @{ Work = $work; Seen = $seen; Initial = $initial; Vault = $v }
}
function Close-GuardAppWork($F, [string]$User, [hashtable]$Seen = @{}) {
    # the last saves in, the working copy wiped, the record gone. False: something stayed
    # (it is tried again: the next open, and the background guard every 5 minutes).
    $s = Read-VaultState; if (-not $s) { return $false }
    $rec = Get-GuardAppSession $s $F.path; if (-not $rec) { return $true }
    $v = @($s.vaults | Where-Object { $_.id -eq $rec.vault })[0]
    if (-not $v) { return $false }
    $left = Sync-GuardAppWork $s $v $rec.work $User $Seen @($rec.initial) -Final
    if ($left) { return $false }
    if (-not (Remove-GuardAppWork $rec.work)) { return $false }
    [void](Update-VaultState { param($st) $st.appOpen = @($st.appOpen | Where-Object { $_ -and $_.folder -ine $rec.folder }) })
    return $true
}
function Invoke-GuardAppLeftovers([string]$User, $Cfg) {
    # the background guard: a working copy whose window is gone (crash, sign-out, restart)
    $s = Read-VaultState; if (-not $s) { return }
    foreach ($rec in @($s.appOpen | Where-Object { $_ })) {
        if (Test-GuardAppSessionLive $rec) { continue }
        $f = @($Cfg.folders | Where-Object { $_.path -and $_.path.TrimEnd('\') -ieq $rec.folder })[0]
        if (-not $f -or -not $f.app) { continue }
        if (Test-GuardAppRunning $f.app.account) {
            $v = @($s.vaults | Where-Object { $_.id -eq $rec.vault })[0]
            if ($v) { [void](Sync-GuardAppWork $s $v $rec.work $User @{}) }   # still working: keep its saves going in
            continue
        }
        [void](Close-GuardAppWork $f $User)
    }
}
Add-Type -Namespace GuardWin -Name Con -MemberDefinition '[DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow(); [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);' -ErrorAction SilentlyContinue
function Hide-GuardConsole { try { [void][GuardWin.Con]::ShowWindow([GuardWin.Con]::GetConsoleWindow(), 0) } catch { } }
function Invoke-GuardAppSession($F, $Keys, [string]$User, [string[]]$ArgList = @(), [int]$EverySec = 5, [switch]$NoHide) {
    # PIN given: working copy, the program, its saves into the vault, then wiped. Returns 0 / 1.
    try { $w = Open-GuardAppWork $F $Keys $User } catch { Say ("  FAIL  {0}" -f $_.Exception.Message) 'Red'; return 1 }
    $r = Start-GuardApp $F $ArgList -WorkDir $w.Work
    if (-not $r.Ok) { Say "  FAIL  $($r.Text)" 'Red'; [void](Close-GuardAppWork $F $User $w.Seen); return 1 }
    $prog = [IO.Path]::GetFileName($F.app.exe)
    Say ("  {0} is open. its files: {1}" -f $prog, $w.Work) 'Green'
    Say "  every save goes into the vault; when you close it, everything is sealed again." 'DarkGray'
    if (-not $NoHide) { Start-Sleep -Seconds 2; Hide-GuardConsole }
    $s = Read-VaultState; $quiet = 0
    while ($quiet -lt 2) {
        Start-Sleep -Seconds $EverySec
        [void](Sync-GuardAppWork $s $w.Vault $w.Work $User $w.Seen)
        if (Test-GuardAppRunning $F.app.account) { $quiet = 0 } else { $quiet++ }
    }
    for ($i = 0; $i -lt 6; $i++) {
        if (Close-GuardAppWork $F $User $w.Seen) { Say "  sealed again." 'Green'; return 0 }
        Start-Sleep -Seconds 10
    }
    return 1   # the background guard finishes it
}

# ---- shortcuts ---------------------------------------------------------------------------
function Get-GuardAppLinkDirs([string]$User) {
    # the user's Desktop and Start menu (guard runs as an admin, which may be another account)
    if ($script:GuardAppLinkDir) { return @($script:GuardAppLinkDir) }
    $dirs = @()
    try {
        $sid = (New-Object Security.Principal.NTAccount($User)).Translate([Security.Principal.SecurityIdentifier]).Value
        $prof = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -ErrorAction Stop).ProfileImagePath
        $k = [Microsoft.Win32.Registry]::Users.OpenSubKey("$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")
        foreach ($n in 'Desktop', 'Programs') {
            $v = $null; if ($k) { $v = [string]$k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
            if (-not $v) { if ($n -eq 'Desktop') { $v = '%USERPROFILE%\Desktop' } else { $v = '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs' } }
            $dirs += ($v -replace '%USERPROFILE%', $prof.Replace('$', '$$'))
        }
        if ($k) { $k.Close() }
    } catch { }
    return @($dirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
}
function Get-GuardAppLinkName($F) {
    $prog = [IO.Path]::GetFileNameWithoutExtension($F.app.exe)
    try { $d = (Get-Item -LiteralPath $F.app.exe).VersionInfo.FileDescription; if ($d -and $d.Length -le 40) { $prog = $d } } catch { }
    $n = "{0} - {1} (guard).lnk" -f $prog, $F.name
    return ($n -replace '[\\/:*?"<>|]', '_')
}
function New-GuardAppLinks($F, [string]$User) {
    $made = @()
    $linkArgs = '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" -App {1}' -f (Join-Path $script:InstallDir 'guard.ps1'), (Get-QuotedArg $F.path)
    $sh = New-Object -ComObject WScript.Shell
    foreach ($d in (Get-GuardAppLinkDirs $User)) {
        $p = Join-Path $d (Get-GuardAppLinkName $F)
        $l = $sh.CreateShortcut($p)
        $l.TargetPath = Get-GuardPowerShellExe; $l.Arguments = $linkArgs; $l.IconLocation = "$($F.app.exe),0"
        $l.Description = "Open $($F.name) with $([IO.Path]::GetFileName($F.app.exe)) (guard asks Windows' Yes)"; $l.WindowStyle = 7
        $l.Save(); $made += $p
    }
    return $made
}
function Remove-GuardAppLinks($F, [string]$User) {
    foreach ($d in (Get-GuardAppLinkDirs $User)) { Remove-Item -LiteralPath (Join-Path $d (Get-GuardAppLinkName $F)) -Force -ErrorAction SilentlyContinue }
}
if (-not (Get-Command Get-QuotedArg -ErrorAction SilentlyContinue)) {
    function Get-QuotedArg([string]$P) { if ($P.EndsWith('\')) { $P += '.' }; return "`"$P`"" }
}

# ---- open the program as the account -----------------------------------------------------
function Get-GuardAppFolder([string]$Path) {
    $p = "$Path".Trim().Trim('"'); if ($p.Length -gt 3) { $p = $p.TrimEnd('\', '.') }
    foreach ($f in @($script:Cfg.folders)) { if ($f.app -and $f.app.exe -and ($f.path.TrimEnd('\') -ieq $p)) { return $f } }
    return $null
}
function Start-GuardApp($F, [string[]]$ArgList = @(), [string]$WorkDir = '') {
    # returns @{ Ok; Text; Process }. Never runs anything but the program saved in the config.
    # -WorkDir: the working copy (Security Vault on); otherwise it starts in the folder itself
    if (-not (Test-Path -LiteralPath $F.app.exe -PathType Leaf)) { return @{ Ok = $false; Text = "the program is not there any more: $($F.app.exe)" } }
    if (-not (Test-Path -LiteralPath $F.path)) { return @{ Ok = $false; Text = "the folder is not there: $($F.path)" } }
    if (-not $WorkDir) { $WorkDir = $F.path }
    $cred = Get-GuardAppCredential $F.app.account
    [void](Grant-GuardAppExeDir $F.app.exe (Get-GuardAppSid $F.app.account))
    $sp = @{ FilePath = $F.app.exe; Credential = $cred; LoadUserProfile = $true; WorkingDirectory = $WorkDir; PassThru = $true; ErrorAction = 'Stop' }
    if ($ArgList.Count) { $sp.ArgumentList = $ArgList }
    # Windows sometimes refuses a start right after the account's last program ended ("The
    # parameter is incorrect", while its profile is still closing): a few more tries
    $p = $null; $why = ''
    for ($try = 1; $try -le 4 -and -not $p; $try++) {
        try { $p = Start-Process @sp } catch {
            $why = $_.Exception.Message; $in = $_.Exception.InnerException; if ($in) { $why += " ($($in.Message))" }
            Start-Sleep -Milliseconds (750 * $try)
        }
    }
    if (-not $p) { return @{ Ok = $false; Text = "Windows would not start it as $($F.app.account): $why" } }
    return @{ Ok = $true; Text = 'started'; Process = $p }
}
function Invoke-GuardAppOpen([string]$Path) {
    # the shortcut (guard.ps1 -App, after Windows' Yes): no window of guard's own, a message only if it fails
    $f = Get-GuardAppFolder $Path
    $r = $null
    if ($f -and (Test-GuardAppVaultMode $f)) {
        # sealed: this window asks the PIN (only programs with admin rights can type into it)
        try { $Host.UI.RawUI.WindowTitle = ('guard - open {0} (administrator)' -f [IO.Path]::GetFileName($f.app.exe)) } catch { }
        $s = Read-VaultState
        Say ""; Say ("  open  {0}  with  {1}" -f [IO.Path]::GetFileName($f.app.exe), $f.name)
        $keys = Read-VaultUnlock $s
        if (-not $keys) { Read-Host "  press Enter to close" | Out-Null; return 1 }
        $rec = Get-GuardAppSession $s $f.path
        if ($rec -and (Test-GuardAppSessionLive $rec)) {
            # already open: one more window of the program, on the same working copy
            $keys.Priv.Dispose()
            $r = Start-GuardApp $f @() -WorkDir $rec.work
            if (-not $r.Ok) { Say "  FAIL  $($r.Text)" 'Red'; Read-Host "  press Enter to close" | Out-Null; return 1 }
            return 0
        }
        $code = Invoke-GuardAppSession $f $keys $script:User
        $keys.Priv.Dispose()
        if ($code) { try { [GuardWin.Con]::ShowWindow([GuardWin.Con]::GetConsoleWindow(), 5) | Out-Null } catch { }; Read-Host "  press Enter to close" | Out-Null }
        return $code
    }
    if (-not $f) { $r = @{ Ok = $false; Text = "this folder is not app-only in guard: $Path" } }
    else {
        try { $r = Start-GuardApp $f } catch { $r = @{ Ok = $false; Text = $_.Exception.Message } }
        if ($r.Ok) {
            Start-Sleep -Seconds 3
            if ($r.Process.HasExited -and -not (Get-GuardAppProcesses $f.app.account).Count) {
                $r = @{ Ok = $false; Text = ("{0} closed right away. If it is already open, close it first: some programs run only one copy and would open in yours, which can't see this folder. Some (Microsoft Store apps) can't run under another account at all." -f [IO.Path]::GetFileName($f.app.exe)) }
            }
        }
    }
    if (-not $r.Ok) {
        try { Add-Type -AssemblyName System.Windows.Forms; [void][Windows.Forms.MessageBox]::Show($r.Text, 'guard') } catch { }
        return 1
    }
    return 0
}

# ---- the command (guard's window) --------------------------------------------------------
function Show-GuardApp($F) {
    Say ""
    if (-not $F.app) { Say ("  {0} is not app-only.  type  app <program.exe>  so only that program can open it" -f $F.name); return }
    Say ("  {0} is app-only:  only {1} can open it, started from its shortcut" -f $F.name, $F.app.exe) 'Green'
    Say ("  account     {0}  (hidden, nobody signs in with it)" -f $F.app.account)
    if (Test-GuardAppVaultMode $F) {
        $s = Read-VaultState; $rec = Get-GuardAppSession $s $F.path
        if ($rec) { Say ("  open now    working copy in {0}" -f $rec.work) 'Yellow' }
        else { Say "  sealed      the shortcut asks your PIN, then opens a working copy" }
    }
    Say "  app open  opens it now  ·  app off  gives the folder back to you" 'DarkGray'
}
function Test-GuardAppExePlace([string]$Exe) {
    # a program in a place programs you run can change could be swapped: then the swap reads the folder
    foreach ($d in @((Get-GuardProgramFiles), (Get-GuardProgramFilesX86), (Get-GuardWindowsDir))) {
        if ($d -and $Exe.StartsWith($d.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}
function Cmd-App([string]$Arg) {
    $f = Cur; if (-not $f) { Say "  no folder protected yet" 'Red'; return }
    $a = "$Arg".Trim()
    if (-not $a) { Show-GuardApp $f; return }
    if (-not (Test-GuardAdmin)) { Say "  needs administrator" 'Red'; return }
    if (-not (Test-Path -LiteralPath $f.path)) { Say "  the folder is not found: $($f.path)" 'Red'; return }
    switch -Regex ($a.ToLower()) {
        '^off$'  { Cmd-AppOff $f; return }
        '^open$' {
            if (-not $f.app) { Show-GuardApp $f; return }
            if (Test-GuardAppVaultMode $f) {
                # sealed: a window of its own asks the PIN and stays (hidden) while the program is open
                $ga = "-NoProfile -ExecutionPolicy Bypass -File `"{0}`" -Elevated -ForUser `"{1}`" -App {2}" -f (Join-Path $script:InstallDir 'guard.ps1'), $script:User, (Get-QuotedArg $f.path)
                try { Start-Process (Get-GuardPowerShellExe) -ArgumentList $ga | Out-Null; Say "  a guard window asks the PIN, then opens it" 'Green' } catch { Say "  FAIL  $($_.Exception.Message)" 'Red' }
                return
            }
            $r = Start-GuardApp $f
            if ($r.Ok) { Say ("  {0} opened, as {1}" -f [IO.Path]::GetFileName($f.app.exe), $f.app.account) 'Green' } else { Say "  FAIL  $($r.Text)" 'Red' }
            return
        }
    }
    if ($f.editing -or @($f.editItems | Where-Object { $_ }).Count) { Say "  the folder is unlocked for editing. type  resume  first, then  app" 'Red'; return }
    $exe = $a.Trim('"')
    try { $exe = (Resolve-Path -LiteralPath $exe -ErrorAction Stop).ProviderPath } catch { Say "  not found: $exe" 'Red'; return }
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf) -or [IO.Path]::GetExtension($exe) -ne '.exe') { Say "  give the program's .exe file, e.g.  app C:\Program Files\ABC\abc.exe" 'Red'; return }
    if ($exe.StartsWith($f.path.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { Say "  the program can't be inside the folder it opens" 'Red'; return }
    if ([IO.Path]::GetFileName($exe) -match '(?i)(setup|install|unins)') {
        Say ("  {0} looks like an installer, not the program itself." -f [IO.Path]::GetFileName($exe)) 'Yellow'
        Say  "  install it first, then give the installed .exe, e.g.  app `"C:\Program Files\<name>\<name>.exe`"" 'Yellow'
        Say  "  (right-click its Start menu entry > Open file location shows where it is)" 'DarkGray'
        return
    }

    Say ""; Say ("  {0}  ·  only {1} will open it" -f $f.name, [IO.Path]::GetFileName($exe))
    $acct = $null; $new = $false
    if ($f.app -and $f.app.account -and (Get-GuardAppSid $f.app.account)) { $acct = $f.app.account; Remove-GuardAppLinks $f $script:User }
    else {
        try { $acct = Invoke-WithDots '  making a hidden account' { New-GuardAppAccount }; $new = $true }
        catch { Say ("  FAIL  account: {0}. nothing was changed." -f $_.Exception.Message) 'Red'; return }
    }
    Ok "account" $acct "hidden, nobody signs in with it"
    $sid = Get-GuardAppSid $acct
    $sealed = Test-GuardAppVaultMode $f
    if ($sealed) {
        # Security Vault on: the folder stays sealed; the program gets a working copy when it opens
        $done = Invoke-WithDots '  setting up' { (Set-GuardAppSealed $f.path $script:User $sid) -and [bool](Initialize-GuardAppProfile ([pscustomobject]@{ app = [pscustomobject]@{ account = $acct } })) }
        if (-not $done) {
            Invoke-Icacls @($f.path, '/remove:d', "*$sid") | Out-Null
            if ($new) { Remove-GuardAppAccount $acct }
            Say "  FAIL  the account could not be set up (permissions, or Windows would not start a program as it). nothing was changed." 'Red'
            return
        }
        Ok "access" ("only {0}, on a working copy" -f [IO.Path]::GetFileName($exe)) "after your PIN; you, Explorer, AI agents: placeholders only"
    } else {
        $before = Save-GuardAppAcls $f.path
        $readers = @(Get-GuardAppReaders $f.path $sid | ForEach-Object { $s = $_; try { (New-Object Security.Principal.SecurityIdentifier($s)).Translate([Security.Principal.NTAccount]).Value } catch { $s } })
        $done = Invoke-WithDots '  closing the folder to everyone else' { Set-GuardAppAccess $f.path $script:User $sid }
        $open = @(Get-GuardAppOpenings $f.path $script:User $sid)
        if (-not $done -or $open.Count) {
            if (-not (Restore-GuardAppAcls $before)) { Remove-GuardAppAccess $f.path $script:User $sid | Out-Null }
            Invoke-Icacls @($f.path, '/remove:g', "*$sid", '/T', '/C') | Out-Null
            if ($new) { Remove-GuardAppAccount $acct }
            Say ("  FAIL  {0} item(s) stayed open to others, e.g. {1}. nothing was changed: the folder is yours as before." -f [Math]::Max(1, $open.Count), ($open | Select-Object -First 1)) 'Red'
            return
        }
        Ok "access" ("only {0}" -f $acct) "you, Explorer, AI agents: access denied"
        $other = @($readers | Where-Object { $_ -notmatch '\\(Everyone|Authenticated Users|Users|INTERACTIVE|CREATOR OWNER)$' -and $_ -ine $script:User -and $_ -ne 'Everyone' })
        if ($other.Count) { Say ("  also closed to  {0}" -f ($other -join ', ')) 'DarkGray' }
    }
    $uDirs = Get-GuardAppUserDirs $script:User
    if (Invoke-WithDots '  your folders for the program too' { Grant-GuardAppUserDirs $script:User $sid }) {
        Ok "your folders" ((@($uDirs.Dirs | ForEach-Object { Split-Path $_ -Leaf }) -join ', ')) "the program may use them, like you"
    } else { Say "  some of your folders could not be opened to the program: it may not see them" 'Yellow' }
    if (-not (Test-GuardAppExePlace $exe)) {
        if (Grant-GuardAppExeDir $exe $sid) { Ok "program" (Split-Path $exe -Parent) "installed only for you: opened to the program's account" }
        else { Say "  the program's own folder could not be opened to its account: it may not start" 'Yellow' }
    }
    $f | Add-Member -NotePropertyName app -NotePropertyValue ([pscustomobject]@{ exe = $exe; account = $acct; added = (Get-Date).ToString('o') }) -Force
    Save-GuardConfig -Config $script:Cfg -User $script:User
    Update-GuardAppDenies $script:Cfg
    if ((Get-WatchState).Running) { Wait-WatchSync }
    $links = @(); try { $links = @(New-GuardAppLinks $f $script:User) } catch { }
    if ($links.Count) { $where = 'Desktop and Start'; if ($links.Count -eq 1) { $where = Split-Path $links[0] -Parent }; Ok "shortcut" (Get-GuardAppLinkName $f).Replace('.lnk', '') $where }
    else { Say "  no shortcut could be made: open it with  app open  in guard" 'Yellow' }
    if (-not (Test-GuardAppExePlace $exe)) {
        Say "  the program is in a folder programs you run can change (not Program Files):" 'Yellow'
        Say "  anything that swaps it could read this folder. installed for all users is safer." 'Yellow'
    }
    Say ""
    Say ("  Folder is App-only: only {0} opened from its shortcut can open it." -f [IO.Path]::GetFileName($exe)) 'Green'
    if ($sealed) { Say "  the shortcut asks Windows' Yes, then your PIN. its files are in  C:\Users\$acct\_guard  while it is open." 'DarkGray' }
    else { Say "  the shortcut asks Windows' Yes. click Yes only when you opened it yourself." 'DarkGray' }
}
function Cmd-AppOff($F) {
    if (-not $F.app) { Say "  $($F.name) is not app-only." ; return }
    $s = Read-VaultState
    if ($s -and (Get-GuardAppSession $s $F.path)) { Say ("  {0} is open right now. close it first (its last saves go into the vault), then  app off" -f [IO.Path]::GetFileName($F.app.exe)) 'Red'; return }
    $sid = Get-GuardAppSid $F.app.account
    $ok = Invoke-WithDots '  giving the folder back to you' {
        $r = Remove-GuardAppAccess $F.path $script:User $sid
        if ($sid) { Invoke-Icacls @($F.path, '/remove:d', "*$sid") | Out-Null; Revoke-GuardAppUserDirs $script:User $sid; Revoke-GuardAppExeDir $F.app.exe $sid; Remove-GuardAppDenies $script:Cfg $sid }
        $r
    }
    if (-not $ok) { Say "  FAIL  the folder's permissions could not be changed back. it stays app-only." 'Red'; return }
    Remove-GuardAppLinks $F $script:User
    Remove-GuardAppAccount $F.app.account
    $F.PSObject.Properties.Remove('app')
    Save-GuardConfig -Config $script:Cfg -User $script:User
    Ok "access" "you" "read and write again, still protected from deleting"
    Ok "removed" "the hidden account and the shortcut"
    Say ""; Say "  Folder is not App-only any more." 'Green'
}
function Remove-GuardAppFor($F) {
    # remove / uninstall: everything app-only about this folder goes (the folder's permissions
    # are reset by the caller)
    foreach ($o in @($script:Cfg.folders | Where-Object { $_.app -and $_.app.account -and $_.path -ine $F.path })) {
        # other app-only folders' programs: their delete lock on this folder goes with it
        $osid = Get-GuardAppSid $o.app.account
        if ($osid -and (Test-Path -LiteralPath $F.path)) { Invoke-Icacls @($F.path, '/remove:d', "*$osid") | Out-Null; Invoke-Icacls @((Split-Path $F.path -Parent), '/remove:d', "*$osid") | Out-Null }
    }
    if (-not $F.app) { return }
    try {
        # open right now: the program is closed, its last saves go in, the working copy is wiped
        $s = Read-VaultState
        if ($s -and (Get-GuardAppSession $s $F.path)) {
            Get-GuardAppProcesses $F.app.account | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
            Start-Sleep -Milliseconds 800
            [void](Close-GuardAppWork $F $script:User)
        }
    } catch { }
    $sid = Get-GuardAppSid $F.app.account
    if ($sid) {
        try { Invoke-Icacls @($F.path, '/remove:d', "*$sid") | Out-Null } catch { }
        try { Revoke-GuardAppUserDirs $script:User $sid } catch { }
        try { Revoke-GuardAppExeDir $F.app.exe $sid } catch { }
        try { Remove-GuardAppDenies $script:Cfg $sid } catch { }
    }
    try { Remove-GuardAppLinks $F $script:User } catch { }
    try { Remove-GuardAppAccount $F.app.account } catch { }
}
