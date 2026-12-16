# make-terminal-ui.ps1 - RUN ELEVATED. Writes terminal_UI.md: the exact text guard prints for
# every command, captured by running each one for real on throwaway folders, a test config, a
# test Security Vault (soft chip, never the PC's real one) and test accounts. Nothing on this PC
# is changed: update only checks, uninstall / check fix / check account are cancelled.
param([string]$Out = '')
$ErrorActionPreference = 'Continue'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host 'NOT ELEVATED' -ForegroundColor Red; return }
if (-not $Out) { $Out = Join-Path (Split-Path $PSScriptRoot -Parent) 'terminal_UI.md' }
$tag = [guid]::NewGuid().ToString('N').Substring(0, 6)
$work = Join-Path $env:TEMP "guard-ui-$tag"
$script:GuardConfigPath = Join-Path $work 'data\config.json'
$env:GUARD_NOBROWSER = '1'
. "$PSScriptRoot\guard-shell.ps1"
$ErrorActionPreference = 'Continue'
$script:User = $id.Name; $script:Cfg = New-GuardConfig
function Get-VaultRootFor([string]$Path = '') { return (Join-Path $work 'sv') }
function Get-VaultAccount { return "gv-$tag" }
function Test-VaultSoftChip { return $true }
function New-VaultRecoveryCode { return '11111-22222-33333-44444-55555-66666' }
function Set-SecureMenu([switch]$Off) { }
function Read-Host { return '' }            # an unexpected question: answered with Enter, never waits
$script:UiAutoVault = $false; function Test-GuardAutoVault { return $script:UiAutoVault }   # on by default: only the first init shows it
function Clear-Host { }
# update: never downloads or installs from here (it would install into this repo): "the newest"
function Get-GuardRelease { return @{ Ok = $true; Offline = $false; Release = [pscustomobject]@{ name = 'guard'; version = $script:GuardVersion; commit = ('0' * 40) } } }
$preApp = @(Get-LocalUser 'guard-app-*' -EA SilentlyContinue | ForEach-Object { $_.Name })
$script:GuardAppLinkDir = Join-Path $work 'links'; New-Item -ItemType Directory $script:GuardAppLinkDir -Force | Out-Null
# "your folders": the names are shown as guard shows them, but nothing is granted or taken
# away on your real Desktop, Documents... (no-ops here)
function Grant-GuardAppUserDirs([string]$User, [string]$AppSid) { return $true }
function Revoke-GuardAppUserDirs([string]$User, [string]$AppSid) { }
$pin = 'my-vault-pin-2026'

# throwaway folders (init also locks the folder above: a folder of their own)
$Demo = Join-Path $env:USERPROFILE 'guard-ui-demo'
$Photos = Join-Path $Demo 'Photos'; $Docs = Join-Path $Demo 'Docs'
New-Item -ItemType Directory "$Photos\trip", $Docs -Force | Out-Null
'a' | Set-Content "$Photos\beach.jpg"; 'b' | Set-Content "$Photos\family.png"; 'c' | Set-Content "$Photos\old.bak"; 'd' | Set-Content "$Photos\trip\day1.jpg"
'e' | Set-Content "$Docs\invoice.pdf"; 'f' | Set-Content "$Docs\tax-2026.xlsx"
$Dest = Join-Path $Demo 'Backup'; New-Item -ItemType Directory $Dest, (Join-Path $Demo 'MyDocs') -Force | Out-Null
$inst = Join-Path $Demo 'MyApp_1.0_x64-setup.exe'; Copy-Item (Get-GuardPowerShellExe) $inst

$md = New-Object Text.StringBuilder
function Add([string]$t) { [void]$md.AppendLine($t) }
function Clean([string]$t) {
    $t = $t -replace [regex]::Escape($work), '<guard data>' -replace "gv-$tag", 'guard-vault'
    return (($t -split "`r?`n" | ForEach-Object { $_.TrimEnd() }) -join "`n").Trim("`n")
}
function Block([string]$t) { Add '```text'; Add (Clean $t); Add '```'; Add '' }
function Feed([string[]]$a) { $script:InputQueue = New-Object System.Collections.Queue; foreach ($x in $a) { $script:InputQueue.Enqueue($x) } }
function Step([string]$Cmd, [string[]]$Answers = @(), [string]$Note = '') {
    Feed $Answers
    # (True / False: what the command returns to the prompt loop, never printed by guard)
    $o = ((Invoke-GuardCommand $Cmd *>&1 | ForEach-Object { "$_" } | Where-Object { $_ -notmatch '^(True|False)$' }) | Out-String -Width 400)
    $script:InputQueue = $null
    Add ("### ``{0}``" -f $Cmd); if ($Note) { Add $Note; Add '' }
    Block (" guard> $Cmd`n" + $o)
    Write-Host "done: $Cmd"
}
function Fake-Watch([switch]$Off) {
    # the status block's "guard  running" line reads the background guard's heartbeat
    $p = Join-Path (Split-Path $script:GuardConfigPath -Parent) 'watch-status.json'
    if ($Off) { Remove-Item $p -Force -EA SilentlyContinue; return }
    [void][IO.Directory]::CreateDirectory((Split-Path $p))
    $n = (Get-Date).ToString('o'); [IO.File]::WriteAllText($p, (@{ alive = $n; lastFull = $n; config = [string]$script:Cfg.saved } | ConvertTo-Json))
}
function Screen([string]$Title, [scriptblock]$Do) {
    $o = (& $Do *>&1 | Out-String -Width 400)
    Add "### $Title"; Block $o
}

try {
    Add '# guard - what the terminal shows'
    Add ''
    Add ("The exact text guard {0} prints, for every command. Made by running each command for real" -f $script:GuardVersion)
    Add 'on test folders (`src\make-terminal-ui.ps1`, run as administrator); run it again after a change.'
    Add ''
    Add '- Folder names, file names, dates and counts are from the test folders: yours will differ.'
    Add '- `guard> <command>` is what you type. A line ending in `> <text>` is a question and the answer typed.'
    Add '- Choices (yes / no, picking files) are arrow-key menus on screen: Up/Down, Enter. Here they show in their typed form (`type 1 or 2 then Enter >`).'
    Add '- Colors are not shown: green = done, red = refused or failed, yellow = a warning, gray = a hint.'
    Add '- After every command guard prints the status block of the current folder again (see "The status block").'
    Add ''

    Add '## Starting guard'
    Add ''
    Add '### `guard` in Command Prompt or PowerShell'
    Block @"
Requesting Admin Access...
guard is open in its own window: only programs with admin rights can type into it.
this terminal waits until you close guard.
"@
    Add 'Windows asks for administrator (Yes). guard then opens in a window of its own:'
    Add ''
    Fake-Watch
    Screen 'The start screen (nothing protected yet)' { Write-Host 'Admin Access Granted Successfully.'; Write-Host ''; Show-Table; Show-Status -All }
    Fake-Watch -Off
    Add '### `guard -v` / `guard --version`'
    Block (& (Get-GuardPowerShellExe) -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\guard.ps1" -v | Out-String)

    Add '## Guard'
    Add ''
    # the first init turns the Security Vault on by default; here: just Enter = not now
    $script:UiAutoVault = $true
    Step "init $Photos" @('') 'The first folder: the Security Vault is on by default, so guard asks for a PIN right away (shown: just Enter = not now).'
    $script:UiAutoVault = $false
    Step "init $Docs"
    Step "init $Photos" -Note 'Already protected:'
    Step "init $Demo\NotThere" -Note 'A folder that does not exist:'
    Step 'folders'
    Step 'use 2'
    Step 'use 9' -Note 'A number that is not in the list:'
    Step 'use 1'
    Fake-Watch
    Screen 'The status block (after every command, current folder; all folders at start and after cls)' { Show-Status -All }
    Fake-Watch -Off
    Step 'check'
    Step 'check fix' @('no') -Note 'Answered no here (nothing changed):'
    Step 'check account' @('x!') -Note 'Here with a name that is not allowed (nothing changed):'
    Step 'help'
    Step 'help init'
    Step 'help all'
    Step 'cls' -Note 'The screen is cleared first; then the start table (and every folder''s status block):'
    Step 'update' -Note 'When this PC already has the newest version (when there is a newer one, it downloads, checks the signature and installs it, then guard closes: type guard again):'
    Step 'uninstall' @('no') -Note 'Cancelled here (with YES it unlocks every folder and removes guard):'
    Step 'xyz' -Note 'An unknown command:'
    Step 'delte' -Note 'A typo:'
    Add '### `exit`'
    Block " guard> exit`n  background guard keeps running. type  guard  to come back."

    Add '## All protected folders'
    Add ''
    Step 'edit all'
    Step 'resume all'
    Step 'skip all *.tmp'
    Step 'unprotect all' @('no') -Note 'Cancelled here:'

    Add '## This folder'
    Add ''
    Step 'list'
    Step 'list all'
    Step 'edit'
    Step 'resume'
    Step 'edit beach'
    Step 'resume'
    Step 'edit zzz' -Note 'Nothing matches:'
    Step 'skip'
    Step 'skip *.bak'
    Step 'skip remove *.bak'
    Step 'delete family' @('1')
    Step 'delete all' @('no') -Note 'Cancelled here:'
    Step 'move beach' @($Dest, '1')
    Step 'move all' @('') -Note 'Cancelled here (Enter without a path):'
    Step 'move folder' @('') -Note 'Cancelled here (Enter without a path):'
    Step "app `"$inst`"" -Note 'An installer instead of the program:'
    Step "app $(Get-GuardPowerShellExe)" -Note 'Only this program may open the folder (here: PowerShell):'
    Step 'app'
    Step 'folders'
    Step 'app off'
    Step 'unprotect' @('no') -Note 'Cancelled here:'

    Add '## Security Vault'
    Add ''
    Step 'security vault on' @($pin, $pin, '11111-22222-33333-44444-55555-66666')
    Fake-Watch
    Screen 'The status block with the vault on' { Show-Status -All }
    Fake-Watch -Off
    Step 'edit' -Note 'Commands that would work on the placeholders are paused:'
    Step 'security vault pin' @($pin, 'my-new-pin-2026', 'my-new-pin-2026')
    Step "app $(Get-GuardPowerShellExe)" -Note 'App-only with the vault on:'
    Step 'app off'
    Step 'security vault off' @('my-new-pin-2026')

    Add '## Unprotect'
    Add ''
    Step 'use 2'
    Step 'unprotect' @('1')
    Step 'unprotect all' @('YES')
    Fake-Watch
    Screen 'The start screen after everything is unprotected' { Show-Table; Show-Status -All }
    Fake-Watch -Off
} catch { Add ('**The generator stopped: ' + $_.Exception.Message + '**'); Write-Host $_ -ForegroundColor Red }
finally {
    $script:InputQueue = $null
    try { if (Test-SecurityOn) { Feed @('my-new-pin-2026'); Invoke-GuardCommand 'security vault off' *> $null; Feed @($pin); Invoke-GuardCommand 'security vault off' *> $null } } catch { }
    try { $vs = Read-VaultState; if ($vs) { $vs.vaults = @(); Save-VaultState $vs }; Remove-GuardVaultSystem | Out-Null } catch { }
    Remove-LocalUser -Name "gv-$tag" -EA SilentlyContinue
    foreach ($f in @($script:Cfg.folders)) { if ($f.app) { Remove-GuardAppFor $f } }
    if (Test-Path $Demo) { icacls $Demo /setowner $script:User /T /C *> $null; icacls $Demo /reset /T /C *> $null; Remove-Item $Demo -Recurse -Force -EA SilentlyContinue }
    foreach ($a in @(Get-LocalUser 'guard-app-*' -EA SilentlyContinue | Where-Object { $preApp -notcontains $_.Name })) { Remove-GuardAppAccount $a.Name }
    Remove-Item $work -Recurse -Force -EA SilentlyContinue
}
[IO.File]::WriteAllText($Out, $md.ToString(), (New-Object Text.UTF8Encoding($false)))
Write-Host "written: $Out"
