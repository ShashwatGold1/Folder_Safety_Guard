# test-release.ps1 - signed releases: only a list signed with the release key is taken, and only
# files whose hash is in it. A software test key and a fake "GitHub" folder (file://). No admin.
. "$PSScriptRoot\guard-sign.ps1" -Lib
$ErrorActionPreference = 'Continue'
$pass = 0; $fail = 0
function Check($n, $c) { if ($c) { Write-Host "  PASS  $n" -ForegroundColor Green; $script:pass++ } else { Write-Host "  FAIL  $n" -ForegroundColor Red; $script:fail++ } }
$repo = Split-Path $PSScriptRoot -Parent
$tmp = Join-Path $env:TEMP ('guard-rel-' + [guid]::NewGuid().ToString('N'))
$rsa = New-Object Security.Cryptography.RSACng 2048
$key = [Convert]::ToBase64String($rsa.ExportParameters($false).Modulus)
$sign = { param([byte[]]$d) $rsa.SignData($d, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1) }
$evil = New-Object Security.Cryptography.RSACng 2048
$evilSign = { param([byte[]]$d) $evil.SignData($d, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1) }
$files = @{}; foreach ($f in Get-GuardReleaseFiles) { $files[$f] = [IO.File]::ReadAllBytes((Join-Path $repo $f)) }
$commit = ('ab' * 20)
function Use-Release([string]$Name) { $d = Join-Path $tmp $Name; $env:GUARD_RELEASE_URL = ([Uri]$d).AbsoluteUri; return $d }
$env:GUARD_RELEASE_KEY = $key

try {
    Write-Host "== a signed release ==" -ForegroundColor Cyan
    $d = Use-Release 'good'; New-GuardReleaseFolder $d $commit $files '9.1' $sign
    $r = Get-GuardRelease
    Check 'signed list is taken' ($r.Ok -and $r.Release.version -eq '9.1' -and $r.Release.commit -eq $commit)
    Check 'remote version = the signed one' ((Get-GuardRemoteVersion) -eq '9.1')
    $out = Join-Path $tmp 'out-good'; New-Item -ItemType Directory $out -Force | Out-Null
    $err = $null; try { Save-GuardReleaseFiles $r.Release $out } catch { $err = $_.Exception.Message }
    Check 'all files downloaded and checked' (-not $err -and (Get-GuardSha256 ([IO.File]::ReadAllBytes("$out\guard-core.ps1"))) -eq (Get-GuardSha256 $files['src/guard-core.ps1']))
    Check 'every runtime file is in the release' ((@(Get-GuardReleaseFiles) | Where-Object { -not (Test-Path (Join-Path $out (Split-Path $_ -Leaf))) }).Count -eq 0)

    Write-Host "`n== hacked GitHub: a file changed after signing ==" -ForegroundColor Cyan
    [IO.File]::AppendAllText((Join-Path $d "$commit\src\guard-watch.ps1"), "`n# evil")
    $out2 = Join-Path $tmp 'out-bad'; New-Item -ItemType Directory $out2 -Force | Out-Null
    $err = $null; try { Save-GuardReleaseFiles $r.Release $out2 } catch { $err = $_.Exception.Message }
    Check 'changed file refused' ($err -match "guard-watch.ps1 from GitHub doesn't match")

    Write-Host "`n== hacked GitHub: the list itself ==" -ForegroundColor Cyan
    $d = Use-Release 'edited'; New-GuardReleaseFolder $d $commit $files '9.1' $sign
    $j = [IO.File]::ReadAllText("$d\main\release.json") -replace '"9\.1"', '"9.9"'; [IO.File]::WriteAllText("$d\main\release.json", $j)
    $r = Get-GuardRelease
    Check 'edited list refused' (-not $r.Ok -and -not $r.Offline -and $r.Why -match 'not signed')
    $d = Use-Release 'evilkey'; New-GuardReleaseFolder $d $commit $files '9.9' $evilSign
    $r = Get-GuardRelease
    Check "list signed with another key refused" (-not $r.Ok -and $r.Why -match 'not signed')
    $d = Use-Release 'nosig'; New-GuardReleaseFolder $d $commit $files '9.9' $sign; [IO.File]::WriteAllText("$d\main\release.sig", 'AAAA')
    Check 'garbage signature refused' (-not (Get-GuardRelease).Ok)
    $d = Use-Release 'badcommit'; New-GuardReleaseFolder $d 'main' $files '9.9' $sign
    Check "signed list with a branch name instead of a commit refused" ((Get-GuardRelease).Why -match 'malformed')

    Write-Host "`n== no key, offline ==" -ForegroundColor Cyan
    $d = Use-Release 'good'
    $env:GUARD_RELEASE_KEY = ''; $codeKey = $script:GuardReleaseKey; $script:GuardReleaseKey = ''   # (the code has the real key now)
    $lg = Use-Release 'legacy'; New-Item -ItemType Directory "$lg\main\src" -Force | Out-Null
    [IO.File]::WriteAllText("$lg\main\src\guard-core.ps1", "`$script:GuardVersion = '7.7'")
    $r = Get-GuardRelease
    Check 'no release key yet: main as it is, marked unsigned' ($r.Ok -and $r.Release.unsigned -and $r.Release.version -eq '7.7' -and $r.Release.commit -eq 'main')
    $env:GUARD_RELEASE_KEY = $key; $script:GuardReleaseKey = $codeKey
    $d = Use-Release 'good'
    Check 'with a key: the same main without a signed list is refused' (-not (Get-GuardRelease).Release.unsigned)
    $env:GUARD_RELEASE_URL = ([Uri](Join-Path $tmp 'nothing-here')).AbsoluteUri
    $r = Get-GuardRelease
    Check 'offline: says so' (-not $r.Ok -and $r.Offline)
    Check 'offline: no version' ($null -eq (Get-GuardRemoteVersion))

    Write-Host "`n== the code ==" -ForegroundColor Cyan
    $k = Get-CodeKeys ([IO.File]::ReadAllText("$repo\src\guard-core.ps1")) ([IO.File]::ReadAllText("$repo\install.ps1"))
    Check 'install.ps1 and guard-core.ps1 have the same release key' ($k[0] -ceq $k[1])
    Check 'the test key overrides only in test mode (non-admin here)' ((Get-GuardReleaseKey) -eq $key)
    # the signer takes the file list from the commit it signs (an older installed signer once
    # left a new file out); install.ps1 must list the same files
    $rt = Get-CodeRuntime ([IO.File]::ReadAllText("$repo\src\guard-core.ps1"))
    Check 'signer reads the file list from guard-core.ps1' (($rt -join ',') -eq ($script:GuardRuntime -join ','))
    $inst = [IO.File]::ReadAllText("$repo\install.ps1")
    Check 'install.ps1 lists the same files' ($inst -match [regex]::Escape("`$runtime = @('" + ($script:GuardRuntime -join "','") + "')"))
    Check 'file list with a path in it refused' ($null -eq (Get-CodeRuntime "`$script:GuardRuntime = @('guard-core.ps1','..\evil.ps1')"))
    Check 'file list without guard-core refused' ($null -eq (Get-CodeRuntime "`$script:GuardRuntime = @('guard.ps1')"))
    Check 'install -Update fetches a file the old guard did not stage' ($inst -match 'elseif \(\$Source\) \{' -and $inst -match 'Get-SignedFile \$rel "src/\$fn"')

    Write-Host "`n== the signer itself runs (not only its functions) ==" -ForegroundColor Cyan
    # a folder that isn't a git repo: it must answer and stop at once (a Git helper that called
    #  itself once made it hang and crash with no message)
    $nr = Join-Path $tmp 'not-a-repo'; New-Item -ItemType Directory $nr -Force | Out-Null
    $sj = Start-Job { param($f, $d) powershell -NoProfile -ExecutionPolicy Bypass -File $f -SignRepo $d *>&1 | Out-String; "exit $LASTEXITCODE" } -ArgumentList "$PSScriptRoot\guard-sign.ps1", $nr
    $so = ''; if (Wait-Job $sj -Timeout 60) { $so = (Receive-Job $sj) -join "`n" } else { Stop-Job $sj }; Remove-Job $sj -Force
    Check 'signer answers: not a git repo, exit 1' (($so -match 'not a git repo') -and ($so -match 'exit 1'))
    # $script:R is the repo folder; a $r = ... in the script would overwrite it (names ignore case)
    Check 'signer never overwrites its repo folder variable' (-not ([IO.File]::ReadAllText("$PSScriptRoot\guard-sign.ps1") -match '(?i)(?<!script:)\$r\s*='))
} finally {
    $env:GUARD_RELEASE_URL = ''; $env:GUARD_RELEASE_KEY = ''
    Remove-Item $tmp -Recurse -Force -EA SilentlyContinue
}
Write-Host "`n$pass passed, $fail failed"
