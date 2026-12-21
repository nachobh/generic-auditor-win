# Run in Windows PowerShell 5.1 under the current execution policy.
param([ValidateSet('0', '32', '64')] [int] $ExpectedBits = 0)

$ErrorActionPreference = 'Stop'
$root = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
$systemPS = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$policy = Get-ExecutionPolicy -List | Out-String

function Assert-Rc([int] $actual, [int] $expected, [string] $label) {
    if ($actual -ne $expected) { throw "${label}: expected rc $expected; got $actual" }
}

function Test-CmdLauncher([string] $launcher, [string] $label, [string] $file) {
    $version = & $launcher --version
    $rc = $LASTEXITCODE
    Assert-Rc $rc 0 "$label version"
    if (-not (($version -join "`n").Trim())) { throw "${label}: empty version" }

    $match = & $launcher --lang en --tipo checksum --archivo $file --esperado $script:abcSha --json
    $rc = $LASTEXITCODE
    Assert-Rc $rc 0 "$label SHA-256 match with quoted relative path"
    $result = ConvertFrom-Json -InputObject ($match -join "`n")
    if ($result.rc -ne 0 -or $result.cause -cne 'ok' -or $result.data.matches -ne $true -or
        $result.data.digest -cne $script:abcSha) { throw "${label}: unexpected checksum match JSON" }

    $mismatch = & $launcher --idioma es --tipo checksum --archivo $file --esperado $script:wrongSha --json
    $rc = $LASTEXITCODE
    Assert-Rc $rc 1 "$label SHA-256 mismatch is not a facade failure"
    $result = ConvertFrom-Json -InputObject ($mismatch -join "`n")
    if ($result.rc -ne 1 -or $result.cause -cne 'checksum_mismatch' -or $result.data.matches -ne $false -or
        $result.data.digest -cne $script:abcSha) { throw "${label}: unexpected mismatch JSON" }

    # JSON keeps the result structured even for a rejected mode.
    & $launcher --lang en --tipo test-mode-does-not-exist --json
    $rc = $LASTEXITCODE
    Assert-Rc $rc 2 "$label unknown mode"
}

$abcSha = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
$wrongSha = '0' * 64
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('generic-auditor-test-' + [guid]::NewGuid().ToString('N'))
$staged = Join-Path $temporary ('bundle space & (' + [char]0x00e9 + ')!')
$other = Join-Path $temporary 'other working directory'
$file = 'data & echo ARGUMENT_REINTERPRETED & caf' + [char]0x00e9 + ' (x)! ^ 75%.bin'

try {
    $null = [IO.Directory]::CreateDirectory($staged)
    $null = [IO.Directory]::CreateDirectory($other)
    foreach ($entry in @('auditor_generico.cmd', 'auditor_generico.ps1', 'core', 'runtime', 'vendor')) {
        $source = Join-Path $root $entry
        if ($entry -eq 'vendor' -and -not (Test-Path -LiteralPath $source)) { continue }
        Copy-Item -LiteralPath $source -Destination $staged -Recurse
    }
    [IO.File]::WriteAllBytes((Join-Path $other $file), [byte[]](97, 98, 99))
    $launcher = Join-Path $staged 'auditor_generico.cmd'
    $facade = Join-Path $staged 'auditor_generico.ps1'
    $python = Join-Path $staged 'runtime\python\python.exe'

    Push-Location -LiteralPath $other
    try {
        Test-CmdLauncher $launcher 'current-policy launcher' $file
        $bits = & $python -X utf8 -c 'import struct; print(struct.calcsize(chr(80)) * 8)'
        $rc = $LASTEXITCODE
        Assert-Rc $rc 0 'bundled runtime bitness command'
        if (($bits -notin @('32', '64')) -or ($ExpectedBits -and ([int] $bits -ne $ExpectedBits))) {
            throw "Unexpected interpreter bitness: $bits (expected $ExpectedBits)"
        }

        # When permitted by the active policy, test -File itself without changing policy.
        try {
            $savedProbe = $env:GENERIC_AUDITOR_FACADE_PROBE
            $env:GENERIC_AUDITOR_FACADE_PROBE = '1'
            if ([IO.File]::Exists($systemPS)) {
                # ProcessStartInfo's stderr redirection is not used by the launcher.
                # Keep the optional probe's policy diagnostic visible in this test.
                & $systemPS -NoProfile -File $facade
                $probeRc = $LASTEXITCODE
            } else {
                $probeRc = 2
            }
        } finally {
            $env:GENERIC_AUDITOR_FACADE_PROBE = $savedProbe
        }
        if ($probeRc -eq 73) {
            & $systemPS -NoProfile -File $facade --lang en --tipo checksum --archivo $file --esperado $wrongSha --json
            $rc = $LASTEXITCODE
            Assert-Rc $rc 1 'direct Windows PowerShell -File facade'
        } else {
            Write-Output "Facade unavailable under current policy (probe rc $probeRc); current-policy launcher exercised fallback."
        }

        # Force the missing-facade case without modifying policy or the original bundle.
        Remove-Item -LiteralPath $facade
        Test-CmdLauncher $launcher 'missing-facade fallback' $file
    } finally {
        Pop-Location
    }
    if ($policy -cne (Get-ExecutionPolicy -List | Out-String)) { throw 'Execution policy changed' }
    Write-Output "Launcher checks passed ($bits-bit runtime, effective policy $(Get-ExecutionPolicy))."
} finally {
    Remove-Item -LiteralPath $temporary -Recurse -Force -ErrorAction SilentlyContinue
}
