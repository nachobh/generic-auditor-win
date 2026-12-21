# Windows PowerShell 5.1 facade. No param block: all arguments belong to the CLI.
if ($env:GENERIC_AUDITOR_FACADE_PROBE -ceq '1') {
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { exit 2 }
    exit 73
}

$python = Join-Path $PSScriptRoot 'runtime\python\python.exe'
$cli = Join-Path $PSScriptRoot 'core\cli_auditor.py'
if (-not [IO.File]::Exists($python)) {
    [Console]::Error.WriteLine('Bundled Python is missing. Extract the entire Windows bundle.')
    exit 2
}

# Windows PowerShell 5.1's native argument binder is lossy for empty arguments
# and quotes. Build the Windows CRT command line explicitly, with no shell.
function Quote-NativeArgument([string] $value) {
    $value = $value -creplace '(\\*)"', '$1$1\"'
    $value = $value -creplace '(\\+)$', '$1$1'
    return '"' + $value + '"'
}

$tokens = @((Quote-NativeArgument '-X'), (Quote-NativeArgument 'utf8'), (Quote-NativeArgument $cli))
foreach ($argument in $args) { $tokens += (Quote-NativeArgument ([string] $argument)) }

try {
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = $python
    $start.Arguments = $tokens -join ' '
    $start.UseShellExecute = $false
    $start.WorkingDirectory = $ExecutionContext.SessionState.Path.CurrentFileSystemLocation.ProviderPath
    $process = [Diagnostics.Process]::Start($start)
} catch {
    [Console]::Error.WriteLine('Unable to start bundled Python.')
    exit 2
}
try {
    $process.WaitForExit()
    $LASTEXITCODE = $process.ExitCode
} finally {
    $process.Dispose()
}
exit $LASTEXITCODE
