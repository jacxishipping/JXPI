param(
    [string]$DataHome,
    [switch]$AllowConfigUpdate,
    [switch]$SkipDependencies
)
$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$PythonPath = Join-Path $ProjectRoot '.venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $PythonPath)) {
    & python -m venv (Join-Path $ProjectRoot '.venv')
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the JXPI environment' }
}
if (-not $SkipDependencies) {
    & $PythonPath -m pip install -e "$ProjectRoot[parsers]"
    if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed; use trusted offline wheels if network access is restricted' }
}
$JxpiArguments = @('-m', 'jxpi')
if ($DataHome) { $JxpiArguments += @('--home', $DataHome) }
& $PythonPath @JxpiArguments init
if ($LASTEXITCODE -ne 0) { throw 'External JXPI storage initialization failed' }
& $PythonPath @JxpiArguments doctor
if ($LASTEXITCODE -ne 0) { throw 'JXPI health check failed' }
$IntegrationArguments = @('codex', 'install')
if ($AllowConfigUpdate) { $IntegrationArguments += '--allow-config-update' }
& $PythonPath @JxpiArguments @IntegrationArguments
if ($LASTEXITCODE -ne 0) { throw 'Codex installation failed; existing configuration is preserved' }
& $PythonPath @JxpiArguments codex verify
if ($LASTEXITCODE -ne 0) { throw 'Codex verification failed' }
Write-Host 'JXPI installed. Restart Codex to discover the skill and MCP server.'
