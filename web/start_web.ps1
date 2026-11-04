param(
    [string]$Config = (Join-Path $PSScriptRoot 'config.local.json'),
    [int]$Port = 0
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Config -PathType Leaf)) {
    throw 'config.example.json을 config.local.json으로 복사하고 symbols와 kernel_release를 설정해 주세요.'
}
$serverArguments = @('-X', 'utf8', (Join-Path $PSScriptRoot 'src/web_server.py'), '--config', $Config)
if ($Port) { $serverArguments += @('--port', $Port) }
python @serverArguments
exit $LASTEXITCODE
