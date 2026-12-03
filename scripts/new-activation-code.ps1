#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Profile,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9_-]{1,48}$')][string]$Id,
    [Parameter(Mandatory)][ValidateCount(1,16)][string[]]$Route,
    [Parameter(Mandatory)][string]$Out
)

$ErrorActionPreference = 'Stop'
foreach ($entry in $Route) {
    if ($entry -notmatch '^([0-9]{1,3}(?:\.[0-9]{1,3}){3})/([1-9]|[12][0-9]|3[0-2])$' -or
        (($Matches[1] -split '\.') | Where-Object { [int]$_ -gt 255 })) {
        throw 'Informe destinos IPv4 específicos, como 1.0.0.1/32, cobertos por AllowedIPs.'
    }
}
$profileFile = Get-Item -LiteralPath $Profile
if ($profileFile.Length -gt 6000) { throw 'O perfil é grande demais para o código de ativação' }
$payload = [ordered]@{
    id = $Id
    profile = [IO.File]::ReadAllText($profileFile.FullName)
    routes = @($Route)
} | ConvertTo-Json -Depth 3 -Compress
$code = 'DJ1.' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($payload))
if ($code.Length -gt 8192) { throw 'O perfil é grande demais para o código de ativação' }

# CreateNew evita sobrescrever um código individual existente.
$path = [IO.Path]::GetFullPath($Out)
$stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew)
try {
    $bytes = [Text.Encoding]::UTF8.GetBytes($code)
    $stream.Write($bytes)
} finally {
    $stream.Dispose()
}
Write-Host "Código gravado em $path. Entregue por um canal privado ao dono do perfil."

