#requires -Version 7.0
[CmdletBinding()]
param(
    [switch]$UseGnu,
    [string]$TargetDir,
    [string]$Out = 'dist/stage/portable'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Push-Location -LiteralPath $root
$priorPayload = $env:DESJANJADOR_PORTABLE_PAYLOAD
$priorTarget = $env:CARGO_TARGET_DIR
try {
    if ($TargetDir) { $env:CARGO_TARGET_DIR = [IO.Path]::GetFullPath($TargetDir) }
    $cargoTarget = if ($env:CARGO_TARGET_DIR) { [IO.Path]::GetFullPath($env:CARGO_TARGET_DIR) } else { Join-Path $root 'target' }
    $release = Join-Path $cargoTarget 'release'
    $output = [IO.Path]::GetFullPath($Out)
    $payload = Join-Path $cargoTarget 'portable-payload'
    $thirdParty = Join-Path $root 'installer/third-party'
    $dll = Join-Path $thirdParty 'wireguard.dll'
    $license = Join-Path $thirdParty 'WireGuardNT-LICENSE.txt'
    $expected = 'b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3'
    if (-not (Test-Path -LiteralPath $dll) -or -not (Test-Path -LiteralPath $license)) {
        throw 'Prepare a DLL oficial e a licença com scripts/fetch-wireguard.ps1'
    }
    if ((Get-FileHash -LiteralPath $dll).Hash -ine $expected) { throw 'SHA-256 da DLL WireGuardNT inválido' }

    $cargoCommand = if ($UseGnu) { Join-Path $PSScriptRoot 'cargo-gnu.cmd' } else { 'cargo' }
    $env:DESJANJADOR_PORTABLE_PAYLOAD = $null
    & $cargoCommand build --locked --release -p fio-service
    if ($LASTEXITCODE -ne 0) { throw 'Falha no build do serviço' }

    New-Item -ItemType Directory -Path $payload,$output -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $release 'desjanjador-service.exe'),$dll,$license -Destination $payload -Force
    $env:DESJANJADOR_PORTABLE_PAYLOAD = $payload
    & $cargoCommand build --locked --release -p fio-app
    if ($LASTEXITCODE -ne 0) { throw 'Falha no build do aplicativo portátil' }

    $asset = Join-Path $output 'desjanjador.exe'
    Copy-Item -LiteralPath (Join-Path $release 'desjanjador.exe') -Destination $asset -Force
    Get-FileHash -LiteralPath $asset
} finally {
    $env:DESJANJADOR_PORTABLE_PAYLOAD = $priorPayload
    $env:CARGO_TARGET_DIR = $priorTarget
    Pop-Location
}

