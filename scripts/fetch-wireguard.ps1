# Baixa a wireguard.dll oficial (embeddable-dll-service) a partir do MSI da
# WireGuard para Windows, SEM exigir administrador (msiexec /a = administrative
# install, que apenas extrai os arquivos).
#
# Uso: ./scripts/fetch-wireguard.ps1 [-Version 0.5.3]
#
# Por que não versionamos o binário: a DLL é distribuída sob licença do projeto
# WireGuard (MIT para o cliente / GPLv2 para partes do driver). Mantê-la fora do
# repositório evita ambiguidade de licenciamento e mantém o repo auditável.
# O usuário/administrador decide baixá-la e o instalador a inclui se presente.

[CmdletBinding()]
param(
    [string]$Version = '0.5.3',
    [string]$OutDir = 'installer/third-party'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$msi = Join-Path $env:TEMP "wireguard-amd64-$Version.msi"
$url = "https://download.wireguard.com/windows-client/wireguard-amd64-$Version.msi"

Write-Host "baixando $url"
try {
    Invoke-WebRequest -Uri $url -OutFile $msi -UseBasicParsing -TimeoutSec 120
} catch {
    throw "falha ao baixar o MSI oficial ($($_.Exception.Message)). Baixe manualmente em https://www.wireguard.com/install/ e copie wireguard.dll para $OutDir"
}

$extract = Join-Path $env:TEMP "fio-wg-extract"
if (Test-Path $extract) { Remove-Item -Recurse -Force $extract }
New-Item -ItemType Directory -Force -Path $extract | Out-Null

Write-Host "extraindo MSI (administrative install, sem elevação)"
$p = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/a', "`"$msi`"", '/qn', "TARGETDIR=`"$extract`"") -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "msiexec retornou $($p.ExitCode)" }

$dll = Get-ChildItem $extract -Recurse -Filter 'wireguard.dll' | Select-Object -First 1
if (-not $dll) { throw "wireguard.dll não encontrada no MSI extraído" }

Copy-Item $dll.FullName (Join-Path $OutDir 'wireguard.dll') -Force
$hash = (Get-FileHash (Join-Path $OutDir 'wireguard.dll') -Algorithm SHA256).Hash.ToLowerInvariant()
$size = (Get-Item (Join-Path $OutDir 'wireguard.dll')).Length

@"
wireguard.dll
=============
origem : $url
versao : $Version
tamanho: $size bytes
sha256 : $hash

Configure no config.toml:

[engine]
kind = "wireguard"
dll_path = "wireguard.dll"
dll_sha256 = "$hash"

Nota: o desjanjador carrega a DLL apenas do diretório de instalação (ou caminho
absoluto explícito), com verificação de SHA-256 antes de chamar qualquer
função. Nenhuma modificação é feita no driver ou no cliente oficial.
"@ | Set-Content -Path (Join-Path $OutDir 'wireguard.dll.txt') -Encoding UTF8

Write-Host "ok: $OutDir\wireguard.dll ($size bytes)"
Write-Host "sha256: $hash"
