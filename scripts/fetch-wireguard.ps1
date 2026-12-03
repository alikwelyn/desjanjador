# Baixa a `wireguard.dll` oficial (WireGuardNT, amd64) e a deixa pronta para o
# instalador — sem administrador e sem instalar o cliente WireGuard.
#
# Uso:
#   ./scripts/fetch-wireguard.ps1                 # baixa e verifica (hash pinado)
#   ./scripts/fetch-wireguard.ps1 -VerifyOnly     # só confere o que já está em disco
#
# Fonte oficial: https://download.wireguard.com/wireguard-nt/wireguard-nt-1.1.zip
# Licença: "Prebuilt Binaries License" do WireGuard LLC (arquivo
# installer/third-party/WireGuardNT-LICENSE.txt). A redistribuição é permitida
# quando o binário é distribuído junto de outro software que usa a DLL apenas
# pela API documentada em `wireguard.h` — é exatamente o caso do desjanjador.
# O `wireguard.dll` NÃO é versionado no repositório; o pipeline de release roda
# este script e falha se a DLL não estiver presente/íntegra.

[CmdletBinding()]
param(
    [string]$OutDir = 'installer/third-party',
    [string]$Version = '1.1',
    [switch]$VerifyOnly
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

# Hashes pinados da distribuição oficial (mudam só quando a versão muda).
$ExpectedZipSha256 = 'dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace'
$ExpectedDllSha256 = 'b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3'

$dllPath = Join-Path $OutDir 'wireguard.dll'
$licensePath = Join-Path $OutDir 'WireGuardNT-LICENSE.txt'
$headerPath = Join-Path $OutDir 'wireguard.h'

function Test-Assets {
    if (-not (Test-Path $dllPath)) { return "wireguard.dll ausente em $OutDir" }
    $hash = (Get-FileHash $dllPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -ne $ExpectedDllSha256) { return "wireguard.dll com sha256 inesperado: $hash" }
    if (-not (Test-Path $licensePath)) { return 'WireGuardNT-LICENSE.txt ausente (obrigatório para redistribuir)' }
    $bytes = [System.IO.File]::ReadAllBytes($dllPath)
    $peOff = [BitConverter]::ToInt32($bytes, 0x3C)
    $machine = [BitConverter]::ToUInt16($bytes, $peOff + 4)
    if ($machine -ne 0x8664) { return ("wireguard.dll não é amd64 (machine 0x{0:X4})" -f $machine) }
    foreach ($fn in 'WireGuardCreateAdapter', 'WireGuardSetConfiguration', 'WireGuardSetAdapterState') {
        $text = [System.Text.Encoding]::ASCII.GetString($bytes)
        if (-not $text.Contains($fn)) { return "export ausente na DLL: $fn" }
    }
    return $null
}

if ($VerifyOnly) {
    $problem = Test-Assets
    if ($problem) { Write-Error $problem; exit 1 }
    Write-Host "wireguard.dll íntegra ($ExpectedDllSha256)"
    exit 0
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$zip = Join-Path $env:TEMP "wireguard-nt-$Version.zip"
$url = "https://download.wireguard.com/wireguard-nt/wireguard-nt-$Version.zip"

Write-Host "baixando $url"
Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -TimeoutSec 180

$zipHash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($zipHash -ne $ExpectedZipSha256) {
    throw "sha256 do zip não confere (esperado $ExpectedZipSha256, obtido $zipHash). Não continue: a origem mudou."
}

$extract = Join-Path $env:TEMP "wgdll-nt-$Version"
if (Test-Path $extract) { Remove-Item -Recurse -Force $extract }
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $extract)

$src = Get-ChildItem $extract -Recurse -Filter 'wireguard.dll' |
    Where-Object { $_.FullName -match '\\amd64\\' } |
    Select-Object -First 1
if (-not $src) { throw "wireguard.dll amd64 não encontrada no zip oficial" }

Copy-Item $src.FullName $dllPath -Force
$license = Get-ChildItem $extract -Recurse -Filter 'LICENSE.txt' | Select-Object -First 1
if ($license) { Copy-Item $license.FullName $licensePath -Force }
$header = Get-ChildItem $extract -Recurse -Filter 'wireguard.h' | Select-Object -First 1
if ($header) { Copy-Item $header.FullName $headerPath -Force }

$problem = Test-Assets
if ($problem) { throw $problem }

$size = (Get-Item $dllPath).Length
@"
wireguard.dll (WireGuardNT $Version, amd64)
==========================================
origem    : $url
sha256 zip: $ExpectedZipSha256
sha256 dll: $ExpectedDllSha256
tamanho   : $size bytes
licença   : WireGuardNT-LICENSE.txt (Prebuilt Binaries License, WireGuard LLC)
header    : wireguard.h (API pública usada pelo desjanjador)

O desjanjador carrega a DLL do próprio diretório de instalação
(LoadLibraryExW com LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|SYSTEM32), confere o
SHA-256 configurado em [engine] dll_sha256 e usa apenas as funções públicas do
header. Nada de reverse engineering, patch de driver ou modificação do binário.
"@ | Set-Content (Join-Path $OutDir 'wireguard.dll.txt') -Encoding UTF8

Write-Host "ok: $dllPath ($([math]::Round($size/1KB,1)) KB)"
Write-Host "sha256: $ExpectedDllSha256"
