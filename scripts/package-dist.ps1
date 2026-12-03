# Empacota os binários release em dist/ (usado pelo pipeline e localmente).
#
# Uso: ./scripts/package-dist.ps1 -Version 0.1.0 [-Profile release]

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$Profile = 'release',
    [string]$TargetDir = 'target'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

$stage = Join-Path 'dist' "stage"
$name = "desjanjador-$Version"
$dest = Join-Path $stage $name

if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path $dest | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $dest 'licenses') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $dest 'docs') | Out-Null

$required = @('desjanjador.exe', 'desjanjador-service.exe', 'desjanjador-server.exe')
foreach ($exe in $required) {
    $src = Join-Path (Join-Path $TargetDir $Profile) $exe
    if (-not (Test-Path $src)) { throw "binário ausente: $src (rode cargo build --release)" }
    Copy-Item $src $dest
}

# wireguard.dll oficial (opcional; não é versionado no repositório).
$wg = Join-Path 'installer' 'third-party\wireguard.dll'
if (Test-Path $wg) {
    Copy-Item $wg $dest
    Write-Host "wireguard.dll incluída (SHA-256 $((Get-FileHash $wg -Algorithm SHA256).Hash))"
} else {
    Write-Warning "wireguard.dll ausente em installer/third-party: o pacote sairá sem o transporte real."
}

foreach ($md in @('README.md', 'THIRD_PARTY_NOTICES.md')) {
    if (Test-Path $md) { Copy-Item $md $dest }
}
if (Test-Path 'LICENSE') { Copy-Item 'LICENSE' $dest }
foreach ($doc in Get-ChildItem 'docs' -Filter '*.md' -ErrorAction SilentlyContinue) {
    Copy-Item $doc.FullName (Join-Path $dest 'docs')
}
if (Test-Path 'dist\CHANGELOG.md') { Copy-Item 'dist\CHANGELOG.md' (Join-Path $dest 'CHANGELOG.md') }

# Inventário com hashes para auditoria do pacote.
$inventory = Get-ChildItem -Recurse -File $dest | ForEach-Object {
    [ordered]@{
        path   = $_.FullName.Substring($dest.Length + 1).Replace('\', '/')
        size   = $_.Length
        sha256 = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
$inventory | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $dest 'SHA256SUMS.json') -Encoding UTF8

$zip = Join-Path 'dist' "desjanjador-$Version-x64.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $dest -DestinationPath $zip -CompressionLevel Optimal
$sizeMb = [math]::Round((Get-Item $zip).Length / 1MB, 2)
Write-Host "pacote: $zip ($sizeMb MB)"
Get-ChildItem $dest | ForEach-Object {
    if ($_.PSIsContainer) { "  [dir] $($_.Name)" } else { "  {0,-22} {1,8:N1} KB" -f $_.Name, ($_.Length / 1KB) }
}
