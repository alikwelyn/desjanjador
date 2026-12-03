# Gera o manifesto de atualização do desjanjador a partir dos artefatos reais.
#
# Uso:
#   ./scripts/make-manifest.ps1 -Version 0.1.0 -Installer dist/Desjanjador-Setup-x64.exe `
#       -Zip dist/fio-0.1.0-x64.zip -Out dist/manifest.json -NotesOut dist/RELEASE_NOTES.md
#
# O SHA-256 de cada artefato é calculado aqui; nada é inventado.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$Installer,
    [string]$Zip,
    [string]$Channel = 'stable',
    [string]$MinSupported = '',
    [string]$Repo = 'alikwelyn/desjanjador',
    [string]$Notes = '',
    [string]$Out = 'dist/manifest.json',
    [string]$NotesOut = 'dist/RELEASE_NOTES.md',
    [switch]$Mandatory
)

$ErrorActionPreference = 'Stop'

function Get-Sha256([string]$Path) {
    if (-not (Test-Path $Path)) { throw "artefato não encontrado: $Path" }
    (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

$tag = "v$Version"
$baseUrl = "https://github.com/$Repo/releases/download/$tag"
$assets = @()

if ($Installer) {
    $assets += [ordered]@{
        name   = 'Desjanjador-Setup-x64.exe'
        url    = "$baseUrl/Desjanjador-Setup-x64.exe"
        sha256 = Get-Sha256 $Installer
        size   = (Get-Item $Installer).Length
        kind   = 'installer'
    }
}

if ($Zip) {
    $zipName = Split-Path $Zip -Leaf
    $assets += [ordered]@{
        name   = $zipName
        url    = "$baseUrl/$zipName"
        sha256 = Get-Sha256 $Zip
        size   = (Get-Item $Zip).Length
        kind   = 'portable'
    }
}

if ($assets.Count -eq 0) { throw 'informe -Installer e/ou -Zip' }

if (-not $MinSupported) { $MinSupported = $Version }

if (-not $Notes) {
    $Notes = "desjanjador $Version — build publicada automaticamente pelo pipeline. " +
             "Utilitário de rede para conexões autorizadas no servidor do próprio dono do projeto; " +
             "não garante disponibilidade de funcionalidades restritas de terceiros."
}

$manifest = [ordered]@{
    schema        = 1
    product       = 'desjanjador'
    version       = $Version
    min_supported = $MinSupported
    channel       = $Channel
    released_at   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    notes         = $Notes
    release_url   = "https://github.com/$Repo/releases/tag/$tag"
    mandatory     = [bool]$Mandatory
    assets        = $assets
}

$outDir = Split-Path $Out -Parent
if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
$manifest | ConvertTo-Json -Depth 8 | Set-Content -Path $Out -Encoding UTF8
Write-Host "manifesto escrito em $Out ($($assets.Count) assets)"

if ($NotesOut) {
    $lines = @()
    $lines += "## desjanjador $Version"
    $lines += ''
    $lines += $Notes
    $lines += ''
    $lines += '### Instalação'
    $lines += ''
    $lines += '1. Baixe `Desjanjador-Setup-x64.exe` (instalador autocontido, requer administrador).'
    $lines += '2. Importe o perfil individual de acesso fornecido pelo administrador do servidor.'
    $lines += '3. Clique em Conectar. Não é necessário instalar Node.js, WireGuard GUI, Proton VPN ou Electron.'
    $lines += ''
    $lines += '### Artefatos'
    $lines += ''
    $lines += '| Arquivo | Tamanho | SHA-256 |'
    $lines += '| --- | --- | --- |'
    foreach ($a in $assets) {
        $lines += "| ``$($a.name)`` | $([math]::Round($a.size / 1MB, 2)) MB | ``$($a.sha256)`` |"
    }
    $lines += ''
    $lines += '### Atualização obrigatória'
    $lines += ''
    $lines += 'Clientes antigos leem `dist/manifest.json` no branch `main` e **bloqueiam o uso** ' +
              'até instalar a versão publicada. O instalador é verificado por SHA-256 antes de executar.'
    $lines += ''
    $lines += '### Escopo'
    $lines += ''
    $lines += 'Utilitário de rede seletivo para conexões autorizadas no bare metal do próprio dono do projeto. ' +
              'Não modifica clientes de terceiros, não implementa criptografia própria e não garante ' +
              'reativação de funcionalidades restritas por decisão de terceiros.'
    $lines | Set-Content -Path $NotesOut -Encoding UTF8
    Write-Host "notas escritas em $NotesOut"
}
