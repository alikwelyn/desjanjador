# Assina o dist/manifest.json com a chave Ed25519 local.
# A chave privada NUNCA é versionada: fica em %USERPROFILE%\.desjanjador\manifest-signing.key
# (ou venha de $env:DESJANJADOR_MANIFEST_KEY).
param([string]$Manifest = 'dist/manifest.json', [string]$KeyFile = "$env:USERPROFILE\.desjanjador\manifest-signing.key")
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
$key = if ($env:DESJANJADOR_MANIFEST_KEY) { $env:DESJANJADOR_MANIFEST_KEY } else {
    if (-not (Test-Path $KeyFile)) { throw "chave privada não encontrada: $KeyFile (gere com: cargo run -p fio-update --example sign_manifest -- keygen <seed>)" }
    (Get-Content $KeyFile -Raw).Trim()
}
cargo run -q -p fio-update --example sign_manifest -- sign $key $Manifest
if ($LASTEXITCODE -ne 0) { throw "assinatura falhou" }
