# Validação de produção do desjanjador — RODE COMO ADMINISTRADOR.
#
# Faz o que nenhum teste automatizado pode fazer sem driver: sobe o serviço real,
# importa um perfil, conecta pelo túnel WireGuard, mede tráfego/RTT, desconecta,
# confere a restauração da tabela de rotas, reinicia o serviço e valida o healthcheck.
#
# Uso:
#   .\scripts\verify-production.ps1 -Profile "C:\...\Amigo-01.conf"
#   .\scripts\verify-production.ps1 -Profile ... -SkipInstall      # serviço já instalado
#   .\scripts\verify-production.ps1 -Profile ... -NoReport         # não manda telemetria
#
# Saída: relatório na tela + reports\verify-production.json. Exit 0 só se tudo passar.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Profile,
    [string]$ServiceExe = "$env:ProgramFiles\desjanjador\desjanjador-service.exe",
    [string]$AppExe = "$env:ProgramFiles\desjanjador\desjanjador.exe",
    [switch]$SkipInstall,
    [switch]$NoReport,
    [string]$Out = "reports/verify-production.json",
    [int]$HandshakeTimeoutSec = 40
)

$ErrorActionPreference = 'Stop'
$steps = New-Object System.Collections.ArrayList
$failed = 0

function Add-Step([string]$name, [bool]$ok, [string]$detail) {
    [void]$steps.Add([ordered]@{ name = $name; ok = $ok; detail = $detail })
    $mark = if ($ok) { 'OK  ' } else { 'FALHA' }
    Write-Host "[$mark] $name — $detail"
    if (-not $ok) { $script:failed++ }
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-Pipe([string]$requestJson, [int]$timeoutMs = 5000) {
    $pipe = $null
    try {
        $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'desjanjador-service-v1', [System.IO.Pipes.PipeDirection]::InOut)
        $pipe.Connect($timeoutMs)
    } catch {
        if ($pipe) { $pipe.Dispose() }
        Write-Host "    (pipe indisponível: $($_.Exception.Message))"
        return $null
    }
    $writer = New-Object System.IO.StreamWriter($pipe)
    $writer.AutoFlush = $true
    $reader = New-Object System.IO.StreamReader($pipe)
    $writer.WriteLine($requestJson)
    $response = $null
    $deadline = [DateTime]::UtcNow.AddMilliseconds($timeoutMs)
    while ([DateTime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 100
        $line = $reader.ReadLine()
        if ($line) { $response = $line; break }
    }
    $pipe.Dispose()
    return $response
}

function Get-Status {
    $build = @{ version = 'verify'; commit = 'verify'; target = 'x86_64'; profile = 'verify'; built_at = 'verify'; protocol = 1 }
    $hello = @{ id = 1; req = @{ req = 'hello'; build = $build; pid = $PID } } | ConvertTo-Json -Depth 6 -Compress
    $null = Invoke-Pipe $hello
    $statusReq = @{ id = 2; req = @{ req = 'status' } } | ConvertTo-Json -Compress
    $line = Invoke-Pipe $statusReq
    if (-not $line) { return $null }
    $parsed = $line | ConvertFrom-Json
    if ($parsed.res.ok) { return $parsed.res.ok } else { return $null }
}

function Wait-State([string]$wanted, [int]$timeoutSec) {
    $deadline = [DateTime]::UtcNow.AddSeconds($timeoutSec)
    $last = 'sem resposta'
    while ([DateTime]::UtcNow -lt $deadline) {
        $status = Get-Status
        if ($status) {
            $last = $status.state
            if ($status.state -eq $wanted) { return @{ ok = $true; status = $status } }
        }
        Start-Sleep -Seconds 1
    }
    return @{ ok = $false; status = $null; last = $last }
}

function Route-Count {
    (Get-NetRoute -ErrorAction SilentlyContinue | Measure-Object).Count
}

Write-Host "=== desjanjador · validação de produção ==="
Write-Host "perfil: $Profile"
Write-Host ""

function Save-Report {
    $report = [ordered]@{
        schema       = 1
        generated_at = (Get-Date).ToUniversalTime().ToString('o')
        machine      = @{
            os    = (Get-CimInstance Win32_OperatingSystem).Caption
            build = (Get-CimInstance Win32_OperatingSystem).BuildNumber
            admin = (Test-Admin)
        }
        profile      = $profileId
        endpoint     = $endpoint
        steps         = $steps
        passed       = ($failed -eq 0)
        failed       = $failed
    }
    $outDir = Split-Path $Out -Parent
    if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
    $report | ConvertTo-Json -Depth 8 | Set-Content $Out -Encoding UTF8
    Write-Host ''
    Write-Host "relatório: $Out"
}

# 1) administrador
Add-Step 'administrador' (Test-Admin) 'elevação necessária para instalar o driver WireGuardNT'

# 2) binários e DLL
if (-not (Test-Path $ServiceExe)) {
    Add-Step 'binários instalados' $false "não encontrado: $ServiceExe (instale com Desjanjador-Setup-x64.exe)"
} else {
    Add-Step 'binários instalados' $true $ServiceExe
}
$installDir = Split-Path $ServiceExe -Parent
$dll = Join-Path $installDir 'wireguard.dll'
if (Test-Path $dll) {
    $hash = (Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant()
    $expected = 'b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3'
    Add-Step 'wireguard.dll oficial' ($hash -eq $expected) "sha256=$($hash.Substring(0,16))… (esperado b1b85e07…)"
} else {
    Add-Step 'wireguard.dll oficial' $false "ausente em $installDir"
}

# 3) serviço
$service = Get-Service 'DesjanjadorService' -ErrorAction SilentlyContinue
if (-not $service -and -not $SkipInstall -and (Test-Path $ServiceExe)) {
    Write-Host '... registrando o serviço'
    & $ServiceExe --install-service 2>&1 | ForEach-Object { "    $_" }
    Start-Sleep -Seconds 2
    $service = Get-Service 'DesjanjadorService' -ErrorAction SilentlyContinue
}
Add-Step 'serviço registrado' ($null -ne $service) 'DesjanjadorService'
if ($service -and $service.Status -ne 'Running') {
    Write-Host '... iniciando o serviço'
    Start-Service 'DesjanjadorService' -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 4
    $service = Get-Service 'DesjanjadorService'
}
Add-Step 'serviço rodando' ($service.Status -eq 'Running') "status=$($service.Status)"
if (-not $service -or $service.Status -ne 'Running') {
    Save-Report
    Write-Host 'RESULTADO: serviço não está rodando — instale/inicie antes de validar' -ForegroundColor Yellow
    exit 1
}

# 4) recuperação automática no SCM (se instalado por nós, deve estar configurada)
if ($service) {
    $q = (& sc.exe qfailure DesjanjadorService 2>&1) -join ' '
    Add-Step 'recuperação automática' ($q -match 'RESTART') 'SCM reinicia em 5/10/30 s se o processo cair'
}

# 5) perfil
Add-Step 'arquivo de perfil' (Test-Path $Profile) $Profile
$profileText = Get-Content $Profile -Raw -ErrorAction SilentlyContinue
$endpoint = if ($profileText -match 'Endpoint\s*=\s*([^\r\n]+)') { $Matches[1].Trim() } else { '' }
Add-Step 'perfil parseável' ($endpoint -ne '') "endpoint=$endpoint"

# 6) rotas antes
$routesBefore = Route-Count
Add-Step 'tabela de rotas capturada' ($routesBefore -gt 0) "$routesBefore rotas"

# 7) importar perfil (id derivado do nome do arquivo)
$profileId = [System.IO.Path]::GetFileNameWithoutExtension($Profile) -replace '[^A-Za-z0-9._-]', '-'
if ($profileId.Length -gt 48) { $profileId = $profileId.Substring(0, 48) }
$build = @{ version = 'verify'; commit = 'verify'; target = 'x86_64'; profile = 'verify'; built_at = 'verify'; protocol = 1 }
$null = Invoke-Pipe (@{ id = 1; req = @{ req = 'hello'; build = $build; pid = $PID } } | ConvertTo-Json -Depth 6 -Compress)
$importReq = @{ id = 3; req = @{ req = 'import_profile'; text = $profileText; profile_id = $profileId } } | ConvertTo-Json -Depth 6 -Compress
$importResp = (Invoke-Pipe $importReq) | ConvertFrom-Json
Add-Step 'perfil importado' ([bool]$importResp.res.ok) $(if ($importResp.res.ok) { $importResp.res.ok.message } else { $importResp.res.err.message })

# 8) conectar
$connectReq = @{ id = 4; req = @{ req = 'connect'; profile_id = $profileId } } | ConvertTo-Json -Compress
$connectResp = (Invoke-Pipe $connectReq 30000) | ConvertFrom-Json
Add-Step 'connect aceito' ([bool]$connectResp.res.ok) $(if ($connectResp.res.ok) { "estado=$($connectResp.res.ok.state)" } else { "$($connectResp.res.err.code): $($connectResp.res.err.message)" })

# 9) handshake real
$wait = Wait-State 'connected' $HandshakeTimeoutSec
Add-Step 'túnel conectado' $wait.ok $(if ($wait.ok) { "estado connected (geração $($wait.status.generation))" } else { "último estado: $($wait.last)" })
if ($wait.ok) {
    $st = $wait.status
    $handshake = -not [string]::IsNullOrWhiteSpace([string]$st.server.last_handshake_unix)
    Add-Step 'handshake WireGuard' $handshake $(if ($handshake) { "último handshake unix=$($st.server.last_handshake_unix)" } else { 'sem handshake registrado' })
    Add-Step 'adaptador criado' ([bool]$st.engine.adapter) "adapter=$($st.engine.adapter) up=$($st.engine.tunnel_up)"
    Add-Step 'RX/TX > 0' (($st.engine.tx_bytes + $st.engine.rx_bytes) -gt 0) "tx=$($st.engine.tx_bytes) rx=$($st.engine.rx_bytes)"
    if ($st.server.rtt_ms) { Add-Step 'RTT medido' $true "$($st.server.rtt_ms) ms" }
}

# 10) desconectar e conferir restauração
$discReq = @{ id = 5; req = @{ req = 'disconnect' } } | ConvertTo-Json -Compress
$disc = (Invoke-Pipe $discReq 30000) | ConvertFrom-Json
Add-Step 'disconnect aceito' ([bool]$disc.res.ok) $(if ($disc.res.ok) { $disc.res.ok.state } else { $disc.res.err.message })
Start-Sleep -Seconds 2
$routesAfter = Route-Count
Add-Step 'rede restaurada' ([Math]::Abs($routesAfter - $routesBefore) -le 2) "antes=$routesBefore depois=$routesAfter rotas"

# 11) reinício do serviço + healthcheck
Write-Host '... reiniciando o serviço'
Restart-Service 'DesjanjadorService' -ErrorAction SilentlyContinue
Start-Sleep -Seconds 5
$hc = & $ServiceExe --healthcheck 2>&1
Add-Step 'healthcheck pós-reinício' ($LASTEXITCODE -eq 0) "$hc"
$statusAfter = Get-Status
Add-Step 'estado reconciliado' ($null -ne $statusAfter -and $statusAfter.state -ne 'error') $(if ($statusAfter) { "estado=$($statusAfter.state)" } else { 'sem resposta' })


Save-Report

Write-Host ''
Write-Host "relatório: $Out"
if ($failed -eq 0) {
    Write-Host 'RESULTADO: PASSOU — ambiente pronto para distribuir' -ForegroundColor Green
} else {
    Write-Host "RESULTADO: $failed etapa(s) falharam — corrija antes de distribuir" -ForegroundColor Yellow
}

# telemetria opcional (webhook do projeto)
if (-not $NoReport -and (Test-Path $AppExe)) {
    & $AppExe --report "verify-production: $failed falha(s) em $($steps.Count) etapas" 2>&1 |
        ForEach-Object { "    $_" }
}

exit $(if ($failed -eq 0) { 0 } else { 1 })
