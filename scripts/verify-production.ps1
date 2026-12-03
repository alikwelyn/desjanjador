# Validação de produção do desjanjador — RODE COMO ADMINISTRADOR.
#
# Mede o que só o ambiente real pode responder: túnel WireGuard de verdade, qualidade
# de rede (RTT/jitter/perda), isolamento (aplicações não selecionadas continuam na rota
# original), memória/CPU dos processos, estado do driver e restauração da rede.
#
# Privacidade: o relatório é **local** (reports/verify-production.json). Nada sai da
# máquina por padrão. Use -Webhook <url> para enviar, e mesmo assim o relatório é
# sanitizado (sem hostname, usuário, IP público, chaves ou configurações privadas).
#
# Uso:
#   .\scripts\verify-production.ps1 -Profile "C:\...\Amigo-01.conf"
#   .\scripts\verify-production.ps1 -Profile ... -ControlIp 1.1.1.1 -IperfHost 203.0.113.10
#   .\scripts\verify-production.ps1 -Profile ... -Webhook "https://..."   # envio opcional
#
# Exit 0 só se todos os itens P0 passarem. Mocks/dry-run nunca contam como validação.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Profile,
    [string]$ServiceExe = "$env:ProgramFiles\desjanjador\desjanjador-service.exe",
    [string]$AppExe = "$env:ProgramFiles\desjanjador\desjanjador.exe",
    [string]$ControlIp = '1.1.1.1',
    [string]$IperfHost = '',
    [switch]$SkipInstall,
    [switch]$NoDisconnectOnFailure,
    [string]$Webhook = '',
    [string]$Out = 'reports/verify-production.json'
)

$ErrorActionPreference = 'Stop'
$checks = New-Object System.Collections.ArrayList
$metrics = [ordered]@{}
$failedP0 = 0

function Add-Check([string]$id, [string]$label, [bool]$ok, [string]$detail, [string]$priority = 'P0') {
    [void]$checks.Add([ordered]@{ id = $id; label = $label; ok = $ok; detail = $detail; priority = $priority })
    $mark = if ($ok) { 'OK   ' } else { 'FALHA' }
    Write-Host "[$mark] $label — $detail"
    if (-not $ok -and $priority -eq 'P0') { $script:failedP0++ }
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
        return $null
    }
    $writer = New-Object System.IO.StreamWriter($pipe); $writer.AutoFlush = $true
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

$BuildInfo = @{ version = 'verify'; commit = 'verify'; target = 'x86_64'; profile = 'verify'; built_at = 'verify'; protocol = 1 }

function Connect-Service {
    $null = Invoke-Pipe (@{ id = 1; req = @{ req = 'hello'; build = $BuildInfo; pid = $PID } } | ConvertTo-Json -Depth 6 -Compress)
}

function Get-Status {
    $null = Connect-Service
    $line = Invoke-Pipe (@{ id = 2; req = @{ req = 'status' } } | ConvertTo-Json -Compress)
    if (-not $line) { return $null }
    $parsed = $line | ConvertFrom-Json
    if ($parsed.res.ok) { return $parsed.res.ok }
    return $null
}

function Wait-State([string]$wanted, [int]$timeoutSec) {
    $deadline = [DateTime]::UtcNow.AddSeconds($timeoutSec)
    $last = 'sem resposta'
    while ([DateTime]::UtcNow -lt $deadline) {
        $s = Get-Status
        if ($s) {
            $last = $s.state
            if ($s.state -eq $wanted) { return @{ ok = $true; status = $s } }
        }
        Start-Sleep -Seconds 1
    }
    return @{ ok = $false; status = $null; last = $last }
}

function Get-NetSnapshot {
    [ordered]@{
        routes_v4      = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue).Count
        routes_v6      = @(Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue).Count
        default_v4     = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
                          Select-Object -First 1 -ExpandProperty InterfaceIndex)
        default_v4_nh  = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
                          Select-Object -First 1 -ExpandProperty NextHop)
        dns            = (@(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                          ForEach-Object { $_.ServerAddresses }) -join ',')
    }
}

function Get-RttStats([string]$target, [int]$count = 20) {
    try {
        $replies = Test-Connection -ComputerName $target -Count $count -ErrorAction Stop
        $times = @($replies | ForEach-Object {
            if ($_.PSObject.Properties['Latency']) { [double]$_.Latency }
            elseif ($_.PSObject.Properties['ResponseTime']) { [double]$_.ResponseTime }
            elseif ($_.PSObject.Properties['Reply']) { [double]$_.Reply.RoundtripTime }
            else { [double]$_.RoundtripTime }
        })
        if ($times.Count -eq 0) { return $null }
        $sorted = $times | Sort-Object
        $idx = [math]::Max(0, [math]::Ceiling(0.95 * $sorted.Count) - 1)
        $jitter = 0.0
        if ($times.Count -gt 1) {
            $diffs = for ($i = 1; $i -lt $times.Count; $i++) { [math]::Abs($times[$i] - $times[$i - 1]) }
            $jitter = ($diffs | Measure-Object -Average).Average
        }
        [ordered]@{
            sent = $count; received = $times.Count
            loss_pct = [math]::Round(100.0 * ($count - $times.Count) / $count, 1)
            avg_ms = [math]::Round(($times | Measure-Object -Average).Average, 1)
            p95_ms = [math]::Round($sorted[$idx], 1)
            jitter_ms = [math]::Round($jitter, 1)
        }
    } catch { return $null }
}

function Get-ProcessBudget([string]$name) {
    $p = Get-Process -Name $name -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $p) { return $null }
    $cpu0 = $p.TotalProcessorTime.TotalMilliseconds
    Start-Sleep -Seconds 3
    $p.Refresh()
    $cpu1 = $p.TotalProcessorTime.TotalMilliseconds
    [ordered]@{
        pid = $p.Id
        private_mb = [math]::Round($p.PrivateMemorySize64 / 1MB, 2)
        working_set_mb = [math]::Round($p.WorkingSet64 / 1MB, 2)
        cpu_pct = [math]::Round(100.0 * ($cpu1 - $cpu0) / 3000.0 / [Environment]::ProcessorCount, 3)
    }
}

function Get-DriverState {
    $svc = Get-Service -Name 'wireguard' -ErrorAction SilentlyContinue
    if (-not $svc) { return 'ausente' }
    "$($svc.Status)"
}

function Write-Report {
    $report = [ordered]@{
        schema = 1
        generated_at = (Get-Date).ToUniversalTime().ToString('o')
        # Sem PII por padrão: nada de hostname, usuário, IP público ou chaves.
        admin = (Test-Admin)
        os_build = (Get-CimInstance Win32_OperatingSystem).BuildNumber
        checks = $checks
        metrics = $metrics
        passed = ($failedP0 -eq 0)
        failed_p0 = $failedP0
        notes = @(
            'Relatório local: nada é enviado pela rede sem -Webhook explícito.',
            'Métricas de memória incluem só processos; driver/kernel é contabilizado à parte.',
            'RTT do relay depende da rota física; não é ajustável por software.'
        )
    }
    $dir = Split-Path $Out -Parent
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $report | ConvertTo-Json -Depth 8 | Set-Content $Out -Encoding UTF8
    Write-Host ''
    Write-Host "relatório local: $Out"
    if ($Webhook) {
        Write-Host 'enviando resumo ao webhook informado (sem identidade)...'
        $payload = [ordered]@{
            username = 'desjanjador · verify'
            content = "verify-production: $(if ($failedP0 -eq 0) {'PASSOU'} else { "$failedP0 falha(s) P0" }) em $($checks.Count) verificações"
            embeds = @([ordered]@{
                title = 'verify-production'
                color = if ($failedP0 -eq 0) { 3066993 } else { 15158332 }
                fields = @(
                    [ordered]@{ name = 'checks ok'; value = "$(@($checks | Where-Object ok).Count)/$($checks.Count)"; inline = $true },
                    [ordered]@{ name = 'perda'; value = "$($metrics.rtt_control.loss_pct) %"; inline = $true },
                    [ordered]@{ name = 'jitter'; value = "$($metrics.rtt_control.jitter_ms) ms"; inline = $true }
                )
            })
        } | ConvertTo-Json -Depth 6 -Compress
        try {
            $r = Invoke-WebRequest -Uri $Webhook -Method Post -Body $payload -ContentType 'application/json' -UseBasicParsing -TimeoutSec 20
            Write-Host "webhook: HTTP $($r.StatusCode)"
        } catch { Write-Warning "webhook falhou: $($_.Exception.Message)" }
    }
}

# ---------------------------------------------------------------------------
Write-Host '=== desjanjador · validação de produção (real, sem mocks) ==='
Write-Host "perfil: $Profile"
Write-Host ''

Add-Check 'admin' 'Execução como administrador' (Test-Admin) 'o driver WireGuardNT exige elevação'

if (-not (Test-Path $ServiceExe)) {
    Add-Check 'install' 'Instalação encontrada' $false "não existe: $ServiceExe"
    Write-Report
    exit 1
}
Add-Check 'install' 'Instalação encontrada' $true $ServiceExe

$installDir = Split-Path $ServiceExe -Parent
$dll = Join-Path $installDir 'wireguard.dll'
$expectedDll = 'b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3'
if (Test-Path $dll) {
    $hash = (Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant()
    Add-Check 'dll' 'wireguard.dll oficial e íntegra' ($hash -eq $expectedDll) "sha256=$($hash.Substring(0,16))…"
} else {
    Add-Check 'dll' 'wireguard.dll oficial e íntegra' $false "ausente em $installDir"
}
Add-Check 'driver' 'Driver WireGuardNT carregado' ((Get-DriverState) -eq 'Running') "estado=$(Get-DriverState)" 'P1'

$service = Get-Service 'DesjanjadorService' -ErrorAction SilentlyContinue
if (-not $service -and -not $SkipInstall) {
    Write-Host '... registrando o serviço'
    & $ServiceExe --install-service 2>&1 | ForEach-Object { "    $_" }
    Start-Sleep -Seconds 2
    $service = Get-Service 'DesjanjadorService' -ErrorAction SilentlyContinue
}
if ($service -and $service.Status -ne 'Running') {
    Start-Service 'DesjanjadorService' -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 4
    $service = Get-Service 'DesjanjadorService' -ErrorAction SilentlyContinue
}
Add-Check 'service' 'Serviço rodando' ($service -and $service.Status -eq 'Running') "status=$($service.Status)"
if (-not $service -or $service.Status -ne 'Running') {
    Write-Report
    Write-Host 'RESULTADO: serviço não está rodando — instale/inicie antes de validar' -ForegroundColor Yellow
    exit 1
}

$q = (& sc.exe qfailure DesjanjadorService 2>&1) -join ' '
Add-Check 'recovery' 'Recuperação automática no SCM' ($q -match 'RESTART') 'reinício em 5/10/30 s' 'P1'

$before = Get-NetSnapshot
$metrics['routes_before'] = $before
Add-Check 'profile' 'Perfil de acesso presente' (Test-Path $Profile) $Profile
$profileText = Get-Content $Profile -Raw
$endpoint = if ($profileText -match 'Endpoint\s*=\s*([^\r\n]+)') { $Matches[1].Trim() } else { '' }
$serverHost = if ($endpoint -match '^(.*):\d+$') { $Matches[1] } else { $endpoint }
Add-Check 'profile_parse' 'Perfil parseável' ($endpoint -ne '') "endpoint=$endpoint"

$profileId = [System.IO.Path]::GetFileNameWithoutExtension($Profile) -replace '[^A-Za-z0-9._-]', '-'
if ($profileId.Length -gt 48) { $profileId = $profileId.Substring(0, 48) }
$null = Invoke-Pipe (@{ id = 1; req = @{ req = 'hello'; build = $BuildInfo; pid = $PID } } | ConvertTo-Json -Depth 6 -Compress)
$imp = (Invoke-Pipe (@{ id = 3; req = @{ req = 'import_profile'; text = $profileText; profile_id = $profileId } } | ConvertTo-Json -Depth 6 -Compress)) | ConvertFrom-Json
Add-Check 'import' 'Perfil importado (segredo no DPAPI)' ([bool]$imp.res.ok) $(if ($imp.res.ok) { $imp.res.ok.message } else { $imp.res.err.message })

$metrics['rtt_control'] = Get-RttStats $ControlIp 20
Add-Check 'control_rtt' 'RTT de controle (internet)' ($null -ne $metrics['rtt_control']) $(if ($metrics['rtt_control']) { "avg=$($metrics['rtt_control'].avg_ms) ms p95=$($metrics['rtt_control'].p95_ms) ms perda=$($metrics['rtt_control'].loss_pct)%" } else { 'ICMP indisponível' }) 'P1'
if ($serverHost) {
    $metrics['rtt_server'] = Get-RttStats $serverHost 20
    Add-Check 'server_rtt' 'RTT até o bare metal' ($null -ne $metrics['rtt_server']) $(if ($metrics['rtt_server']) { "avg=$($metrics['rtt_server'].avg_ms) ms jitter=$($metrics['rtt_server'].jitter_ms) ms perda=$($metrics['rtt_server'].loss_pct)%" } else { 'sem resposta ICMP' })
}

$conn = (Invoke-Pipe (@{ id = 4; req = @{ req = 'connect'; profile_id = $profileId } } | ConvertTo-Json -Compress) 30000) | ConvertFrom-Json
Add-Check 'connect' 'Connect aceito' ([bool]$conn.res.ok) $(if ($conn.res.ok) { "estado=$($conn.res.ok.state)" } else { "$($conn.res.err.code): $($conn.res.err.message)" })
$wait = Wait-State 'connected' 40
Add-Check 'connected' 'Túnel conectado (estado real)' $wait.ok $(if ($wait.ok) { 'estado connected' } else { "último: $($wait.last)" })

if ($wait.ok) {
    $st = $wait.status
    if ($st.dry_run) { Add-Check 'real_engine' 'Motor real (não simulado)' $false 'serviço está em modo simulado (dry-run)' }
    else { Add-Check 'real_engine' 'Motor real (não simulado)' $true "motor=$($st.engine.kind)" }
    Add-Check 'handshake' 'Handshake WireGuard' (-not [string]::IsNullOrWhiteSpace([string]$st.server.last_handshake_unix)) "handshake=$($st.server.last_handshake_unix)"
    Add-Check 'adapter' 'Adaptador criado e UP' ([bool]$st.engine.adapter -and $st.engine.tunnel_up) "adapter=$($st.engine.adapter) up=$($st.engine.tunnel_up)"
    Add-Check 'traffic' 'Tráfego TX/RX > 0' (($st.engine.tx_bytes + $st.engine.rx_bytes) -gt 0) "tx=$($st.engine.tx_bytes) rx=$($st.engine.rx_bytes)"
    $metrics['tunnel'] = [ordered]@{ kind = $st.engine.kind; tx = $st.engine.tx_bytes; rx = $st.engine.rx_bytes; rtt_ms = $st.server.rtt_ms }

    # isolamento: rota padrão não pode ter mudado e a rota de controle deve continuar na interface original
    $during = Get-NetSnapshot
    $metrics['routes_during'] = $during
    Add-Check 'isolation_default' 'Rota padrão preservada' ($before.default_v4 -eq $during.default_v4 -and $before.default_v4_nh -eq $during.default_v4_nh) "antes if=$($before.default_v4)/$($before.default_v4_nh) depois if=$($during.default_v4)/$($during.default_v4_nh)"
    Add-Check 'isolation_dns' 'DNS preservado' ($before.dns -eq $during.dns) $(if ($before.dns -eq $during.dns) { 'sem alteração' } else { "antes=$($before.dns) depois=$($during.dns)" })

    # por-destino (CIDR): se houver política seletiva, o destino escolhido deve sair pelo túnel
    $relayIface = (Find-NetRoute -RemoteIPAddress $ControlIp -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty InterfaceIndex)
    Add-Check 'route_effective' 'Seleção efetiva deixa controle na rota original' ($relayIface -eq $before.default_v4) "iface controle=$relayIface (original=$($before.default_v4))" 'P1'

    if ($IperfHost -and (Get-Command iperf3 -ErrorAction SilentlyContinue)) {
        try {
            $json = & iperf3 -c $IperfHost -t 5 -J 2>$null | ConvertFrom-Json
            $metrics['throughput_mbps'] = if ($json.end.sum_received.bits_per_second) { [math]::Round($json.end.sum_received.bits_per_second / 1e6, 2) } else { $null }
        } catch { $metrics['throughput_mbps'] = $null }
        Add-Check 'throughput' 'Throughput medido (iperf3)' ($null -ne $metrics['throughput_mbps']) "$($metrics['throughput_mbps']) Mbps" 'P1'
    } else {
        $metrics['throughput_mbps'] = $null
        Add-Check 'throughput' 'Throughput medido (iperf3)' $false 'instale iperf3 e passe -IperfHost para medir' 'P2'
    }

    $metrics['app_ui'] = Get-ProcessBudget 'desjanjador'
    $metrics['app_service'] = Get-ProcessBudget 'desjanjador-service'
    Add-Check 'memory' 'Metas de memória (privada ≤ 15 MB agregada)' (
        $metrics['app_ui'] -and $metrics['app_service'] -and
        (($metrics['app_ui'].private_mb + $metrics['app_service'].private_mb) -le 15)
    ) "ui=$($metrics['app_ui'].private_mb) MB + serviço=$($metrics['app_service'].private_mb) MB" 'P1'
    Add-Check 'cpu' 'CPU em repouso ≤ 0,1% (por processo)' (
        $metrics['app_ui'] -and $metrics['app_service'] -and
        (($metrics['app_ui'].cpu_pct -le 0.1) -and ($metrics['app_service'].cpu_pct -le 0.1))
    ) "ui=$($metrics['app_ui'].cpu_pct)% serviço=$($metrics['app_service'].cpu_pct)%" 'P1'
}

# desconectar e verificar restauração
$disc = (Invoke-Pipe (@{ id = 5; req = @{ req = 'disconnect' } } | ConvertTo-Json -Compress) 30000) | ConvertFrom-Json
Add-Check 'disconnect' 'Disconnect aceito' ([bool]$disc.res.ok) $(if ($disc.res.ok) { $disc.res.ok.state } else { $disc.res.err.message })
Start-Sleep -Seconds 2
$after = Get-NetSnapshot
$metrics['routes_after'] = $after
$restored = ($after.routes_v4 -eq $before.routes_v4) -and ($after.default_v4 -eq $before.default_v4) -and ($after.dns -eq $before.dns)
Add-Check 'restore' 'Rede restaurada (rotas, default, DNS)' $restored "rotas $($before.routes_v4) → $($after.routes_v4); default if $($before.default_v4) → $($after.default_v4)"

# estabilidade: reinício do serviço
Write-Host '... reiniciando o serviço'
Restart-Service 'DesjanjadorService' -ErrorAction SilentlyContinue
Start-Sleep -Seconds 5
$hc = & $ServiceExe --healthcheck 2>&1
Add-Check 'restart' 'Serviço volta após reinício' ($LASTEXITCODE -eq 0) "$hc"

# IPv6 / DNS
try { $null = Resolve-DnsName 'example.com' -Type AAAA -ErrorAction Stop; $v6dns = $true } catch { $v6dns = $false }
Add-Check 'ipv6' 'Resolução IPv6 (AAAA)' $v6dns 'apenas resolução; roteamento IPv6 seletivo é limitação conhecida' 'P2'
Add-Check 'dns' 'Resolução DNS funciona' ((Resolve-DnsName $ControlIp -ErrorAction SilentlyContinue) -or (Resolve-DnsName 'example.com' -ErrorAction SilentlyContinue)) 'consulta de nome' 'P2'

Write-Report
if ($failedP0 -eq 0) {
    Write-Host 'RESULTADO: PASSOU nos itens P0 — ambiente validado' -ForegroundColor Green
    exit 0
} else {
    Write-Host "RESULTADO: $failedP0 item(ns) P0 falharam — corrija antes de distribuir" -ForegroundColor Yellow
    exit 1
}
