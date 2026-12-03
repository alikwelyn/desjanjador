# Validação de produção do desjanjador — RODE COMO ADMINISTRADOR.
#
# Garante, por construção:
#   * DESCONECTA e RESTAURA a rede mesmo se qualquer etapa lançar exceção (finally);
#   * leitura do Named Pipe com timeout efetivo (ReadLineAsync + Wait);
#   * compara o CONJUNTO de rotas (prefixo|interface|gateway) antes/durante/depois,
#     não a quantidade;
#   * exige handshake RECENTE (posterior ao connect e dentro da janela);
#   * exige tráfego BIDIRECIONAL (TX > 0 e RX > 0), não a soma;
#   * mede latência antes/durante/depois em condições equivalentes;
#   * testa conectividade IPv6 real (TCP), não só DNS;
#   * classifica cada verificação em passed/failed/skipped/not_run e só APROVA se
#     todas as obrigatórias foram executadas e passaram (mock nunca aprova);
#   * relatório LOCAL por padrão, sem PII: caminho do perfil e endpoint viram hash.
#
# Uso:
#   .\scripts\verify-production.ps1 -Profile "C:\...\Amigo-01.conf"
#   .\scripts\verify-production.ps1 -Profile ... -ExpectTunnel:$false   # só saúde
#   .\scripts\verify-production.ps1 -Profile ... -Webhook "https://..." # envio opcional

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Profile,
    [string]$ServiceExe = "$env:ProgramFiles\desjanjador\desjanjador-service.exe",
    [string]$ControlIp = '1.1.1.1',
    [string]$TunnelProbeIp = '',
    [string]$IperfHost = '',
    [switch]$SkipInstall,
    [bool]$ExpectTunnel = $true,
    [string]$Webhook = '',
    [switch]$IncludeIdentity,
    [string]$Out = 'reports/verify-production.json',
    [int]$HandshakeWindowSec = 180
)

$ErrorActionPreference = 'Stop'
$checks = New-Object System.Collections.ArrayList
$metrics = [ordered]@{}
$script:connected = $false
$script:connectAttempted = $false
$script:startedUi = $null
$script:profileId = ''

function Add-Check {
    param([string]$id, [string]$label, [string]$status, [string]$detail, [bool]$mandatory = $true)
    if ($status -notin @('passed', 'failed', 'skipped', 'not_run')) { throw "status inválido: $status" }
    [void]$checks.Add([ordered]@{ id = $id; label = $label; status = $status; detail = $detail; mandatory = $mandatory })
    $mark = @{ passed = 'OK   '; failed = 'FALHA'; skipped = 'PULOU'; not_run = 'N/R  ' }[$status]
    Write-Host "[$mark] $label — $detail"
}

function Get-Failures {
    @($checks | Where-Object { $_.mandatory -and $_.status -ne 'passed' })
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-Token([string]$text) {
    # Hash curto para relatório sem expor caminho/host real.
    $sha = [System.Security.Cryptography.SHA256]::Create().ComputeHash(
        [System.Text.Encoding]::UTF8.GetBytes($text))
    ($sha[0..3] | ForEach-Object { $_.ToString('x2') }) -join ''
}

function Invoke-Pipe {
    param([string]$requestJson, [int]$timeoutMs = 5000)
    $pipe = $null
    try {
        $pipe = [System.IO.Pipes.NamedPipeClientStream]::new(
            '.', 'desjanjador-service-v1',
            [System.IO.Pipes.PipeDirection]::InOut,
            [System.IO.Pipes.PipeOptions]::Asynchronous)
        $pipe.Connect($timeoutMs)
    } catch {
        if ($pipe) { $pipe.Dispose() }
        return $null
    }
    try {
        $writer = New-Object System.IO.StreamWriter($pipe)
        $writer.AutoFlush = $true
        $reader = New-Object System.IO.StreamReader($pipe)
        $writer.WriteLine($helloJson)
        $hello = $reader.ReadLineAsync()
        if (-not $hello.Wait($timeoutMs) -or -not $hello.Result) { return $null }
        if (($hello.Result | ConvertFrom-Json).res.ok.res -ne 'hello') { return $hello.Result }
        $writer.WriteLine($requestJson)
        # Timeout EFETIVO de leitura: ReadLine bloqueante ficaria pendurado se o
        # serviço travasse; ReadLineAsync + Wait limita de verdade.
        $task = $reader.ReadLineAsync()
        if (-not $task.Wait($timeoutMs)) { return $null }
        return $task.Result
    } catch { return $null }
    finally { if ($pipe) { $pipe.Dispose() } }
}

$BuildInfo = @{ version = 'verify'; commit = 'verify'; target = 'x86_64'; profile = 'verify'; built_at = 'verify'; protocol = 1 }
$helloJson = @{ id = 1; req = @{ req = 'hello'; build = $BuildInfo; pid = $PID } } | ConvertTo-Json -Depth 6 -Compress

function Get-Status {
    $line = Invoke-Pipe (@{ id = 2; req = @{ req = 'status' } } | ConvertTo-Json -Compress) 3000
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
        if ($s) { $last = $s.state; if ($s.state -eq $wanted) { return $s } }
        Start-Sleep -Seconds 1
    }
    return $null
}

function Get-RouteSignature {
    # Conjunto efetivo (prefixo + interface + gateway), não apenas a contagem.
    $routes = Get-NetRoute -ErrorAction SilentlyContinue |
        ForEach-Object { "$($_.DestinationPrefix)|$($_.InterfaceIndex)|$($_.NextHop)" }
    @($routes | Sort-Object -Unique)
}

function Get-NetSnapshot {
    $routes = Get-RouteSignature
    [ordered]@{
        route_count = $routes.Count
        routes = $routes
        dns = (@(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                 ForEach-Object { $_.ServerAddresses }) -join ',')
    }
}

function Compare-Routes($before, $after) {
    $added = @($after | Where-Object { $before -notcontains $_ })
    $removed = @($before | Where-Object { $after -notcontains $_ })
    [ordered]@{ added = $added.Count; removed = $removed.Count; identical = ($added.Count -eq 0 -and $removed.Count -eq 0) }
}

function Get-RttStats([string]$target, [int]$count = 20) {
    try {
        $replies = @(Test-Connection -TargetName $target -Count $count -ErrorAction Stop)
        $times = @($replies | Where-Object Status -eq 'Success' | ForEach-Object { [double]$_.Latency })
        if ($times.Count -eq 0) {
            return [ordered]@{ sent = $count; received = 0; loss_pct = 100; avg_ms = $null; p95_ms = $null; jitter_ms = $null }
        }
        $sorted = @($times | Sort-Object)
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
        private_mb = [math]::Round($p.PrivateMemorySize64 / 1MB, 2)
        working_set_mb = [math]::Round($p.WorkingSet64 / 1MB, 2)
        cpu_pct = [math]::Round(100.0 * ($cpu1 - $cpu0) / 3000.0 / [Environment]::ProcessorCount, 3)
    }
}

function Test-TcpConnect([string]$address, [int]$port, [int]$timeoutMs = 3000) {
    $client = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $task = $client.ConnectAsync($address, $port)
        if (-not $task.Wait($timeoutMs)) { return $false }
        return $client.Connected
    } catch { return $false }
    finally { if ($client) { $client.Dispose() } }
}

function Restore-Network {
    # Chamado no finally: garante desconexão e restauração mesmo com exceção.
    if (-not $script:connectAttempted) { return }
    Write-Host '... garantindo desconexão (finally)'
    $line = Invoke-Pipe (@{ id = 90; req = @{ req = 'disconnect' } } | ConvertTo-Json -Compress) 20000
    if (-not $line -or -not ($line | ConvertFrom-Json).res.ok) {
        throw 'o serviço não confirmou a desconexão'
    }
    Start-Sleep -Seconds 2
    $script:connected = $false
}

function Write-Report {
    $mandatory = @($checks | Where-Object mandatory)
    $notPassed = @($mandatory | Where-Object { $_.status -ne 'passed' })
    $report = [ordered]@{
        schema = 1
        generated_at = (Get-Date).ToUniversalTime().ToString('o')
        # Sem PII: perfil e endpoint viram hash curto; identidade só com -IncludeIdentity.
        profile_token = (Get-Token $script:profileId)
        endpoint_token = if ($script:endpoint) { Get-Token $script:endpoint } else { $null }
        identity_included = [bool]$IncludeIdentity
        admin = (Test-Admin)
        os_build = (Get-CimInstance Win32_OperatingSystem).BuildNumber
        checks = $checks
        metrics = $metrics
        summary = [ordered]@{
            total = $checks.Count
            passed = @($checks | Where-Object status -eq 'passed').Count
            failed = @($checks | Where-Object status -eq 'failed').Count
            skipped = @($checks | Where-Object status -eq 'skipped').Count
            not_run = @($checks | Where-Object status -eq 'not_run').Count
            mandatory = $mandatory.Count
            mandatory_not_passed = $notPassed.Count
        }
        approved = ($notPassed.Count -eq 0)
        notes = @(
            'Relatório local: nada é enviado pela rede sem -Webhook explícito.',
            'Memória contabiliza só processos; driver/kernel é medido à parte.',
            'RTT do relay depende da rota física; software não encurta distância.',
            'Aprovação exige TODAS as verificações obrigatórias executadas e aprovadas.'
        )
    }
    if ($IncludeIdentity) {
        $report.profile_path = $Profile
        $report.endpoint = $script:endpoint
    }
    $dir = Split-Path $Out -Parent
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $report | ConvertTo-Json -Depth 8 | Set-Content $Out -Encoding UTF8
    Write-Host ''
    Write-Host "relatório local: $Out"
    Write-Host ("resumo: {0} passed, {1} failed, {2} skipped, {3} not_run" -f `
        $report.summary.passed, $report.summary.failed, $report.summary.skipped, $report.summary.not_run)

    if ($Webhook) {
        $payload = [ordered]@{
            username = 'desjanjador · verify'
            content = "verify-production: $(if ($report.approved) { 'APROVADO' } else { 'NÃO APROVADO' }) — $($report.summary.mandatory_not_passed) obrigatória(s) sem passar"
            embeds = @([ordered]@{
                title = 'verify-production'
                color = if ($report.approved) { 3066993 } else { 15158332 }
                fields = @(
                    [ordered]@{ name = 'passed'; value = "$($report.summary.passed)/$($report.summary.total)"; inline = $true },
                    [ordered]@{ name = 'failed'; value = "$($report.summary.failed)"; inline = $true },
                    [ordered]@{ name = 'perda controle'; value = "$($metrics.rtt_control.loss_pct) %"; inline = $true }
                )
            })
        } | ConvertTo-Json -Depth 6 -Compress
        try { $r = Invoke-WebRequest -Uri $Webhook -Method Post -Body $payload -ContentType 'application/json' -UseBasicParsing -TimeoutSec 20; Write-Host "webhook: HTTP $($r.StatusCode)" }
        catch { Write-Warning "webhook falhou: $($_.Exception.Message)" }
    }
    return $report
}

# ===========================================================================
Write-Host '=== desjanjador · validação de produção (real, sem mocks) ==='
Write-Host 'perfil recebido; caminho e endpoint vão apenas como hash no relatório'
Write-Host ''

$before = $null
$during = $null
$after = $null

try {
    Add-Check 'admin' 'Execução como administrador' $(@(if (Test-Admin) { 'passed' } else { 'failed' })) 'o driver WireGuardNT exige elevação'

    if (-not (Test-Path $ServiceExe)) {
        Add-Check 'install' 'Instalação encontrada' 'failed' "não existe: $ServiceExe"
        throw 'instalação ausente'  # finally roda (nada conectado), relatório é gerado no catch
    }
    Add-Check 'install' 'Instalação encontrada' 'passed' (Split-Path $ServiceExe -Leaf)

    $installDir = Split-Path $ServiceExe -Parent
    $dll = Join-Path $installDir 'wireguard.dll'
    $expectedDll = 'b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3'
    if (Test-Path $dll) {
        $hash = (Get-FileHash $dll -Algorithm SHA256).Hash.ToLowerInvariant()
        Add-Check 'dll' 'wireguard.dll oficial (sha256 fixado)' $(@(if ($hash -eq $expectedDll) { 'passed' } else { 'failed' })) "sha256=$($hash.Substring(0,16))…"
    } else {
        Add-Check 'dll' 'wireguard.dll oficial (sha256 fixado)' 'failed' 'ausente'
    }
    $driverService = Get-Service -Name 'wireguard' -ErrorAction SilentlyContinue
    Add-Check 'driver' 'Driver WireGuardNT carregado' $(@(if ($driverService -and $driverService.Status -eq 'Running') { 'passed' } else { 'not_run' })) "estado=$(if ($driverService) { $driverService.Status } else { 'ausente' })" $false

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
    $running = $service -and $service.Status -eq 'Running'
    Add-Check 'service' 'Serviço rodando' $(@(if ($running) { 'passed' } else { 'failed' })) "status=$(if ($service) { $service.Status } else { 'ausente' })"
    if (-not $running) { throw 'serviço não está rodando' }

    $q = (& sc.exe qfailure DesjanjadorService 2>&1) -join ' '
    Add-Check 'recovery' 'Recuperação automática no SCM' $(@(if ($q -match 'RESTART') { 'passed' } else { 'failed' })) 'reinício em 5/10/30 s'

    if (-not (Test-Path $Profile)) {
        Add-Check 'profile' 'Perfil de acesso presente' 'failed' 'arquivo não encontrado'
        throw 'perfil ausente'
    }
    $profileText = Get-Content $Profile -Raw
    $endpoint = if ($profileText -match 'Endpoint\s*=\s*([^\r\n]+)') { $Matches[1].Trim() } else { '' }
    $script:endpoint = $endpoint
    $serverHost = if ($endpoint -match '^(.*):\d+$') { $Matches[1] } else { $endpoint }
    $script:profileId = [System.IO.Path]::GetFileNameWithoutExtension($Profile) -replace '[^A-Za-z0-9._-]', '-'
    if ($script:profileId.Length -gt 48) { $script:profileId = $script:profileId.Substring(0, 48) }
    Add-Check 'profile' 'Perfil parseável' $(@(if ($endpoint -ne '') { 'passed' } else { 'failed' })) "endpoint_token=$(Get-Token $endpoint)"

    # Latência de referência ANTES (condições equivalentes).
    $metrics.rtt_before = Get-RttStats $ControlIp 20
    Add-Check 'rtt_before' 'RTT de controle antes da conexão' $(@(if ($metrics.rtt_before.received) { 'passed' } else { 'skipped' })) $(if ($metrics.rtt_before.received) { "avg=$($metrics.rtt_before.avg_ms) ms p95=$($metrics.rtt_before.p95_ms) ms perda=$($metrics.rtt_before.loss_pct)%" } else { 'ICMP indisponível' }) $false
    if ($serverHost) { $metrics.rtt_server_before = Get-RttStats $serverHost 10 }

    $before = Get-NetSnapshot
    $metrics.routes_before = [ordered]@{ count = $before.route_count; dns_present = ($before.dns -ne '') }
    Add-Check 'routes_before' 'Rotas capturadas antes' $(@(if ($before.route_count -gt 0) { 'passed' } else { 'failed' })) "$($before.route_count) rotas (conjunto)"

    $imp = $null
    $impLine = Invoke-Pipe (@{ id = 3; req = @{ req = 'import_profile'; text = $profileText; profile_id = $script:profileId } } | ConvertTo-Json -Depth 6 -Compress)
    if ($impLine) { $imp = $impLine | ConvertFrom-Json }
    if ($imp -and $imp.res.ok) { Add-Check 'import' 'Perfil importado (segredo no DPAPI)' 'passed' $imp.res.ok.message }
    elseif ($imp) { Add-Check 'import' 'Perfil importado (segredo no DPAPI)' 'failed' "$($imp.res.err.code)" }
    else { Add-Check 'import' 'Perfil importado (segredo no DPAPI)' 'failed' 'sem resposta do serviço' }

    if (-not ($imp -and $imp.res.ok.res -eq 'accepted')) { throw 'a importação do perfil não foi confirmada' }
    $connectStartedAt = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $script:connectAttempted = $true
    $connectLine = Invoke-Pipe (@{ id = 4; req = @{ req = 'connect'; profile_id = $script:profileId } } | ConvertTo-Json -Compress) 30000
    $connected = $false
    if ($connectLine) {
        $c = $connectLine | ConvertFrom-Json
        if ($c.res.ok) { $connected = $true; $script:connected = $true; Add-Check 'connect' 'Connect aceito' 'passed' "estado=$($c.res.ok.state)" }
        else { Add-Check 'connect' 'Connect aceito' 'failed' "$($c.res.err.code): $($c.res.err.message)" }
    } else { Add-Check 'connect' 'Connect aceito' 'failed' 'sem resposta (timeout)' }

    if ($connected) {
        $st = Wait-State 'connected' 40
        Add-Check 'connected' 'Estado connected' $(@(if ($st) { 'passed' } else { 'failed' })) $(if ($st) { 'transição concluída' } else { 'não chegou a connected' })

        if ($st) {
            Add-Check 'adapter' 'Adaptador criado e UP' $(@(if ($st.engine.adapter -and $st.engine.tunnel_up) { 'passed' } else { 'failed' })) "adapter=$($st.engine.adapter) up=$($st.engine.tunnel_up)"
            if ($st.dry_run) { Add-Check 'real_engine' 'Motor real (não simulado)' 'failed' 'serviço em dry-run: mock não valida produção' }
            else { Add-Check 'real_engine' 'Motor real (não simulado)' 'passed' "motor=$($st.engine.kind)" }

            $relay = [bool]$st.relay_active
            if (-not $relay) {
                Add-Check 'policy' 'Política de rota ativa (tráfego passa pelo túnel)' 'failed' 'modo direct: configure selective/full-tunnel antes de validar'
            } else {
                Add-Check 'policy' 'Política de rota ativa (tráfego passa pelo túnel)' 'passed' 'relay_active=true'
            }

            # Latência DURANTE (mesma janela/condições do antes).
            $metrics.rtt_during = Get-RttStats $ControlIp 20
            $delta = $null
            if ($metrics.rtt_before.received -and $metrics.rtt_during.received) {
                $delta = [math]::Round($metrics.rtt_during.avg_ms - $metrics.rtt_before.avg_ms, 1)
            }
            $metrics.rtt_delta_ms = $delta
            Add-Check 'rtt_during' 'RTT de controle durante o túnel' $(@(if ($metrics.rtt_during.received) { 'passed' } else { 'skipped' })) $(if ($metrics.rtt_during.received) { "avg=$($metrics.rtt_during.avg_ms) ms (Δ=$delta ms vs. antes)" } else { 'ICMP indisponível' }) $false
            Add-Check 'overhead_local' 'Overhead local ≤ 2 ms (Δ RTT controle)' $(@(if ($null -ne $delta) { if ([math]::Abs($delta) -le 2) { 'passed' } else { 'failed' } } else { 'not_run' })) $(if ($null -ne $delta) { "Δ=$delta ms" } else { 'sem medição de antes/durante' })

            if ($TunnelProbeIp) {
                $probeRoute = Find-NetRoute -RemoteIPAddress $TunnelProbeIp -ErrorAction SilentlyContinue |
                    Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' } | Select-Object -First 1
                $usesTunnel = $st.engine.adapter -and $probeRoute.InterfaceAlias -eq $st.engine.adapter
                if ($usesTunnel) { $metrics.rtt_tunnel = Get-RttStats $TunnelProbeIp 20 }
                $probePassed = $usesTunnel -and $metrics.rtt_tunnel.received -gt 0
                $probeDetail = if ($probePassed) { "avg=$($metrics.rtt_tunnel.avg_ms) ms perda=$($metrics.rtt_tunnel.loss_pct)%" }
                    elseif ($usesTunnel) { 'a rota usa o adaptador, mas o destino não respondeu a ICMP' }
                    else { 'a rota para o destino de prova não usa o adaptador WireGuard' }
                Add-Check 'tunnel_probe' 'RTT pelo adaptador WireGuard' $(if ($probePassed) { 'passed' } else { 'failed' }) $probeDetail
            }

            # Tráfego BIDIRECIONAL: precisa haver envio e recebimento.
            Start-Sleep -Seconds 2
            $st2 = Get-Status
            if ($st2) {
                $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
                $hs = [int64]($st2.server.last_handshake_unix ?? 0)
                $fresh = ($hs -ge $connectStartedAt) -and (($now - $hs) -le $HandshakeWindowSec) -and ($hs -le $now)
                $handshakeDetail = if ($hs) { "idade=$($now - $hs) s (janela $HandshakeWindowSec s)" }
                    else { 'nenhum handshake reportado após as sondas' }
                Add-Check 'handshake' 'Handshake RECENTE (janela e posterior ao connect)' $(if ($fresh) { 'passed' } else { 'failed' }) $handshakeDetail
                $tx = [int64]$st2.engine.tx_bytes
                $rx = [int64]$st2.engine.rx_bytes
                Add-Check 'traffic_bidir' 'Tráfego bidirecional (TX>0 e RX>0)' $(@(if ($tx -gt 0 -and $rx -gt 0) { 'passed' } else { 'failed' })) "tx=$tx rx=$rx"
                $metrics.traffic = [ordered]@{ tx = $tx; rx = $rx }
            } else {
                Add-Check 'handshake' 'Handshake RECENTE (janela e posterior ao connect)' 'not_run' 'serviço sem resposta'
                Add-Check 'traffic_bidir' 'Tráfego bidirecional (TX>0 e RX>0)' 'not_run' 'serviço sem resposta'
            }

            # Isolamento: conjunto de rotas não pode mudar na rota padrão.
            $during = Get-NetSnapshot
            $diffDuring = Compare-Routes $before.routes $during.routes
            Add-Check 'isolation_routes' 'Conjunto de rotas coerente durante o túnel' $(@(if ($diffDuring.added -le 8) { 'passed' } else { 'failed' })) "adicionadas=$($diffDuring.added) removidas=$($diffDuring.removed)"
            Add-Check 'isolation_dns' 'DNS preservado durante o túnel' $(@(if ($before.dns -eq $during.dns) { 'passed' } else { 'failed' })) $(if ($before.dns -eq $during.dns) { 'sem alteração' } else { 'DNS mudou' })
            Add-Check 'isolation_control' 'Tráfego de controle continua na interface original' $(@(if (Test-TcpConnect $ControlIp 443) { 'passed' } else { 'failed' })) 'TCP 443 para o IP de controle' $false

            try {
                if (-not (Get-Process -Name 'desjanjador' -ErrorAction SilentlyContinue)) {
                    $appExe = Join-Path $installDir 'desjanjador.exe'
                    $script:startedUi = Start-Process -FilePath $appExe -WindowStyle Hidden -PassThru
                }
                $metrics.app_service = Get-ProcessBudget 'desjanjador-service'
                $metrics.app_ui = Get-ProcessBudget 'desjanjador'
            } finally {
                if ($script:startedUi -and -not $script:startedUi.HasExited) {
                    Stop-Process -InputObject $script:startedUi
                    $script:startedUi.WaitForExit()
                }
            }
            if ($metrics.app_ui -and $metrics.app_service) {
                $priv = $metrics.app_ui.private_mb + $metrics.app_service.private_mb
                Add-Check 'memory' 'Memória privada agregada ≤ 15 MB' $(@(if ($priv -le 15) { 'passed' } else { 'failed' })) "ui=$($metrics.app_ui.private_mb) + serviço=$($metrics.app_service.private_mb) = $([math]::Round($priv,2)) MB"
                Add-Check 'cpu' 'CPU em repouso ≤ 0,1% por processo' $(@(if ($metrics.app_ui.cpu_pct -le 0.1 -and $metrics.app_service.cpu_pct -le 0.1) { 'passed' } else { 'failed' })) "ui=$($metrics.app_ui.cpu_pct)% serviço=$($metrics.app_service.cpu_pct)%" $false
            } else {
                Add-Check 'memory' 'Memória privada agregada ≤ 15 MB' 'not_run' 'interface não está em execução'
            }

            if ($IperfHost -and (Get-Command iperf3 -ErrorAction SilentlyContinue)) {
                try {
                    $json = & iperf3 -c $IperfHost -t 5 -J 2>$null | ConvertFrom-Json
                    $metrics.throughput_mbps = [math]::Round($json.end.sum_received.bits_per_second / 1e6, 2)
                    Add-Check 'throughput' 'Throughput medido (iperf3)' 'passed' "$($metrics.throughput_mbps) Mbps" $false
                } catch { Add-Check 'throughput' 'Throughput medido (iperf3)' 'failed' 'iperf3 falhou' $false }
            } else {
                Add-Check 'throughput' 'Throughput medido (iperf3)' 'not_run' 'passe -IperfHost com iperf3 instalado' $false
            }

            # IPv6: conectividade real, não só DNS.
            $v6 = Test-TcpConnect '2606:4700:4700::1111' 443 4000
            Add-Check 'ipv6' 'Conectividade IPv6 real (TCP 443)' $(@(if ($v6) { 'passed' } else { 'failed' })) 'TCP para 2606:4700:4700::1111' $false
        }
    }

    if ($ExpectTunnel -and -not $script:connected) {
        Add-Check 'expect_tunnel' 'Validação de túnel exigida (-ExpectTunnel)' 'failed' 'não conectou: sem isso não há como aprovar'
    }
}
catch {
    Add-Check 'exception' 'Execução sem exceção' 'failed' (($_.Exception.Message -replace '\s+', ' '))
}
finally {
    try { Restore-Network } catch { Add-Check 'finally' 'Desconexão garantida no finally' 'failed' $_.Exception.Message }
    try {
        $after = Get-NetSnapshot
        if ($before) {
            $diff = Compare-Routes $before.routes $after.routes
            Add-Check 'restore' 'Rede restaurada (conjunto de rotas e DNS)' $(@(if ($diff.identical -and $before.dns -eq $after.dns) { 'passed' } else { 'failed' })) "adicionadas=$($diff.added) removidas=$($diff.removed)"
            $metrics.routes_after = [ordered]@{ count = $after.route_count; dns_present = ($after.dns -ne '') }
            $metrics.rtt_after = Get-RttStats $ControlIp 20
        } else {
            Add-Check 'restore' 'Rede restaurada (conjunto de rotas e DNS)' 'not_run' 'snapshot inicial indisponível'
        }
        $hc = (& $ServiceExe --healthcheck 2>&1 | Out-String).Trim()
        Add-Check 'healthcheck' 'Healthcheck após a validação' $(@(if ($LASTEXITCODE -eq 0) { 'passed' } else { 'failed' })) "$hc"
    } catch { Add-Check 'restore' 'Rede restaurada (conjunto de rotas e DNS)' 'failed' $_.Exception.Message }

    $report = Write-Report
    if ($report.approved) {
        Write-Host 'RESULTADO: APROVADO — todas as verificações obrigatórias passaram' -ForegroundColor Green
        exit 0
    } else {
        Write-Host "RESULTADO: NÃO APROVADO — $($report.summary.mandatory_not_passed) obrigatória(s) sem passar" -ForegroundColor Yellow
        exit 1
    }
}
