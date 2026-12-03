//! Contrato do motor de rede, motor simulado e utilitários de especificação.
//!
//! O motor é **apenas transporte**: ele cria/derruba o adaptador e negocia o
//! túnel. Rotear por aplicativo/destino é responsabilidade da camada
//! [`crate::policy`], que é independente do transporte. Essa separação é o
//! motivo de existir do projeto: trocar WireGuard por outra coisa não deve
//! exigir reescrever a política.
//!
//! ## Implementações
//!
//! * [`MockEngine`] — determinístico, sem tocar na rede. Usado em testes, CI e
//!   `--dry-run`. Emite eventos em função de *polls* (não de tempo real), então
//!   os testes não ficam lentos nem instáveis.
//! * [`crate::wg_dll::WireGuardEngine`] — transporte real via `wireguard.dll`
//!   (WireGuardNT). Ver a doc do módulo para as fontes exatas de cada número.
//!
//! ## Limitações reais
//!
//! * [`TunnelEngine::status`] para o motor real só consegue responder o que a
//!   DLL/IP Helper expõem; campos impossíveis de ler voltam como `None`/0 e
//!   estão documentados no módulo do motor.
//! * [`TunnelEngine::poll_events`] é *polling*, não callback: o serviço decide
//!   a cadência (watchdog). Não há thread própria dentro do motor.

use std::time::{Duration, Instant};

use fio_core::ipc::DiagnosticCheck;
use fio_core::{FioError, FioResult};
use zeroize::Zeroize;

/// Família de motor selecionada na configuração.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EngineKind {
    /// Usa WireGuard real se a DLL estiver presente e íntegra; senão falha.
    #[default]
    Auto,
    /// WireGuard real, obrigatório.
    WireGuard,
    /// Simulado (nunca toca na rede).
    Mock,
}

impl EngineKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EngineKind::Auto => "auto",
            EngineKind::WireGuard => "wireguard",
            EngineKind::Mock => "mock",
        }
    }

    pub fn parse(value: &str) -> FioResult<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(EngineKind::Auto),
            "wireguard" | "wg" => Ok(EngineKind::WireGuard),
            "mock" | "fake" => Ok(EngineKind::Mock),
            other => Err(FioError::Config(format!("motor desconhecido: {other}"))),
        }
    }
}

impl From<fio_core::config::EngineKind> for EngineKind {
    fn from(value: fio_core::config::EngineKind) -> Self {
        match value {
            fio_core::config::EngineKind::Auto => EngineKind::Auto,
            fio_core::config::EngineKind::WireGuard => EngineKind::WireGuard,
            fio_core::config::EngineKind::Mock => EngineKind::Mock,
        }
    }
}

impl From<EngineKind> for fio_core::config::EngineKind {
    fn from(value: EngineKind) -> Self {
        match value {
            EngineKind::Auto => fio_core::config::EngineKind::Auto,
            EngineKind::WireGuard => fio_core::config::EngineKind::WireGuard,
            EngineKind::Mock => fio_core::config::EngineKind::Mock,
        }
    }
}

/// Par do servidor remoto.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerSpec {
    /// Chave pública do par (32 bytes, Curve25519).
    pub public_key: Vec<u8>,
    /// `host:porta` do endpoint.
    pub endpoint: String,
    /// CIDRs que passam pelo par.
    pub allowed_ips: Vec<String>,
    /// Keepalive em segundos (0 = desligado).
    pub persistent_keepalive: u16,
}

impl std::fmt::Debug for PeerSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSpec")
            .field("public_key", &"<32 bytes>")
            .field("endpoint", &self.endpoint)
            .field("allowed_ips", &self.allowed_ips)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .finish()
    }
}

impl PeerSpec {
    pub fn validate(&self) -> FioResult<()> {
        if self.public_key.len() != 32 {
            return Err(FioError::Config(format!(
                "chave pública do par precisa de 32 bytes (recebidos {})",
                self.public_key.len()
            )));
        }
        if self.public_key.iter().all(|b| *b == 0) {
            return Err(FioError::Config("chave pública do par toda zero".into()));
        }
        fio_core::profile::validate_endpoint(&self.endpoint)
            .map_err(|e| FioError::Config(format!("endpoint do par: {e}")))?;
        if self.allowed_ips.is_empty() {
            return Err(FioError::Config("AllowedIPs do par vazio".into()));
        }
        for cidr in &self.allowed_ips {
            fio_core::profile::validate_cidr(cidr)
                .map_err(|e| FioError::Config(format!("AllowedIPs: {e}")))?;
        }
        Ok(())
    }
}

/// Tudo o que o motor precisa para subir o túnel.
#[derive(Clone, PartialEq, Eq)]
pub struct EngineSpec {
    /// Nome do adaptador virtual (idempotência do `CreateAdapter`).
    pub adapter_name: String,
    /// Chave privada do cliente (32 bytes). Nunca vai para log.
    pub private_key: Vec<u8>,
    /// Endereço do cliente no túnel (`10.66.0.2/32`).
    pub address: String,
    /// DNS a aplicar na interface quando o túnel sobe.
    pub dns: Option<String>,
    /// MTU desejado.
    pub mtu: u16,
    pub peer: PeerSpec,
}

impl std::fmt::Debug for EngineSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineSpec")
            .field("adapter_name", &self.adapter_name)
            .field("private_key", &"[redacted]")
            .field("address", &self.address)
            .field("dns", &self.dns)
            .field("mtu", &self.mtu)
            .field("peer", &self.peer)
            .finish()
    }
}

impl Drop for EngineSpec {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

impl EngineSpec {
    /// Monta a especificação a partir do perfil persistido + chave do cofre.
    pub fn from_profile(
        profile: &fio_core::config::Profile,
        private_key: &[u8],
    ) -> FioResult<Self> {
        let public_key = fio_core::profile::base64_decode(&profile.server_public_key)
            .ok_or_else(|| FioError::Config("chave pública do servidor não é base64".into()))?;
        let spec = Self {
            adapter_name: profile.id.clone(),
            private_key: private_key.to_vec(),
            address: profile.client_address.clone(),
            dns: profile.dns.clone(),
            mtu: profile.mtu,
            peer: PeerSpec {
                public_key,
                endpoint: profile.endpoint.clone(),
                allowed_ips: profile.allowed_ips.clone(),
                persistent_keepalive: profile.persistent_keepalive,
            },
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Validação de invariantes antes de tocar na rede.
    pub fn validate(&self) -> FioResult<()> {
        if self.adapter_name.trim().is_empty() || self.adapter_name.len() > 64 {
            return Err(FioError::Config(
                "nome do adaptador precisa ter 1..=64 caracteres".into(),
            ));
        }
        if self.private_key.len() != 32 {
            return Err(FioError::Config(format!(
                "chave privada precisa de 32 bytes (recebidos {})",
                self.private_key.len()
            )));
        }
        if self.private_key.iter().all(|b| *b == 0) {
            return Err(FioError::Config("chave privada toda zero".into()));
        }
        fio_core::profile::validate_cidr(&self.address)
            .map_err(|e| FioError::Config(format!("endereço do cliente: {e}")))?;
        if !(576..=1500).contains(&self.mtu) {
            return Err(FioError::Config("MTU fora da faixa 576..=1500".into()));
        }
        if let Some(dns) = &self.dns {
            if dns.trim().is_empty() {
                return Err(FioError::Config("DNS vazio".into()));
            }
        }
        self.peer.validate()
    }

    /// Endpoint sem a chave: `host:porta` (seguro para log).
    pub fn endpoint(&self) -> &str {
        &self.peer.endpoint
    }
}

/// Estado observável do motor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineStatus {
    pub kind: EngineKind,
    pub up: bool,
    pub adapter: Option<String>,
    pub last_handshake_unix: Option<i64>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub last_error: Option<String>,
}

impl EngineStatus {
    pub fn handshake_max_age_secs(&self, configured_timeout_ms: u64) -> i64 {
        let configured_secs = (configured_timeout_ms / 1000).max(1) as i64;
        if self.kind == EngineKind::WireGuard {
            // WireGuard normally rekeys around 120 s and rejects session keys at 180 s.
            return configured_secs.max(180);
        }
        configured_secs
    }
}

impl Default for EngineStatus {
    fn default() -> Self {
        Self {
            kind: EngineKind::Auto,
            up: false,
            adapter: None,
            last_handshake_unix: None,
            tx_bytes: 0,
            rx_bytes: 0,
            last_error: None,
        }
    }
}

/// Evento emitido pelo motor desde o último poll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineEvent {
    Started,
    Handshake,
    Bytes { tx: u64, rx: u64 },
    Stopped,
    Error(String),
}

/// Abstração de transporte.
///
/// `Send` porque o `Lifecycle` mantém o motor atrás de um `Mutex` e o watchdog
/// roda em outra thread.
pub trait TunnelEngine: Send {
    fn kind(&self) -> EngineKind;
    fn start(&mut self, spec: &EngineSpec) -> FioResult<()>;
    fn stop(&mut self) -> FioResult<()>;
    fn status(&self) -> EngineStatus;
    fn poll_events(&mut self) -> Vec<EngineEvent>;
    fn diagnostics(&self) -> Vec<DiagnosticCheck>;
}

/// Pontos de falha injetáveis no [`MockEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailurePoint {
    /// `start()` devolve erro.
    Start,
    /// O túnel sobe mas nunca negocia handshake.
    Handshake,
    /// O túnel cai no meio do caminho (processo "desaparece").
    MidStream,
}

/// Motor simulado determinístico.
///
/// O avanço é por [`TunnelEngine::poll_events`]: cada chamada é um "tick".
/// Assim os testes controlam a linha do tempo sem `sleep`.
#[derive(Debug)]
pub struct MockEngine {
    status: EngineStatus,
    events: Vec<EngineEvent>,
    /// Atraso artificial em `start` (0 por padrão).
    start_delay: Duration,
    /// Ticks até simular o handshake.
    handshake_after_ticks: u32,
    /// Ticks até simular queda (`MidStream`), se configurado.
    drop_after_ticks: Option<u32>,
    ticks: u32,
    started_at: Option<Instant>,
    spec: Option<EngineSpec>,
    fail_start: bool,
    no_handshake: bool,
    drop_enabled: bool,
    diagnostics_extra: Vec<DiagnosticCheck>,
}

impl Default for MockEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MockEngine {
    pub fn new() -> Self {
        Self {
            status: EngineStatus {
                kind: EngineKind::Mock,
                ..EngineStatus::default()
            },
            events: Vec::new(),
            start_delay: Duration::from_millis(0),
            handshake_after_ticks: 1,
            drop_after_ticks: None,
            ticks: 0,
            started_at: None,
            spec: None,
            fail_start: false,
            no_handshake: false,
            drop_enabled: false,
            diagnostics_extra: Vec::new(),
        }
    }

    /// Motor simulado com atraso artificial em `start`.
    pub fn with_start_delay(ms: u64) -> Self {
        let mut engine = Self::new();
        engine.start_delay = Duration::from_millis(ms);
        engine
    }

    /// Define quantos ticks até o handshake acontecer (mínimo 1).
    pub fn set_handshake_after_ticks(&mut self, ticks: u32) {
        self.handshake_after_ticks = ticks.max(1);
    }

    /// Adiciona checks extras ao `diagnostics()` (usado nos testes de IPC).
    pub fn push_diagnostic(&mut self, check: DiagnosticCheck) {
        self.diagnostics_extra.push(check);
    }

    /// Configura injetores de falha para os testes do lifecycle.
    ///
    /// Vários pontos podem estar ativos ao mesmo tempo; o primeiro que dispara
    /// vence.
    pub fn inject_failure(&mut self, point: FailurePoint) {
        match point {
            FailurePoint::Start => self.fail_start = true,
            FailurePoint::Handshake => {
                self.no_handshake = true;
                self.status.last_handshake_unix = None;
            }
            FailurePoint::MidStream => {
                self.drop_enabled = true;
                self.drop_after_ticks = Some(self.drop_after_ticks.unwrap_or(2).max(1));
            }
        }
    }

    /// Remove todos os injetores (volta ao comportamento feliz).
    pub fn clear_failures(&mut self) {
        self.fail_start = false;
        self.no_handshake = false;
        self.drop_enabled = false;
        self.drop_after_ticks = None;
    }

    /// Queda imediata por decisão externa (equivalente a "adaptador sumiu").
    pub fn force_down(&mut self, reason: &str) {
        self.status.up = false;
        self.status.last_error = Some(reason.to_string());
        self.events.push(EngineEvent::Error(reason.to_string()));
        self.events.push(EngineEvent::Stopped);
    }

    /// Quantos ticks já foram processados (útil em asserções).
    pub fn ticks(&self) -> u32 {
        self.ticks
    }

    /// Tempo desde o start, se estiver de pé.
    pub fn uptime(&self) -> Option<Duration> {
        self.started_at.map(|instant| instant.elapsed())
    }
}

impl TunnelEngine for MockEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::Mock
    }

    fn start(&mut self, spec: &EngineSpec) -> FioResult<()> {
        if self.status.up {
            return Err(FioError::Engine(
                "motor mock já está de pé; chame stop() antes".into(),
            ));
        }
        if spec.adapter_name.trim().is_empty() {
            return Err(FioError::Config("nome do adaptador vazio".into()));
        }
        if !self.start_delay.is_zero() {
            std::thread::sleep(self.start_delay);
        }
        if self.fail_start {
            let message = "falha injetada no start do motor mock".to_string();
            self.status.last_error = Some(message.clone());
            self.events.push(EngineEvent::Error(message.clone()));
            return Err(FioError::Engine(message));
        }
        self.spec = Some(spec.clone());
        self.ticks = 0;
        self.started_at = Some(Instant::now());
        self.status.up = true;
        self.status.adapter = Some(spec.adapter_name.clone());
        self.status.last_handshake_unix = None;
        self.status.tx_bytes = 0;
        self.status.rx_bytes = 0;
        self.status.last_error = None;
        self.events.push(EngineEvent::Started);
        Ok(())
    }

    fn stop(&mut self) -> FioResult<()> {
        if !self.status.up {
            // Idempotente: parar um motor já parado não é erro.
            return Ok(());
        }
        self.status.up = false;
        self.status.adapter = None;
        self.started_at = None;
        self.spec = None;
        self.events.push(EngineEvent::Stopped);
        Ok(())
    }

    fn status(&self) -> EngineStatus {
        self.status.clone()
    }

    fn poll_events(&mut self) -> Vec<EngineEvent> {
        if self.status.up {
            self.ticks = self.ticks.saturating_add(1);
            let tick = self.ticks;

            if !self.no_handshake
                && self.status.last_handshake_unix.is_none()
                && tick >= self.handshake_after_ticks
            {
                self.status.last_handshake_unix = Some(fio_core::events::now_unix());
                self.events.push(EngineEvent::Handshake);
            }

            if self.status.last_handshake_unix.is_some() {
                // Tráfego mono-crescente e previsível.
                self.status.tx_bytes = self.status.tx_bytes.saturating_add(1_500 * tick as u64);
                self.status.rx_bytes = self.status.rx_bytes.saturating_add(2_500 * tick as u64);
                self.events.push(EngineEvent::Bytes {
                    tx: self.status.tx_bytes,
                    rx: self.status.rx_bytes,
                });
            }

            if self.drop_enabled && self.drop_after_ticks.map(|d| tick >= d).unwrap_or(false) {
                self.drop_enabled = false;
                let message = "conexão perdida (falha injetada no meio do fluxo)".to_string();
                self.status.up = false;
                self.status.last_error = Some(message.clone());
                self.events.push(EngineEvent::Error(message));
                self.events.push(EngineEvent::Stopped);
            }
        }
        std::mem::take(&mut self.events)
    }

    fn diagnostics(&self) -> Vec<DiagnosticCheck> {
        let mut checks =
            vec![
                DiagnosticCheck {
                    id: "engine.kind".into(),
                    label: "Motor de rede".into(),
                    ok: true,
                    detail: format!(
                        "mock (simulado) — modo {}",
                        if self.status.up {
                            "conectado"
                        } else {
                            "parado"
                        }
                    ),
                },
                DiagnosticCheck {
                    id: "engine.adapter".into(),
                    label: "Adaptador".into(),
                    ok: self.status.adapter.is_some() || !self.status.up,
                    detail: self.status.adapter.clone().unwrap_or_else(|| {
                        "nenhum adaptador (mock não cria adaptador real)".into()
                    }),
                },
                DiagnosticCheck {
                    id: "engine.handshake".into(),
                    label: "Handshake".into(),
                    ok: !self.status.up || self.status.last_handshake_unix.is_some(),
                    detail: match self.status.last_handshake_unix {
                        Some(at) => format!("handshake mock em {at}"),
                        None => "sem handshake (mock)".into(),
                    },
                },
            ];
        checks.extend(self.diagnostics_extra.iter().cloned());
        checks
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> EngineSpec {
        EngineSpec {
            adapter_name: "desjanjador".into(),
            private_key: vec![1u8; 32],
            address: "10.66.0.2/32".into(),
            dns: Some("10.66.0.1".into()),
            mtu: 1420,
            peer: PeerSpec {
                public_key: vec![2u8; 32],
                endpoint: "203.0.113.10:51820".into(),
                allowed_ips: vec!["0.0.0.0/0".into()],
                persistent_keepalive: 25,
            },
        }
    }

    #[test]
    fn ciclo_feliz_do_mock() {
        let mut engine = MockEngine::new();
        assert!(!engine.status().up);
        engine.start(&spec()).expect("start");
        assert!(engine.status().up);
        assert_eq!(engine.status().adapter.as_deref(), Some("desjanjador"));
        // O primeiro poll já entrega Started e o avanço do tick (handshake).
        let first = engine.poll_events();
        assert_eq!(first.first(), Some(&EngineEvent::Started));
        assert!(
            first.contains(&EngineEvent::Handshake),
            "handshake deveria sair no primeiro tick: {first:?}"
        );

        let events = engine.poll_events();
        assert!(events
            .iter()
            .any(|e| matches!(e, EngineEvent::Bytes { tx, .. } if *tx > 0)));
        assert!(engine.status().last_handshake_unix.is_some());

        engine.stop().expect("stop");
        assert!(!engine.status().up);
        // Parar de novo é idempotente.
        engine.stop().expect("stop repetido");
        assert_eq!(engine.poll_events(), vec![EngineEvent::Stopped]);
    }

    #[test]
    fn falha_no_start_nao_deixa_estado_sujo() {
        let mut engine = MockEngine::new();
        engine.inject_failure(FailurePoint::Start);
        let err = engine.start(&spec()).unwrap_err();
        assert!(matches!(err, FioError::Engine(_)));
        assert!(!engine.status().up);
        assert!(engine.status().last_error.is_some());

        engine.clear_failures();
        engine
            .start(&spec())
            .expect("start depois de limpar a falha");
        assert!(engine.status().up);
    }

    #[test]
    fn handshake_nunca_acontece() {
        let mut engine = MockEngine::new();
        engine.inject_failure(FailurePoint::Handshake);
        engine.start(&spec()).expect("start");
        for _ in 0..10 {
            let events = engine.poll_events();
            assert!(!events.contains(&EngineEvent::Handshake));
            assert!(!events
                .iter()
                .any(|e| matches!(e, EngineEvent::Bytes { .. })));
        }
        assert!(engine.status().last_handshake_unix.is_none());
        assert!(engine.status().up, "sem handshake o túnel ainda está de pé");
    }

    #[test]
    fn queda_no_meio_do_fluxo() {
        let mut engine = MockEngine::new();
        engine.inject_failure(FailurePoint::MidStream);
        engine.start(&spec()).expect("start");
        let mut saw_error = false;
        for _ in 0..10 {
            for event in engine.poll_events() {
                if matches!(event, EngineEvent::Error(_)) {
                    saw_error = true;
                }
            }
        }
        assert!(saw_error, "deveria emitir Error");
        assert!(!engine.status().up, "motor deveria estar parado");
    }

    #[test]
    fn atraso_de_start_e_respeitado() {
        let mut engine = MockEngine::with_start_delay(20);
        let started = Instant::now();
        engine.start(&spec()).expect("start");
        assert!(started.elapsed() >= Duration::from_millis(15));
    }

    #[test]
    fn trava_duplo_start() {
        let mut engine = MockEngine::new();
        engine.start(&spec()).expect("primeiro start");
        assert!(engine.start(&spec()).is_err());
    }

    #[test]
    fn debug_nao_vaza_chaves() {
        let spec = spec();
        let dbg = format!("{spec:?}");
        assert!(dbg.contains("redacted"));
        assert!(!dbg.contains("[1, 1, 1"));
    }

    #[test]
    fn validacao_de_spec() {
        let mut spec = spec();
        assert!(spec.validate().is_ok());
        spec.private_key = vec![0u8; 32];
        assert!(spec.validate().is_err());
        spec.private_key = vec![1u8; 16];
        assert!(spec.validate().is_err());
        let mut bad = spec_error_case();
        bad.peer.allowed_ips.clear();
        assert!(bad.validate().is_err());
    }

    fn spec_error_case() -> EngineSpec {
        EngineSpec {
            adapter_name: "desjanjador".into(),
            private_key: vec![1u8; 32],
            address: "10.66.0.2/32".into(),
            dns: None,
            mtu: 1420,
            peer: PeerSpec {
                public_key: vec![2u8; 32],
                endpoint: "203.0.113.10:51820".into(),
                allowed_ips: vec!["0.0.0.0/0".into()],
                persistent_keepalive: 0,
            },
        }
    }

    #[test]
    fn converter_kind_do_core() {
        assert_eq!(
            EngineKind::from(fio_core::config::EngineKind::Mock),
            EngineKind::Mock
        );
        assert_eq!(
            fio_core::config::EngineKind::from(EngineKind::WireGuard),
            fio_core::config::EngineKind::WireGuard
        );
        assert_eq!(EngineKind::parse("AUTO").unwrap(), EngineKind::Auto);
        assert!(EngineKind::parse("openvpn").is_err());
    }
}
