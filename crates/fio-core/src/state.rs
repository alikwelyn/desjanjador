//! Máquina de estados explícita do desjanjador.
//!
//! Nunca usamos flags booleanas soltas (`connected`, `connecting`, ...): o
//! estado é único, as transições são validadas e o estado aplicado na rede é
//! persistido em [`StateSnapshot`] para reconciliação após queda do serviço,
//! suspensão do Windows ou reinicialização.

use serde::{Deserialize, Serialize};

use crate::errors::{FioError, FioResult};

/// Estado único da conexão.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    /// Tudo desligado; rede do usuário intacta.
    #[default]
    Disconnected,
    /// Existe uma versão mais nova obrigatória; conectar está bloqueado.
    UpdateRequired,
    /// Validando configuração e capturando snapshot da rede.
    Preparing,
    /// Túnel em estabelecimento / primeira negociação de handshake.
    Connecting,
    /// Túnel de pé e política aplicada.
    Connected,
    /// Conectado, porém com saúde degradada (perda de handshake, rota parcial).
    Degraded,
    /// Desmontando túnel e restaurando a rede.
    Disconnecting,
    /// Rollback em andamento após falha.
    Recovering,
    /// Falha terminal do ciclo atual; permite tentar de novo manualmente.
    Error,
}

impl ConnectionState {
    /// Rótulo em português exibido na interface.
    pub fn label_pt(self) -> &'static str {
        match self {
            ConnectionState::Disconnected => "Desconectado",
            ConnectionState::UpdateRequired => "Atualização necessária",
            ConnectionState::Preparing => "Preparando",
            ConnectionState::Connecting => "Conectando",
            ConnectionState::Connected => "Conectado",
            ConnectionState::Degraded => "Conexão instável",
            ConnectionState::Disconnecting => "Desconectando",
            ConnectionState::Recovering => "Recuperando",
            ConnectionState::Error => "Erro",
        }
    }

    /// Descrição curta para a tela única.
    pub fn subtitle_pt(self) -> &'static str {
        match self {
            ConnectionState::Disconnected => "Sua internet está normal",
            ConnectionState::UpdateRequired => "Instale a versão mais recente para conectar",
            ConnectionState::Preparing => "Validando configuração e capturando a rede",
            ConnectionState::Connecting => "Negociando o túnel com o servidor",
            ConnectionState::Connected => "Tráfego selecionado passando pelo relay",
            ConnectionState::Degraded => "Túnel ativo com perda de pacotes",
            ConnectionState::Disconnecting => "Restaurando a configuração original",
            ConnectionState::Recovering => "Desfazendo alterações de rede",
            ConnectionState::Error => "O túnel não pôde ser estabelecido",
        }
    }

    /// Estado do ícone na bandeja (3 estados, conforme especificação).
    pub fn tray(self) -> TrayState {
        match self {
            ConnectionState::Connected | ConnectionState::Degraded => TrayState::Connected,
            ConnectionState::Error | ConnectionState::UpdateRequired => TrayState::Error,
            ConnectionState::Preparing
            | ConnectionState::Connecting
            | ConnectionState::Disconnecting
            | ConnectionState::Recovering => TrayState::Busy,
            ConnectionState::Disconnected => TrayState::Disconnected,
        }
    }

    /// O usuário pode pedir conexão agora?
    pub fn can_connect(self) -> bool {
        matches!(self, ConnectionState::Disconnected | ConnectionState::Error)
    }

    /// O usuário pode pedir desconexão agora?
    pub fn can_disconnect(self) -> bool {
        matches!(
            self,
            ConnectionState::Connected | ConnectionState::Degraded | ConnectionState::Connecting
        )
    }

    /// Existe túnel (ou política de rede) aplicada neste instante?
    pub fn has_tunnel(self) -> bool {
        matches!(
            self,
            ConnectionState::Connected
                | ConnectionState::Degraded
                | ConnectionState::Connecting
                | ConnectionState::Disconnecting
                | ConnectionState::Recovering
        )
    }

    /// Estado estável (não transicional)?
    pub fn is_settled(self) -> bool {
        matches!(
            self,
            ConnectionState::Disconnected
                | ConnectionState::Connected
                | ConnectionState::Degraded
                | ConnectionState::Error
                | ConnectionState::UpdateRequired
        )
    }

    /// Nome estável para métricas/telemetria.
    pub fn code(self) -> &'static str {
        match self {
            ConnectionState::Disconnected => "disconnected",
            ConnectionState::UpdateRequired => "update_required",
            ConnectionState::Preparing => "preparing",
            ConnectionState::Connecting => "connecting",
            ConnectionState::Connected => "connected",
            ConnectionState::Degraded => "degraded",
            ConnectionState::Disconnecting => "disconnecting",
            ConnectionState::Recovering => "recovering",
            ConnectionState::Error => "error",
        }
    }
}

/// Três estados visuais do ícone na bandeja.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayState {
    Disconnected,
    Connected,
    Busy,
    Error,
}

/// Transição permitida entre estados?
pub fn is_valid_transition(from: ConnectionState, to: ConnectionState) -> bool {
    use ConnectionState::*;
    if from == to {
        return true;
    }
    match from {
        Disconnected => matches!(to, Preparing | UpdateRequired | Error),
        UpdateRequired => matches!(to, Disconnected | Preparing),
        Preparing => matches!(to, Connecting | Recovering | Error | Disconnected),
        Connecting => matches!(
            to,
            Connected | Degraded | Recovering | Error | Disconnecting
        ),
        Connected => matches!(to, Degraded | Disconnecting | Recovering | Error),
        Degraded => matches!(to, Connected | Disconnecting | Recovering | Error),
        Disconnecting => matches!(to, Disconnected | Recovering | Error),
        Recovering => matches!(to, Disconnected | Connected | Degraded | Error),
        Error => matches!(to, Disconnected | Preparing | Recovering | UpdateRequired),
    }
}

/// Registro imutável de uma transição.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateEvent {
    pub from: ConnectionState,
    pub to: ConnectionState,
    pub reason: String,
    pub at_unix: i64,
    pub generation: u64,
}

/// Retrato persistido do que foi aplicado na rede.
///
/// Gravado em `%ProgramData%\desjanjador\state.toml`. Após qualquer encerramento
/// inesperado, o serviço lê este arquivo: se `network_applied == true` e o
/// processo anterior não terminou em `Disconnected`, a inicialização força
/// `Recovering` antes de aceitar qualquer novo comando.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSnapshot {
    pub schema: u32,
    pub state: ConnectionState,
    pub generation: u64,
    pub network_applied: bool,
    pub policy_applied: bool,
    pub adapter_created: bool,
    pub partial: bool,
    pub at_unix: i64,
    pub notes: Vec<String>,
}

impl Default for StateSnapshot {
    fn default() -> Self {
        Self {
            schema: crate::STATE_SCHEMA,
            state: ConnectionState::Disconnected,
            generation: 0,
            network_applied: false,
            policy_applied: false,
            adapter_created: false,
            partial: false,
            at_unix: 0,
            notes: Vec::new(),
        }
    }
}

impl StateSnapshot {
    /// A rede pode estar suja? Se sim, reconciliar antes de conectar.
    pub fn needs_reconciliation(&self) -> bool {
        self.network_applied
            || self.policy_applied
            || self.adapter_created
            || self.partial
            || !matches!(
                self.state,
                ConnectionState::Disconnected | ConnectionState::Error
            )
    }
}

/// Máquina de estados com histórico mínimo e geração monotônica.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateMachine {
    current: ConnectionState,
    previous: ConnectionState,
    since_unix: i64,
    generation: u64,
    last_reason: String,
    /// mensagens de erro de cada transição, para o painel de diagnóstico
    history: Vec<StateEvent>,
}

impl Default for StateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl StateMachine {
    pub fn new() -> Self {
        Self {
            current: ConnectionState::Disconnected,
            previous: ConnectionState::Disconnected,
            since_unix: 0,
            generation: 0,
            last_reason: "inicialização".into(),
            history: Vec::new(),
        }
    }

    pub fn state(&self) -> ConnectionState {
        self.current
    }

    pub fn previous(&self) -> ConnectionState {
        self.previous
    }

    pub fn since_unix(&self) -> i64 {
        self.since_unix
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn last_reason(&self) -> &str {
        &self.last_reason
    }

    pub fn history(&self) -> &[StateEvent] {
        &self.history
    }

    /// Aplica uma transição validada.
    pub fn transition(
        &mut self,
        to: ConnectionState,
        reason: impl Into<String>,
        at_unix: i64,
    ) -> FioResult<StateEvent> {
        let from = self.current;
        if !is_valid_transition(from, to) {
            return Err(FioError::InvalidTransition { from, to });
        }
        let reason = reason.into();
        self.previous = from;
        self.current = to;
        self.since_unix = at_unix;
        self.generation += 1;
        self.last_reason = reason.clone();
        let ev = StateEvent {
            from,
            to,
            reason,
            at_unix,
            generation: self.generation,
        };
        self.history.push(ev.clone());
        if self.history.len() > 64 {
            self.history.remove(0);
        }
        Ok(ev)
    }

    /// Transição usada apenas pela recuperação: aceita qualquer origem e
    /// registra o motivo, porque o objetivo é sempre sair para um estado seguro.
    pub fn force(
        &mut self,
        to: ConnectionState,
        reason: impl Into<String>,
        at_unix: i64,
    ) -> StateEvent {
        let from = self.current;
        let reason = reason.into();
        self.previous = from;
        self.current = to;
        self.since_unix = at_unix;
        self.generation += 1;
        self.last_reason = reason.clone();
        let ev = StateEvent {
            from,
            to,
            reason,
            at_unix,
            generation: self.generation,
        };
        self.history.push(ev.clone());
        if self.history.len() > 64 {
            self.history.remove(0);
        }
        ev
    }

    /// Restaura o estado a partir do snapshot persistido (após crash/reboot).
    pub fn restore(snapshot: &StateSnapshot) -> Self {
        Self {
            current: if snapshot.needs_reconciliation() {
                ConnectionState::Recovering
            } else {
                snapshot.state
            },
            previous: snapshot.state,
            since_unix: snapshot.at_unix,
            generation: snapshot.generation,
            last_reason: "restaurado de snapshot".into(),
            history: Vec::new(),
        }
    }

    /// Gera o snapshot a persistir.
    pub fn snapshot(
        &self,
        network_applied: bool,
        policy_applied: bool,
        adapter_created: bool,
    ) -> StateSnapshot {
        StateSnapshot {
            schema: crate::STATE_SCHEMA,
            state: self.current,
            generation: self.generation,
            network_applied,
            policy_applied,
            adapter_created,
            partial: false,
            at_unix: self.since_unix,
            notes: vec![self.last_reason.clone()],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transicoes_validas_do_ciclo() {
        assert!(is_valid_transition(
            ConnectionState::Disconnected,
            ConnectionState::Preparing
        ));
        assert!(is_valid_transition(
            ConnectionState::Connecting,
            ConnectionState::Connected
        ));
        assert!(is_valid_transition(
            ConnectionState::Connected,
            ConnectionState::Disconnecting
        ));
        assert!(is_valid_transition(
            ConnectionState::Disconnecting,
            ConnectionState::Disconnected
        ));
    }

    #[test]
    fn transicoes_invalidas_sao_rejeitadas() {
        assert!(!is_valid_transition(
            ConnectionState::Disconnected,
            ConnectionState::Connected
        ));
        assert!(!is_valid_transition(
            ConnectionState::UpdateRequired,
            ConnectionState::Connected
        ));
        let mut sm = StateMachine::new();
        let err = sm
            .transition(ConnectionState::Connected, "atalho proibido", 1)
            .unwrap_err();
        assert!(matches!(err, FioError::InvalidTransition { .. }));
        assert_eq!(sm.state(), ConnectionState::Disconnected);
    }

    #[test]
    fn ciclo_completo_incrementa_geracao() {
        let mut sm = StateMachine::new();
        sm.transition(ConnectionState::Preparing, "connect", 10)
            .unwrap();
        sm.transition(ConnectionState::Connecting, "engine", 11)
            .unwrap();
        sm.transition(ConnectionState::Connected, "handshake", 12)
            .unwrap();
        assert_eq!(sm.generation(), 3);
        assert_eq!(sm.state().tray(), TrayState::Connected);

        sm.transition(ConnectionState::Disconnecting, "user", 20)
            .unwrap();
        sm.transition(ConnectionState::Disconnected, "restored", 21)
            .unwrap();
        assert_eq!(sm.generation(), 5);
        assert_eq!(sm.state().tray(), TrayState::Disconnected);
    }

    #[test]
    fn snapshot_sujo_exige_reconciliacao() {
        let mut s = StateSnapshot::default();
        assert!(!s.needs_reconciliation());
        s.network_applied = true;
        assert!(s.needs_reconciliation());
        let sm = StateMachine::restore(&s);
        assert_eq!(sm.state(), ConnectionState::Recovering);
    }

    #[test]
    fn force_aceita_qualquer_origem() {
        let mut sm = StateMachine::new();
        sm.force(ConnectionState::Recovering, "watchdog", 5);
        assert_eq!(sm.state(), ConnectionState::Recovering);
    }
}
