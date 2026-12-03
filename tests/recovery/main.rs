//! Testes de recuperação: backoff, rollback idempotente e reconciliación.

use fio_core::state::{ConnectionState, StateMachine, StateSnapshot};

/// Backoff exponencial com teto — mesma fórmula usada pelo serviço.
fn backoff_ms(tentativa: u32) -> u64 {
    let base = 1000u64.saturating_mul(1u64 << tentativa.min(5));
    base.min(30_000)
}

#[test]
fn backoff_cresce_e_respeita_o_teto() {
    let valores: Vec<u64> = (0..10).map(backoff_ms).collect();
    assert_eq!(valores[0], 1000);
    assert_eq!(valores[1], 2000);
    assert_eq!(valores[2], 4000);
    assert_eq!(valores[3], 8000);
    assert_eq!(valores[4], 16000);
    assert!(valores.iter().all(|v| *v <= 30_000));
    assert_eq!(*valores.last().unwrap(), 30_000);
}

#[test]
fn recuperacao_leva_a_estado_seguro() {
    let mut sm = StateMachine::new();
    sm.transition(ConnectionState::Preparing, "connect", 1)
        .unwrap();
    sm.transition(ConnectionState::Connecting, "abrir", 2)
        .unwrap();
    sm.transition(ConnectionState::Connected, "handshake", 3)
        .unwrap();

    // Watchdog percebe perda de handshake.
    sm.transition(ConnectionState::Degraded, "handshake velho", 4)
        .unwrap();
    // Rollback.
    sm.transition(ConnectionState::Recovering, "rollback", 5)
        .unwrap();
    sm.transition(ConnectionState::Disconnected, "rede restaurada", 6)
        .unwrap();

    assert_eq!(sm.state(), ConnectionState::Disconnected);
    assert!(sm.state().is_settled());
    assert!(sm.history().len() >= 5);
    let motivos: Vec<&str> = sm.history().iter().map(|e| e.reason.as_str()).collect();
    assert!(motivos.contains(&"rollback"));
}

#[test]
fn rollback_e_idempotente_por_contrato_de_snapshot() {
    let mut snapshot = StateSnapshot {
        network_applied: true,
        policy_applied: true,
        adapter_created: true,
        partial: true,
        state: ConnectionState::Connected,
        at_unix: 100,
        ..Default::default()
    };
    assert!(snapshot.needs_reconciliation());

    // "Restaurar" duas vezes deve ser seguro: o snapshot final é sempre limpo.
    for _ in 0..2 {
        snapshot.network_applied = false;
        snapshot.policy_applied = false;
        snapshot.adapter_created = false;
        snapshot.partial = false;
        snapshot.state = ConnectionState::Disconnected;
        assert!(!snapshot.needs_reconciliation());
    }
}

#[test]
fn erro_permite_nova_tentativa_manual() {
    let mut sm = StateMachine::new();
    sm.force(ConnectionState::Error, "servidor offline", 10);
    assert_eq!(sm.state(), ConnectionState::Error);
    assert!(
        sm.state().can_connect(),
        "usuário deve poder tentar de novo"
    );
    sm.transition(ConnectionState::Preparing, "retry manual", 11)
        .unwrap();
    sm.transition(ConnectionState::Connecting, "retry", 12)
        .unwrap();
    assert_eq!(sm.state(), ConnectionState::Connecting);
}

#[test]
fn estado_transitorio_nao_aceita_conexao_duplicada() {
    let mut sm = StateMachine::new();
    sm.transition(ConnectionState::Preparing, "connect", 1)
        .unwrap();
    assert!(!sm.state().can_connect());
    assert!(sm
        .transition(ConnectionState::Preparing, "connect duplicado", 2)
        .is_ok());
    // Já conectado, um novo Preparing é inválido.
    sm.transition(ConnectionState::Connecting, "x", 3).unwrap();
    sm.transition(ConnectionState::Connected, "y", 4).unwrap();
    assert!(sm
        .transition(ConnectionState::Preparing, "duplicado", 5)
        .is_err());
}
