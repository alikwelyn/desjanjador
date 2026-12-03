//! # fio-telemetry
//!
//! Relatório de diagnóstico do desjanjador e envio para o **webhook do próprio dono do
//! projeto** (nada de terceiros, nada de analytics de plataforma).
//!
//! Princípios:
//! * **Nada de segredo**: chaves, tokens e URLs de webhook passam por
//!   [`fio_core::sanitize`] antes de qualquer serialização.
//! * **Opt-out explícito**: `TelemetryConfig::enabled = false` desliga tudo;
//!   o envio automático só acontece em falha/atualização e o relatório manual
//!   é acionado pelo usuário (`desjanjador.exe --report`).
//! * **Fila em disco**: sem rede, o relatório fica em
//!   `%LOCALAPPDATA%\desjanjador\telemetry-queue.jsonl` e é enviado depois.
//!
//! O limite do Discord (6000 caracteres por mensagem) é respeitado por
//! [`report::Report::to_discord`], que corta campos em vez de falhar.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod platform;
pub mod report;
pub mod sender;

pub use platform::PlatformFacts;
pub use report::{DiscordMessage, Report, ReportKind};
pub use sender::Reporter;

#[cfg(test)]
mod tests {
    #[test]
    fn sem_endpoint_embutido_por_padrao() {
        // Nenhum webhook/token compilado no binário: endpoint só por configuração.
        assert!(fio_core::config::default_report_endpoint().is_empty());
        let cfg = fio_core::config::TelemetryConfig::default();
        let reporter = crate::Reporter::new(&cfg);
        assert!(!reporter.is_enabled(), "telemetria desligada por padrão");
    }
}
