//! Relatórios de diagnóstico (`fio-telemetry`) — **arquivo fino e isolado**.
//!
//! Encapsula o `Reporter` do `fio-telemetry` para que o resto do serviço não
//! dependa da API dele. A regra do produto continua: nada de terceiros, só o
//! webhook do próprio projeto, e **nenhum segredo** no relatório (o
//! `fio-telemetry` já sanitiza; aqui só montamos a partir do
//! [`StatusReport`] que também não tem segredo).
//!
//! ## Limitações reais
//!
//! * `send` pode falhar (sem rede, webhook fora): nesse caso o relatório vai
//!   para a fila em `%LOCALAPPDATA%\desjanjador\telemetry-queue.jsonl` e é reenviado
//!   depois — o serviço **não** bloqueia esperando.
//! * O envio é síncrono (HTTP curto, timeout de 20 s no crate). O `dispatch`
//!   chama isso fora de qualquer `Mutex` do lifecycle para não travar o IPC.
//! * Telemetria desligada devolve `Disabled` — não é erro.

use fio_core::ipc::{DiagnosticCheck, StatusReport};
use fio_core::{FioError, FioResult};

/// Resultado de um envio, normalizado para o serviço.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportOutcome {
    /// Enviado.
    Sent { bytes: usize, status: u16 },
    /// Guardado na fila local (reenvio posterior).
    Queued { reason: String },
    /// Telemetria desligada por configuração.
    Disabled,
}

impl ReportOutcome {
    pub fn summary_pt(&self) -> String {
        match self {
            ReportOutcome::Sent { bytes, status } => {
                format!("relatório enviado ({bytes} bytes, HTTP {status})")
            }
            ReportOutcome::Queued { reason } => {
                format!("relatório na fila local ({reason})")
            }
            ReportOutcome::Disabled => "telemetria desligada".into(),
        }
    }

    pub fn sent(&self) -> bool {
        matches!(self, ReportOutcome::Sent { .. })
    }
}

/// Fachada do envio de relatórios.
#[derive(Debug, Clone)]
pub struct ReportSender {
    inner: fio_telemetry::Reporter,
}

impl ReportSender {
    pub fn new(cfg: &fio_core::config::TelemetryConfig) -> Self {
        Self {
            inner: fio_telemetry::Reporter::new(cfg),
        }
    }

    #[allow(dead_code)]
    pub fn is_enabled(&self) -> bool {
        self.inner.is_enabled()
    }

    /// Quantos relatórios aguardam na fila local.
    #[allow(dead_code)]
    pub fn queue_len(&self) -> usize {
        self.inner.queue_len()
    }

    /// Envia (ou enfileira) um relatório a partir do status do serviço.
    pub fn send_status(
        &self,
        status: &StatusReport,
        note: &str,
        checks: Vec<DiagnosticCheck>,
    ) -> FioResult<ReportOutcome> {
        if !self.inner.is_enabled() {
            return Ok(ReportOutcome::Disabled);
        }
        let report = fio_telemetry::Report::diagnostic(status, note).with_checks(checks);
        self.send_report(&report)
    }

    /// Envia um relatório de **erro** (transição para Error, rollback
    /// incompleto, falha de atualização). É o caminho usado pela telemetria
    /// automática: ReportKind::Error + código estável do erro nas extras.
    pub fn send_error(
        &self,
        status: &StatusReport,
        note: &str,
        code: &str,
    ) -> FioResult<ReportOutcome> {
        if !self.inner.is_enabled() {
            return Ok(ReportOutcome::Disabled);
        }
        let report = fio_telemetry::Report::new(fio_telemetry::ReportKind::Error, note)
            .with_status(status.clone())
            .with_extra("erro_code", code)
            .with_extra("erro_hora_unix", fio_core::events::now_unix().to_string());
        self.send_report(&report)
    }

    /// Envia um relatório de atualização (falha de download/verificação).
    pub fn send_update_failure(
        &self,
        status: &StatusReport,
        note: &str,
        code: &str,
    ) -> FioResult<ReportOutcome> {
        if !self.inner.is_enabled() {
            return Ok(ReportOutcome::Disabled);
        }
        let report = fio_telemetry::Report::new(fio_telemetry::ReportKind::Update, note)
            .with_status(status.clone())
            .with_extra("update_code", code);
        self.send_report(&report)
    }

    /// Envia um relatório já montado.
    pub fn send_report(&self, report: &fio_telemetry::Report) -> FioResult<ReportOutcome> {
        match self.inner.send(report) {
            Ok(outcome) => Ok(match outcome {
                fio_telemetry::sender::SendOutcome::Sent { bytes, status } => {
                    ReportOutcome::Sent { bytes, status }
                }
                fio_telemetry::sender::SendOutcome::Queued { reason } => {
                    ReportOutcome::Queued { reason }
                }
                fio_telemetry::sender::SendOutcome::Disabled => ReportOutcome::Disabled,
            }),
            Err(err) => {
                // Falha de rede não pode virar erro fatal do serviço: enfileira.
                let reason = fio_core::sanitize::clean(&err.to_string());
                if let Err(queue_err) = self.inner.queue(report) {
                    return Err(FioError::Ipc(format!(
                        "falha ao enviar e ao enfileirar o relatório: {} / {}",
                        reason,
                        fio_core::sanitize::clean(&queue_err.to_string())
                    )));
                }
                Ok(ReportOutcome::Queued { reason })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetria_desligada_devolve_disabled() {
        let cfg = fio_core::config::TelemetryConfig {
            enabled: false,
            ..fio_core::config::TelemetryConfig::default()
        };
        let sender = ReportSender::new(&cfg);
        assert!(!sender.is_enabled());
        let status = StatusReport::default();
        let outcome = sender
            .send_status(&status, "teste", Vec::new())
            .expect("sem erro");
        assert_eq!(outcome, ReportOutcome::Disabled);
        assert!(outcome.summary_pt().contains("desligada"));
    }

    #[test]
    fn resumo_por_resultado() {
        assert!(ReportOutcome::Sent {
            bytes: 10,
            status: 204
        }
        .summary_pt()
        .contains("enviado"));
        assert!(ReportOutcome::Queued {
            reason: "sem rede".into()
        }
        .summary_pt()
        .contains("fila"));
        assert!(ReportOutcome::Sent {
            bytes: 1,
            status: 200
        }
        .sent());
        assert!(!ReportOutcome::Disabled.sent());
    }
}
