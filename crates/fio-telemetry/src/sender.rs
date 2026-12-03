//! Envio para o webhook próprio, com fila local em caso de falha.

use std::path::{Path, PathBuf};

use fio_core::config::TelemetryConfig;
use fio_core::errors::{FioError, FioResult};

use crate::report::{Report, DISCORD_MAX_BYTES};

/// Resultado do envio de um relatório.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendOutcome {
    /// Enviado com sucesso (bytes do payload).
    Sent { bytes: usize, status: u16 },
    /// Guardado na fila para envio posterior.
    Queued { reason: String },
    /// Telemetria desligada por configuração.
    Disabled,
}

/// Enviador de relatórios.
#[derive(Debug, Clone)]
pub struct Reporter {
    cfg: TelemetryConfig,
    endpoint: String,
    queue_path: PathBuf,
}

impl Reporter {
    /// Cria o reporter a partir da configuração; usa o endpoint compilado
    /// quando `cfg.endpoint` está vazio.
    pub fn new(cfg: &TelemetryConfig) -> Self {
        let endpoint = if cfg.endpoint.trim().is_empty() {
            fio_core::config::default_report_endpoint()
        } else {
            cfg.endpoint.trim().to_string()
        };
        Self {
            cfg: cfg.clone(),
            endpoint,
            queue_path: fio_core::paths::user_dir().join("telemetry-queue.jsonl"),
        }
    }

    /// Variante para testes: endpoint e fila explícitos.
    pub fn with_paths(
        cfg: &TelemetryConfig,
        endpoint: &str,
        queue_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            cfg: cfg.clone(),
            endpoint: endpoint.to_string(),
            queue_path: queue_path.into(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.cfg.enabled && !self.endpoint.is_empty()
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn queue_path(&self) -> &Path {
        &self.queue_path
    }

    /// Aplica as regras de privacidade antes de qualquer envio/fila:
    /// sem identidade por padrão e sem inventário de hardware se desligado.
    fn privacy(&self, report: &Report) -> Report {
        let mut prepared = report.clone();
        if !self.cfg.include_identity {
            prepared.strip_identity();
        }
        if !self.cfg.include_system_info {
            prepared.strip_system_info();
        }
        prepared
    }

    /// Serializa o payload de webhook (usado em testes e no `--dry-run`).
    pub fn payload(&self, report: &Report) -> FioResult<String> {
        let safe = self.privacy(report);
        let max = self.cfg.max_report_bytes.clamp(1000, DISCORD_MAX_BYTES);
        let message = safe.to_discord(max);
        Ok(serde_json::to_string(&message)?)
    }

    /// Envia agora. Erros são propagados (o chamador decide enfileirar).
    pub fn send(&self, report: &Report) -> FioResult<SendOutcome> {
        if !self.is_enabled() {
            return Ok(SendOutcome::Disabled);
        }
        let body = self.payload(report)?;
        let opts = fio_http::HttpOptions {
            timeout_secs: 20,
            max_bytes: 64 * 1024,
            follow_redirects: true,
            accept: "application/json".into(),
            ..Default::default()
        };
        let response = fio_http::post_json(&self.endpoint, &body, &opts)?;
        if !(200..300).contains(&response.status) {
            return Err(FioError::Ipc(format!(
                "webhook respondeu HTTP {}",
                response.status
            )));
        }
        Ok(SendOutcome::Sent {
            bytes: body.len(),
            status: response.status,
        })
    }

    /// Envia e, em qualquer falha, guarda na fila. Nunca retorna erro: o
    /// relatório jamais pode derrubar o aplicativo.
    pub fn send_or_queue(&self, report: &Report) -> SendOutcome {
        match self.send(report) {
            Ok(outcome) => outcome,
            Err(err) => {
                let reason = fio_core::sanitize::clean(&err.to_string());
                if let Err(queue_err) = self.queue(report) {
                    tracing::warn!(
                        "falha ao enfileirar relatório: {}",
                        fio_core::sanitize::clean(&queue_err.to_string())
                    );
                }
                SendOutcome::Queued { reason }
            }
        }
    }

    /// Acrescenta o relatório à fila local (JSON por linha).
    pub fn queue(&self, report: &Report) -> FioResult<()> {
        if let Some(parent) = self.queue_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let line = serde_json::to_string(&self.privacy(report))?;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.queue_path)?;
        use std::io::Write;
        writeln!(file, "{line}")?;
        self.trim_queue(100)?;
        Ok(())
    }

    fn read_queue(&self) -> Vec<String> {
        std::fs::read_to_string(&self.queue_path)
            .map(|text| {
                text.lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn trim_queue(&self, max: usize) -> FioResult<()> {
        let lines = self.read_queue();
        if lines.len() <= max {
            return Ok(());
        }
        let keep = &lines[lines.len() - max..];
        let mut text = keep.join("\n");
        text.push('\n');
        std::fs::write(&self.queue_path, text)?;
        Ok(())
    }

    pub fn queue_len(&self) -> usize {
        self.read_queue().len()
    }

    /// Tenta enviar a fila (mais antigos primeiro). Devolve quantos foram.
    pub fn flush_queue(&self, max: usize) -> FioResult<usize> {
        let lines = self.read_queue();
        if lines.is_empty() {
            return Ok(0);
        }
        let mut sent = 0usize;
        let mut remaining: Vec<String> = Vec::new();
        for (idx, line) in lines.iter().enumerate() {
            if idx >= max {
                remaining.push(line.clone());
                continue;
            }
            match serde_json::from_str::<Report>(line) {
                Ok(report) => match self.send(&report) {
                    Ok(SendOutcome::Sent { .. }) => sent += 1,
                    Ok(_) => remaining.push(line.clone()),
                    Err(_) => remaining.push(line.clone()),
                },
                Err(_) => { /* linha corrompida é descartada */ }
            }
        }
        let mut text = remaining.join("\n");
        if !text.is_empty() {
            text.push('\n');
        }
        std::fs::write(&self.queue_path, text)?;
        Ok(sent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::ReportKind;

    fn cfg() -> TelemetryConfig {
        TelemetryConfig {
            enabled: true,
            ..Default::default()
        }
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fio-tel-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sem_endpoint_nao_esta_habilitado() {
        let c = fio_core::config::TelemetryConfig {
            enabled: true,
            ..Default::default()
        };
        let r = Reporter::new(&c);
        assert!(r.endpoint().is_empty());
        assert!(!r.is_enabled(), "habilitado sem endpoint não envia nada");
    }

    #[test]
    fn desligado_nao_envia() {
        let mut c = cfg();
        c.enabled = false;
        let r = Reporter::with_paths(
            &c,
            "https://example.invalid/hook",
            tmpdir("off").join("q.jsonl"),
        );
        let report = Report::new(ReportKind::Manual, "teste");
        assert_eq!(r.send(&report).unwrap(), SendOutcome::Disabled);
    }

    #[test]
    fn falha_de_rede_enfileira() {
        let dir = tmpdir("queue");
        let r = Reporter::with_paths(
            &cfg(),
            "http://127.0.0.1:1/hook-inexistente",
            dir.join("q.jsonl"),
        );
        let report = Report::new(ReportKind::Error, "sem rede");
        let outcome = r.send_or_queue(&report);
        assert!(matches!(outcome, SendOutcome::Queued { .. }), "{outcome:?}");
        assert_eq!(r.queue_len(), 1);

        let text = std::fs::read_to_string(r.queue_path()).unwrap();
        let parsed: Report = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(parsed.kind, ReportKind::Error);

        // Flush sem rede mantém a fila.
        let sent = r.flush_queue(10).unwrap();
        assert_eq!(sent, 0);
        assert_eq!(r.queue_len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn payload_serializa_e_respeita_limite() {
        let r = Reporter::new(&cfg());
        let report = Report::new(ReportKind::Manual, "payload");
        let body = r.payload(&report).unwrap();
        assert!(body.len() <= DISCORD_MAX_BYTES);
        let value: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(value.get("embeds").is_some());
    }

    #[test]
    fn fila_nao_cresce_sem_limite() {
        let dir = tmpdir("trim");
        let r = Reporter::with_paths(&cfg(), "http://127.0.0.1:1/x", dir.join("q.jsonl"));
        let report = Report::new(ReportKind::Manual, "x");
        for _ in 0..105 {
            r.queue(&report).unwrap();
        }
        assert!(r.queue_len() <= 100, "fila = {}", r.queue_len());
        std::fs::remove_dir_all(&dir).ok();
    }
}
