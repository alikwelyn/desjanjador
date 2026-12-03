//! Execução **best-effort** de comandos locais, usada apenas pelo `health`
//! (e pela detecção da interface WAN no `render`).
//!
//! Regras:
//!
//! - nunca falha o processo: se o binário não existe, não tem permissão ou
//!   demora demais, devolve `None` e o diagnóstico registra "indisponível";
//! - nunca imprime a saída de comandos com segredo (nada de `wg show` puro,
//!   que mostra a chave privada — usamos só `wg show <iface> public-key`,
//!   `latest-handshakes`, `listen-port` e `transfer`);
//! - nunca usa `sh -c` com string interpolada: argumentos vão separados, sem
//!   risco de injeção.

use std::process::{Command, Stdio};

/// Roda `program args...` e devolve a saída padrão (trim) em caso de sucesso
/// (exit code 0). `None` em qualquer outra situação.
pub fn run(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Some(text)
}

/// Roda `program args...` e devolve `(sucesso, saída combinada trim)`.
///
/// Útil quando o erro do comando é o diagnóstico (ex.: `systemctl is-active`
/// devolve 3 para serviço parado, e a saída "inactive" é a informação).
pub fn run_status(program: &str, args: &[&str]) -> Option<(bool, String)> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    let mut text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        text = String::from_utf8_lossy(&output.stderr).trim().to_string();
    }
    Some((output.status.success(), text))
}

/// Se um programa existe no `PATH` (sem executá-lo de fato).
pub fn available(program: &str) -> bool {
    run(program, &["--version"]).is_some()
        || run(program, &["version"]).is_some()
        || run(program, &["help"]).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comando_inexistente_nao_quebra() {
        assert!(run("fio-binario-que-nao-existe-xyz", &[]).is_none());
        assert!(run_status("fio-binario-que-nao-existe-xyz", &[]).is_none());
    }

    #[test]
    fn comando_existente_devolve_saida() {
        // `cmd` existe no Windows e `echo` no Linux: um dos dois sempre existe.
        #[cfg(windows)]
        let ok = run("cmd", &["/c", "echo", "desjanjador"]).is_some();
        #[cfg(not(windows))]
        let ok = run("echo", &["desjanjador"]).is_some();
        assert!(ok, "um comando trivial precisa funcionar no host de teste");
    }
}
