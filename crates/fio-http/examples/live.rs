//! Executa um GET real via WinHTTP para validar o cliente HTTP.
//!
//! `cargo run -p fio-http --example live -- <url>`

fn main() {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "https://raw.githubusercontent.com/alikwelyn/desjanjador/main/README.md".to_string());
    let opts = fio_http::HttpOptions {
        timeout_secs: 20,
        max_bytes: 2 * 1024 * 1024,
        ..Default::default()
    };
    match fio_http::get(&url, &opts) {
        Ok(r) => {
            println!("status={} bytes={}", r.status, r.body.len());
            let head: String = r.text().chars().take(300).collect();
            println!("---head---\n{head}");
        }
        Err(e) => {
            eprintln!("FALHA: {e}");
            std::process::exit(1);
        }
    }
}
