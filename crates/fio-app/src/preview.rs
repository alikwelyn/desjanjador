//! Renderização fora da tela para BMP (usada pelo `--render-preview`).
//!
//! Desenha exatamente o mesmo conteúdo da janela num DIB de 32 bpp criado com
//! `CreateCompatibleDC(NULL)`, ou seja, **não precisa de sessão interativa nem
//! de janela**: serve para inspecionar o visual em CI ou por linha de comando.

use std::path::Path;

use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, SelectObject, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
};

use fio_core::ipc::{DiagnosticsReport, RouteKind, RouteStatus, StatusReport};
use fio_core::state::ConnectionState;

use crate::layout::{compute, Body};
use crate::paint::{draw, Canvas, PaintState};
use crate::theme::{Fonts, Metrics};
use crate::update_gate::UpdateGate;
use crate::view::{build, PreviewState, View, ViewInput};

/// Tamanho lógico padrão da pré-visualização (igual ao da janela).
pub const DEFAULT_WIDTH: i32 = 640;
pub const DEFAULT_HEIGHT: i32 = 440;

/// Erros da renderização offscreen.
#[derive(Debug, thiserror::Error)]
pub enum PreviewError {
    #[error("largura/altura inválidas para a pré-visualização: {width}x{height}")]
    InvalidSize { width: i32, height: i32 },
    #[error("não foi possível criar o contexto de desenho (sem GDI disponível)")]
    NoDeviceContext,
    #[error("não foi possível criar o DIB {width}x{height}")]
    NoDib { width: i32, height: i32 },
    #[error("falha ao montar o BMP: {0}")]
    Bmp(String),
    #[error("falha ao gravar {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("falha ao criar as fontes da interface")]
    Fonts,
}

/// Metadados do arquivo gerado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewInfo {
    pub path: String,
    pub width: i32,
    pub height: i32,
    pub bytes: usize,
}

/// Relatório sintético com dados plausíveis para cada estado de prévia.
pub fn preview_status(state: PreviewState) -> (StatusReport, UpdateGate) {
    let mut status = StatusReport {
        service_running: true,
        ..StatusReport::default()
    };
    status.server.endpoint = "203.0.113.10:51820".to_string();
    status.server.key_fingerprint = "aB3dE9…".to_string();
    status.engine.kind = "wireguard".to_string();
    status.routes = vec![
        RouteStatus {
            name: "Jogos".to_string(),
            kind: RouteKind::Direct,
            detail: "Discord.exe".to_string(),
        },
        RouteStatus {
            name: "Internet".to_string(),
            kind: RouteKind::Direct,
            detail: "padrão".to_string(),
        },
    ];

    let gate = UpdateGate::new();
    match state {
        PreviewState::Disconnected => {
            status.state = ConnectionState::Disconnected;
            status.state_reason = "nada aplicado".to_string();
        }
        PreviewState::Connected => {
            status.state = ConnectionState::Connected;
            status.state_reason = "handshake ok".to_string();
            status.server.online = true;
            status.server.rtt_ms = Some(245);
            status.relay_active = true;
            status.engine.tunnel_up = true;
        }
        PreviewState::Degraded => {
            status.state = ConnectionState::Degraded;
            status.state_reason = "perda de handshake".to_string();
            status.server.online = true;
            status.server.rtt_ms = Some(480);
            status.server.jitter_ms = Some(90);
            status.relay_active = true;
            status.engine.tunnel_up = true;
        }
        PreviewState::Error => {
            status.state = ConnectionState::Error;
            status.state_reason = "handshake recusado".to_string();
            status.server.online = false;
            status.last_error = Some(fio_core::ipc::ErrorInfo {
                code: "engine_failure".to_string(),
                message: "o servidor não respondeu ao handshake".to_string(),
                at_unix: 0,
            });
        }
        PreviewState::Busy => {
            status.state = ConnectionState::Connecting;
            status.state_reason = "negociando com o servidor".to_string();
        }
        PreviewState::Update => {
            status.state = ConnectionState::UpdateRequired;
            status.state_reason = "atualização obrigatória".to_string();
            status.server.online = false;
        }
        PreviewState::Diagnostics => {
            status.state = ConnectionState::Connected;
            status.state_reason = "handshake ok".to_string();
            status.server.online = true;
            status.server.rtt_ms = Some(245);
            status.relay_active = true;
            status.engine.tunnel_up = true;
        }
    }

    (status, gate)
}

/// Portão de atualização bloqueante usado na prévia do estado `update`.
pub fn preview_update_gate() -> UpdateGate {
    let mut gate = UpdateGate::new();
    gate.apply_decision(fio_update::UpdateDecision {
        current: fio_core::version::VERSION.to_string(),
        latest: Some("0.2.0".to_string()),
        required: true,
        recommended: false,
        reason: "nova versão disponível: 0.2.0".to_string(),
        manifest: None,
        asset: None,
        enforcement: fio_core::config::UpdateEnforcement::Hard,
        checked_unix: 0,
    });
    gate.status.notes = Some("Correções de rota e nova janela de diagnóstico.".to_string());
    gate.status.changelog_url =
        Some("https://github.com/alikwelyn/desjanjador/releases".to_string());
    gate
}

/// Relatório de diagnóstico sintético para a prévia do painel.
pub fn preview_diagnostics(status: &StatusReport) -> DiagnosticsReport {
    let check = |id: &str, label: &str, ok: bool, detail: &str| fio_core::ipc::DiagnosticCheck {
        id: id.to_string(),
        label: label.to_string(),
        ok,
        detail: detail.to_string(),
    };
    DiagnosticsReport {
        generated_unix: 0,
        status: status.clone(),
        checks: vec![
            check("service", "Serviço do desjanjador", true, "respondendo"),
            check("pipe", "Canal IPC", true, "acl do usuário ok"),
            check("config", "Configuração", true, "config.toml válido"),
            check("profile", "Perfil importado", true, "alik-pc"),
            check("server", "Servidor", true, "203.0.113.10:51820"),
            check("handshake", "Handshake", true, "há 4 s"),
            check("update", "Atualização", false, "verificação pendente"),
        ],
        log_tail: Vec::new(),
        platform: fio_core::ipc::PlatformInfo::default(),
        notes: Vec::new(),
    }
}

/// Modelo de apresentação correspondente ao estado pedido.
pub fn preview_view(state: PreviewState) -> View {
    let (status, base_gate) = preview_status(state);
    let gate = if matches!(state, PreviewState::Update) {
        preview_update_gate()
    } else {
        base_gate
    };
    let diagnostics = if matches!(state, PreviewState::Diagnostics) {
        Some(preview_diagnostics(&status))
    } else {
        None
    };
    let body = if matches!(state, PreviewState::Diagnostics) {
        Body::Diagnostics
    } else {
        Body::Main
    };
    build(&ViewInput {
        status: &status,
        gate: &gate,
        body,
        diagnostics: diagnostics.as_ref(),
        diagnostics_error: None,
        notice: None,
    })
}

/// Gera o BMP (bytes) para o estado pedido, sem tocar no disco.
pub fn render_bmp(state: PreviewState, width: i32, height: i32) -> Result<Vec<u8>, PreviewError> {
    if width <= 0 || height <= 0 || width > 8192 || height > 8192 {
        return Err(PreviewError::InvalidSize { width, height });
    }
    let view = preview_view(state);
    render_view_bmp(&view, width, height)
}

/// Gera o BMP (bytes) a partir de um modelo já montado.
pub fn render_view_bmp(view: &View, width: i32, height: i32) -> Result<Vec<u8>, PreviewError> {
    if width <= 0 || height <= 0 || width > 8192 || height > 8192 {
        return Err(PreviewError::InvalidSize { width, height });
    }
    let metrics = Metrics::new(96);
    let fonts = Fonts::create(metrics).map_err(|_| PreviewError::Fonts)?;
    let layout = compute(width, height, view.banner.is_some(), view.body);

    // SAFETY: DC de memória compatível com a tela; não depende de janela. O
    // DIB é criado com `biHeight` negativo (linhas de cima para baixo), o que
    // casa com a ordem dos bytes devolvidos pelo GDI.
    unsafe {
        let dc: HDC = CreateCompatibleDC(std::ptr::null_mut());
        if dc.is_null() {
            return Err(PreviewError::NoDeviceContext);
        }

        let mut bmi = BITMAPINFO::default();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            biHeight: -height,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: (width as u32) * (height as u32) * 4,
            biXPelsPerMeter: 2835,
            biYPelsPerMeter: 2835,
            biClrUsed: 0,
            biClrImportant: 0,
        };
        let mut raw: *mut core::ffi::c_void = std::ptr::null_mut();
        let bitmap: HBITMAP =
            CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &mut raw, std::ptr::null_mut(), 0);
        if bitmap.is_null() || raw.is_null() {
            DeleteDC(dc);
            return Err(PreviewError::NoDib { width, height });
        }

        let previous = SelectObject(dc, bitmap as HGDIOBJ);
        let canvas = Canvas::new(dc);
        draw(
            &canvas,
            view,
            &layout,
            &fonts,
            metrics,
            PaintState::default(),
        );
        SelectObject(dc, previous);

        let len = (width as usize) * (height as usize) * 4;
        let mut pixels = std::slice::from_raw_parts(raw as *const u8, len).to_vec();
        // O BMP de 32 bpp é exibido como XRGB: alfa zero confunde alguns
        // visualizadores, então o alfa é normalizado para opaco.
        for alpha in pixels.chunks_exact_mut(4) {
            alpha[3] = 0xFF;
        }

        DeleteObject(bitmap as HGDIOBJ);
        DeleteDC(dc);

        encode_bmp(width, height, &pixels)
    }
}

/// Serializa pixels BGRA (linha de cima primeiro) em BMP de 32 bpp.
pub fn encode_bmp(width: i32, height: i32, bgra_top_down: &[u8]) -> Result<Vec<u8>, PreviewError> {
    if width <= 0 || height <= 0 {
        return Err(PreviewError::InvalidSize { width, height });
    }
    let stride = (width as usize) * 4;
    let pixel_bytes = stride
        .checked_mul(height as usize)
        .ok_or_else(|| PreviewError::Bmp("tamanho de imagem excede o limite".into()))?;
    if bgra_top_down.len() < pixel_bytes {
        return Err(PreviewError::Bmp(format!(
            "buffer de pixels tem {} bytes, esperado {pixel_bytes}",
            bgra_top_down.len()
        )));
    }
    let file_bytes = 54usize
        .checked_add(pixel_bytes)
        .ok_or_else(|| PreviewError::Bmp("tamanho de arquivo excede o limite".into()))?;
    let mut out = Vec::with_capacity(file_bytes);
    // BITMAPFILEHEADER (14 bytes).
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&(file_bytes as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());
    // BITMAPINFOHEADER (40 bytes).
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&BI_RGB.to_le_bytes());
    out.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    // Linhas de baixo para cima (convenção do BMP).
    for row in (0..height as usize).rev() {
        let start = row * stride;
        out.extend_from_slice(&bgra_top_down[start..start + stride]);
    }
    Ok(out)
}

/// Renderiza e grava o arquivo, criando o diretório se necessário.
pub fn render_to_file(
    path: &Path,
    state: PreviewState,
    width: i32,
    height: i32,
) -> Result<PreviewInfo, PreviewError> {
    let bytes = render_bmp(state, width, height)?;
    // Confere o cabeçalho antes de gravar: um BMP quebrado não serve de
    // inspeção visual.
    match bmp_header(&bytes) {
        Some((file_size, parsed_width, parsed_height, bits))
            if file_size as usize == bytes.len()
                && parsed_width == width
                && parsed_height == height
                && bits == 32 => {}
        _ => {
            return Err(PreviewError::Bmp(
                "cabeçalho do BMP gerado não confere".to_string(),
            ))
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|source| PreviewError::Io {
                path: parent.display().to_string(),
                source,
            })?;
        }
    }
    std::fs::write(path, &bytes).map_err(|source| PreviewError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(PreviewInfo {
        path: path.display().to_string(),
        width,
        height,
        bytes: bytes.len(),
    })
}

/// Lê campos do cabeçalho BMP (usado nos testes e no relatório).
pub fn bmp_header(bmp: &[u8]) -> Option<(u32, i32, i32, u16)> {
    if bmp.len() < 54 || &bmp[0..2] != b"BM" {
        return None;
    }
    let file_size = u32::from_le_bytes(bmp.get(2..6)?.try_into().ok()?);
    let width = i32::from_le_bytes(bmp.get(18..22)?.try_into().ok()?);
    let height = i32::from_le_bytes(bmp.get(22..26)?.try_into().ok()?);
    let bits = u16::from_le_bytes(bmp.get(28..30)?.try_into().ok()?);
    Some((file_size, width, height, bits))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bmp_tem_cabecalho_correto() {
        let width = 4;
        let height = 3;
        let pixels = vec![0x40u8; (width * height * 4) as usize];
        let bmp = encode_bmp(width, height, &pixels).expect("bmp");
        let (file_size, w, h, bits) = bmp_header(&bmp).expect("cabeçalho BM");
        assert_eq!(file_size as usize, bmp.len());
        assert_eq!(w, width);
        assert_eq!(h, height);
        assert_eq!(bits, 32);
        assert_eq!(bmp.len(), 54 + (width * height * 4) as usize);
    }

    #[test]
    fn bmp_inverte_as_linhas() {
        let width = 2;
        let height = 2;
        // Linha 0 (topo) com R=0x11, linha 1 com R=0x22 (BGRA).
        let mut pixels = Vec::new();
        pixels.extend_from_slice(&[0x00, 0x00, 0x11, 0xFF]);
        pixels.extend_from_slice(&[0x00, 0x00, 0x11, 0xFF]);
        pixels.extend_from_slice(&[0x00, 0x00, 0x22, 0xFF]);
        pixels.extend_from_slice(&[0x00, 0x00, 0x22, 0xFF]);
        let bmp = encode_bmp(width, height, &pixels).expect("bmp");
        // Primeira linha de pixels do arquivo (após 54 bytes) é a de baixo.
        assert_eq!(bmp[54 + 2], 0x22);
        // Última linha do arquivo é a de cima.
        let last = 54 + (width * height * 4) as usize - 2;
        assert_eq!(bmp[last], 0x11);
    }

    #[test]
    fn bmp_rejeita_buffer_curto() {
        let err = encode_bmp(10, 10, &[0u8; 8]).unwrap_err();
        assert!(matches!(err, PreviewError::Bmp(_)), "{err}");
        assert!(encode_bmp(0, 10, &[]).is_err());
    }

    #[test]
    fn previsao_de_cada_estado_monta() {
        for state in [
            PreviewState::Disconnected,
            PreviewState::Connected,
            PreviewState::Update,
            PreviewState::Error,
            PreviewState::Degraded,
            PreviewState::Busy,
            PreviewState::Diagnostics,
        ] {
            let view = preview_view(state);
            assert!(!view.state_label.is_empty());
            if state == PreviewState::Diagnostics {
                assert!(view.rows.is_empty());
                assert!(!view.checks.is_empty());
            } else {
                assert_eq!(view.rows.len(), 5);
            }
            if state == PreviewState::Update {
                assert!(view.banner.is_some());
                assert_eq!(view.primary.label, "Atualizar agora");
            }
        }
    }

    #[test]
    fn previsao_do_estado_connected_tem_rtt() {
        let view = preview_view(PreviewState::Connected);
        assert_eq!(view.rows[1].value, "245 ms");
        assert_eq!(view.state_label, "Conectado");
    }
}
