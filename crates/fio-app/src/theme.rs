//! Tema visual do desjanjador: cores, fontes e métricas.
//!
//! Todas as medidas são **unidades lógicas de 96 DPI**; [`Metrics::s`] converte
//! para pixels físicos com o fator de DPI da janela. A interface inteira é
//! desenhada à mão em GDI (sem controles comuns), então este módulo é a fonte
//! única de verdade do visual.

use windows_sys::Win32::Foundation::COLORREF;
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, CreateFontW, DeleteDC, DeleteObject, GetTextFaceW, SelectObject,
    ANTIALIASED_QUALITY, DEFAULT_CHARSET, FW_NORMAL, FW_SEMIBOLD, HDC, HFONT, HGDIOBJ,
};

use fio_core::state::ConnectionState;

/// Erros de tema (criação de recursos GDI).
#[derive(Debug, thiserror::Error)]
pub enum ThemeError {
    /// Nenhuma fonte pôde ser criada.
    #[error("não foi possível criar as fontes da interface")]
    Font,
}

/// Cor 0xRRGGBB convertida para `COLORREF` (`0x00BBGGRR`).
pub const fn colorref(rgb: u32) -> COLORREF {
    let r = rgb & 0x00FF_0000;
    let g = rgb & 0x0000_FF00;
    let b = rgb & 0x0000_00FF;
    (r >> 16) | g | (b << 16)
}

/// Cor independente de API (guardada como 0xRRGGBB).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Color(u32);

impl Color {
    pub const fn rgb(value: u32) -> Self {
        Self(value)
    }

    /// Valor no formato aceito pelo GDI.
    pub const fn colorref(self) -> COLORREF {
        colorref(self.0)
    }

    /// Mistura linear com outra cor (`t` de 0.0 a 1.0), para hover/pressed.
    pub fn blend(self, other: Color, t: f32) -> Color {
        let t = t.clamp(0.0, 1.0);
        let mix = |a: u32, b: u32| -> u32 {
            let a = (a & 0xFF) as f32;
            let b = (b & 0xFF) as f32;
            (a + (b - a) * t).round().clamp(0.0, 255.0) as u32
        };
        Color::rgb(
            (mix(self.0 >> 16, other.0 >> 16) << 16)
                | (mix(self.0 >> 8, other.0 >> 8) << 8)
                | mix(self.0, other.0),
        )
    }
}

/// Paleta do tema escuro.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Color,
    pub panel: Color,
    pub panel_alt: Color,
    pub border: Color,
    pub separator: Color,
    pub text: Color,
    pub text_dim: Color,
    pub text_faint: Color,
    pub button: Color,
    pub button_hover: Color,
    pub button_pressed: Color,
    pub button_disabled: Color,
    pub button_text: Color,
    pub button_text_disabled: Color,
    pub green: Color,
    pub amber: Color,
    pub red: Color,
    pub blue: Color,
    pub banner_bg: Color,
    pub banner_danger_bg: Color,
    pub banner_border: Color,
    pub banner_danger_border: Color,
}

/// Paleta única do aplicativo.
pub const PALETTE: Palette = Palette {
    bg: Color::rgb(0x0B0F14),
    panel: Color::rgb(0x121820),
    panel_alt: Color::rgb(0x1A222C),
    border: Color::rgb(0x232E3A),
    separator: Color::rgb(0x1C2530),
    text: Color::rgb(0xE6EDF3),
    text_dim: Color::rgb(0x93A1B1),
    text_faint: Color::rgb(0x63707E),
    button: Color::rgb(0x2F6FEB),
    button_hover: Color::rgb(0x4A83F2),
    button_pressed: Color::rgb(0x2559BF),
    button_disabled: Color::rgb(0x1B2430),
    button_text: Color::rgb(0xFFFFFF),
    button_text_disabled: Color::rgb(0x5A6674),
    green: Color::rgb(0x3FB950),
    amber: Color::rgb(0xD29922),
    red: Color::rgb(0xF85149),
    blue: Color::rgb(0x58A6FF),
    banner_bg: Color::rgb(0x241D0C),
    banner_danger_bg: Color::rgb(0x2A1414),
    banner_border: Color::rgb(0x6C5310),
    banner_danger_border: Color::rgb(0x7A2A22),
};

/// Cor de destaque do estado atual.
pub fn accent_for_state(state: ConnectionState, blocking_update: bool) -> Color {
    if blocking_update {
        return PALETTE.amber;
    }
    match state {
        ConnectionState::Connected => PALETTE.green,
        ConnectionState::Degraded => PALETTE.amber,
        ConnectionState::Error => PALETTE.red,
        ConnectionState::UpdateRequired => PALETTE.amber,
        ConnectionState::Preparing
        | ConnectionState::Connecting
        | ConnectionState::Disconnecting
        | ConnectionState::Recovering => PALETTE.blue,
        ConnectionState::Disconnected => PALETTE.text,
    }
}

/// Métricas de escala (DPI).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Metrics {
    scale: f32,
}

impl Metrics {
    /// Fator de DPI; 96 DPI = 1.0.
    pub fn new(dpi: u32) -> Self {
        let dpi = dpi.clamp(96, 480);
        Self {
            scale: dpi as f32 / 96.0,
        }
    }

    /// Aplica a escala a uma medida lógica.
    pub fn s(&self, value: i32) -> i32 {
        (value as f32 * self.scale).round() as i32
    }
}

/// Fontes da interface, criadas uma vez por DPI.
#[derive(Debug)]
pub struct Fonts {
    pub logo: HFONT,
    pub tagline: HFONT,
    pub state: HFONT,
    pub subtitle: HFONT,
    pub body: HFONT,
    pub body_strong: HFONT,
    pub button: HFONT,
    pub footer: HFONT,
    pub banner: HFONT,
    pub banner_detail: HFONT,
    pub small: HFONT,
    pub face: String,
}

/// Famílias preferidas, em ordem de preferência.
const PREFERRED_FACES: [&str; 4] = [
    "Segoe UI Variable Text",
    "Segoe UI Variable",
    "Segoe UI",
    "Tahoma",
];

fn wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Cria uma fonte com a face pedida.
///
/// # Safety
/// `face` precisa ser uma string UTF-16 terminada em NUL, válida durante a
/// chamada (o GDI não guarda o ponteiro).
unsafe fn create_font(height: i32, weight: u32, face: &[u16], quality: u8) -> HFONT {
    // SAFETY: `face` é UTF-16 terminada em NUL e válida durante a chamada (o
    // GDI copia o nome); o handle devolvido é destruído pelo chamador.
    unsafe {
        CreateFontW(
            -height.max(1),
            0,
            0,
            0,
            weight as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            0,
            0,
            quality as u32,
            0,
            face.as_ptr(),
        )
    }
}

/// Descobre qual família de fontes a máquina realmente entrega.
///
/// O mapeador do GDI substitui famílias ausentes sem erro, então criamos uma
/// fonte de teste, perguntamos o nome efetivo com `GetTextFaceW` e só aceitamos
/// a família cujo nome foi preservado.
fn resolve_face() -> String {
    // SAFETY: DC de memória sem bitmap (só para consultar a face) e objetos GDI
    // criados/selecionados/liberados nesta mesma função, sempre restaurando o
    // objeto anterior antes de destruir o novo.
    unsafe {
        let dc: HDC = CreateCompatibleDC(std::ptr::null_mut());
        if dc.is_null() {
            return "Segoe UI".to_string();
        }
        let mut resolved: Option<String> = None;
        for candidate in PREFERRED_FACES {
            let face = wide_null(candidate);
            let font = create_font(12, FW_NORMAL, &face, ANTIALIASED_QUALITY);
            if font.is_null() {
                continue;
            }
            let previous = SelectObject(dc, font as HGDIOBJ);
            let mut buffer = [0u16; 96];
            let written = GetTextFaceW(dc, buffer.len() as i32, buffer.as_mut_ptr());
            SelectObject(dc, previous);
            DeleteObject(font as HGDIOBJ);
            if written > 1 {
                let got = String::from_utf16_lossy(&buffer[..(written as usize - 1)]);
                if got.eq_ignore_ascii_case(candidate) {
                    resolved = Some(candidate.to_string());
                    break;
                }
            }
        }
        DeleteDC(dc);
        resolved.unwrap_or_else(|| "Segoe UI".to_string())
    }
}

impl Fonts {
    /// Cria o jogo de fontes para a escala informada.
    pub fn create(metrics: Metrics) -> Result<Self, ThemeError> {
        let face = resolve_face();
        let face_w = wide_null(&face);
        // Texto pequeno usa ClearType (melhor em tela); tamanhos médios ficam
        // com antialiasing em tons de cinza, que também fica bom no BMP de
        // pré-visualização.
        let quality = ANTIALIASED_QUALITY;

        // SAFETY: `face_w` é UTF-16 terminado em NUL e vive até o fim da função;
        // CreateFontW não retém o ponteiro.
        let make = |size: i32, weight: u32| unsafe {
            create_font(metrics.s(size), weight, &face_w, quality)
        };

        let logo = make(30, FW_SEMIBOLD);
        let tagline = make(12, FW_NORMAL);
        let state = make(22, FW_SEMIBOLD);
        let subtitle = make(13, FW_NORMAL);
        let body = make(13, FW_NORMAL);
        let body_strong = make(13, FW_SEMIBOLD);
        let button = make(15, FW_SEMIBOLD);
        let footer = make(11, FW_NORMAL);
        let banner = make(12, FW_SEMIBOLD);
        let banner_detail = make(11, FW_NORMAL);
        let small = make(11, FW_NORMAL);

        if [
            logo,
            tagline,
            state,
            subtitle,
            body,
            body_strong,
            button,
            footer,
        ]
        .iter()
        .any(|h| h.is_null())
        {
            let mut fonts = Self {
                logo,
                tagline,
                state,
                subtitle,
                body,
                body_strong,
                button,
                footer,
                banner,
                banner_detail,
                small,
                face,
            };
            fonts.destroy();
            return Err(ThemeError::Font);
        }

        Ok(Self {
            logo,
            tagline,
            state,
            subtitle,
            body,
            body_strong,
            button,
            footer,
            banner,
            banner_detail,
            small,
            face,
        })
    }

    /// Nome real da família usada (para o diagnóstico).
    pub fn face(&self) -> &str {
        &self.face
    }

    fn destroy(&mut self) {
        for font in [
            self.logo,
            self.tagline,
            self.state,
            self.subtitle,
            self.body,
            self.body_strong,
            self.button,
            self.footer,
            self.banner,
            self.banner_detail,
            self.small,
        ] {
            if !font.is_null() {
                // SAFETY: cada HFONT é criado em `create` e liberado uma única
                // vez aqui; nenhum deles está selecionado em DC neste ponto.
                unsafe {
                    DeleteObject(font as HGDIOBJ);
                }
            }
        }
        self.logo = std::ptr::null_mut();
        self.tagline = std::ptr::null_mut();
        self.state = std::ptr::null_mut();
        self.subtitle = std::ptr::null_mut();
        self.body = std::ptr::null_mut();
        self.body_strong = std::ptr::null_mut();
        self.button = std::ptr::null_mut();
        self.footer = std::ptr::null_mut();
        self.banner = std::ptr::null_mut();
        self.banner_detail = std::ptr::null_mut();
        self.small = std::ptr::null_mut();
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        self.destroy();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colorref_troca_r_e_b() {
        // 0x112233 => R=0x11 G=0x22 B=0x33 => COLORREF 0x00332211
        assert_eq!(colorref(0x112233), 0x00332211);
        assert_eq!(Color::rgb(0x112233).colorref(), 0x00332211);
    }

    #[test]
    fn blend_vai_de_uma_cor_para_outra() {
        let a = Color::rgb(0x000000);
        let b = Color::rgb(0xFFFFFF);
        assert_eq!(a.blend(b, 0.0), Color::rgb(0x000000));
        assert_eq!(a.blend(b, 1.0), Color::rgb(0xFFFFFF));
        assert_eq!(a.blend(b, 0.5), Color::rgb(0x808080));
    }

    #[test]
    fn destaque_por_estado() {
        assert_eq!(
            accent_for_state(ConnectionState::Connected, false),
            PALETTE.green
        );
        assert_eq!(accent_for_state(ConnectionState::Error, false), PALETTE.red);
        assert_eq!(
            accent_for_state(ConnectionState::Disconnected, false),
            PALETTE.text
        );
        // Atualização obrigatória domina a cor, independentemente do estado.
        assert_eq!(
            accent_for_state(ConnectionState::Connected, true),
            PALETTE.amber
        );
    }

    #[test]
    fn metrica_escala_por_dpi() {
        let m = Metrics::new(96);
        assert_eq!(m.s(24), 24);
        let m = Metrics::new(144);
        assert_eq!(m.s(24), 36);
        // DPI inválido é preso na faixa útil.
        assert_eq!(Metrics::new(0).s(10), 10);
    }
}
