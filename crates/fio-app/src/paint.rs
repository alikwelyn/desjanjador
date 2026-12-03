//! Pintura da tela em GDI.
//!
//! O mesmo código desenha na janela (double buffering) e no DIB do
//! `--render-preview`: a diferença é só o `HDC` de destino. Todos os recursos
//! GDI são criados e destruídos dentro de cada função, sem estado global.

use std::ptr;

use windows_sys::Win32::Foundation::{RECT, SIZE};
use windows_sys::Win32::Graphics::Gdi::{
    CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, Ellipse, FillRect, GetStockObject,
    GetTextExtentPoint32W, LineTo, MoveToEx, RoundRect, SelectObject, SetBkMode, SetTextColor,
    DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, HBRUSH,
    HDC, HFONT, HGDIOBJ, NULL_BRUSH, NULL_PEN, PS_SOLID, TRANSPARENT,
};

use crate::layout::{Body, HitArea, Layout, Rect};
use crate::theme::{Color, Fonts, Metrics, Palette, PALETTE};
use crate::view::{Action, CheckView, Row, Tone, View};

/// Alinhamento horizontal do texto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    Left,
    Center,
    Right,
}

/// Estado de interação (hover/pressed) que não faz parte do modelo de dados.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PaintState {
    pub hover: Option<HitArea>,
    pub pressed: Option<HitArea>,
}

fn to_rect(rect: Rect) -> RECT {
    RECT {
        left: rect.left,
        top: rect.top,
        right: rect.right,
        bottom: rect.bottom,
    }
}

/// Fachada fina sobre um `HDC` para desenhar retângulos, textos e ícones.
pub struct Canvas {
    hdc: HDC,
}

impl Canvas {
    pub fn new(hdc: HDC) -> Self {
        Self { hdc }
    }

    /// Preenche um retângulo com cor sólida.
    pub fn fill_rect(&self, rect: Rect, color: Color) {
        if rect.is_empty() {
            return;
        }
        let r = to_rect(rect);
        // SAFETY: `self.hdc` é um DC válido durante toda a pintura; o pincel é
        // criado e destruído dentro da função e não fica selecionado no DC.
        unsafe {
            let brush: HBRUSH = CreateSolidBrush(color.colorref());
            if brush.is_null() {
                return;
            }
            FillRect(self.hdc, &r, brush);
            DeleteObject(brush as HGDIOBJ);
        }
    }

    /// Retângulo com cantos arredondados e preenchimento.
    pub fn fill_round(&self, rect: Rect, radius: i32, color: Color) {
        if rect.is_empty() {
            return;
        }
        // SAFETY: ver `fill_rect`; `RoundRect` recebe coordenadas válidas
        // (left <= right, top <= bottom) porque `Rect` é normalizado.
        unsafe {
            let brush: HBRUSH = CreateSolidBrush(color.colorref());
            if brush.is_null() {
                return;
            }
            let previous_brush = SelectObject(self.hdc, brush as HGDIOBJ);
            let pen = GetStockObject(NULL_PEN);
            let previous_pen = SelectObject(self.hdc, pen);
            RoundRect(
                self.hdc,
                rect.left,
                rect.top,
                rect.right,
                rect.bottom,
                radius,
                radius,
            );
            SelectObject(self.hdc, previous_pen);
            SelectObject(self.hdc, previous_brush);
            DeleteObject(brush as HGDIOBJ);
        }
    }

    /// Contorno de retângulo arredondado.
    pub fn stroke_round(&self, rect: Rect, radius: i32, color: Color, thickness: i32) {
        if rect.is_empty() {
            return;
        }
        // SAFETY: ver `fill_round`; o pincel é nulo (`NULL_BRUSH`) e a caneta é
        // destruída depois de devolvida a seleção anterior do DC.
        unsafe {
            let pen = CreatePen(PS_SOLID, thickness.max(1), color.colorref());
            if pen.is_null() {
                return;
            }
            let brush = GetStockObject(NULL_BRUSH);
            let previous_brush = SelectObject(self.hdc, brush);
            let previous_pen = SelectObject(self.hdc, pen as HGDIOBJ);
            RoundRect(
                self.hdc,
                rect.left,
                rect.top,
                rect.right,
                rect.bottom,
                radius,
                radius,
            );
            SelectObject(self.hdc, previous_pen);
            SelectObject(self.hdc, previous_brush);
            DeleteObject(pen as HGDIOBJ);
        }
    }

    /// Linha horizontal de `thickness` pixels.
    pub fn hline(&self, rect: Rect, y: i32, color: Color, thickness: i32) {
        self.fill_rect(
            Rect::new(rect.left, y, rect.right, y + thickness.max(1)),
            color,
        );
    }

    /// Círculo preenchido centrado em (`cx`, `cy`).
    pub fn circle(&self, cx: i32, cy: i32, diameter: i32, color: Color) {
        let r = diameter.max(2) / 2;
        // SAFETY: ver `fill_rect`; `Ellipse` usa o pincel selecionado e a caneta
        // nula, ambos restaurados antes de destruir o pincel.
        unsafe {
            let brush: HBRUSH = CreateSolidBrush(color.colorref());
            if brush.is_null() {
                return;
            }
            let previous_brush = SelectObject(self.hdc, brush as HGDIOBJ);
            let previous_pen = SelectObject(self.hdc, GetStockObject(NULL_PEN));
            Ellipse(self.hdc, cx - r, cy - r, cx + r, cy + r);
            SelectObject(self.hdc, previous_pen);
            SelectObject(self.hdc, previous_brush);
            DeleteObject(brush as HGDIOBJ);
        }
    }

    /// Losango (usado no "ponto" do logo).
    pub fn diamond(&self, cx: i32, cy: i32, size: i32, color: Color) {
        let half = (size / 2).max(1);
        // SAFETY: ver `fill_rect`; a caneta e o pincel são restaurados antes de
        // serem destruídos.
        unsafe {
            let brush: HBRUSH = CreateSolidBrush(color.colorref());
            if brush.is_null() {
                return;
            }
            let previous_brush = SelectObject(self.hdc, brush as HGDIOBJ);
            let previous_pen = SelectObject(self.hdc, GetStockObject(NULL_PEN));
            // Losango desenhado como quatro retângulos decrescentes: evita
            // depender de `Polygon` e fica nítido em DPI baixo.
            for i in 0..half {
                let w = (half - i) * 2;
                let left = cx - w / 2;
                FillRect(
                    self.hdc,
                    &RECT {
                        left,
                        top: cy - half + i,
                        right: left + w,
                        bottom: cy - half + i + 1,
                    },
                    brush,
                );
                let bottom = cy + half - i;
                FillRect(
                    self.hdc,
                    &RECT {
                        left: cx - w / 2,
                        top: bottom - 1,
                        right: cx - w / 2 + w,
                        bottom,
                    },
                    brush,
                );
            }
            SelectObject(self.hdc, previous_pen);
            SelectObject(self.hdc, previous_brush);
            DeleteObject(brush as HGDIOBJ);
        }
    }

    /// Traço simples entre dois pontos.
    pub fn line(&self, x1: i32, y1: i32, x2: i32, y2: i32, color: Color, thickness: i32) {
        // SAFETY: ver `stroke_round`; a caneta é local e a seleção anterior é
        // restaurada antes de destruí-la.
        unsafe {
            let pen = CreatePen(PS_SOLID, thickness.max(1), color.colorref());
            if pen.is_null() {
                return;
            }
            let previous_pen = SelectObject(self.hdc, pen as HGDIOBJ);
            MoveToEx(self.hdc, x1, y1, ptr::null_mut());
            LineTo(self.hdc, x2, y2);
            SelectObject(self.hdc, previous_pen);
            DeleteObject(pen as HGDIOBJ);
        }
    }

    /// Desenha texto em um retângulo, com alinhamento e corte por reticências.
    pub fn text(&self, text: &str, rect: Rect, font: HFONT, color: Color, align: Align) {
        if text.is_empty() || rect.is_empty() {
            return;
        }
        let wide: Vec<u16> = text.encode_utf16().collect();
        let mut area = to_rect(rect);
        let flags = DT_SINGLELINE
            | DT_VCENTER
            | DT_NOPREFIX
            | DT_END_ELLIPSIS
            | match align {
                Align::Left => DT_LEFT,
                Align::Center => DT_CENTER,
                Align::Right => DT_RIGHT,
            };
        // SAFETY: `wide` vive até o fim da chamada; o DC é válido; a fonte é
        // selecionada e a anterior restaurada antes de retornar.
        unsafe {
            let previous_font = SelectObject(self.hdc, font as HGDIOBJ);
            SetBkMode(self.hdc, TRANSPARENT as i32);
            SetTextColor(self.hdc, color.colorref());
            DrawTextW(self.hdc, wide.as_ptr(), wide.len() as i32, &mut area, flags);
            SelectObject(self.hdc, previous_font);
        }
    }

    /// Largura, em pixels, de um texto na fonte indicada.
    pub fn measure(&self, text: &str, font: HFONT) -> i32 {
        if text.is_empty() {
            return 0;
        }
        let wide: Vec<u16> = text.encode_utf16().collect();
        let mut size = SIZE { cx: 0, cy: 0 };
        // SAFETY: ver `text`; `size` é uma variável local inicializada.
        unsafe {
            let previous_font = SelectObject(self.hdc, font as HGDIOBJ);
            GetTextExtentPoint32W(self.hdc, wide.as_ptr(), wide.len() as i32, &mut size);
            SelectObject(self.hdc, previous_font);
        }
        size.cx
    }

    /// Marca de "certo" ou "errado" desenhada com traços (sem depender de
    /// glifos de emoji, que faltam em algumas instalações).
    pub fn check_mark(&self, rect: Rect, ok: bool, color: Color) {
        let cx = rect.center_x();
        let cy = rect.center_y();
        let s = (rect.height() / 6).max(2);
        if ok {
            self.line(cx - 2 * s, cy, cx - s / 2, cy + 2 * s, color, s / 2 + 1);
            self.line(
                cx - s / 2,
                cy + 2 * s,
                cx + 2 * s + 1,
                cy - 2 * s,
                color,
                s / 2 + 1,
            );
        } else {
            self.line(
                cx - 2 * s,
                cy - 2 * s,
                cx + 2 * s,
                cy + 2 * s,
                color,
                s / 2 + 1,
            );
            self.line(
                cx + 2 * s,
                cy - 2 * s,
                cx - 2 * s,
                cy + 2 * s,
                color,
                s / 2 + 1,
            );
        }
    }
}

fn tone_color(tone: Tone) -> Option<Color> {
    match tone {
        Tone::Ok => Some(PALETTE.green),
        Tone::Warn => Some(PALETTE.amber),
        Tone::Bad => Some(PALETTE.red),
        Tone::Neutral => None,
    }
}

fn button_colors(action: Action) -> (Color, Color, Color, Color) {
    match action {
        Action::Update => (
            PALETTE.amber,
            PALETTE.amber.blend(PALETTE.text, 0.22),
            PALETTE.amber.blend(PALETTE.bg, 0.28),
            PALETTE.bg,
        ),
        Action::Disconnect | Action::Back => (
            PALETTE.panel_alt,
            PALETTE.panel_alt.blend(PALETTE.text, 0.10),
            PALETTE.panel_alt.blend(PALETTE.bg, 0.35),
            PALETTE.text,
        ),
        _ => (
            PALETTE.button,
            PALETTE.button_hover,
            PALETTE.button_pressed,
            PALETTE.button_text,
        ),
    }
}

fn draw_button(
    canvas: &Canvas,
    rect: Rect,
    label: &str,
    action: Action,
    enabled: bool,
    hovered: bool,
    pressed: bool,
    fonts: &Fonts,
    metrics: Metrics,
) {
    let radius = metrics.s(12);
    if !enabled {
        canvas.fill_round(rect, radius, PALETTE.button_disabled);
        canvas.stroke_round(rect, radius, PALETTE.border, metrics.s(1));
        canvas.text(
            label,
            rect,
            fonts.button,
            PALETTE.button_text_disabled,
            Align::Center,
        );
        return;
    }
    let (base, hover, pressed_color, text) = button_colors(action);
    let background = if pressed {
        pressed_color
    } else if hovered {
        hover
    } else {
        base
    };
    let is_flat = matches!(action, Action::Disconnect | Action::Back);
    canvas.fill_round(rect, radius, background);
    if is_flat {
        canvas.stroke_round(
            rect,
            radius,
            PALETTE
                .border
                .blend(PALETTE.text, if hovered { 0.18 } else { 0.0 }),
            metrics.s(1),
        );
    }
    canvas.text(label, rect, fonts.button, text, Align::Center);
}

fn draw_banner(canvas: &Canvas, view: &View, layout: &Layout, fonts: &Fonts, metrics: Metrics) {
    let (Some(banner_layout), Some(banner)) = (layout.banner.as_ref(), view.banner.as_ref()) else {
        return;
    };
    let outer = banner_layout.rect;
    let radius = metrics.s(10);
    let (background, border, title_color) = match banner.tone {
        Tone::Bad => (
            PALETTE.banner_danger_bg,
            PALETTE.banner_danger_border,
            PALETTE.red,
        ),
        Tone::Neutral => (PALETTE.panel, PALETTE.border, PALETTE.text_dim),
        _ => (PALETTE.banner_bg, PALETTE.banner_border, PALETTE.amber),
    };
    canvas.fill_round(outer, radius, background);
    canvas.stroke_round(outer, radius, border, metrics.s(1));

    // Ícone à esquerda: losango de atenção.
    let icon_size = metrics.s(10);
    canvas.diamond(
        outer.left + metrics.s(16),
        outer.center_y(),
        icon_size,
        title_color,
    );

    let text_left = outer.left + metrics.s(30);
    let link_w = if banner.link { metrics.s(84) } else { 0 };
    let title_rect = Rect::new(
        text_left,
        banner_layout.title.top,
        outer.right - metrics.s(12) - link_w,
        banner_layout.title.bottom,
    );
    let detail_rect = Rect::new(
        text_left,
        banner_layout.detail.top,
        outer.right - metrics.s(12) - link_w,
        banner_layout.detail.bottom,
    );
    canvas.text(
        &banner.title,
        title_rect,
        fonts.banner,
        title_color,
        Align::Left,
    );
    canvas.text(
        &banner.detail,
        detail_rect,
        fonts.banner_detail,
        PALETTE.text_dim,
        Align::Left,
    );
    if banner.link {
        if let Some(link) = layout.banner.as_ref().and_then(|b| b.link) {
            canvas.text(
                "Ver notas →",
                link,
                fonts.banner_detail,
                PALETTE.blue,
                Align::Right,
            );
        }
    }
}

fn draw_logo(canvas: &Canvas, view: &View, layout: &Layout, fonts: &Fonts) {
    let base = view.title.trim_end_matches('.').to_string();
    canvas.text(&base, layout.title, fonts.logo, PALETTE.text, Align::Left);
    let width = canvas.measure(&base, fonts.logo);
    let dot = Rect::new(
        layout.title.left + width,
        layout.title.top,
        layout.title.right,
        layout.title.bottom,
    );
    canvas.text(".", dot, fonts.logo, view.accent, Align::Left);
    canvas.text(
        &view.tagline,
        layout.tagline,
        fonts.tagline,
        PALETTE.text_faint,
        Align::Left,
    );
}

fn draw_rows(canvas: &Canvas, rows: &[Row], layout: &Layout, fonts: &Fonts, metrics: Metrics) {
    let radius = metrics.s(10);
    canvas.fill_round(layout.rows_panel, radius, PALETTE.panel);
    canvas.stroke_round(layout.rows_panel, radius, PALETTE.border, metrics.s(1));
    for (row, rect) in rows.iter().zip(layout.rows.iter()) {
        canvas.text(
            &row.label,
            Rect::new(
                rect.left,
                rect.top,
                rect.left + rect.width() / 2,
                rect.bottom,
            ),
            fonts.body,
            PALETTE.text_dim,
            Align::Left,
        );
        let value_width = canvas.measure(&row.value, fonts.body_strong);
        let dot_x = rect.right - value_width - metrics.s(14);
        if let Some(color) = tone_color(row.tone) {
            canvas.circle(dot_x, rect.center_y(), metrics.s(7), color);
        }
        canvas.text(
            &row.value,
            *rect,
            fonts.body_strong,
            PALETTE.text,
            Align::Right,
        );
    }
}

fn draw_checks(
    canvas: &Canvas,
    checks: &[CheckView],
    layout: &Layout,
    fonts: &Fonts,
    metrics: Metrics,
) {
    let radius = metrics.s(10);
    if !layout.rows_panel.is_empty() {
        canvas.fill_round(layout.rows_panel, radius, PALETTE.panel);
        canvas.stroke_round(layout.rows_panel, radius, PALETTE.border, metrics.s(1));
    }
    for (check, rect) in checks.iter().zip(layout.checks.iter()) {
        let dot = Rect::new(
            rect.left,
            rect.center_y() - metrics.s(8),
            rect.left + metrics.s(16),
            rect.center_y() + metrics.s(8),
        );
        let color = if check.ok {
            PALETTE.green.blend(PALETTE.bg, 0.55)
        } else {
            PALETTE.red.blend(PALETTE.bg, 0.55)
        };
        canvas.circle(dot.center_x(), dot.center_y(), metrics.s(16), color);
        canvas.check_mark(dot, check.ok, PALETTE.bg);
        let label_right = rect.left + (rect.width() * 55 / 100);
        canvas.text(
            &check.label,
            Rect::new(
                rect.left + metrics.s(24),
                rect.top,
                label_right,
                rect.bottom,
            ),
            fonts.body_strong,
            PALETTE.text,
            Align::Left,
        );
        canvas.text(
            &check.detail,
            Rect::new(
                label_right + metrics.s(4),
                rect.top,
                rect.right,
                rect.bottom,
            ),
            fonts.small,
            if check.ok {
                PALETTE.text_dim
            } else {
                PALETTE.red
            },
            Align::Left,
        );
    }
}

fn draw_footer(canvas: &Canvas, view: &View, layout: &Layout, fonts: &Fonts) {
    canvas.text(
        &view.footer,
        layout.footer,
        fonts.footer,
        PALETTE.text_faint,
        Align::Left,
    );
    if view.dry_run {
        if let Some(chip) = layout.dry_run {
            canvas.text(
                crate::view::DRY_RUN_LABEL,
                chip,
                fonts.footer,
                PALETTE.amber,
                Align::Right,
            );
        }
    }
    // Com banner de atualização o espaço livre encolhe: não desenhar texto que
    // ficaria cortado pelo botão principal (bug visual visto na captura real).
    let notice_fits = layout.notice.height() >= 12;
    if let Some(notice) = view.notice.as_ref().filter(|_| notice_fits) {
        canvas.text(
            notice,
            layout.notice,
            fonts.small,
            PALETTE.text_dim,
            Align::Left,
        );
    } else if let Some(note) = view.diagnostics_note.as_ref().filter(|_| notice_fits) {
        canvas.text(
            note,
            layout.notice,
            fonts.small,
            PALETTE.text_faint,
            Align::Left,
        );
    }
}

/// Desenha a tela inteira.
pub fn draw(
    canvas: &Canvas,
    view: &View,
    layout: &Layout,
    fonts: &Fonts,
    metrics: Metrics,
    state: PaintState,
) {
    // Validação de encaixe em builds de debug: nada fora da janela e o botão
    // nunca por cima do rodapé.
    debug_assert!(
        layout.primary.is_inside(layout.width, layout.height),
        "botão principal fora da janela"
    );
    debug_assert!(
        !layout.primary.overlaps(layout.footer),
        "botão principal sobre o rodapé"
    );
    debug_assert!(
        !layout.rows_panel.overlaps(layout.primary),
        "linhas de status sobre o botão"
    );

    let palette: Palette = PALETTE;
    canvas.fill_rect(
        Rect::from_xywh(0, 0, layout.width, layout.height),
        palette.bg,
    );

    draw_banner(canvas, view, layout, fonts, metrics);

    if view.body == Body::Main {
        draw_logo(canvas, view, layout, fonts);
        canvas.text(
            &view.state_label,
            layout.state,
            fonts.state,
            view.accent,
            Align::Left,
        );
        canvas.text(
            &view.state_subtitle,
            layout.subtitle,
            fonts.subtitle,
            PALETTE.text_dim,
            Align::Left,
        );
        canvas.hline(
            layout.separator,
            layout.separator.top,
            PALETTE.separator,
            metrics.s(1),
        );
        draw_rows(canvas, &view.rows, layout, fonts, metrics);
    } else {
        canvas.text(
            "Diagnóstico",
            layout.title,
            fonts.state,
            PALETTE.text,
            Align::Left,
        );
        canvas.text(
            "Verificações do serviço, da rede e da atualização",
            layout.tagline,
            fonts.subtitle,
            PALETTE.text_dim,
            Align::Left,
        );
        canvas.hline(
            layout.separator,
            layout.separator.top,
            PALETTE.separator,
            metrics.s(1),
        );
        if !view.checks.is_empty() {
            draw_checks(canvas, &view.checks, layout, fonts, metrics);
        }
    }

    draw_button(
        canvas,
        layout.primary,
        &view.primary.label,
        view.primary.action,
        view.primary.enabled,
        state.hover == Some(HitArea::Primary),
        state.pressed == Some(HitArea::Primary),
        fonts,
        metrics,
    );
    if let (Some(rect), Some(button)) = (layout.secondary, view.secondary.as_ref()) {
        draw_button(
            canvas,
            rect,
            &button.label,
            button.action,
            button.enabled,
            state.hover == Some(HitArea::Secondary),
            state.pressed == Some(HitArea::Secondary),
            fonts,
            metrics,
        );
    }

    draw_footer(canvas, view, layout, fonts);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alinhamentos_mapeiam_flags() {
        assert_ne!(DT_LEFT, DT_RIGHT);
        assert_ne!(DT_RIGHT, DT_CENTER);
    }

    #[test]
    fn botoes_tem_cores_diferentes_por_acao() {
        let (connect, _, _, _) = button_colors(Action::Connect);
        let (update, _, _, _) = button_colors(Action::Update);
        let (disconnect, _, _, _) = button_colors(Action::Disconnect);
        assert_ne!(connect, update);
        assert_ne!(connect, disconnect);
    }

    #[test]
    fn tons_neutros_nao_desenham_ponto() {
        assert!(tone_color(Tone::Neutral).is_none());
        assert!(tone_color(Tone::Ok).is_some());
    }

    #[test]
    fn paint_state_padrao_sem_interacao() {
        let state = PaintState::default();
        assert_eq!(state.hover, None);
        assert_eq!(state.pressed, None);
    }
}
