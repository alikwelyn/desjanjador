//! Geometria da tela única.
//!
//! Todo o layout é calculado em coordenadas físicas a partir de medidas
//! lógicas multiplicadas pela escala de DPI. As funções aqui são puras, o que
//! permite testar o encaixe (nada fora da janela, botão sem colidir com o
//! rodapé) sem abrir janela nenhuma.

/// Retângulo em pixels físicos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    pub const fn new(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    pub const fn from_xywh(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self {
            left: x,
            top: y,
            right: x + w,
            bottom: y + h,
        }
    }

    pub const fn width(self) -> i32 {
        self.right - self.left
    }

    pub const fn height(self) -> i32 {
        self.bottom - self.top
    }

    pub const fn is_empty(self) -> bool {
        self.width() <= 0 || self.height() <= 0
    }

    /// Ponto dentro do retângulo?
    pub const fn contains(self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }

    /// Encolhe (ou cresce, com valor negativo) em todos os lados.
    pub const fn deflate(self, amount: i32) -> Self {
        Self {
            left: self.left + amount,
            top: self.top + amount,
            right: self.right - amount,
            bottom: self.bottom - amount,
        }
    }

    /// Dois retângulos se sobrepõem? Retângulo vazio nunca colide.
    pub const fn overlaps(self, other: Rect) -> bool {
        !self.is_empty()
            && !other.is_empty()
            && self.left < other.right
            && other.left < self.right
            && self.top < other.bottom
            && other.top < self.bottom
    }

    /// Está inteiramente dentro de uma área `width` x `height`?
    pub const fn is_inside(self, width: i32, height: i32) -> bool {
        self.left >= 0
            && self.top >= 0
            && self.right <= width
            && self.bottom <= height
            && !self.is_empty()
    }

    pub const fn center_y(self) -> i32 {
        self.top + self.height() / 2
    }

    pub const fn center_x(self) -> i32 {
        self.left + self.width() / 2
    }
}

/// O que a janela está mostrando.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    /// Tela principal (estado + botão).
    Main,
    /// Painel de diagnóstico.
    Diagnostics,
}

/// Faixa de atualização obrigatória no topo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BannerLayout {
    pub rect: Rect,
    pub title: Rect,
    pub detail: Rect,
    /// Área clicável de "Ver notas" (opcional).
    pub link: Option<Rect>,
}

/// Todos os retângulos de uma pintura, mais os alvos de clique.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub width: i32,
    pub height: i32,
    pub body: Body,
    pub banner: Option<BannerLayout>,
    pub title: Rect,
    pub tagline: Rect,
    pub state: Rect,
    pub subtitle: Rect,
    pub separator: Rect,
    pub rows_panel: Rect,
    pub rows: Vec<Rect>,
    pub checks: Vec<Rect>,
    pub primary: Rect,
    pub secondary: Option<Rect>,
    /// Faixa livre entre o conteúdo e os botões, usada para mensagens curtas.
    pub notice: Rect,
    pub footer: Rect,
    pub dry_run: Option<Rect>,
}

impl Layout {
    /// Retângulos que podem receber clique.
    pub fn clickable(&self) -> impl Iterator<Item = (Rect, HitArea)> + '_ {
        let link = self
            .banner
            .as_ref()
            .and_then(|b| b.link)
            .map(|r| (r, HitArea::BannerLink));
        let secondary = self.secondary.map(|r| (r, HitArea::Secondary));
        std::iter::once((self.primary, HitArea::Primary))
            .chain(secondary)
            .chain(link)
    }
}

/// Alvo de interação.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitArea {
    Primary,
    Secondary,
    BannerLink,
    None,
}

const PAD: i32 = 24;
const FOOTER_H: i32 = 16;
const BOTTOM_MARGIN: i32 = 18;
const PRIMARY_H: i32 = 56;
const SECONDARY_H: i32 = 44;

fn footer_rect(width: i32, height: i32) -> Rect {
    let bottom = height - BOTTOM_MARGIN;
    Rect::new(PAD, bottom - FOOTER_H, width - PAD, bottom)
}

/// Calcula o layout da tela.
///
/// `banner` reserva a faixa superior da atualização obrigatória; nesse caso o
/// restante do conteúdo é compactado para caber sem sobreposição.
pub fn compute(width: i32, height: i32, banner: bool, body: Body) -> Layout {
    let width = width.max(320);
    let height = height.max(280);
    let footer = footer_rect(width, height);
    let content_right = width - PAD;

    let mut banner_layout = None;
    let mut y = 16;
    if banner {
        // Faixa de duas linhas: título (12 px) e detalhe (11 px).
        let rect = Rect::from_xywh(16, 10, width - 32, 48);
        let inner = rect.deflate(10);
        let link_w = 84;
        banner_layout = Some(BannerLayout {
            rect,
            title: Rect::new(inner.left, inner.top, inner.right - link_w, inner.top + 13),
            detail: Rect::new(
                inner.left,
                inner.top + 14,
                inner.right - link_w,
                inner.bottom,
            ),
            link: Some(Rect::new(
                inner.right - link_w,
                inner.center_y() - 8,
                inner.right,
                inner.center_y() + 8,
            )),
        });
        y = rect.bottom + 12;
    }

    if body == Body::Diagnostics {
        let title = Rect::new(PAD, y, content_right, y + 30);
        y = title.bottom + 2;
        let tagline = Rect::new(PAD, y, content_right, y + 16);
        y = tagline.bottom + 12;
        let separator = Rect::new(PAD, y, content_right, y + 1);
        y = separator.bottom + 11;

        let buttons_top = footer.top - 12 - SECONDARY_H;
        let checks_area_bottom = buttons_top - 12;
        let row_h = 28;
        let gap = 2;
        let mut checks = Vec::new();
        let mut cy = y;
        while cy + row_h <= checks_area_bottom && checks.len() < 8 {
            checks.push(Rect::new(PAD, cy, content_right, cy + row_h));
            cy += row_h + gap;
        }
        let rows_panel = if checks.is_empty() {
            Rect::new(PAD, y, content_right, y)
        } else {
            Rect::new(
                PAD - 10,
                y - 8,
                content_right + 10,
                checks.last().map(|r| r.bottom).unwrap_or(y) + 8,
            )
        };

        let half = (content_right - PAD) / 2;
        let secondary = Rect::new(PAD, buttons_top, PAD + half - 6, buttons_top + SECONDARY_H);
        let primary = Rect::new(
            PAD + half + 6,
            buttons_top,
            content_right,
            buttons_top + SECONDARY_H,
        );
        let notice = Rect::new(
            PAD,
            rows_panel.bottom.max(separator.bottom) + 4,
            content_right,
            buttons_top - 4,
        );

        return Layout {
            width,
            height,
            body,
            banner: banner_layout,
            title,
            tagline,
            state: Rect::new(PAD, y, content_right, y),
            subtitle: Rect::new(PAD, y, content_right, y),
            separator,
            rows_panel,
            rows: Vec::new(),
            checks,
            primary,
            secondary: Some(secondary),
            notice,
            footer,
            dry_run: None,
        };
    }

    let compact = banner;
    let title = Rect::new(PAD, y, content_right, y + if compact { 32 } else { 34 });
    y = title.bottom + 2;
    let tagline = Rect::new(PAD, y, content_right, y + if compact { 14 } else { 16 });
    y = tagline.bottom + 10;
    let state = Rect::new(PAD, y, content_right, y + if compact { 28 } else { 30 });
    y = state.bottom + 2;
    let subtitle = Rect::new(PAD, y, content_right, y + if compact { 16 } else { 18 });
    y = subtitle.bottom + if compact { 12 } else { 14 };
    let separator = Rect::new(PAD, y, content_right, y + 1);
    y = separator.bottom + if compact { 10 } else { 11 };

    let primary_top = footer.top - 12 - PRIMARY_H;
    let rows_limit = primary_top - 8;
    let row_gap = 2;
    // Em janelas mais baixas que o padrão as linhas encolhem (e, no limite,
    // algumas são omitidas) em vez de invadir o botão.
    let mut row_h = if compact { 22 } else { 24 };
    while row_h > 14 && y + 5 * row_h + 4 * row_gap > rows_limit {
        row_h -= 2;
    }
    let mut rows = Vec::with_capacity(5);
    let mut ry = y;
    while rows.len() < 5 && ry + row_h <= rows_limit {
        rows.push(Rect::new(PAD + 12, ry, content_right - 12, ry + row_h));
        ry += row_h + row_gap;
    }
    let rows_panel = if rows.is_empty() {
        Rect::new(PAD, y, content_right, y)
    } else {
        Rect::new(
            PAD,
            y - 8,
            content_right,
            rows.last().map(|row| row.bottom).unwrap_or(y) + 8,
        )
    };

    let primary = Rect::new(PAD, primary_top, content_right, primary_top + PRIMARY_H);
    let dry_run = Some(Rect::new(
        (content_right - 96).max(PAD + 200),
        footer.top + 1,
        content_right,
        footer.bottom,
    ));

    Layout {
        width,
        height,
        body,
        banner: banner_layout,
        title,
        tagline,
        state,
        subtitle,
        separator,
        rows_panel,
        rows,
        checks: Vec::new(),
        primary,
        secondary: None,
        notice: Rect::new(
            PAD,
            rows_panel.bottom + 6,
            content_right,
            (primary_top - 6).max(rows_panel.bottom + 6),
        ),
        footer,
        dry_run,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: i32 = 640;
    const H: i32 = 440;

    fn all_rects(layout: &Layout) -> Vec<(&'static str, Rect)> {
        let mut out = vec![
            ("title", layout.title),
            ("tagline", layout.tagline),
            ("separator", layout.separator),
            ("rows_panel", layout.rows_panel),
            ("primary", layout.primary),
            ("footer", layout.footer),
        ];
        if layout.body == Body::Main {
            out.push(("state", layout.state));
            out.push(("subtitle", layout.subtitle));
        }
        if !layout.notice.is_empty() {
            out.push(("notice", layout.notice));
        }
        if let Some(secondary) = layout.secondary {
            out.push(("secondary", secondary));
        }
        if let Some(dry) = layout.dry_run {
            out.push(("dry_run", dry));
        }
        if let Some(banner) = layout.banner {
            out.push(("banner", banner.rect));
            out.push(("banner.title", banner.title));
            out.push(("banner.detail", banner.detail));
            if let Some(link) = banner.link {
                out.push(("banner.link", link));
            }
        }
        for (i, row) in layout.rows.iter().enumerate() {
            // `rows` é fixo; o índice não vaza para o teste.
            out.push(if i == 0 {
                ("row0", *row)
            } else {
                ("row", *row)
            });
        }
        for (i, check) in layout.checks.iter().enumerate() {
            out.push(if i == 0 {
                ("check0", *check)
            } else {
                ("check", *check)
            });
        }
        out
    }

    #[test]
    fn tudo_cabe_na_janela_640x440() {
        for banner in [false, true] {
            for body in [Body::Main, Body::Diagnostics] {
                let layout = compute(W, H, banner, body);
                for (name, rect) in all_rects(&layout) {
                    assert!(
                        rect.is_inside(W, H),
                        "{name} fora da janela (banner={banner}, body={body:?}): {rect:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn botao_nao_colide_com_rodape_nem_com_linhas() {
        for banner in [false, true] {
            let layout = compute(W, H, banner, Body::Main);
            assert!(
                !layout.primary.overlaps(layout.footer),
                "botão principal sobre o rodapé (banner={banner})"
            );
            assert!(
                layout.primary.bottom <= layout.footer.top - 8,
                "botão encostado no rodapé (banner={banner})"
            );
            assert!(
                layout.rows_panel.bottom < layout.primary.top,
                "linhas de status invadem o botão (banner={banner}): {} >= {}",
                layout.rows_panel.bottom,
                layout.primary.top
            );
            assert!(!layout.rows_panel.overlaps(layout.primary));
            assert!(!layout.separator.overlaps(layout.rows_panel));
            for row in &layout.rows {
                assert!(row.left >= layout.rows_panel.left);
                assert!(row.right <= layout.rows_panel.right);
            }
            if let Some(dry) = layout.dry_run {
                assert!(!dry.overlaps(layout.primary));
            }
        }
    }

    #[test]
    fn cinco_linhas_de_status() {
        let layout = compute(W, H, false, Body::Main);
        assert_eq!(layout.rows.len(), 5);
        // Linhas em ordem, sem sobreposição.
        for pair in layout.rows.windows(2) {
            assert!(pair[0].bottom <= pair[1].top);
        }
    }

    #[test]
    fn diagnosticos_tem_dois_botoes_e_checks() {
        let layout = compute(W, H, false, Body::Diagnostics);
        assert!(layout.secondary.is_some());
        assert!(!layout.checks.is_empty());
        assert!(!layout
            .primary
            .overlaps(layout.secondary.unwrap_or_default()));
        for check in &layout.checks {
            assert!(!check.overlaps(layout.primary));
            assert!(!check.overlaps(layout.footer));
        }
    }

    #[test]
    fn banner_reserva_espaco_no_topo() {
        let sem = compute(W, H, false, Body::Main);
        let com = compute(W, H, true, Body::Main);
        assert!(sem.banner.is_none());
        let banner = com.banner.expect("banner esperado");
        assert!(banner.rect.bottom < com.title.top);
        assert!(banner.rect.top >= 0);
        // Nada é desenhado por cima da faixa.
        assert!(!banner.rect.overlaps(com.title));
        assert!(!banner.rect.overlaps(com.primary));
    }

    #[test]
    fn clique_dentro_e_fora() {
        let layout = compute(W, H, false, Body::Main);
        assert_eq!(
            layout
                .clickable()
                .find(
                    |(rect, _)| rect.contains(layout.primary.center_x(), layout.primary.center_y())
                )
                .map(|(_, area)| area),
            Some(HitArea::Primary)
        );
        assert_eq!(
            layout
                .clickable()
                .find(|(rect, _)| rect.contains(1, 1))
                .map(|(_, area)| area),
            None
        );
    }
}
