//! Colors: neutrals tinted toward the ink of the logo, its green as the only accent.

use eframe::egui::{self, Color32, CornerRadius, Margin, Stroke, Theme, Visuals};

/// Green of the logo, on dark surfaces.
const ACCENT_DARK: Color32 = Color32::from_rgb(61, 220, 132);
/// Darker shade of the logo green, readable on light surfaces.
const ACCENT_LIGHT: Color32 = Color32::from_rgb(22, 128, 72);

/// The accent of the current theme: selection, focus and granted access.
pub(crate) fn accent(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        ACCENT_DARK
    } else {
        ACCENT_LIGHT
    }
}

pub(crate) fn apply(ctx: &egui::Context) {
    ctx.style_mut_of(Theme::Dark, |style| dark(&mut style.visuals));
    ctx.style_mut_of(Theme::Light, |style| light(&mut style.visuals));
    ctx.all_styles_mut(|style| {
        let v = &mut style.visuals;
        // Controls 6, popups and windows 8: no pills, no sharp corners.
        for w in [
            &mut v.widgets.noninteractive,
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.corner_radius = CornerRadius::same(6);
            // No growing on hover: a color step is enough.
            w.expansion = 0.0;
        }
        // Cells padded like the list rows (8 in height), a hairline under the header.
        v.table.cell_margin = Margin::symmetric(8, 4);
        v.table.header_stroke = v.widgets.noninteractive.bg_stroke;
        v.window_corner_radius = CornerRadius::same(8);
        v.menu_corner_radius = CornerRadius::same(8);
    });
}

fn dark(v: &mut Visuals) {
    v.extreme_bg_color = Color32::from_rgb(13, 16, 21);
    v.panel_fill = Color32::from_rgb(21, 24, 30);
    v.window_fill = Color32::from_rgb(26, 30, 37);
    v.faint_bg_color = Color32::from_rgb(26, 30, 37);
    v.code.bg_color = Color32::from_rgb(30, 35, 43);
    // Also the line between the panels: a 6% white disappears on the ink surfaces.
    let hairline = Stroke::new(1.0, Color32::from_rgb(44, 50, 60));
    v.window_stroke = hairline;
    v.widgets.noninteractive.bg_stroke = hairline;
    v.widgets.noninteractive.bg_fill = v.panel_fill;
    v.widgets.inactive.weak_bg_fill = Color32::from_rgb(34, 39, 47);
    v.widgets.inactive.bg_fill = Color32::from_rgb(34, 39, 47);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(43, 49, 59);
    v.widgets.hovered.bg_fill = Color32::from_rgb(43, 49, 59);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, Color32::from_white_alpha(28));
    v.widgets.active.weak_bg_fill = Color32::from_rgb(51, 58, 70);
    v.widgets.active.bg_fill = Color32::from_rgb(51, 58, 70);
    v.selection.bg_fill = Color32::from_rgb(25, 70, 48);
    v.selection.stroke = Stroke::new(1.0, ACCENT_DARK);
    v.hyperlink_color = Color32::from_rgb(166, 214, 186);
    v.warn_fg_color = Color32::from_rgb(214, 164, 92);
    v.error_fg_color = Color32::from_rgb(232, 110, 100);
}

fn light(v: &mut Visuals) {
    v.selection.bg_fill = Color32::from_rgb(208, 238, 220);
    v.selection.stroke = Stroke::new(1.0, ACCENT_LIGHT);
    v.hyperlink_color = Color32::from_rgb(28, 96, 60);
    v.warn_fg_color = Color32::from_rgb(158, 96, 16);
    v.error_fg_color = Color32::from_rgb(180, 40, 32);
}
