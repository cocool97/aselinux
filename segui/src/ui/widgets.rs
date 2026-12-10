//! Formatting helpers and widgets shared by the search tabs.

use std::{collections::BTreeSet, hash::Hash};

use eframe::egui::{self, Label, RichText};
use egui_extras::{Column, TableBuilder};
use selinux_parser::{
    android::AccessVector,
    common::{AccessVectorKind, FileType, SELinuxContext},
};

use super::{
    Goto, Nav, count,
    query::{QueryOptions, as_strs},
    spacing::ROW_PADDING,
    theme,
};
use crate::{
    policy_index::{Direction, HitName, PolicyIndex, RuleHit, Side},
    project::Candidate,
};

/// Whether `content` differs from the one shown last frame by the widget `id`.
///
/// Scroll areas keep their offset across frames: this lets them restart from the
/// top when they show something new rather than keeping the previous offset.
pub(crate) fn content_changed(ui: &egui::Ui, id: &str, content: impl Hash) -> bool {
    let id = ui.scope_id().with(id).with("shown_content");
    let hash = egui::util::hash(content);
    ui.data_mut(|data| {
        let changed = data.get_temp::<u64>(id) != Some(hash);
        data.insert_temp(id, hash);
        changed
    })
}

/// Vertical scroll area restarting from the top whenever `content` changes.
pub(crate) fn scroll_area(ui: &egui::Ui, id: &str, content: impl Hash) -> egui::ScrollArea {
    let area = egui::ScrollArea::vertical().id_salt(id);
    if content_changed(ui, id, content) {
        area.vertical_scroll_offset(0.0)
    } else {
        area
    }
}

pub(crate) fn kind_label(kind: AccessVectorKind) -> &'static str {
    match kind {
        AccessVectorKind::Allow => "allow",
        AccessVectorKind::AuditAllow => "auditallow",
        AccessVectorKind::DontAudit => "dontaudit",
    }
}

pub(crate) fn file_type_label(file_type: Option<FileType>) -> &'static str {
    match file_type {
        None => "",
        Some(FileType::Regular) => "--",
        Some(FileType::Directory) => "-d",
        Some(FileType::CharDevice) => "-c",
        Some(FileType::BlockDevice) => "-b",
        Some(FileType::Symlink) => "-l",
        Some(FileType::NamedPipe) => "-p",
        Some(FileType::Socket) => "-s",
    }
}

pub(crate) fn context_string(context: &SELinuxContext<'_>) -> String {
    match context.level {
        Some(level) => format!(
            "{}:{}:{}:{level}",
            context.user, context.role, context.r#type
        ),
        None => format!("{}:{}:{}", context.user, context.role, context.r#type),
    }
}

fn perms_string(rule: &AccessVector<'_>) -> String {
    rule.perms.iter().copied().collect::<Vec<_>>().join(" ")
}

fn rule_string(rule: &AccessVector<'_>) -> String {
    format!(
        "{} {} {} {} {{ {} }}",
        kind_label(rule.kind),
        rule.source,
        rule.target,
        rule.class,
        perms_string(rule)
    )
}

/// A clickable type name, opening it in the type tab.
pub(crate) fn type_link(ui: &mut egui::Ui, name: &str, nav: &mut Nav) {
    if ui.link(name).on_hover_text("Open").clicked() {
        *nav = Some(Goto::Name(name.to_owned()));
    }
}

/// A side of a rule; the searched name stands out from the other side.
fn name_cell(ui: &mut egui::Ui, hit_name: HitName, is_subject: bool, nav: &mut Nav) {
    if is_subject {
        let text = RichText::new(hit_name.name).strong();
        if ui.link(text).on_hover_text("Open").clicked() {
            *nav = Some(Goto::Name(hit_name.name.to_owned()));
        }
    } else {
        type_link(ui, hit_name.name, nav);
    }
    if let Some(via) = hit_name.via {
        ui.weak("via");
        type_link(ui, via, nav);
    }
}

/// Edits rule lookup options, picking classes and permissions from those of `index`.
pub(crate) fn options_ui(
    ui: &mut egui::Ui,
    options: &mut QueryOptions,
    text_filter: &mut String,
    index: &PolicyIndex,
    show_direction: bool,
) {
    ui.horizontal_wrapped(|ui| {
        if show_direction {
            ui.label("Role:");
            ui.selectable_value(&mut options.direction, Direction::Source, "source");
            ui.selectable_value(&mut options.direction, Direction::Target, "target");
            ui.selectable_value(&mut options.direction, Direction::Both, "both");
            ui.separator();
        }
        ui.checkbox(&mut options.kinds.allow, "allow");
        ui.checkbox(&mut options.kinds.auditallow, "auditallow");
        ui.checkbox(&mut options.kinds.dontaudit, "dontaudit");
        ui.separator();
        ui.checkbox(&mut options.expand_subject, "via attributes")
            .on_hover_text("Include rules written on the attributes of the searched type");
        ui.checkbox(&mut options.expand_other, "expand the other side")
            .on_hover_text(
                "Replace the attributes on the other side of the rule with their concrete types",
            );
    });
    ui.horizontal_wrapped(|ui| {
        ui.label("Classes:");
        multi_select(ui, "classes", &index.classes, &mut options.classes, "any");
        ui.label("Permissions (any of):");
        let perms = index.perms_of(&as_strs(&options.classes));
        multi_select(ui, "perms", &perms, &mut options.perms, "any");
        ui.separator();
        ui.add(
            egui::TextEdit::singleline(text_filter)
                .hint_text("Filter results")
                .desired_width(180.0),
        );
    });
}

fn hit_matches(hit: &RuleHit, needle: &str) -> bool {
    [
        Some(hit.source.name),
        hit.source.via,
        Some(hit.target.name),
        hit.target.via,
        Some(hit.rule.class),
    ]
    .into_iter()
    .flatten()
    .chain(hit.rule.perms.iter().copied())
    .any(|s| s.contains(needle))
}

/// Virtualized table of rules, scrolled back to the top when `content` changes.
pub(crate) fn rules_table(
    ui: &mut egui::Ui,
    id: &str,
    hits: &[RuleHit],
    content: impl Hash,
    text_filter: &str,
    nav: &mut Nav,
) {
    let needle = text_filter.trim();
    let rows: Vec<&RuleHit> = hits
        .iter()
        .filter(|h| needle.is_empty() || hit_matches(h, needle))
        .collect();
    // Only the text filter hides rules: the other filters are part of the query.
    ui.label(if needle.is_empty() {
        count(hits.len(), "rule", "rules")
    } else {
        format!(
            "{} out of {} containing \"{needle}\"",
            count(rows.len(), "rule", "rules"),
            hits.len()
        )
    });

    let row_height = ui.text_style_height(&egui::TextStyle::Body);
    let changed = content_changed(ui, id, (content, needle));
    let mut table = TableBuilder::new(ui);
    if changed {
        table = table.vertical_scroll_offset(0.0);
    }
    table
        .id_salt(id)
        .resizable(true)
        .auto_shrink(false)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::auto().at_least(70.0))
        .column(Column::initial(260.0).at_least(80.0).clip(true))
        .column(Column::initial(260.0).at_least(80.0).clip(true))
        .column(Column::initial(120.0).at_least(60.0).clip(true))
        .column(Column::remainder().clip(true))
        .header(row_height, |mut header| {
            for title in ["Rule", "Source", "Target", "Class", "Permissions"] {
                header.col(|ui| {
                    ui.strong(title);
                });
            }
        })
        .body(|body| {
            body.rows(row_height, rows.len(), |mut row| {
                let hit = rows[row.index()];
                row.col(|ui| {
                    // Granted access in the accent, the kinds granting nothing in amber.
                    let color = if hit.rule.kind == AccessVectorKind::Allow {
                        theme::accent(ui)
                    } else {
                        ui.visuals().warn_fg_color
                    };
                    ui.label(
                        RichText::new(kind_label(hit.rule.kind))
                            .monospace()
                            .color(color),
                    );
                });
                row.col(|ui| name_cell(ui, hit.source, hit.side == Side::Source, nav));
                row.col(|ui| name_cell(ui, hit.target, hit.side == Side::Target, nav));
                row.col(|ui| {
                    ui.label(hit.rule.class);
                });
                row.col(|ui| {
                    // A truncated label already shows its full text on hover.
                    ui.add(Label::new(perms_string(hit.rule)).truncate())
                        .context_menu(|ui| {
                            if ui.button("Copy rule").clicked() {
                                ui.ctx().copy_text(rule_string(hit.rule));
                                ui.close();
                            }
                        });
                });
            });
        });
}

/// Grid of labeling entries (file/property contexts, genfscon).
///
/// With `selected`, a radio button lets the user pick one of the candidates.
/// The grid scrolls back to the top when `content` changes.
pub(crate) fn candidates_grid(
    ui: &mut egui::Ui,
    id: &str,
    candidates: &[Candidate],
    content: impl Hash,
    mut selected: Option<&mut usize>,
    nav: &mut Nav,
) {
    scroll_area(ui, id, content)
        .hscroll(true)
        .max_height(180.0)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            egui::Grid::new(id)
                .striped(true)
                .num_columns(5)
                .show(ui, |ui| {
                    if selected.is_some() {
                        ui.strong("");
                    }
                    for title in ["Origin", "Pattern", "File type", "Context"] {
                        ui.strong(title);
                    }
                    ui.end_row();
                    for (i, candidate) in candidates.iter().enumerate() {
                        if let Some(selected) = selected.as_deref_mut() {
                            ui.radio_value(selected, i, "");
                        }
                        ui.label(candidate.origin.to_string());
                        ui.monospace(candidate.pattern);
                        ui.monospace(file_type_label(candidate.file_type));
                        context_cell(ui, candidate.context, nav);
                        ui.end_row();
                    }
                });
        });
}

/// Drop-down list of checkboxes with a search field, editing the `selected` names.
pub(crate) fn multi_select(
    ui: &mut egui::Ui,
    id: &str,
    items: &[&str],
    selected: &mut BTreeSet<String>,
    placeholder: &str,
) {
    // The search text is UI state, kept out of the options it would invalidate.
    let search_id = ui.scope_id().with(id).with("search");
    let mut search: String = ui.data_mut(|d| d.get_temp(search_id)).unwrap_or_default();
    let summary = if selected.is_empty() {
        placeholder.to_owned()
    } else {
        selected
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    };
    egui::ComboBox::from_id_salt(id)
        .selected_text(summary)
        .width(320.0)
        .height(f32::INFINITY)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show_ui(ui, |ui| {
            // Fixed size: a popup fitted to its content jumps around as the search filters it.
            ui.set_width(320.0);
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut search)
                        .hint_text("Search")
                        .desired_width(220.0),
                )
                .request_focus();
                if ui.button("Clear").clicked() {
                    selected.clear();
                }
            });
            ui.separator();
            let needle = search.trim();
            // Selected names first, so they stay reachable whatever the search.
            let shown: Vec<&str> = items
                .iter()
                .copied()
                .filter(|i| selected.contains(*i))
                .chain(
                    items
                        .iter()
                        .copied()
                        .filter(|i| !selected.contains(*i) && i.contains(needle)),
                )
                .collect();
            let row_height = ui.text_style_height(&egui::TextStyle::Body) + ROW_PADDING;
            // Back to the top when the search changes, or a scrolled list may look empty.
            scroll_area(ui, id, needle)
                .max_height(320.0)
                .auto_shrink(false)
                .show_rows(ui, row_height, shown.len(), |ui, range| {
                    for item in &shown[range] {
                        let mut checked = selected.contains(*item);
                        if ui.checkbox(&mut checked, *item).changed() {
                            if checked {
                                selected.insert((*item).to_owned());
                            } else {
                                selected.remove(*item);
                            }
                        }
                    }
                });
        });
    ui.data_mut(|d| d.insert_temp(search_id, search));
}

/// A full context in monospace, its type standing out and opening it on click:
/// `u:object_r:`**`logcat_exec`**`:s0`.
pub(crate) fn context_cell(ui: &mut egui::Ui, context: &SELinuxContext<'_>, nav: &mut Nav) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.weak(RichText::new(format!("{}:{}:", context.user, context.role)).monospace());
        let ty = context.r#type;
        if ui
            .link(RichText::new(ty).monospace().strong())
            .on_hover_text("Open")
            .clicked()
        {
            *nav = Some(Goto::Name(ty.to_owned()));
        }
        if let Some(level) = context.level {
            ui.weak(RichText::new(format!(":{level}")).monospace());
        }
    })
    .response
    .context_menu(|ui| {
        if ui.button("Copy context").clicked() {
            ui.ctx().copy_text(context_string(context));
            ui.close();
        }
    });
}

/// A small button showing a drawn cross; returns whether it was clicked.
///
/// Drawn rather than the `✖` glyph, which egui's bundled fonts render as an emoji.
pub(crate) fn close_button(ui: &mut egui::Ui, tooltip: &str) -> bool {
    let side = ui.text_style_height(&egui::TextStyle::Body);
    let (rect, response) = ui.allocate_exact_size(egui::Vec2::splat(side), egui::Sense::click());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, tooltip));
    let visuals = ui.style().interact(&response);
    let painter = ui.painter();
    if response.hovered() {
        painter.rect_filled(rect, 4.0, visuals.weak_bg_fill);
    }
    let arm = side * 0.2;
    let stroke = egui::Stroke::new(1.5, visuals.fg_stroke.color);
    let c = rect.center();
    painter.line_segment(
        [c + egui::vec2(-arm, -arm), c + egui::vec2(arm, arm)],
        stroke,
    );
    painter.line_segment(
        [c + egui::vec2(-arm, arm), c + egui::vec2(arm, -arm)],
        stroke,
    );
    response.on_hover_text(tooltip).clicked()
}
