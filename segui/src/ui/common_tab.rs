//! "Common access" tab: the targets on which every one of several domains holds the
//! same permissions.

use std::collections::BTreeSet;

use eframe::egui::{self, Label, RichText};
use egui_extras::{Column, TableBuilder};

use super::{
    Nav, count,
    query::{Cached, as_strs},
    warn,
    widgets::{content_changed, multi_select, type_link},
};
use crate::{
    policy_index::{NameKind, PolicyIndex},
    project::Project,
};

/// Options of a common access lookup, as edited in the UI.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CommonOptions {
    domains: BTreeSet<String>,
    classes: BTreeSet<String>,
    /// Every domain must hold all of them.
    perms: BTreeSet<String>,
    via_attributes: bool,
}

impl Default for CommonOptions {
    fn default() -> Self {
        Self {
            domains: BTreeSet::new(),
            classes: ["dir".to_owned()].into(),
            perms: ["read", "write"].map(str::to_owned).into(),
            via_attributes: true,
        }
    }
}

/// A common target with the patterns of the entries labeling it.
struct Row {
    target: &'static str,
    labels: String,
}

#[derive(Default)]
pub(crate) struct CommonTab {
    options: CommonOptions,
    text_filter: String,
    rows: Cached<(u64, CommonOptions), Vec<Row>>,
}

impl CommonTab {
    pub(crate) fn show(&mut self, ui: &mut egui::Ui, project: &Project, nav: &mut Nav) {
        let Some(index) = project.index() else {
            warn(ui, "Load a policy to compare domains");
            return;
        };
        self.options_ui(ui, index);
        ui.separator();

        let domains: Vec<&str> = self.options.domains.iter().map(String::as_str).collect();
        if domains.is_empty() {
            ui.weak("Select one or more domains");
            return;
        }
        let unknown: Vec<&str> = domains
            .iter()
            .copied()
            .filter(|d| index.name_kind(d) == NameKind::Unknown)
            .collect();
        if !unknown.is_empty() {
            warn(ui, format!("Unknown to the policy: {}", unknown.join(", ")));
            return;
        }

        self.rows
            .update((project.generation(), self.options.clone()), |(_, o)| {
                index
                    .common_targets(
                        &domains,
                        &as_strs(&o.classes),
                        &as_strs(&o.perms),
                        o.via_attributes,
                    )
                    .into_iter()
                    .map(|target| Row {
                        target,
                        labels: project
                            .labels_of_type(target)
                            .iter()
                            .map(|c| c.pattern)
                            .collect::<Vec<_>>()
                            .join("  "),
                    })
                    .collect()
            });

        let needle = self.text_filter.trim();
        let rows: Vec<&Row> = self
            .rows
            .value()
            .iter()
            .filter(|r| r.target.contains(needle) || r.labels.contains(needle))
            .collect();
        ui.label(format!(
            "{} accessible by {}",
            count(rows.len(), "target", "targets"),
            match domains.len() {
                1 => "this domain".to_owned(),
                n => format!("all {n} domains"),
            }
        ));
        table(ui, &rows, (self.rows.key(), needle), nav);
    }

    fn options_ui(&mut self, ui: &mut egui::Ui, index: &PolicyIndex) {
        let o = &mut self.options;
        let domains = match index.types_of("domain") {
            [] => &index.names[..],
            domains => domains,
        };
        ui.horizontal_wrapped(|ui| {
            ui.label("Domains:");
            multi_select(
                ui,
                "common_domains",
                domains,
                &mut o.domains,
                "select domains",
            );
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Classes:");
            multi_select(ui, "common_classes", &index.classes, &mut o.classes, "any");
            ui.label("Permissions (all of):");
            multi_select(
                ui,
                "common_perms",
                &index.perms_of(&as_strs(&o.classes)),
                &mut o.perms,
                "any",
            );
            ui.checkbox(&mut o.via_attributes, "via attributes")
                .on_hover_text("Include rules written on the attributes of the domains");
            ui.separator();
            ui.add(
                egui::TextEdit::singleline(&mut self.text_filter)
                    .hint_text("Filter results")
                    .desired_width(180.0),
            );
        });
    }
}

fn table(ui: &mut egui::Ui, rows: &[&Row], content: impl std::hash::Hash, nav: &mut Nav) {
    let row_height = ui.text_style_height(&egui::TextStyle::Body);
    let changed = content_changed(ui, "common_rows", content);
    let mut table = TableBuilder::new(ui);
    if changed {
        table = table.vertical_scroll_offset(0.0);
    }
    table
        .id_salt("common_rows")
        .resizable(true)
        .auto_shrink(false)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(280.0).at_least(80.0).clip(true))
        .column(Column::remainder().clip(true))
        .header(row_height, |mut header| {
            for title in ["Target", "Labeled paths"] {
                header.col(|ui| {
                    ui.strong(title);
                });
            }
        })
        .body(|body| {
            body.rows(row_height, rows.len(), |mut row| {
                let r = rows[row.index()];
                row.col(|ui| type_link(ui, r.target, nav));
                row.col(|ui| {
                    ui.add(Label::new(RichText::new(&r.labels).monospace()).truncate());
                });
            });
        });
}
