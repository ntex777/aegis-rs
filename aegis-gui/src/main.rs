#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Desktop GUI for the read-only aegis-rs viewer (unofficial; not part of the Aegis project).

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aegis_core::{Entry, OtpKind, Vault};
use eframe::egui::{self, Align, Color32, Layout, RichText, Sense, Vec2};
#[cfg(windows)]
use arboard::SetExtWindows;
use zeroize::Zeroize;

const AUTO_LOCK: Duration = Duration::from_secs(5 * 60);
const CLIPBOARD_CLEAR: Duration = Duration::from_secs(30);

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct App {
    path: String,
    password: String,
    error: Option<String>,
    vault: Option<Vault>,
    search: String,
    selected_group: Option<String>,
    /// false = original vault order; true = favorites first, then A–Z
    sort_alpha: bool,
    dark_mode: bool,
    last_activity: Instant,
    clipboard: Option<arboard::Clipboard>,
    clip_clear: Option<(Instant, String)>,
    status: Option<String>,
    status_until: Option<Instant>,
}

impl Default for App {
    fn default() -> Self {
        Self {
            path: String::new(),
            password: String::new(),
            error: None,
            vault: None,
            search: String::new(),
            selected_group: None,
            sort_alpha: false,
            dark_mode: true,
            last_activity: Instant::now(),
            clipboard: arboard::Clipboard::new().ok(),
            clip_clear: None,
            status: None,
            status_until: None,
        }
    }
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let app = Self::default();
        app.apply_theme(&cc.egui_ctx);
        app
    }

    fn apply_theme(&self, ctx: &egui::Context) {
        if self.dark_mode {
            let mut visuals = egui::Visuals::dark();
            visuals.window_fill = Color32::from_rgb(22, 24, 28);
            visuals.panel_fill = Color32::from_rgb(28, 30, 36);
            visuals.extreme_bg_color = Color32::from_rgb(18, 19, 22);
            visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(35, 38, 45);
            visuals.widgets.inactive.bg_fill = Color32::from_rgb(42, 46, 54);
            visuals.widgets.hovered.bg_fill = Color32::from_rgb(55, 60, 70);
            visuals.widgets.active.bg_fill = Color32::from_rgb(65, 72, 85);
            ctx.set_visuals(visuals);
        } else {
            ctx.set_visuals(egui::Visuals::light());
        }
    }

    fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    fn set_status(&mut self, msg: impl Into<String>) {
        self.status = Some(msg.into());
        self.status_until = Some(Instant::now() + Duration::from_secs(3));
    }

    fn unlock(&mut self) {
        self.error = None;
        let path = self.path.trim().trim_matches('"');
        if path.is_empty() {
            self.error = Some("Please choose a vault file".into());
            return;
        }

        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                self.error = Some(format!("Cannot read file: {e}"));
                return;
            }
        };

        match aegis_core::open(&text, &self.password) {
            Ok(v) => {
                self.vault = Some(v);
                self.selected_group = None;
                self.search.clear();
                self.touch();
                self.set_status("Vault unlocked");
            }
            Err(e) => self.error = Some(e.to_string()),
        }
        self.password.zeroize();
    }

    fn lock(&mut self) {
        self.vault = None;
        self.search.clear();
        self.selected_group = None;
        self.password.zeroize();
        self.wipe_clipboard_now();
        self.set_status("Vault locked");
    }

    fn copy_code(&mut self, code: &str) {
        if let Some(cb) = self.clipboard.as_mut() {
            #[cfg(windows)]
            let ok = cb.set().exclude_from_history().text(code.to_owned()).is_ok();
            #[cfg(not(windows))]
            let ok = cb.set_text(code.to_owned()).is_ok();
            if ok {
                self.clip_clear = Some((Instant::now() + CLIPBOARD_CLEAR, code.to_owned()));
                self.set_status(format!(
                    "Copied — clipboard clears in {}s",
                    CLIPBOARD_CLEAR.as_secs()
                ));
                self.touch();
            }
        }
    }

    fn wipe_clipboard_now(&mut self) {
        if let (Some((_, code)), Some(cb)) = (self.clip_clear.take(), self.clipboard.as_mut()) {
            if let Ok(current) = cb.get_text() {
                if current == code {
                    let _ = cb.clear();
                }
            }
        }
    }

    fn filtered_entries<'a>(&'a self, vault: &'a Vault) -> Vec<&'a Entry> {
        let mut entries = vault.search(&self.search);
        if let Some(gid) = &self.selected_group {
            entries.retain(|e| e.groups.contains(gid));
        }
        // Default: keep original vault order. Optional: favorites first, then A–Z.
        if self.sort_alpha {
            entries.sort_by(|a, b| {
                b.favorite
                    .cmp(&a.favorite)
                    .then_with(|| a.title().to_lowercase().cmp(&b.title().to_lowercase()))
            });
        }
        entries
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Any input (typing, scrolling, mouse movement) counts as activity.
        if ctx.input(|i| !i.events.is_empty()) {
            self.touch();
        }
        if self.vault.is_some() && self.last_activity.elapsed() > AUTO_LOCK {
            self.lock();
            self.error = Some("Locked after 5 minutes of inactivity".into());
        }

        if let Some((when, _)) = &self.clip_clear {
            if Instant::now() >= *when {
                self.wipe_clipboard_now();
            }
        }

        if let Some(until) = self.status_until {
            if Instant::now() >= until {
                self.status = None;
                self.status_until = None;
            }
        }

        ctx.request_repaint_after(Duration::from_millis(400));

        // Top bar
        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading(RichText::new("Aegis").strong().size(20.0));
                ui.label(RichText::new("viewer (unofficial)").weak().size(14.0));

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let label = if self.dark_mode { "☀ Light" } else { "🌙 Dark" };
                    if ui.button(label).clicked() {
                        self.dark_mode = !self.dark_mode;
                        self.apply_theme(ctx);
                        self.touch();
                    }
                    if self.vault.is_some() {
                        if ui.button("🔒 Lock").clicked() {
                            self.lock();
                        }
                    }
                });
            });
            ui.add_space(2.0);
        });

        // Locked / empty state
        if self.vault.is_none() {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(60.0);
                    ui.heading("Open an Aegis backup");
                    ui.label(
                        RichText::new("Encrypted or plaintext .json export")
                            .weak()
                            .size(13.0),
                    );
                    ui.add_space(20.0);

                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.path)
                                .hint_text("Path to vault.json…")
                                .desired_width(340.0),
                        );

                        #[cfg(feature = "browse")]
                        if ui.button("Browse…").clicked() {
                            if let Some(p) = rfd::FileDialog::new()
                                .add_filter("Aegis vault", &["json"])
                                .pick_file()
                            {
                                self.path = p.display().to_string();
                                self.touch();
                            }
                        }
                    });

                    ui.add_space(10.0);

                    ui.horizontal(|ui| {
                        ui.label("Password");
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut self.password)
                                .password(true)
                                .hint_text("Vault password")
                                .desired_width(260.0),
                        );
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            self.unlock();
                        }
                    });

                    ui.add_space(12.0);

                    if ui
                        .add_sized([120.0, 32.0], egui::Button::new("Unlock"))
                        .clicked()
                    {
                        self.unlock();
                    }

                    if let Some(err) = &self.error {
                        ui.add_space(14.0);
                        ui.colored_label(Color32::from_rgb(230, 90, 90), err);
                    }

                    if let Some(s) = &self.status {
                        ui.add_space(8.0);
                        ui.label(RichText::new(s).weak());
                    }
                });
            });
            return;
        }

        // Unlocked UI
        let groups = self
            .vault
            .as_ref()
            .map(|v| v.groups.clone())
            .unwrap_or_default();

        egui::SidePanel::left("groups")
            .default_width(150.0)
            .resizable(true)
            .show(ctx, |ui| {
                ui.add_space(6.0);
                ui.label(RichText::new("Groups").strong().size(13.0));
                ui.separator();

                let all_sel = self.selected_group.is_none();
                if ui.selectable_label(all_sel, "All entries").clicked() {
                    self.selected_group = None;
                    self.touch();
                }

                for g in &groups {
                    let selected = self.selected_group.as_deref() == Some(g.uuid.as_str());
                    if ui.selectable_label(selected, &g.name).clicked() {
                        self.selected_group = Some(g.uuid.clone());
                        self.touch();
                    }
                }
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("🔍");
                ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text("Search issuer, name or group…")
                        .desired_width(280.0),
                );
                if !self.search.is_empty() && ui.small_button("✕").clicked() {
                    self.search.clear();
                    self.touch();
                }

                ui.separator();
                let sort_label = if self.sort_alpha {
                    "A–Z"
                } else {
                    "Vault order"
                };
                if ui
                    .button(sort_label)
                    .on_hover_text("Toggle: original vault order ↔ favorites first, then A–Z")
                    .clicked()
                {
                    self.sort_alpha = !self.sort_alpha;
                    self.touch();
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(s) = &self.status {
                        ui.label(RichText::new(s).weak().size(12.0));
                    }
                });
            });
            ui.add_space(4.0);
            ui.separator();

            let Some(vault) = &self.vault else { return };
            let entries = self.filtered_entries(vault);
            let t = now_secs();

            if entries.is_empty() {
                ui.add_space(30.0);
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new("No matching entries").weak());
                });
                return;
            }

            let mut to_copy: Option<String> = None;

            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for entry in entries {
                        let frame = egui::Frame::group(ui.style())
                            .inner_margin(egui::Margin::symmetric(12, 10))
                            .corner_radius(8.0)
                            .stroke(egui::Stroke::new(
                                1.0,
                                if self.dark_mode {
                                    Color32::from_rgb(50, 54, 62)
                                } else {
                                    Color32::from_rgb(210, 214, 220)
                                },
                            ));

                        frame.show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.set_min_width(220.0);
                                    let mut title =
                                        RichText::new(entry.title()).strong().size(15.0);
                                    if entry.favorite {
                                        title = title.color(Color32::from_rgb(255, 190, 70));
                                    }
                                    ui.label(title);

                                    if !entry.note.is_empty() {
                                        ui.label(
                                            RichText::new(&entry.note)
                                                .small()
                                                .color(ui.visuals().weak_text_color()),
                                        );
                                    }

                                    let kind = match entry.kind {
                                        OtpKind::Totp => "TOTP",
                                        OtpKind::Hotp => "HOTP",
                                        OtpKind::Steam => "Steam",
                                        OtpKind::Unsupported(_) => "?",
                                    };
                                    ui.label(
                                        RichText::new(kind)
                                            .small()
                                            .color(ui.visuals().weak_text_color()),
                                    );
                                });

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    match entry.code(t) {
                                        Ok(code) => {
                                            let urgent =
                                                code.remaining.map(|r| r <= 5).unwrap_or(false);
                                            let color = if urgent {
                                                Color32::from_rgb(240, 90, 90)
                                            } else if self.dark_mode {
                                                Color32::from_rgb(120, 220, 160)
                                            } else {
                                                Color32::from_rgb(30, 130, 80)
                                            };

                                            if ui.button("Copy").clicked() {
                                                to_copy = Some(code.text.clone());
                                            }

                                            let code_label = RichText::new(code.grouped())
                                                .monospace()
                                                .size(22.0)
                                                .strong()
                                                .color(color);

                                            let resp = ui.add(
                                                egui::Label::new(code_label).sense(Sense::click()),
                                            );
                                            if resp.clicked() {
                                                to_copy = Some(code.text.clone());
                                            }
                                            resp.on_hover_text("Click to copy");

                                            if let (Some(r), Some(p)) =
                                                (code.remaining, code.period)
                                            {
                                                ui.label(
                                                    RichText::new(format!("{r}s"))
                                                        .small()
                                                        .color(ui.visuals().weak_text_color()),
                                                );

                                                let progress = r as f32 / p as f32;
                                                let (rect, _) = ui.allocate_exact_size(
                                                    Vec2::new(48.0, 6.0),
                                                    Sense::hover(),
                                                );
                                                ui.painter().rect_filled(
                                                    rect,
                                                    3.0,
                                                    ui.visuals().extreme_bg_color,
                                                );
                                                let filled = egui::Rect::from_min_size(
                                                    rect.min,
                                                    Vec2::new(
                                                        rect.width() * progress,
                                                        rect.height(),
                                                    ),
                                                );
                                                ui.painter().rect_filled(filled, 3.0, color);
                                            } else {
                                                ui.label(
                                                    RichText::new("HOTP")
                                                        .small()
                                                        .color(ui.visuals().weak_text_color()),
                                                );
                                            }
                                        }
                                        Err(e) => {
                                            ui.colored_label(
                                                Color32::from_rgb(200, 160, 60),
                                                format!("({e})"),
                                            );
                                        }
                                    }
                                });
                            });
                        });
                        ui.add_space(6.0);
                    }
                });

            if let Some(code) = to_copy {
                self.copy_code(&code);
            }
        });
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([780.0, 560.0])
            .with_min_inner_size([520.0, 380.0])
            .with_title("Aegis viewer (unofficial)"),
        ..Default::default()
    };

    eframe::run_native(
        "Aegis viewer",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}
