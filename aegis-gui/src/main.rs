#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aegis_core::Vault;
use eframe::egui::{self, Color32, RichText};
use zeroize::Zeroize;

const AUTO_LOCK: Duration = Duration::from_secs(5 * 60);
const CLIPBOARD_CLEAR: Duration = Duration::from_secs(30);

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

struct App {
    path: String,
    password: String,
    error: Option<String>,
    vault: Option<Vault>,
    search: String,
    last_activity: Instant,
    clipboard: Option<arboard::Clipboard>,
    /// When to wipe the clipboard, and the code we put there.
    clip_clear: Option<(Instant, String)>,
    status: Option<String>,
}

impl App {
    fn new() -> Self {
        Self {
            path: String::new(),
            password: String::new(),
            error: None,
            vault: None,
            search: String::new(),
            last_activity: Instant::now(),
            clipboard: arboard::Clipboard::new().ok(),
            clip_clear: None,
            status: None,
        }
    }

    fn unlock(&mut self) {
        self.error = None;
        let text = match std::fs::read_to_string(self.path.trim().trim_matches('"')) {
            Ok(t) => t,
            Err(e) => {
                self.error = Some(format!("cannot read file: {e}"));
                return;
            }
        };
        match aegis_core::open(&text, &self.password) {
            Ok(v) => {
                self.vault = Some(v);
                self.last_activity = Instant::now();
            }
            Err(e) => self.error = Some(e.to_string()),
        }
        self.password.zeroize();
    }

    fn lock(&mut self) {
        self.vault = None; // entries zeroize their secrets on drop
        self.search.clear();
        self.password.zeroize();
        self.wipe_clipboard_now();
    }

    fn copy(&mut self, code: &str) {
        if let Some(cb) = self.clipboard.as_mut() {
            if cb.set_text(code.to_owned()).is_ok() {
                self.clip_clear = Some((Instant::now() + CLIPBOARD_CLEAR, code.to_owned()));
                self.status = Some(format!("Copied - clipboard clears in {}s", CLIPBOARD_CLEAR.as_secs()));
            }
        }
    }

    /// Clear the clipboard only if it still holds the code we copied.
    fn wipe_clipboard_now(&mut self) {
        if let (Some((_, code)), Some(cb)) = (self.clip_clear.take(), self.clipboard.as_mut()) {
            if cb.get_text().map(|t| t == code).unwrap_or(false) {
                let _ = cb.clear();
            }
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if ctx.input(|i| !i.events.is_empty()) {
            self.last_activity = Instant::now();
        }
        if self.vault.is_some() && self.last_activity.elapsed() > AUTO_LOCK {
            self.lock();
            self.error = Some("Locked after 5 minutes of inactivity".into());
        }
        if matches!(&self.clip_clear, Some((at, _)) if Instant::now() >= *at) {
            self.wipe_clipboard_now();
            self.status = None;
        }
        ctx.request_repaint_after(Duration::from_millis(250));

        egui::CentralPanel::default().show(ctx, |ui| {
            if self.vault.is_none() {
                self.locked_ui(ui);
            } else {
                self.unlocked_ui(ui);
            }
        });
    }
}

impl App {
    fn locked_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Aegis viewer (read-only)");
        ui.label("Open an encrypted Aegis backup (.json). Nothing is written or sent anywhere.");
        ui.add_space(12.0);

        ui.horizontal(|ui| {
            ui.label("Backup file:");
            ui.add(egui::TextEdit::singleline(&mut self.path).desired_width(360.0));
            #[cfg(feature = "browse")]
            if ui.button("Browse...").clicked() {
                if let Some(p) = rfd::FileDialog::new().add_filter("Aegis backup", &["json"]).pick_file() {
                    self.path = p.display().to_string();
                }
            }
        });
        ui.add_space(6.0);
        let mut submit = false;
        ui.horizontal(|ui| {
            ui.label("Password:    ");
            let r = ui.add(egui::TextEdit::singleline(&mut self.password).password(true).desired_width(360.0));
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                submit = true;
            }
        });
        ui.add_space(8.0);
        if ui.button("Unlock").clicked() {
            submit = true;
        }
        if submit && !self.path.trim().is_empty() {
            self.unlock();
        }
        if let Some(e) = &self.error {
            ui.add_space(8.0);
            ui.colored_label(Color32::LIGHT_RED, e);
        }
    }

    fn unlocked_ui(&mut self, ui: &mut egui::Ui) {
        let mut lock = false;
        let mut to_copy: Option<String> = None;
        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.add(egui::TextEdit::singleline(&mut self.search).desired_width(260.0));
            if ui.button("Lock").clicked() {
                lock = true;
            }
            if let Some(s) = &self.status {
                ui.weak(s);
            }
        });
        ui.separator();

        let t = now();
        if let Some(vault) = &self.vault {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for e in vault.search(&self.search) {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.set_width(250.0);
                            ui.label(RichText::new(&e.issuer).strong());
                            ui.weak(&e.name);
                        });
                        match e.code(t) {
                            Ok(c) => {
                                let urgent = c.remaining.map(|r| r <= 5).unwrap_or(false);
                                let color = if urgent { Color32::LIGHT_RED } else { ui.visuals().text_color() };
                                ui.label(RichText::new(c.grouped()).monospace().size(22.0).color(color));
                                if let (Some(r), Some(p)) = (c.remaining, c.period) {
                                    ui.add(egui::ProgressBar::new(r as f32 / p as f32).desired_width(70.0).text(format!("{r}s")));
                                } else {
                                    ui.weak("HOTP (stored counter)");
                                }
                                if ui.button("Copy").clicked() {
                                    to_copy = Some(c.text.clone());
                                }
                            }
                            Err(err) => {
                                ui.weak(format!("({err})"));
                            }
                        }
                    });
                    ui.separator();
                }
            });
        }
        if let Some(code) = to_copy {
            self.copy(&code);
        }
        if lock {
            self.lock();
        }
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([640.0, 520.0]).with_title("Aegis viewer"),
        ..Default::default()
    };
    eframe::run_native("Aegis viewer", options, Box::new(|_cc| Ok(Box::new(App::new()))))
}
