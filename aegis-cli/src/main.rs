use std::io::{stdout, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aegis_core::{Entry, OtpKind, Vault};
use clap::{Parser, Subcommand};
use crossterm::{cursor::MoveTo, execute, terminal::{Clear, ClearType}};
use zeroize::Zeroize;

/// Read-only viewer for Aegis Authenticator backups.
///
/// The vault password is always asked for interactively; it is never taken
/// from arguments or environment variables.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Aegis backup file (the exported .json)
    vault: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List entries (names only, no codes)
    List {
        /// Only entries whose issuer, name or group contains this text
        query: Option<String>,
    },
    /// Print the current code of one entry (stdout = code only)
    Code {
        /// Text identifying the entry, e.g. "microsoft"
        query: String,
    },
    /// Live view of codes, refreshed every second (Ctrl+C to quit)
    Watch {
        /// Only entries whose issuer, name or group contains this text
        query: Option<String>,
    },
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn kind_label(e: &Entry) -> &'static str {
    match e.kind {
        OtpKind::Totp => "totp",
        OtpKind::Hotp => "hotp",
        OtpKind::Steam => "steam",
        OtpKind::Unsupported(_) => "unsupported",
    }
}

fn unlock(path: &PathBuf) -> Result<Vault, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut password = rpassword::prompt_password("Vault password: ").map_err(|e| e.to_string())?;
    let result = aegis_core::open(&text, &password).map_err(|e| e.to_string());
    password.zeroize();
    result
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let vault = match unlock(&cli.vault) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    match cli.cmd {
        Cmd::List { query } => {
            for e in vault.search(query.as_deref().unwrap_or("")) {
                let groups: Vec<&str> = e.groups.iter().filter_map(|g| vault.group_name(g)).collect();
                println!("{:<45} {:<11} {}", e.title(), kind_label(e), groups.join(", "));
            }
            ExitCode::SUCCESS
        }
        Cmd::Code { query } => code_one(&vault, &query),
        Cmd::Watch { query } => {
            watch(&vault, query.as_deref().unwrap_or(""));
            ExitCode::SUCCESS
        }
    }
}

fn code_one(vault: &Vault, query: &str) -> ExitCode {
    let matches = vault.search(query);
    let chosen = match matches.len() {
        0 => {
            eprintln!("no entry matches \"{query}\"");
            return ExitCode::from(1);
        }
        1 => matches[0],
        _ => {
            let q = query.to_lowercase();
            let exact: Vec<_> = matches
                .iter()
                .copied()
                .filter(|e| e.issuer.to_lowercase() == q || e.name.to_lowercase() == q || e.title().to_lowercase() == q)
                .collect();
            if exact.len() == 1 {
                exact[0]
            } else {
                eprintln!("\"{query}\" matches {} entries, be more specific:", matches.len());
                for e in matches {
                    eprintln!("  {}", e.title());
                }
                return ExitCode::from(2);
            }
        }
    };
    match chosen.code(now()) {
        Ok(c) => {
            println!("{}", c.text);
            if let Some(r) = c.remaining {
                eprintln!("{} - valid for {r}s", chosen.title());
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{}: {e}", chosen.title());
            ExitCode::from(1)
        }
    }
}

fn watch(vault: &Vault, query: &str) {
    let entries = vault.search(query);
    loop {
        let t = now();
        let mut out = stdout();
        let _ = execute!(out, Clear(ClearType::All), MoveTo(0, 0));
        let _ = writeln!(out, "Aegis (read-only) - Ctrl+C to quit\n");
        for e in &entries {
            match e.code(t) {
                Ok(c) => {
                    let left = c.remaining.map(|r| format!("{r:>2}s")).unwrap_or_else(|| "hotp".into());
                    let _ = writeln!(out, "{:<45} {:<10} {}", e.title(), c.grouped(), left);
                }
                Err(err) => {
                    let _ = writeln!(out, "{:<45} ({err})", e.title());
                }
            }
        }
        let _ = out.flush();
        std::thread::sleep(Duration::from_secs(1));
    }
}
