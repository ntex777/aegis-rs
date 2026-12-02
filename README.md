# aegis-rs

Read-only desktop tools for **Aegis Authenticator** backups: a CLI (`aegis`) and a small GUI
(`aegis-gui`). Written from the public vault format spec (`docs/vault.md` in the Aegis repo).

* Decrypts password-protected backups (scrypt -> AES-256-GCM key slot -> AES-256-GCM vault).
* TOTP (SHA-1/256/512), HOTP and Steam codes. MOTP and Yandex entries are listed but not generated.
* **Read-only**: never writes or modifies a backup, never touches the network, no telemetry.
* The password is typed at a prompt; it is not accepted via arguments or environment variables.
* Secrets live in zeroize-on-drop buffers (best effort), GUI auto-locks after 5 minutes idle,
  and copied codes are wiped from the clipboard after 30 s if still there.

## Build on Windows

1. Install Rust: https://rustup.rs (choose the default MSVC toolchain; needs the VS Build Tools).
2. In this folder:

       cargo build --release

3. Binaries: `target\release\aegis.exe` and `target\release\aegis-gui.exe`.

On a work PC behind Squid, set `HTTPS_PROXY` for cargo to download crates, or build at home and copy
the two .exe files.

## Use

    aegis backup.json list [text]
    aegis backup.json code microsoft
    aegis backup.json watch [text]

`aegis-gui.exe` opens a window: pick the backup, enter the password, search, click Copy.

Export the backup from Aegis: Settings -> Backups -> *Export*, with a password set on the vault.

## Tests

    cargo test -p aegis-core

Covers the RFC 4226 and RFC 6238 test vectors, a synthetic vault built exactly as the spec says,
hostile scrypt parameters, and plain vaults. To also check interoperability with vaults made by the real
app, download Aegis' own test vaults (password `test`):

    mkdir aegis-core/tests/fixtures
    curl -L -o aegis-core/tests/fixtures/aegis_encrypted.json https://raw.githubusercontent.com/beemdevelopment/Aegis/master/app/src/test/resources/com/beemdevelopment/aegis/importers/aegis_encrypted.json
    curl -L -o aegis-core/tests/fixtures/aegis_plain.json     https://raw.githubusercontent.com/beemdevelopment/Aegis/master/app/src/test/resources/com/beemdevelopment/aegis/importers/aegis_plain.json

## Limits

* HOTP codes use the counter stored in the backup; it is never incremented, so it can lag the phone.
* Memory hygiene is best effort (copies made by the OS, allocator or the GUI toolkit's text field cannot be wiped).
* Not audited. Keep critical-account tokens (email, banking, Microsoft) in Aegis only.
* Licence: GPL-3.0-or-later, since it follows Aegis' GPLv3 format documentation closely.
