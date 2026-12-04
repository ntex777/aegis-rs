# aegis-rs

Unofficial, **read-only** viewer for [Aegis Authenticator](https://github.com/beemdevelopment/Aegis) backups, for Windows and Linux.
A CLI (`aegis`) and a GUI (`aegis-gui`), written in Rust from Aegis' public vault format
specification (`docs/vault.md`). Not affiliated with the Aegis project and not a replacement for the app:
it cannot add, edit or export tokens.

* Decrypts password-protected backups (scrypt -> AES-256-GCM key slot -> AES-256-GCM vault).
* TOTP (SHA-1/256/512), HOTP and Steam codes. MOTP and Yandex entries are listed but not generated.
* **Read-only**: never writes or modifies a backup, never touches the network, no telemetry.
* The password is typed at a prompt; it is not accepted via arguments or environment variables.
* Secrets live in zeroize-on-drop buffers (best effort). The GUI locks after 5 minutes idle and clears a
  copied code from the clipboard after 30 s, if the clipboard still holds it.

## Download (Windows x64)

Get the zip from the [Releases](https://github.com/ntex777/aegis-rs/releases) page.

* The binaries are **unsigned**, so SmartScreen warns: *More info -> Run anyway*.
* Check the download: `Get-FileHash .\aegis-windows-x64-<tag>.zip` and compare with `zip-sha256.txt`.
* `aegis-gui.exe` needs a graphics driver with OpenGL 2+. On a bare VM or server it may not start;
  `aegis.exe` works anywhere.
* Releases are pre-releases until they have been used on real Windows machines. Compare a few codes with your
  phone before relying on them.

## GUI features

* Dark theme by default, with a light toggle
* Groups sidebar, and search across issuer, name and group
* Sort toggle: original vault order, or favorites first then A-Z (vault order is the default)
* Large monospace codes, red when 5 seconds or less remain, with a progress bar
* Click a code or the Copy button to copy it
* Auto-lock after 5 minutes without input, clipboard wiped after 30 s
  (on Windows the copied code is also kept out of clipboard history)

## Get a backup

In Aegis: *Settings -> Backups -> Export*, with the vault encrypted by a password. Copy the `.json` to the PC
(USB, or a synced folder that is not your password database), and delete the copy when you are done.

## Use

    aegis backup.json list [text]
    aegis backup.json code microsoft
    aegis backup.json watch [text]

`aegis-gui.exe`: pick the backup, enter the password, search, click Copy.

## Build from source

Install Rust (https://rustup.rs; on Windows the MSVC toolchain needs the Visual Studio Build Tools), then:

    cargo build --release --locked

Binaries: `target/release/aegis[.exe]` and `target/release/aegis-gui[.exe]`.

## Tests

    cargo test -p aegis-core

Covers the RFC 4226 and RFC 6238 test vectors, a synthetic vault built exactly as the spec says, hostile scrypt
parameters and plain vaults. To also check interoperability with vaults made by the real app, download
Aegis' own test vaults (password `test`; they belong to the Aegis project and are not stored here):

    mkdir aegis-core/tests/fixtures
    curl -L -o aegis-core/tests/fixtures/aegis_encrypted.json https://raw.githubusercontent.com/beemdevelopment/Aegis/master/app/src/test/resources/com/beemdevelopment/aegis/importers/aegis_encrypted.json
    curl -L -o aegis-core/tests/fixtures/aegis_plain.json     https://raw.githubusercontent.com/beemdevelopment/Aegis/master/app/src/test/resources/com/beemdevelopment/aegis/importers/aegis_plain.json

The GitHub Actions workflow downloads them and runs the full test suite on Windows before every release.

## Limits

* HOTP codes use the counter stored in the backup; it is never incremented, so it can lag the phone.
* A backup is a snapshot: tokens added in Aegis later do not appear until you export again.
* Memory hygiene is best effort (copies made by the OS, allocator or GUI toolkit cannot be wiped).
* Steam Guard codes follow the widely documented algorithm; compare one with your phone.
* Not audited. Keep critical-account tokens (email, banking, Microsoft) in Aegis only.

## Licence

GPL-3.0-or-later, see `LICENSE`.
