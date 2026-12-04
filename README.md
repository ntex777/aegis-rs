Unofficial, read-only viewer for Aegis Authenticator backups (Windows x64 and Linux x86_64).

## What's new

**New GUI**
- Dark theme by default, with a light theme toggle
- Groups sidebar, plus search across issuer, name and group
- Sort toggle: original vault order, or favorites first then A-Z
- Large monospace codes with a countdown bar; codes turn red when 5 seconds or less remain
- Click a code or the Copy button to copy it

**Security and behaviour fixes**
- The 5-minute auto-lock now counts any input (typing, scrolling, mouse movement) as activity. Previously it could lock while you were still searching.
- Copied codes are cleared from the clipboard after 30 seconds, only if the clipboard still holds the code.
- On Windows, copied codes are kept out of clipboard history (Win+V).
- The app is now named "Aegis viewer (unofficial)", so it is not mistaken for an official Aegis desktop app.

**Build and project**
- Release files are now built by GitHub Actions on `windows-latest`, after the `aegis-core` tests pass. This replaces the earlier cross-compiled build from v1.0.
- Dependency versions are locked (`Cargo.lock`, built with `--locked`).
- README rewritten; added `.gitignore` so backups and build output are never committed.

**Unchanged:** the vault decryption, TOTP/HOTP/Steam code generation and the command line tool are the same as v1.0.

## Files
- `aegis-windows-x64-<tag>.zip`: `aegis.exe` (CLI), `aegis-gui.exe` (window), `SHA256SUMS.txt`, `README.txt`
- `aegis-linux-x86_64-<tag>.tar.gz`: `aegis` and `aegis-gui` (glibc 2.28: RHEL/CentOS Stream/Rocky/Alma 8+, Ubuntu 20.04+), `aegis-static` (static CLI, runs on any x86_64 Linux), `SHA256SUMS.txt`, `README.txt`
- `SHA256SUMS.txt`: SHA-256 of both archives

Check them: PowerShell `Get-FileHash .\aegis-windows-x64-<tag>.zip`, or Linux `sha256sum -c SHA256SUMS.txt`, and compare with the release's `SHA256SUMS.txt`.

## Before you use it
- **Unsigned:** Windows SmartScreen warns. More info, then Run anyway.
- **Linux:** the GUI needs OpenGL plus X11 or Wayland libraries, so use `aegis` or `aegis-static` on headless servers.
- **GUI needs OpenGL 2+:** fine on a normal PC with a GPU driver, may fail on a bare VM or server. `aegis.exe` works anywhere.
- **Check it first:** compare a few codes with your phone before relying on it.
- Read-only: it never writes your backup and has no network access. Keep critical accounts (email, banking, Microsoft) in Aegis only.
- HOTP codes use the counter stored in the backup and can lag your phone.
- Not affiliated with the Aegis project; it follows their documented vault format.
