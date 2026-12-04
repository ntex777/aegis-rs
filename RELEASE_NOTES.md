Unofficial, read-only viewer for Aegis Authenticator backups (Windows x64).

**Built by GitHub Actions** from this tag on a `windows-latest` runner (MSVC toolchain),
after the `aegis-core` tests passed. See the workflow run linked to this release.

## Files
- `aegis-windows-x64-<tag>.zip`: `aegis.exe` (CLI), `aegis-gui.exe` (window), `SHA256SUMS.txt`, `README.txt`
- `zip-sha256.txt`: SHA-256 of the zip

Verify in PowerShell: `Get-FileHash .\aegis-windows-x64-<tag>.zip` and compare with `zip-sha256.txt`.

## Before you use it
- **Unsigned:** SmartScreen warns. More info -> Run anyway.
- **GUI needs OpenGL 2+:** fine on a normal PC with a GPU driver, may fail on a bare VM or server. `aegis.exe` works anywhere.
- **Pre-release:** please report problems, but do not put real secrets through it until you have compared a few codes with your phone.
- It only reads the backup you choose. No network access, nothing is saved. Keep critical accounts (email, banking, Microsoft) in Aegis only.
- HOTP codes use the counter stored in the backup and can lag your phone.
- Not affiliated with the Aegis project; follows their documented vault format.
