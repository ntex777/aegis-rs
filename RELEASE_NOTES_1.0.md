**Pre-release, not yet run-tested on Windows.** Unofficial, read-only viewer for Aegis Authenticator backups.

## How this build was made
Cross-compiled on Linux (target `x86_64-pc-windows-gnu`) in a sandbox, using a locally patched Rust standard
library and hand-built startup objects. The same source passed its tests on Linux, including decrypting
a vault made by the real Aegis app. The Windows executables have not been run yet.
A reproducible build from GitHub Actions replaces this in the next release.

## Files
`aegis.exe` (CLI), `aegis-gui.exe` (window), `SHA256SUMS.txt`, `README.txt`

```
2fb9435306960e2316e95fc83b240bc784cb9741b6700ea2b53f735984d1721c  aegis.exe
733f0efc705a9b1381bece47037760367718eea1cb0aac902d990c7cebed73f2  aegis-gui.exe
```

## Notes
Unsigned (SmartScreen warns). The GUI needs OpenGL 2+. Read-only, no network access.
Keep critical-account tokens in Aegis only.
