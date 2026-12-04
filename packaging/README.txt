Aegis viewer for Windows (x64) - unofficial, read-only. Unsigned.

aegis-gui.exe   window: Browse -> pick your exported Aegis .json -> password -> Unlock
aegis.exe       command line:
                  aegis.exe backup.json list
                  aegis.exe backup.json code microsoft
                  aegis.exe backup.json watch

Windows SmartScreen will warn (unsigned): More info -> Run anyway.
The GUI needs a graphics driver with OpenGL 2+ (normal on a PC with a GPU driver;
may fail on a bare VM or server). The command line version works anywhere.

Check the files:  Get-FileHash .\aegis-gui.exe   and compare with SHA256SUMS.txt
Source and licence (GPL-3.0-or-later): https://github.com/ntex777/aegis-rs
