Aegis viewer for Linux (x86_64) - unofficial, read-only.

aegis          command line, built for RHEL / CentOS Stream / Rocky / Alma 8+, Ubuntu 20.04+, Debian 10+
aegis-gui      window, same compatibility; needs a desktop with OpenGL and X11 or Wayland
aegis-static   command line, fully static (musl): runs on any x86_64 Linux, including CentOS 7 and Alpine

Usage:
  ./aegis backup.json list
  ./aegis backup.json code microsoft
  ./aegis backup.json watch
  ./aegis-gui                       (pick the backup, enter the password)

Make them executable if needed:  chmod +x aegis aegis-gui aegis-static

GUI libraries on RHEL-family systems if it does not start:
  sudo dnf install libxkbcommon mesa-libGL libX11 libwayland-client
On a headless server use the command line versions; the GUI is not useful there.

Check the files:  sha256sum -c SHA256SUMS.txt
Source and licence (GPL-3.0-or-later): https://github.com/ntex777/aegis-rs
