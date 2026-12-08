# Third-party components

HomeNet Scout is a single Python file that uses **only the Python standard library**. It bundles no third-party code, fonts, images or data.

## Runtime (installed by you, not redistributed)

| Component | Version | License | How it is used | Obligation |
|---|---|---|---|---|
| CPython interpreter and standard library | 3.8 or newer (tested on 3.13) | PSF License 2.0 (permissive) | Runs the app. Used modules include `socket`, `http.server`, `ipaddress`, `json`, `ssl`, `subprocess` and `xml.etree`. | None while it isn't redistributed. If you ship Python with the app, include the PSF license text. |
| Operating-system tools (`ping`, `arp`, `netstat`, `ipconfig`, `route`; `ip`/`ss` on Linux; `tcpdump` on macOS) | as installed with the OS | Part of the OS | Read-only network information, launched by absolute path with no shell | None. Nothing is redistributed. |

## Optional data (imported by you, not redistributed)

| Component | License / terms | How it is used | Obligation |
|---|---|---|---|
| IEEE OUI public listing (`oui.csv`) | IEEE Registration Authority terms | Maps MAC prefixes to manufacturer names, locally | Don't redistribute it with the app; you download it yourself. |

## Development-only tools (not distributed, not needed to run)

| Component | Version | License | How it was used |
|---|---|---|---|
| Bandit | 1.9.4 | Apache-2.0 | Static application security testing (SAST) |
| pyflakes | 4.1.0 | MIT | Static checks (unused names, errors) |
| Playwright for Python | 1.63.0 | Apache-2.0 | Browser-driven tests of the user interface |

## Not used

- **No GPL-only components.**
- **No Qt / PySide6.** The interface runs in your existing web browser, served from `127.0.0.1` by the Python standard library. Qt Charts, Qt Data Visualization and Qt WebEngine are not used.
- **No packet-capture drivers or external analysers.** Capture uses the operating system's built-in facilities: Windows raw sockets, Linux packet sockets, and the system `tcpdump` on macOS.
- **No network services, cloud APIs or databases.**

If you later package the app as a one-folder build, use a permissively licensed builder (for example cx_Freeze, PSF-style license, or Nuitka, Apache-2.0), add the PSF license for the bundled interpreter, and keep this file up to date.
