# HomeNet Scout security review and hardening report

Version 1.0 · December 2026 · Scope: `homenet_scout.py` (all code, UI and data handling)

## 1. Summary

HomeNet Scout is a single-user desktop tool. A Python process serves a web interface on `127.0.0.1` only, scans the local network, and can capture packets using operating-system facilities. The highest-value assets are:

- **Administrator / root rights**, when packet capture is enabled
- **Captured traffic**: DNS names, visited site names, device identities
- **Local files**: scan history, nicknames, alert log

The review found **31 issues**: 6 high, 14 medium and 11 low/informational. All of them are fixed except 5 that are accepted residual risks, documented in section 6. The fixes are covered by 20 automated security tests (`tests/test_security.py`).

| Activity | Tooling | Result |
|---|---|---|
| SAST | Bandit 1.9.4 and manual review | 0 high, 0 medium open. 15 low remain: `try/except/pass` around best-effort network probes, plus the XML import notice, which is mitigated by `safe_xml()`. |
| DAST | Automated HTTP tests (auth, CSRF, Host, Origin, limits, headers) and a browser end-to-end run | All pass |
| SCA / dependency hygiene | Dependency inventory | 0 third-party runtime dependencies, so no CVE exposure from libraries |
| Fuzzing | 3,000 random frames through the packet decoder and 500 through the monitor | No crash; alert flood capped |
| Secrets scan | Manual review | No hard-coded secrets. All session secrets are generated per run with `secrets`. |

## 2. Architecture and trust boundaries

```
 [Browser tab] --HTTP 127.0.0.1:8765 (cookie + CSRF header)--> [HomeNet Scout process]
                                                                   |  OS tools by absolute path
                                                                   |  (ping, arp, netstat, ...)
                                                                   |  raw sockets / tcpdump (admin)
                                                                   v
                                   [LAN devices: mDNS, SSDP, HTTP, ADB, DHCP ... untrusted input]
                                                                   |
                                                       [Local files in ~/.homenet_scout (0600/0700)]
```

| # | Trust boundary | What crosses it |
|---|---|---|
| TB1 | Browser to local server | Any web page you visit runs in the same browser and could try to reach `127.0.0.1` |
| TB2 | Other local processes or users to the local server | Anything on the PC can connect to the loopback port |
| TB3 | LAN devices to parsers | Names, XML, JSON, banners and packets are attacker-controllable |
| TB4 | Unprivileged to administrator, via the UAC relaunch | Elevated process lifetime |
| TB5 | App to disk | Persistence and integrity of local JSON files |
| TB6 | App to internet | Must not exist; enforced by the egress guard |

## 3. Threat model (STRIDE)

| STRIDE | Threat | Mitigation in the code |
|---|---|---|
| **S**poofing | A malicious web page or local process impersonates the user to the local API | One-time login code (120 s, single use), then an `HttpOnly; SameSite=Strict` session cookie. A CSRF header token is required on every state change. Exact `Host` match, `Origin` and `Sec-Fetch-Site` checks. |
| S | A LAN device lies about its name or type | Names are display-only and HTML-escaped. Identification never changes security decisions about the PC. |
| **T**ampering | Edited `history.json` / `known_devices.json` injects script | Values validated and truncated on load. All UI output escaped. Strict CSP with per-response nonce. |
| T | Look-alike `ping.exe` / `json.py` next to the app runs as administrator | OS tools resolved by absolute system path. Elevated relaunch uses `python -I` (isolated mode). |
| **R**epudiation | No record of detections | Every alert is appended to `alerts.jsonl` with a timestamp, size-capped with one rotation. |
| **I**nformation disclosure | Another site reads captured packets or the scan | All data endpoints need the session. SOP, `CORP same-origin` and `COOP` apply. `no-store` caching. |
| I | Packets written to disk unintentionally | Capture buffer is memory-only. A `.pcap` is created only when you click Download. |
| I | Data sent to the internet | Process-wide egress guard blocks non-LAN destinations. No downloads, telemetry or update checks. Reverse DNS is asked of the router only. Multicast TTL is 1. Redirects are refused. |
| **D**enial of service | Large request bodies, slow clients, alert or MAC flooding, malformed packets | 64 KB body cap (12 MB for the OUI import). 20 s socket timeout. Bounded queues and buffers. MAC-flood detector with an alert cap. Decoder exceptions contained. |
| **E**levation of privilege | Non-admin malware drives the admin instance | Admin instance has the same authentication. The session secret is handed over only via a one-time key valid 120 s. No endpoint takes file paths or launches arbitrary programs. The "open external analyser" feature was removed. |

### Misuse and abuse cases

| Misuse case | Outcome |
|---|---|
| Scanning someone else's public network or the internet | Refused: only private RFC 1918 ranges up to /16 are accepted, and the egress guard also blocks it. |
| A website silently starts scans (drive-by CSRF) | Refused: no session cookie cross-site (`SameSite=Strict`), no CSRF token, and Origin is rejected. |
| DNS-rebinding page reads results | Refused: Host header must be exactly `127.0.0.1:<port>` or `localhost:<port>`. |
| A malicious device name such as `<img onerror>` or terminal escape sequences | Neutralised: HTML-escaped and CSP-blocked in the UI, control characters stripped in the console and logs. |
| A malicious UPnP device sends an XML entity bomb or a redirect to the internet | Refused: DTD/ENTITY rejected, 300 KB cap, redirects not followed. |
| An attacker floods fake MAC addresses to bury real alerts | One "MAC flooding" alert is raised and individual alerts are capped. |
| Clickjacking the Delete or Quit buttons | Blocked: `frame-ancestors 'none'` and `X-Frame-Options: DENY`. Delete also needs a second click. |

## 4. Findings and fixes

Severity is the rating before the fix. OWASP references: Top 10 2021 (A01–A10), API Security Top 10 2023 (API1–API10), and ASVS 4.0.3 chapters (V1–V14).

| ID | Finding | CWE | OWASP | Sev. | Status and fix |
|---|---|---|---|---|---|
| F-01 | Local web API had no authentication; any local process or user could drive it | CWE-306 | A01, A07, API2, ASVS V2/V3 | High | **Fixed.** One-time login link, then a session cookie (`HttpOnly`, `SameSite=Strict`). All data and actions require the session. |
| F-02 | Session token embedded in a page any local process could fetch | CWE-200 | A01, API1 | High | **Fixed.** Page served only to authenticated sessions; the CSRF token is separate from the session cookie. |
| F-03 | App downloaded the manufacturer list from the internet, with OS-downloader fallbacks | CWE-494, CWE-829 | A08, ASVS V10/V14 | High | **Fixed.** All downloads removed. The list is imported from a local file, and the egress guard enforces no internet. |
| F-04 | Elevated instance could run look-alike tools from the current folder or PATH | CWE-427 | A05, ASVS V14.2 | High | **Fixed.** `sys_tool()` resolves to `System32` (Windows) or `/usr/sbin`, `/sbin`, `/usr/bin`, `/bin`. Never uses a shell. |
| F-05 | Elevated Python could import modules planted next to the script | CWE-427, CWE-114 | A08 | High | **Fixed.** Relaunch uses `python -I` (isolated mode); working directory is the script's folder. |
| F-06 | Endpoint could launch an external analyser with user-supplied arguments | CWE-78 (surface), CWE-269 | A03, API5 | High | **Fixed.** Feature removed; in-app analysis replaces it. |
| F-07 | Admin relaunch closed the original before the new copy was confirmed, so a failed relaunch left the user with no app (the reported bug) | CWE-754 | A04 | Medium | **Fixed.** Authenticated handoff: the original keeps running until the admin copy claims the session with a one-time key, then exits. Window is titled and a Quit button added. |
| F-08 | No Content Security Policy; inline scripts | CWE-1021, CWE-79 | A03, A05, ASVS V14.4 | Medium | **Fixed.** CSP `default-src 'none'; script-src 'nonce-…'; frame-ancestors 'none'…`. Saved reports carry a meta CSP with `connect-src 'none'`. |
| F-09 | JSON data embedded in HTML only escaped `</` | CWE-79 | A03 | Medium | **Fixed.** `<`, `>` and `&` encoded as `<` / `>` / `&`. Test covers script-breakout payloads. |
| F-10 | Some date strings rendered without escaping | CWE-79 | A03 | Medium | **Fixed.** `fmtDate` escapes. All templates were reviewed: every network-derived value goes through `esc()` or `textContent`. |
| F-11 | CSV export allowed spreadsheet formula injection from device names | CWE-1236 | A03 | Medium | **Fixed.** Cells starting with `= + - @ TAB CR` are prefixed with `'`. |
| F-12 | Network-supplied names printed raw to the console, allowing terminal escape injection | CWE-150, CWE-117 | A09 | Medium | **Fixed.** `safe_text()` strips control and bidi characters in all console and log output. |
| F-13 | UPnP XML parsed with no DTD/entity protection | CWE-776, CWE-611 | A05 | Medium | **Fixed.** `safe_xml()` refuses DOCTYPE/ENTITY, 300 KB cap. |
| F-14 | UPnP fetch followed redirects, which could leave the LAN | CWE-918 | A10, API7 | Medium | **Fixed.** Custom opener refuses redirects; only `http://<in-subnet IP>` allowed. |
| F-15 | Reverse DNS used the system resolver, which may query internet DNS | CWE-359 | A04 | Medium | **Fixed.** PTR query sent directly to the router (LAN) with ID/source validation. |
| F-16 | No limit on scan range; public ranges accepted | CWE-20 | A04, API4 | Medium | **Fixed.** Private RFC 1918 IPv4, maximum /16. |
| F-17 | Malformed packets could raise and stop the capture thread | CWE-248 | A04 | Medium | **Fixed.** Per-frame exception containment; fuzz test included. |
| F-18 | Unbounded alert growth from MAC flooding | CWE-400 | API4 | Medium | **Fixed.** MAC-flood detector, capped alerts, bounded buffers, alert-log rotation at 5 MB. |
| F-19 | No request-size, content-type or slow-client limits | CWE-400, CWE-770 | API4 | Medium | **Fixed.** 64 KB / 12 MB caps (413), JSON-only POST (415), 20 s timeouts, small listen queue. |
| F-20 | Local files written non-atomically with default permissions | CWE-732, CWE-362 | A05, ASVS V8 | Medium | **Fixed.** `write_private()`: temp file, `os.replace`, mode 0600, data folder 0700 (POSIX). Windows inherits the user-profile ACL. |
| F-21 | Port re-use (`SO_REUSEADDR`) on Windows let a second process bind the same port and hijack requests | CWE-605 | A05 | Medium | **Fixed.** `allow_reuse_address` disabled on Windows. |
| F-22 | Discovery sockets bound to all interfaces | CWE-1327 | A05 | Low | **Fixed.** Bound to the LAN interface address. |
| F-23 | Multicast TTL 2 | CWE-668 | A05 | Low | **Fixed.** TTL 1 (link-local only). |
| F-24 | Missing security headers | CWE-693 | A05, ASVS V14.4 | Low | **Fixed.** `nosniff`, `DENY`, `no-referrer`, COOP, CORP, `Permissions-Policy`, `no-store`. |
| F-25 | Server version banner | CWE-200 | A05 | Low | **Fixed.** Generic server name, no Python version. |
| F-26 | Error details (exception repr) returned to the UI | CWE-209 | A04 | Low | **Fixed.** Generic message to the UI; details only in the local console. |
| F-27 | No way to delete stored data | n/a (privacy) | ASVS V8.3 | Low | **Fixed.** Settings → Delete saved data (two-step confirm). |
| F-28 | No graceful shutdown from the UI | n/a | A04 | Low | **Fixed.** Quit button; monitor and capture stop cleanly. |
| F-29 | ADB finding overstated risk without verification | n/a (accuracy) | n/a | Info | **Fixed.** Protocol handshake distinguishes "open" from "approval required" (no commands are sent). |
| F-30 | TLS certificate verification disabled for LAN device probes | CWE-295 | A02 | Low | **Accepted (R-1).** |
| F-31 | Login link and handoff key appear briefly in process arguments | CWE-214 | A07 | Low | **Accepted (R-2).** |

## 5. Not applicable (and why)

| Area | Applicability |
|---|---|
| Mobile (MASVS) | No mobile app. |
| Cloud, Kubernetes, IaC, cloud workload protection | Nothing is deployed to any cloud; no containers or infrastructure code. |
| AI/LLM (prompt injection, jailbreaks, model supply chain) | The app contains no AI model and calls no AI service. |
| Third-party dependency CVEs (NVD) | No third-party runtime dependencies. Keep Python updated; CPython CVEs are published in the NVD under the `python` product. |
| Identity provider, OAuth, MFA | Single local user; access is bound to the person at the keyboard via the one-time link. |
| Database security | No database is used. Data is plain JSON files in the user profile. |
| Encryption at rest | Not applied: data lives in the user's own profile with OS permissions. Use full-disk encryption (e.g. the OS's built-in drive encryption) for defense in depth. |
| Encryption in transit | Loopback-only HTTP; traffic never leaves the machine. |

## 6. Residual risks (accepted)

| ID | Risk | Why accepted | Compensating controls |
|---|---|---|---|
| R-1 | TLS verification is off when reading LAN device admin pages | Home devices use self-signed certificates; only the page title and server header are read and nothing is sent | Read-only GET, 2.5 s timeout, 64 KB cap, LAN-only |
| R-2 | One-time login code (in the browser launch) and admin handoff key (in the elevated command line) are briefly visible to other processes of the same user | Same-user malware already has equal power over the user's browser | Single use, 120 s expiry, constant-time compare |
| R-3 | With packet capture enabled, the whole app runs as administrator | Windows only grants raw capture to elevated processes; splitting into a separate capture helper is on the roadmap | Same authentication, no file-path or command inputs, absolute tool paths, isolated Python, loopback-only |
| R-4 | A local admin or malware can read the files in the data folder | Out of scope for a desktop app | Minimal data stored, Delete button, recommend full-disk encryption |
| R-5 | The script itself can be modified by the same user before elevation | Same trust level as the user | Keep the app in a folder only you (or administrators) can write to; verify the SHA-256 hash after download |

## 7. Runtime monitoring and anomaly detection

The app itself provides runtime detection for the network it watches:

- ARP spoofing and gateway impersonation
- Rogue DHCP servers
- Port scans and ARP scans
- Remote-access sessions into the PC
- Unknown or joining devices
- MAC flooding
- Suspicious DNS (tunnelling) and clear-text credentials (on-demand checks)

Alerts are timestamped, written to an append-only local log, and can be exported to CSV.
