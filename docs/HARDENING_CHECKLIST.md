# Developer security hardening checklist

Tick every item before each release. Items marked ✅ are already implemented and covered by `tests/test_security.py` or by review.

## Architecture and least privilege
- [x] ✅ Server binds to `127.0.0.1` only; no option to listen on other interfaces
- [x] ✅ No network listener other than the loopback UI; discovery sockets bound to the LAN address with ephemeral ports
- [x] ✅ Administrator rights requested only on explicit user action (Enable packet capture), via the OS consent prompt
- [x] ✅ Elevated relaunch uses `python -I` and the script's own folder as working directory
- [ ] Roadmap: move packet capture into a minimal elevated helper process so the UI server never runs as admin (R-3)

## Authentication, session, CSRF (OWASP A01/A07, API2, ASVS V2–V4)
- [x] ✅ One-time login code (`secrets.token_urlsafe`, 120 s, single use)
- [x] ✅ Session cookie `HttpOnly; SameSite=Strict; Path=/`, random per run, compared in constant time
- [x] ✅ Every state-changing request needs the CSRF header token, an allowed `Origin`/`Sec-Fetch-Site` and JSON content type
- [x] ✅ Exact `Host` header check (anti DNS-rebinding)
- [x] ✅ Admin handoff uses a one-time 120 s key; secrets never written to disk

## Input handling (A03, API3/API8, ASVS V5)
- [x] ✅ All network-derived text HTML-escaped or set via `textContent`; no inline event handlers
- [x] ✅ JSON-in-HTML encodes `< > &`
- [x] ✅ Control and bidi characters stripped before console or log output
- [x] ✅ XML: DTD/ENTITY refused, size-capped; JSON responses size-capped
- [x] ✅ Scan targets validated: private IPv4, maximum /16
- [x] ✅ Analysis IDs allow-listed; IP/MAC parameters parsed with `ipaddress` / `norm_mac`
- [x] ✅ CSV export neutralises formula prefixes
- [x] ✅ Packet decoders bounded; exceptions contained (fuzz-tested)

## Browser hardening (A05, ASVS V14.4)
- [x] ✅ CSP: `default-src 'none'`, per-response script nonce, `connect-src 'self'`, `frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'none'`
- [x] ✅ Saved reports include a meta CSP with `connect-src 'none'`
- [x] ✅ `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, COOP and CORP `same-origin`, `Permissions-Policy`, `Cache-Control: no-store`
- [ ] Optional: replace inline `style=` attributes with classes so `style-src 'unsafe-inline'` can be dropped

## Network egress and privacy
- [x] ✅ Process-wide egress guard: only private, loopback, link-local and link-scope multicast destinations
- [x] ✅ No downloads, update checks, telemetry, analytics, crash reporting or external fonts/scripts
- [x] ✅ Reverse DNS asked of the router only; multicast TTL 1; HTTP redirects refused
- [x] ✅ Captured packets held in memory only (bounded ring); `.pcap` only on explicit download
- [x] ✅ No database; plain JSON files in the user profile; Delete saved data in Settings

## Process execution (A03/A05)
- [x] ✅ OS tools run by absolute system path, list arguments, `shell=False`, stdin closed, timeouts
- [x] ✅ No endpoint launches programs or accepts file paths

## Storage and logging (A09, ASVS V7/V8)
- [x] ✅ Atomic writes; files 0600 and folder 0700 on POSIX
- [x] ✅ Alert log size-capped (5 MB) with one rotation
- [x] ✅ No secrets or tokens are logged; login links appear only in the user's own console

## Availability (API4)
- [x] ✅ Body limits (64 KB / 12 MB import), 20 s socket timeout, bounded queues and buffers
- [x] ✅ Alert deduplication and MAC-flood cap

## Supply chain and CI/CD
- [x] ✅ Zero third-party runtime dependencies (SCA surface: CPython only)
- [ ] Publish a SHA-256 checksum (and ideally a Sigstore or GPG signature) for each release archive
- [ ] In CI, run: `python -m pyflakes homenet_scout.py`, `bandit -q homenet_scout.py` (fail on Medium/High), `python -m unittest discover -s tests`
- [ ] Pin CI tool versions and use read-only CI tokens; protect the release branch and require review
- [ ] Keep `THIRD_PARTY_LICENSES.md` current; confirm no GPL-only component is added

## Release gate
- [ ] All tests pass on Windows, macOS and Linux
- [ ] Bandit shows no Medium/High (or each is justified with `# nosec` and a reason)
- [ ] Manual check: page locked without the link; Quit works; Delete saved data works; no outbound connections (verify with the OS firewall log)
- [ ] `docs/SECURITY_REVIEW.md` updated with any new findings
