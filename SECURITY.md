# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the maintainers rather than in a public issue. Include steps to reproduce, the affected version and your OS. We aim to acknowledge reports within 5 working days.

## Supported versions

Only the latest release receives security fixes.

## Security design at a glance

- Runs entirely on your computer. It **never connects to the internet**, and a built-in guard blocks any attempt to do so.
- The web interface listens on `127.0.0.1` only and opens through a one-time private link. Every action is protected against cross-site requests.
- No database is used. The small JSON files it keeps can be deleted from **Settings → Delete saved data**.
- Network checks are non-intrusive: it never tries passwords or exploits.

See `docs/SECURITY_REVIEW.md` for the threat model and findings, and `docs/HARDENING_CHECKLIST.md` for the release checklist.

## Verifying your copy

Keep HomeNet Scout in a folder only you can change. Compare the SHA-256 checksum of a downloaded release with the published one before running it, especially before enabling packet capture, which runs with administrator rights.
