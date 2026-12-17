# Security Policy

## Supported versions

Only the latest release (currently 1.0.x) and the latest commit on `main` receive security
fixes. v1.0.0 has not had an independent security assessment.

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Use GitHub's
**Security → Report a vulnerability** (private advisory) on this repository. Include steps to
reproduce, affected version or commit, and impact. You will receive an acknowledgement within
7 days.

## Scope and responsible use

- Gyangmi Sentinel must only be used to monitor systems and networks you own or are
  explicitly authorized to monitor.
- The project contains no offensive or destructive capabilities and will not accept
  contributions that add them. Disruptive response actions always require analyst approval.
- Never commit secrets, personal data, production logs or customer records. Test data in this
  repository is synthetic and labelled as such.

## Security controls in place

Argon2id password hashing · password policy · account lockout · TOTP MFA · short-lived JWT
access tokens bound to server-side sessions · rotating refresh tokens with reuse detection ·
backend RBAC on every endpoint · tenant isolation · strict input validation · security headers ·
rate limiting on authentication · append-only audit log · production start-up checks that refuse
development secrets · per-source ingest keys and an integrity chain · hashed evidence with chain of
custody · SSRF protection for feeds and webhooks · approval gates and separation of duties for
response playbooks (no automated containment) · read-only, non-root containers bound to
localhost · CI with `pip-audit`, `npm audit`, `cargo audit`, `bandit` and a secret scan.

Deployment guidance and a production checklist: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
Known gaps are listed in [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).
