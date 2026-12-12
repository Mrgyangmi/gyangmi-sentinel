# Security Policy

## Supported versions

Gyangmi Sentinel is pre-1.0. Only the latest commit on `main` receives security fixes.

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

## Security controls in place (Phase 01)

Argon2id password hashing · password policy · account lockout · TOTP MFA · short-lived JWT
access tokens bound to server-side sessions · rotating refresh tokens with reuse detection ·
backend RBAC on every endpoint · tenant isolation · strict input validation · security headers ·
rate limiting on authentication · append-only audit log · dependency audit in CI.
Known gaps are listed in [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).
