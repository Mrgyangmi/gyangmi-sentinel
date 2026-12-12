# Known Limitations

Honest list of what is not done or not yet hardened. Updated every phase.

## Phase 01

1. **Refresh token in `sessionStorage`.** The access token lives only in memory, but the
   refresh token is readable by JavaScript in the same tab, so an XSS bug could steal it.
   Mitigations: strict CSP, no `dangerouslySetInnerHTML`, React escaping. Planned: move the
   refresh token to an `HttpOnly`, `Secure`, `SameSite=Strict` cookie with CSRF protection.
2. **Rate limiting is in-process memory.** Correct for one backend process; with several
   replicas each has its own counters. Moves to Redis in Phase 02.
3. **TOTP secrets are stored unencrypted** in `users.mfa_secret`. Planned: application-level
   encryption with a key from the environment (Fernet) before v1.0.
4. **No MFA recovery codes.** An admin must disable MFA for a locked-out user by direct
   database action today; an admin "reset MFA" endpoint and recovery codes are planned.
5. **No email-based password reset** (email delivery arrives with alert notifications, Phase 03).
6. **Single database role.** The design separates `sentinel_app` (DML) and migrator (DDL) roles
   and makes `audit_logs` append-only via grants; Compose still uses one owner role.
7. **No TLS in the Compose file.** Put a reverse proxy (Caddy / Nginx) in front for any
   non-local use. Documented in Phase 09 deployment guide.
8. **Organizations are created only through the CLI.** No multi-tenant admin API yet.
9. **Custom roles** are supported by the schema but have no API yet (built-in roles only).
10. **CI has not run yet** because the repository has not been pushed to GitHub.
12. **MFA setup shows the key as text, not a QR code.** Manual entry works in all authenticator
    apps; a QR code renderer will be added.
13. **Custom role editing UI** does not exist (built-in roles only, matching the API).
11. **No performance measurements yet.** Targets in the specification are not validated.
