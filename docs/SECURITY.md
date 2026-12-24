# Security model and limitations

This is an educational authentication mini-project. Use fictional account information and unique throwaway passwords only. Do not use it as a production identity service.

## Controls

| Control | Implementation |
| --- | --- |
| Credential storage | bcryptjs, unique salts, default cost 12, enforced UTF-8 72-byte maximum, minimum 15 characters on registration. |
| Validation | Joi validates shape, types, email, allowed display-name characters and lengths. Registration/login do not normalize passwords. |
| SQL injection | Static SQLite prepared statements with bound parameters; no user input interpolated into SQL. |
| Session lifecycle | express-session with a SQLite-backed store, SHA-256 session ID lookup keys, signed cookies, rotation on login and 2FA changes, inactivity/absolute expiry, logout destruction. |
| CSRF | Random session-bound token in a custom header, same-origin browser checks, SameSite=Strict cookies. |
| Transport | HTTPS required in production, Secure + HttpOnly cookies with __Host- prefix, HSTS in production. Local HTTP is loopback-only. |
| Browser protection | Helmet CSP, anti-framing, no MIME sniffing, no inline scripts, no third-party CDN, no raw HTML from user content. |
| Abuse protection | In-process rate limits by IP and account key; capped JSON bodies; expiry of incomplete TOTP challenges. |
| TOTP | Authenticator app QR or manual setup, 6-digit codes, 30-second rotation, 30-second tolerance and stored last accepted time step to prevent code reuse. AES-256-GCM encrypts setup keys. |
| Secrets | .env is excluded from Git. Local initialization generates random keys; the production runtime requires environment-provided keys. |
| Logging | Winston structured event names without raw passwords, codes, user emails, cookies, request bodies or stacks. Errors shown to users are generic. |

## Threat model

The app assumes a single Node.js process, a trusted OS and database directory, an accurate clock, and a correctly configured TLS reverse proxy. Development must stay on the loopback interface. Sensitive fields are used only for the requested authentication workflow; account records remain in the local SQLite database until the operator removes it.

A stolen application server or its environment keys can compromise credentials and TOTP keys. bcrypt intentionally caps passwords at 72 UTF-8 bytes; Argon2id is the preferred new-system password KDF in OWASP guidance. bcrypt was chosen to match the tutorial and assignment. The rate limiter is local to one process and resets on restart, so it cannot stop distributed denial-of-service attacks, and account throttling may deny legitimate attempts temporarily. This app does not verify email ownership, implement password resets/recovery codes, detect compromised passwords, support passkeys, provide device management or independent security auditing. TOTP is not phishing-resistant. A production service needs stronger deployment, monitoring, recovery, data retention, and abuse controls.

Do not use the same session/MFA keys between deployments. Rotating the session key invalidates sessions. Losing or changing the MFA encryption key makes existing TOTP enrollment unreadable; protect it and use managed backups.

## Reference material

- OWASP: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- OWASP: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- OWASP: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- Express security practices: https://expressjs.com/en/advanced/best-practice-security.html
- Node.js SQLite: https://nodejs.org/api/sqlite.html
- TOTP RFC 6238: https://www.rfc-editor.org/rfc/rfc6238
