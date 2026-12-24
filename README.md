# Secure Login System

A Node.js / Express authentication mini-project with bcrypt password hashing, SQLite persistence, session-based authentication, and optional authenticator-app two-factor authentication (TOTP).

> **Educational demo:** register only fictional accounts and use unique throwaway passwords. This is not a production identity provider.

## Features

- Registration and login with salted bcrypt hashes (cost 12 by default).
- Server-side input validation using Joi, bounded JSON bodies, and parameterized SQLite queries.
- Server-side persistent sessions with signed HttpOnly and SameSite cookies, session rotation, logout and timeouts.
- Optional authenticator-based 2FA: setup QR code, manual key, verification, encrypted TOTP secret, code-reuse prevention, and re-authenticated disabling.
- Helmet security headers, session-bound CSRF protection, and IP/account rate limits.
- Environment-managed secrets, structured Winston logging, generic authentication errors and dependency auditing.
- Responsive dark authentication dashboard and account-security view.
- Automated integration tests using Node's test runner and Supertest.

## Quick start

**Requirements:** Node.js 24 LTS and npm. This project uses built-in Node SQLite and does not require a separate database installation or a Python runtime.

### Windows

1. Install Node.js 24 LTS from [nodejs.org](https://nodejs.org/).
2. Extract the ZIP and open the Secure-Login-System folder.
3. Double-click `start-windows.bat`. It installs dependencies if needed and generates local environment keys.
4. Visit **http://127.0.0.1:3000/**. Keep the server window open.

### Terminal (Windows/macOS/Linux)

```bash
npm ci
npm run setup
npm start
```

Use a fictional email (for example, a unique address under `example.test`) and a newly created demo password of at least 15 characters, no more than 72 UTF-8 bytes. After creating an account, sign in using those details. Within the dashboard, optionally enable 2FA by scanning the QR in an authenticator app and entering a current code. During subsequent logins, wait for a fresh code if the previous code was already used.

## Screenshots

Actual local browser captures from the working application (fictional demo account):

| Sign in | Account dashboard |
| --- | --- |
| ![Sign in](screenshots/01-sign-in.png) | ![Dashboard](screenshots/03-account-dashboard.png) |

| Registration | 2FA enabled |
| --- | --- |
| ![Registration](screenshots/02-registration.png) | ![2FA enabled](screenshots/04-2fa-enabled.png) |

[2FA sign-in challenge](screenshots/05-2fa-challenge.png) · [Mobile view](screenshots/06-mobile.png)

## How it works

```mermaid
flowchart LR
    B[Browser UI] -->|Validation + CSRF| E[Express API]
    E --> H[bcrypt password verification]
    E --> D[(SQLite users and sessions)]
    E --> M[TOTP challenge if enabled]
    M --> D
    H --> S[Rotate authenticated session]
    M --> S
    S --> B
```

- Account creation validates inputs, hashes the password with a unique salt, and stores the resulting hash via a bound SQLite query.
- Login compares the provided password against the stored hash. If TOTP is enabled, the session stays unauthenticated until a fresh code is verified.
- The authenticated session is rotated and stored server-side. A signed cookie identifies the session; SQLite stores the session ID's hash.
- Logout deletes the session. 2FA settings changes rotate the current session and invalidate previously authorized sessions.

## Project structure

```text
Secure-Login-System/
├── .github/workflows/tests.yml
├── docs/
│   ├── DEPLOYMENT.md
│   ├── SECURITY.md
│   └── TESTING.md
├── public/
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── screenshots/
├── scripts/setup.js
├── src/
│   ├── app.js
│   ├── config.js
│   ├── database.js
│   ├── logger.js
│   ├── security.js
│   └── server.js
├── tests/auth.test.js
├── .env.example
├── .gitignore
├── Dockerfile
├── package.json
├── package-lock.json
└── start-windows.bat
```

Generated `.env`, database files and `node_modules` intentionally remain outside version control.

## Tests

```bash
npm test
npm audit --audit-level=high
```

The 27-test integration suite covers registration, password hashing and salts, validation, safe SQL usage, cookie flags, CSRF, session rotation and expiry, logout, throttling, encryption of TOTP secrets, 2FA challenge, code replay prevention and invalidation of other sessions on 2FA changes. GitHub Actions is configured to run the suite on Node.js 24. See [local verification results](docs/TESTING.md).

## Deployment

See [deployment instructions](docs/DEPLOYMENT.md). This is an actual Node.js application; Streamlit Cloud is not a direct host for this server. A production-mode demonstration needs HTTPS, a correctly trusted reverse proxy, securely generated environment keys and persistent SQLite disk storage.

## Limitations

See the [security model](docs/SECURITY.md). No email verification, password reset/recovery, breach lookup, passkeys or production security guarantee. Rate limiting is single-process, TOTP is not phishing-resistant, and public hosting retains the fictional account records in the configured database. Do not reuse production credentials.

## References and learning resource

- [Node.js security best practices tutorial — CodeLucky](https://youtu.be/BbbOPxzK5EY)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [Express production security best practices](https://expressjs.com/en/advanced/best-practice-security.html)
- [Node.js SQLite API](https://nodejs.org/api/sqlite.html)

This is an original implementation based on the task requirements and tutorial concepts.
