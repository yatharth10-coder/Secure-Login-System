# Secure Login System

A full-stack authentication system built with Node.js, Express, and SQLite. The project demonstrates secure account registration, password-based login, server-side session management, and optional authenticator-based two-factor authentication (TOTP).

[![Node.js](https://img.shields.io/badge/Node.js-24_LTS-339933?logo=nodedotjs&logoColor=white)](https://nodejs.org/)
[![Express](https://img.shields.io/badge/Express-5-000000?logo=express&logoColor=white)](https://expressjs.com/)
[![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?logo=sqlite&logoColor=white)](https://sqlite.org/)
[![Railway](https://img.shields.io/badge/Railway-Live_Demo-0B0D0E?logo=railway&logoColor=white)](https://secure-login-system-production.up.railway.app/)

**[Launch Live Demo](https://secure-login-system-production.up.railway.app/)** · [Source Code](https://github.com/yatharth10-coder/Secure-Login-System)

> **Educational demonstration:** Use fictional names, email addresses, and unique throwaway passwords only. This application retains demo account records in its database. It is not a production identity provider.

## Overview

The project implements real server-side authentication rather than a simulated login interface. It addresses the core security requirements of a login system: protecting stored passwords, validating input, preventing unsafe database queries, maintaining authenticated sessions, and supporting a second authentication factor.

The application is deployed on Railway using Docker, public HTTPS, environment-managed secrets, and an attached persistent SQLite volume.

## Key Features

| Feature | Implementation |
| --- | --- |
| User registration and login | Account creation and credential verification through an Express API |
| Password hashing | Salted bcrypt hashes with a default cost factor of 12 |
| Input validation | Joi schemas, constrained data types, and bounded request bodies |
| SQL injection protection | Parameterized SQLite prepared statements |
| Session management | SQLite-backed server-side sessions, signed cookies, session rotation, and logout |
| Two-factor authentication | TOTP authenticator enrollment, QR code, encrypted secrets, and replay prevention |
| Request protection | Session-bound CSRF tokens, same-origin checks, and IP/account rate limiting |
| HTTPS and security headers | Helmet, Content Security Policy, HSTS in production, and secure cookies |
| Secret management | Independently generated environment keys; no hard-coded deployment secrets |
| Monitoring and testing | Structured Winston logging, integration tests, and a GitHub Actions workflow |

## Screenshots

The screenshots below are captured from the working application with fictional accounts.

| Sign-in interface | Account security dashboard |
| --- | --- |
| ![Sign-in interface](screenshots/01-sign-in.png) | ![Account security dashboard](screenshots/03-account-dashboard.png) |

| Account registration | Two-factor authentication enabled |
| --- | --- |
| ![Account registration](screenshots/02-registration.png) | ![Two-factor authentication enabled](screenshots/04-2fa-enabled.png) |

[Two-factor sign-in challenge](screenshots/05-2fa-challenge.png) · [Mobile layout](screenshots/06-mobile.png)

## Technology Stack

| Layer | Technology |
| --- | --- |
| Frontend | HTML5, CSS3, vanilla JavaScript |
| Runtime | Node.js 24 LTS |
| Backend | Express |
| Database | SQLite (built-in Node.js SQLite API) |
| Authentication | bcryptjs, express-session |
| Validation and security | Joi, Helmet, express-rate-limit |
| Two-factor authentication | otplib, QRCode, AES-256-GCM for stored TOTP secrets |
| Configuration and logging | dotenv, Winston |
| Testing | Node.js test runner, Supertest |
| Deployment | Docker, Railway, persistent volume |
| Version control and CI | Git, GitHub, GitHub Actions |

## System Architecture

```mermaid
flowchart LR
    U[Browser interface] <-->|HTTPS| P[Railway TLS proxy]
    P <--> A[Express API]
    A --> V[Joi validation and CSRF checks]
    V --> H[bcrypt verification]
    H --> M{2FA enabled?}
    M -->|Yes| T[TOTP challenge]
    M -->|No| S[Rotate authenticated session]
    T -->|Valid fresh code| S
    A <--> D[(SQLite users and sessions)]
    S --> D
    S --> U
```

### Authentication workflow

1. **Registration:** The backend validates the submitted fields, generates a salted bcrypt hash, and stores the account through a parameterized database query.
2. **Login:** The password is verified against the stored hash. Invalid credentials receive a generic error response.
3. **Two-factor challenge:** If TOTP is enabled, authentication remains incomplete until a fresh six-digit authenticator code is accepted.
4. **Session creation:** The application rotates the session identifier and issues a signed HttpOnly cookie. The session is stored server-side, and the lookup identifier is hashed.
5. **Account security:** An authenticated user can configure or disable 2FA with the required verification.
6. **Logout:** The server destroys the session and clears the session cookie.

## Security Controls

- **Password storage:** Passwords are never intentionally stored in plaintext. Registration requires at least 15 characters, subject to bcrypt's 72-byte UTF-8 limit.
- **Session protection:** Sessions expire after 30 minutes of inactivity or a maximum of eight hours. The production cookie uses Secure, HttpOnly, SameSite=Strict, and the `__Host-` prefix.
- **CSRF defense:** State-changing requests require a valid session-bound token; mismatched origins are rejected.
- **Database access:** Prepared statements keep user-controlled values separate from SQL query structure.
- **2FA:** TOTP secrets are encrypted with AES-256-GCM. Enrollment requires the current password, and accepted time steps cannot be reused.
- **HTTP protections:** Helmet applies security headers, and production-mode requests must be recognized as HTTPS through the configured reverse proxy.
- **Abuse prevention:** Login and authentication endpoints have in-process rate limits. This reduces repeated attempts but does not provide complete distributed denial-of-service protection.
- **Logging:** Structured security events avoid intentionally logging raw passwords, authenticator codes, session identifiers, and request bodies.

## Local Installation

### Prerequisites

- Node.js **24 LTS** and npm
- Git, or the repository downloaded as a ZIP
- An authenticator application if you want to test 2FA

### Option 1 — Windows launcher

1. Download or clone the repository.
2. Install Node.js 24 LTS from [nodejs.org](https://nodejs.org/).
3. Double-click `start-windows.bat`.
4. Keep the server window open and access [http://127.0.0.1:3000](http://127.0.0.1:3000/).

### Option 2 — Terminal

```bash
git clone https://github.com/yatharth10-coder/Secure-Login-System.git
cd Secure-Login-System
npm ci
npm run setup
npm start
```

The setup script generates a local `.env` file with independent random security keys if it does not already exist. SQLite is initialized automatically; no separate database server is required.

## How to Use the Demo

1. Open the [live application](https://secure-login-system-production.up.railway.app/) or the local URL.
2. Select **Create account** and enter fictional details (for example, an unused address under `example.test`).
3. Use a unique throwaway password that satisfies the registration requirements.
4. Sign in to open the account security dashboard.
5. Optionally enable two-factor authentication, scan the QR code with an authenticator, and provide the current code.
6. Sign out, then sign in again to test the 2FA challenge. Wait for a fresh code if the previous one was already accepted.

Never enter credentials used for a real service or share the authenticator enrollment key.

## Testing and Verification

Verification was performed on **25 December 2026 (IST)** for the local test suite and deployed Railway application.

| Verification | Result |
| --- | --- |
| Local automated integration tests | **27/27 passed** |
| Live HTTPS/API checks | **15/15 passed** |
| Local file-backed SQLite restart test | **Passed** |
| Railway deployment and volume attachment | **Successful** |
| Account persistence after an actual Railway redeployment | Not independently verified |

The live checks used only a newly generated fictional account. They covered the health endpoint, HTTPS headers, unauthorized account access, secure cookie flags, CSRF rejection, input validation, registration, invalid and valid login, session rotation, account data exposure, TOTP enrollment, logout, mandatory 2FA challenge, code replay rejection, and successful fresh-code verification. The account was signed out at the end.

Run the automated suite and dependency audit locally:

```bash
npm test
npm audit --audit-level=high
```

The integration suite additionally verifies bcrypt storage and unique salts, prepared-query input handling, session expiry, rate limiting, encrypted TOTP storage, and session invalidation. The GitHub Actions workflow is configured to run tests and dependency auditing on Node.js 24.

See [Testing documentation](docs/TESTING.md) for the original local verification details; the hosted results above are the subsequent deployment verification.

## Railway Deployment

**Live application:** [secure-login-system-production.up.railway.app](https://secure-login-system-production.up.railway.app/)

The Docker image builds the Node.js server and serves the frontend. Railway terminates HTTPS at its proxy and forwards requests to the application on port 3000.

| Environment variable | Deployment configuration |
| --- | --- |
| `NODE_ENV` | `production` |
| `HOST` | `0.0.0.0` |
| `PORT` | `3000` |
| `PUBLIC_ORIGIN` | Exact HTTPS public origin, without a path |
| `TRUST_PROXY_HOPS` | `1` for the configured deployment; verify for other hosts |
| `DATABASE_PATH` | `/app/data/auth.sqlite` |
| `BCRYPT_ROUNDS` | `12` |
| `SESSION_SECRET` | Independently generated random hex secret (48 bytes recommended) |
| `MFA_KEY` | Independently generated 32-byte random hex key |

The persistent volume is mounted at `/app/data`. The updated Dockerfile initializes the mounted directory's permissions at startup, then drops privileges to the non-root `node` user before starting the application.

For a new deployment, generate fresh secrets locally and set them as private environment variables in the hosting service. Never commit `.env`, database contents, or secret values. Keep the existing MFA encryption key backed up securely: losing or replacing it makes previously encrypted TOTP secrets unreadable.

For additional configuration guidance, see [Deployment documentation](docs/DEPLOYMENT.md). Availability depends on Railway's hosting limits and resource allowance.

## Repository Structure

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
├── scripts/
│   └── setup.js
├── src/
│   ├── app.js
│   ├── config.js
│   ├── database.js
│   ├── logger.js
│   ├── security.js
│   └── server.js
├── tests/
│   └── auth.test.js
├── .env.example
├── .gitignore
├── .dockerignore
├── Dockerfile
├── package.json
├── package-lock.json
├── start-windows.bat
└── README.md
```

Generated environment files, account databases, dependency folders, and logs are excluded from Git.

## Limitations and Future Improvements

This project is scoped to an educational, single-instance authentication demo. It has not received an independent penetration test or production security audit.

Potential improvements include:

- Email ownership verification, password reset, recovery codes, and account deletion.
- Phishing-resistant authentication using passkeys or WebAuthn.
- Distributed rate limiting and enhanced security monitoring.
- Database backup and restore verification, including hosted restart testing.
- A review of password hashing and a production migration strategy.

TOTP is not phishing-resistant, and a compromised server or exposed deployment secrets can undermine authentication. See [Security model](docs/SECURITY.md) for the detailed assumptions and limitations.

## Learning Resources

- [Node.js Security Best Practices — CodeLucky tutorial](https://youtu.be/BbbOPxzK5EY)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [Express Security Best Practices](https://expressjs.com/en/advanced/best-practice-security.html)
- [Node.js SQLite API](https://nodejs.org/api/sqlite.html)
- [RFC 6238 — TOTP](https://www.rfc-editor.org/rfc/rfc6238)

This is an original educational implementation informed by the assignment requirements and tutorial concepts.

## Author

**Yatharth Ganeshe**  
BCA, Amity University Mumbai  
[GitHub — yatharth10-coder](https://github.com/yatharth10-coder)
