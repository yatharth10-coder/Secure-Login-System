# Verification

Local verification performed on Node.js v24.24.0.

## Automated integration suite

`npm test`: 27 tests passed, 0 failed, 0 skipped.

The suite checks stored password hashes, separate salts, duplicate account handling, invalid input, UTF-8 bcrypt length, unknown fields, valid login, generic login errors, SQL-like input rejection, missing/cross-origin/foreign-session CSRF token handling, JSON shape and body size, cookie and security headers, HTTPS configuration, logout, expiry, hashed session identifiers, login rate limit, MFA password requirements, encrypted TOTP secret, enrollment expiry, fresh OTP and replay rejection, session invalidation, challenge expiry, and static/error responses.

## Actual browser verification

A local Chromium browser was used to register a fictional account, reject an invalid login, successfully sign in, load the dashboard, generate and verify TOTP setup with the QR present, sign out, sign in with the two-factor challenge, reject the already-used code, verify a new time-step code, and sign out. The 390px mobile layout had no horizontal overflow; no JavaScript page errors were observed.

Screenshots are included in the repository and do not contain any live OTP secret or password.

## Dependency audit

`npm audit --audit-level=high` returned zero reported vulnerabilities during local verification. This is a point-in-time result, not a comprehensive security assessment.

## Not verified

The Windows launcher was reviewed but not executed on a Windows machine. The Dockerfile and public hosting instructions were not deployed on a cloud host. GitHub Actions is included but must run on the user's repository after upload. This educational project has not received an independent penetration test.
