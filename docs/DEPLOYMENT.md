# Deployment guide

The browser UI is served by Express; the server uses Node.js 24 and SQLite. Streamlit Community Cloud runs Python Streamlit apps and cannot directly run this Node.js server as a Streamlit app. Do not convert the backend to a static HTML site: registration, hashing, sessions and MFA require a real server.

## Local Windows

Install Node.js 24 LTS, unzip the full folder, and double-click start-windows.bat. The first run installs locked dependencies. The script creates a local .env with fresh random keys if needed and opens the browser at http://127.0.0.1:3000/. Keep the server window running.

Alternatively, in a terminal opened inside the project:

```sh
npm ci
npm run setup
npm start
```

## Node-compatible hosting (optional)

Use a Node 24 compatible hosting service/container platform with a TLS reverse proxy and writable persistent disk. The Dockerfile is provided as an alternative. Public demos should accept fictional credentials only. Avoid deploying an account system unless you understand the privacy and persistence implications.

Configure the deployment environment (do not upload the generated .env):

| Name | Value |
| --- | --- |
| NODE_ENV | production |
| HOST | 0.0.0.0 |
| PORT | Platform-assigned port (default 3000) |
| PUBLIC_ORIGIN | Exact HTTPS public origin, without a path |
| SESSION_SECRET | Independent random hex secret, 48 bytes recommended |
| MFA_KEY | Independent 32-byte random hex key |
| DATABASE_PATH | Absolute path on persistent disk, e.g. /app/data/auth.sqlite |
| TRUST_PROXY_HOPS | Exact number of trusted proxy hops between browser and the app (commonly 1, only if confirmed by the provider; the provided server speaks HTTP behind the TLS proxy) |
| BCRYPT_ROUNDS | 12 (benchmark for your host) |

Generate each independently using Node locally:
```sh
node -e "console.log(require('node:crypto').randomBytes(48).toString('hex'))"
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

Install/build command: `npm ci --omit=dev`. Start command: `npm start`.

The production app rejects requests it cannot establish as HTTPS. Restrict direct access to the backend behind the TLS proxy and ensure it strips or overwrites forwarded headers; never blindly trust arbitrary clients. These deployment instructions are configuration guidance, not a tested live deployment. Use a single instance with persistent disk, since the SQLite database and rate limiter are not a multi-instance identity architecture. Do not deploy with example keys, HTTP, permissive proxies or ephemeral account storage. Verify the real public URL using dummy credentials after deployment.
