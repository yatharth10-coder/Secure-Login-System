'use strict';
const fs = require('node:fs');
const crypto = require('node:crypto');
const path = require('node:path');
const envFile = path.join(__dirname, '..', '.env');
const env = [
  'NODE_ENV=development', 'HOST=127.0.0.1', 'PORT=3000',
  'PUBLIC_ORIGIN=http://127.0.0.1:3000',
  'SESSION_SECRET=' + crypto.randomBytes(48).toString('hex'),
  'MFA_KEY=' + crypto.randomBytes(32).toString('hex'),
  'DATABASE_PATH=./data/auth.sqlite',
  'TRUST_PROXY_HOPS=0', 'BCRYPT_ROUNDS=12', ''
].join('\n');
try {
  fs.writeFileSync(envFile, env, { flag: 'wx', mode: 0o600 });
  console.log('Created local .env with random keys. Never upload it.');
} catch (e) {
  if (e.code === 'EEXIST') console.log('Existing .env kept unchanged.');
  else throw e;
}
