'use strict';
const path = require('node:path');
const dotenv = require('dotenv');
function loadConfig(env = process.env) {
  if (env === process.env) dotenv.config({ path: path.join(__dirname, '..', '.env'), quiet: true });
  const production = env.NODE_ENV === 'production';
  const port = Number(env.PORT || 3000);
  const host = env.HOST || (production ? '0.0.0.0' : '127.0.0.1');
  const origin = new URL(env.PUBLIC_ORIGIN || ('http://127.0.0.1:' + port));
  if (!['http:', 'https:'].includes(origin.protocol) || origin.username || origin.password ||
      origin.pathname !== '/' || origin.search || origin.hash) throw Error('PUBLIC_ORIGIN must be an HTTP(S) origin.');
  if (production && origin.protocol !== 'https:') throw Error('Production requires HTTPS PUBLIC_ORIGIN.');
  if (!production && !['127.0.0.1','localhost','::1'].includes(host)) throw Error('Development is loopback-only.');
  if (!production && !['127.0.0.1','localhost','[::1]'].includes(origin.hostname)) throw Error('Development origin must be loopback.');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error('Invalid PORT.');
  if (!/^[a-f0-9]{64,}$/i.test(env.SESSION_SECRET || '')) throw Error('Missing strong SESSION_SECRET. Run npm run setup.');
  if (!/^[a-f0-9]{64}$/i.test(env.MFA_KEY || '')) throw Error('Missing 32-byte MFA_KEY. Run npm run setup.');
  const trustProxyHops = Number(env.TRUST_PROXY_HOPS || 0);
  if (!Number.isInteger(trustProxyHops) || trustProxyHops < 0 || trustProxyHops > 3 || (!production && trustProxyHops)) throw Error('Invalid TRUST_PROXY_HOPS.');
  const rounds = Number(env.BCRYPT_ROUNDS || 12);
  if (!Number.isInteger(rounds) || rounds < 10 || rounds > 14) throw Error('BCRYPT_ROUNDS must be 10–14.');
  return { production, host, port, origin:origin.origin, sessionSecret:env.SESSION_SECRET,
    mfaKey:Buffer.from(env.MFA_KEY,'hex'), databasePath: env.DATABASE_PATH === ':memory:' ? ':memory:' : path.resolve(__dirname,'..',env.DATABASE_PATH || './data/auth.sqlite'),
    trustProxyHops, rounds, idleMs:30*60*1000, absoluteMs:8*60*60*1000 };
}
module.exports = { loadConfig };
