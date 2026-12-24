'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const request=require('supertest');
const bcrypt=require('bcryptjs');
const {generateSync}=require('otplib');
const crypto=require('node:crypto');
const {createApp}=require('../src/app');
const {loadConfig}=require('../src/config');
const {makeLogger}=require('../src/logger');
const {decryptSecret}=require('../src/security');
const profile={name:'Demo Tester',email:'test@example.test',password:'Training-only-Passphrase!2026'};
const mkEnv=()=>({NODE_ENV:'development',PUBLIC_ORIGIN:'http://127.0.0.1:3000',SESSION_SECRET:crypto.randomBytes(48).toString('hex'),MFA_KEY:crypto.randomBytes(32).toString('hex'),DATABASE_PATH:':memory:',BCRYPT_ROUNDS:'10'});
function fixture(t,options={}){
  let clock=Date.now();
  const config={...loadConfig(mkEnv()),...options};
  const instance=createApp(config,{logger:makeLogger(true),now:()=>clock});
  t.after(instance.close);
  return {...instance,config,agent:()=>request.agent(instance.app),now:()=>clock,advance:ms=>{clock+=ms;}};
}
async function getSession(agent){const res=await agent.get('/api/session').expect(200);assert.match(res.body.csrfToken,/^[a-f0-9]{64}$/);return res.body;}
function post(agent,token,route,body={}){return agent.post(route).set('X-CSRF-Token',token).send(body);}
async function register(agent,user=profile){const initial=await getSession(agent);await post(agent,initial.csrfToken,'/api/register',user).expect(200);return initial;}
async function login(agent,user=profile){const initial=await getSession(agent);return post(agent,initial.csrfToken,'/api/login',{email:user.email,password:user.password}).expect(200);}
async function enroll(f,agent,token){
  const start=await post(agent,token,'/api/mfa/setup',{password:profile.password}).expect(200);
  assert.match(start.body.qr,/^data:image\/png;base64,/);assert.match(start.body.secret,/^[A-Z2-7]+$/);
  const code=generateSync({secret:start.body.secret,epoch:Math.floor(f.now()/1000)});
  const confirm=await post(agent,token,'/api/mfa/confirm',{code}).expect(200);
  assert.equal(confirm.body.user.mfaEnabled,true);return {secret:start.body.secret,code,token:confirm.body.csrfToken};
}

test('registration stores a bcrypt hash, normalized email, and no plaintext password',async t=>{
  const f=fixture(t),a=f.agent();await register(a,{...profile,email:' TEST@EXAMPLE.TEST '});
  const user=f.db.prepare('SELECT * FROM users').get();
  assert.equal(user.email,profile.email);assert.match(user.password_hash,/^\$2[aby]\$10\$/);
  assert.notEqual(user.password_hash,profile.password);assert.ok(await bcrypt.compare(profile.password,user.password_hash));
});
test('duplicate registration has the same response and does not overwrite password',async t=>{
  const f=fixture(t),a=f.agent();const initial=await register(a);
  const first=f.db.prepare('SELECT password_hash FROM users').get().password_hash;
  const duplicate=await post(a,initial.csrfToken,'/api/register',{...profile,password:'Different-Password-2026!'}).expect(200);
  assert.equal(duplicate.body.message,'Registration processed. If this is your new account, sign in with the password you chose.');
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM users').get().n,1);
  assert.equal(f.db.prepare('SELECT password_hash FROM users').get().password_hash,first);
});
test('password hashes use independent salts',async t=>{
  const f=fixture(t);await register(f.agent());await register(f.agent(),{...profile,email:'another@example.test'});
  const hashes=f.db.prepare('SELECT password_hash FROM users').all().map(x=>x.password_hash);
  assert.notEqual(hashes[0],hashes[1]);
});
test('invalid email and weak passwords are rejected',async t=>{
  const f=fixture(t),a=f.agent(),s=await getSession(a);
  for(const input of [{...profile,email:'not-an-email'},{...profile,password:'short'},{...profile,name:'<script>'}])await post(a,s.csrfToken,'/api/register',input).expect(400);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM users').get().n,0);
});
test('bcrypt byte limit and non-string values are rejected',async t=>{
  const f=fixture(t),a=f.agent(),s=await getSession(a);
  await post(a,s.csrfToken,'/api/register',{...profile,password:'é'.repeat(40)}).expect(400);
  await post(a,s.csrfToken,'/api/register',{...profile,password:{text:'invalid'}}).expect(400);
});
test('unknown fields are rejected',async t=>{
  const f=fixture(t),a=f.agent(),s=await getSession(a);
  await post(a,s.csrfToken,'/api/register',{...profile,role:'admin'}).expect(400);
});
test('login authenticates, rotates cookie and protects account endpoint',async t=>{
  const f=fixture(t),a=f.agent();
  await a.get('/api/account').expect(401);const first=await a.get('/api/session').expect(200);
  await post(a,first.body.csrfToken,'/api/register',profile).expect(200);
  const result=await post(a,first.body.csrfToken,'/api/login',{email:profile.email,password:profile.password}).expect(200);
  assert.equal(result.body.authenticated,true);assert.notEqual(result.body.csrfToken,first.body.csrfToken);
  assert.notEqual(first.headers['set-cookie'][0].split(';')[0],result.headers['set-cookie'][0].split(';')[0]);
  const account=await a.get('/api/account').expect(200);
  assert.equal(account.body.user.email,profile.email);assert.equal(account.body.user.password_hash,undefined);assert.equal(account.body.user.mfa_secret,undefined);
});
test('wrong password and unknown email get identical generic response',async t=>{
  const f=fixture(t),a=f.agent(),s=await register(a);
  const wrong=await post(a,s.csrfToken,'/api/login',{email:profile.email,password:'incorrect'}).expect(401);
  const unknown=await post(a,s.csrfToken,'/api/login',{email:'unknown@example.test',password:'incorrect'}).expect(401);
  assert.deepEqual(wrong.body,unknown.body);
});
test('malformed SQL-like email and password cannot authenticate',async t=>{
  const f=fixture(t),a=f.agent(),s=await register(a);
  await post(a,s.csrfToken,'/api/login',{email:"' OR 'x'='x",password:'incorrect'}).expect(400);
  await post(a,s.csrfToken,'/api/login',{email:profile.email,password:"' OR 'x'='x"}).expect(401);
  await a.get('/api/account').expect(401);
});
test('CSRF token is required even for registration and login',async t=>{
  const f=fixture(t),a=f.agent();await getSession(a);
  await a.post('/api/register').send(profile).expect(403);
  await post(a,'wrong','/api/login',{email:profile.email,password:profile.password}).expect(403);
});
test('cross-origin and cross-site POSTs are rejected with valid token',async t=>{
  const f=fixture(t),a=f.agent(),s=await getSession(a);
  await post(a,s.csrfToken,'/api/register',profile).set('Origin','https://untrusted.example').expect(403);
  await post(a,s.csrfToken,'/api/register',profile).set('Sec-Fetch-Site','cross-site').expect(403);
});
test('CSRF token from another browser session is rejected',async t=>{
  const f=fixture(t),a=f.agent(),b=f.agent(),s=await getSession(a);await getSession(b);
  await post(b,s.csrfToken,'/api/register',profile).expect(403);
});
test('non-JSON content, malformed JSON and oversized input are rejected',async t=>{
  const f=fixture(t),a=f.agent(),s=await getSession(a);
  await a.post('/api/register').set('X-CSRF-Token',s.csrfToken).type('form').send(profile).expect(415);
  await a.post('/api/register').set('X-CSRF-Token',s.csrfToken).type('json').send('{').expect(400);
  await post(a,s.csrfToken,'/api/register',{...profile,name:'x'.repeat(20000)}).expect(413);
});
test('cookie flags and Helmet headers are present, localhost HSTS disabled',async t=>{
  const f=fixture(t),s=await f.agent().get('/api/session').expect(200);
  const header=s.headers['set-cookie'][0];assert.match(header,/HttpOnly/i);assert.match(header,/SameSite=Strict/i);assert.doesNotMatch(header,/; Secure/i);
  assert.match(s.headers['content-security-policy'],/frame-ancestors 'none'/);assert.match(s.headers['content-security-policy'],/script-src 'self'/);assert.equal(s.headers['x-content-type-options'],'nosniff');assert.equal(s.headers['x-powered-by'],undefined);assert.equal(s.headers['strict-transport-security'],undefined);
  assert.equal(s.headers['cache-control'],'no-store');
});
test('production refuses HTTP and sets Secure cookie and HSTS via trusted HTTPS proxy',async t=>{
  const env={...mkEnv(),NODE_ENV:'production',PUBLIC_ORIGIN:'https://demo.example.test',HOST:'0.0.0.0',TRUST_PROXY_HOPS:'1'};
  const f=fixture(t,loadConfig(env));
  await request(f.app).get('/api/session').expect(426);
  const res=await request(f.app).get('/api/session').set('X-Forwarded-Proto','https').expect(200);
  assert.match(res.headers['set-cookie'][0],/^__Host-secure-login=/);assert.match(res.headers['set-cookie'][0],/; Secure/i);assert.match(res.headers['strict-transport-security'],/max-age=31536000/);
});
test('production configuration rejects non-HTTPS and missing keys',()=>{
  assert.throws(()=>loadConfig({...mkEnv(),NODE_ENV:'production'}),/HTTPS/);
  assert.throws(()=>loadConfig({...mkEnv(),SESSION_SECRET:''}),/SESSION_SECRET/);
  assert.throws(()=>loadConfig({...mkEnv(),MFA_KEY:'weak'}),/MFA_KEY/);
});
test('logout destroys session and old cookie cannot access account',async t=>{
  const f=fixture(t),a=f.agent();await register(a);
  const response=await login(a),cookie=response.headers['set-cookie'][0].split(';')[0];
  await post(a,response.body.csrfToken,'/api/logout').expect(200);
  await a.get('/api/account').expect(401);
  await request(f.app).get('/api/account').set('Cookie',cookie).expect(401);
});
test('session expiry and absolute timeout deny protected access',async t=>{
  const f=fixture(t),a=f.agent();await register(a);await login(a);
  f.advance(8*3600000+1);await a.get('/api/account').expect(401);
  f.db.prepare('UPDATE sessions SET expires_at=?').run(Date.now()-1);
  const s=await getSession(a);assert.equal(s.authenticated,false);
});
test('session IDs are hashed in SQLite rather than stored as raw cookies',async t=>{
  const f=fixture(t),a=f.agent();await register(a);const result=await login(a);
  const cookie=result.headers['set-cookie'][0].split(';')[0].split('=')[1];const sid=decodeURIComponent(cookie).split('.')[0].replace(/^s:/,'');
  const row=f.db.prepare('SELECT * FROM sessions WHERE id_hash=?').get(crypto.createHash('sha256').update(sid).digest('hex'));
  assert.ok(row);assert.ok(!row.data.includes(sid));assert.ok(!row.data.includes(profile.password));
});
test('login attempt rate limiting returns 429 after repeated failures',async t=>{
  const f=fixture(t),a=f.agent(),s=await register(a);
  for(let i=0;i<8;i++)await post(a,s.csrfToken,'/api/login',{email:profile.email,password:'wrong'}).expect(401);
  await post(a,s.csrfToken,'/api/login',{email:profile.email,password:'wrong'}).expect(429);
});
test('MFA setup requires authenticated user and current password',async t=>{
  const f=fixture(t),a=f.agent(),s=await getSession(a);
  await post(a,s.csrfToken,'/api/mfa/setup',{password:profile.password}).expect(401);
  await register(a);const r=await login(a);
  await post(a,r.body.csrfToken,'/api/mfa/setup',{password:'incorrect'}).expect(401);
});
test('2FA enrollment stores encrypted secret, returns no secret in account',async t=>{
  const f=fixture(t),a=f.agent();await register(a);const r=await login(a);
  const {secret}=await enroll(f,a,r.body.csrfToken);
  const row=f.db.prepare('SELECT mfa_secret FROM users').get();
  assert.notEqual(row.mfa_secret,secret);assert.equal(decryptSecret(row.mfa_secret,f.config.mfaKey),secret);
  const account=await a.get('/api/account').expect(200);assert.equal(account.body.user.mfaEnabled,true);assert.equal(account.body.user.mfa_secret,undefined);
});
test('2FA setup expires after five minutes',async t=>{
  const f=fixture(t),a=f.agent();await register(a);const r=await login(a);
  const start=await post(a,r.body.csrfToken,'/api/mfa/setup',{password:profile.password}).expect(200);
  f.advance(5*60000+1);const code=generateSync({secret:start.body.secret,epoch:Math.floor(f.now()/1000)});
  await post(a,r.body.csrfToken,'/api/mfa/confirm',{code}).expect(409);
});
test('2FA login requires fresh OTP, blocks reused OTP and rotates session',async t=>{
  const f=fixture(t),a=f.agent();await register(a);const r=await login(a);
  const enrolled=await enroll(f,a,r.body.csrfToken);
  await post(a,enrolled.token,'/api/logout').expect(200);
  const pending=await login(a);assert.equal(pending.body.authenticated,false);assert.equal(pending.body.mfaPending,true);
  await a.get('/api/account').expect(401);
  await post(a,pending.body.csrfToken,'/api/login/verify',{code:enrolled.code}).expect(401);
  f.advance(60000);
  const newCode=generateSync({secret:enrolled.secret,epoch:Math.floor(f.now()/1000)});
  const result=await post(a,pending.body.csrfToken,'/api/login/verify',{code:newCode}).expect(200);
  assert.equal(result.body.authenticated,true);assert.notEqual(result.body.csrfToken,pending.body.csrfToken);
});
test('2FA changes invalidate other sessions; disabling requires password and fresh code',async t=>{
  const f=fixture(t),a=f.agent(),b=f.agent();await register(a);const r=await login(a);await login(b);
  const enrolled=await enroll(f,a,r.body.csrfToken);await b.get('/api/account').expect(401);
  await post(a,enrolled.token,'/api/mfa/disable',{password:profile.password,code:enrolled.code}).expect(401);
  f.advance(60000);const code=generateSync({secret:enrolled.secret,epoch:Math.floor(f.now()/1000)});
  await post(a,enrolled.token,'/api/mfa/disable',{password:'wrong',code}).expect(401);
  const disabled=await post(a,enrolled.token,'/api/mfa/disable',{password:profile.password,code}).expect(200);
  assert.equal(disabled.body.user.mfaEnabled,false);
  assert.equal(f.db.prepare('SELECT mfa_secret FROM users').get().mfa_secret,null);
});
test('MFA login challenge expires and cannot reach protected endpoint',async t=>{
  const f=fixture(t),a=f.agent();await register(a);const r=await login(a);const enrolled=await enroll(f,a,r.body.csrfToken);
  await post(a,enrolled.token,'/api/logout').expect(200);const pending=await login(a);
  f.advance(5*60000+1);const code=generateSync({secret:enrolled.secret,epoch:Math.floor(f.now()/1000)});
  await post(a,pending.body.csrfToken,'/api/login/verify',{code}).expect(401);await a.get('/api/account').expect(401);
});
test('server returns static UI and generic not-found errors',async t=>{
  const f=fixture(t);
  const res=await request(f.app).get('/').expect(200);assert.match(res.text,/Secure Login System/);
  await request(f.app).get('/.env').expect(404);const unknown=await request(f.app).get('/api/unknown').expect(404);assert.deepEqual(unknown.body,{error:'Not found.'});
});
