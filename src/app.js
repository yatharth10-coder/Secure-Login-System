'use strict';
const path=require('node:path');
const crypto=require('node:crypto');
const express=require('express');
const helmet=require('helmet');
const session=require('express-session');
const { rateLimit }=require('express-rate-limit');
const bcrypt=require('bcryptjs');
const QRCode=require('qrcode');
const { generateSecret,generateURI,verifySync }=require('otplib');
const {openDatabase,SQLiteSessionStore}=require('./database');
const {validate,randomToken,safeEqual,encryptSecret,decryptSecret}=require('./security');
const {makeLogger}=require('./logger');

const MINUTE=60000;
const genericLogin='Invalid email or password.';
function createApp(config,{logger=makeLogger(),now=Date.now}={}) {
  const app=express(),db=openDatabase(config.databasePath),store=new SQLiteSessionStore(db,config.idleMs);
  const cookieName=config.production?'__Host-secure-login':'secure-login';
  const cookieOptions={httpOnly:true,secure:config.production,sameSite:'strict',path:'/'};
  const dummyHash=bcrypt.hashSync(randomToken(),config.rounds);
  app.disable('x-powered-by');
  if(config.trustProxyHops)app.set('trust proxy',config.trustProxyHops);
  app.use(helmet({
    contentSecurityPolicy:{directives:{
      defaultSrc:["'self'"],scriptSrc:["'self'"],styleSrc:["'self'"],imgSrc:["'self'",'data:'],
      connectSrc:["'self'"],fontSrc:["'self'"],objectSrc:["'none'"],frameAncestors:["'none'"],
      baseUri:["'none'"],formAction:["'self'"],upgradeInsecureRequests:config.production?[]:null
    }},
    strictTransportSecurity:config.production?{maxAge:31536000,includeSubDomains:false}:false
  }));
  app.use((req,res,next)=>{
    res.set('Cache-Control','no-store');
    if(config.production&&!req.secure)return res.status(426).json({error:'HTTPS is required.'});
    next();
  });
  const limiter=(options)=>rateLimit({standardHeaders:'draft-8',legacyHeaders:false,
    handler:(req,res)=>{logger.warn('rate_limit');res.status(429).json({error:'Too many attempts. Please wait and try again.'});},
    ...options});
  app.use('/api',limiter({windowMs:MINUTE,limit:150}));
  app.use(express.static(path.join(__dirname,'..','public'),{index:'index.html',dotfiles:'deny',etag:false,maxAge:0}));
  app.use('/api',express.json({limit:'12kb',strict:true}));
  app.use('/api',session({
    name:cookieName,secret:config.sessionSecret,store,resave:false,saveUninitialized:false,
    rolling:true,cookie:{...cookieOptions,maxAge:config.idleMs}
  }));
  function getUser(id){return db.prepare('SELECT * FROM users WHERE id=?').get(id);}
  function validUser(req) {
    if(!req.session?.userId||!req.session.authAt||now()-req.session.authAt>=config.absoluteMs)return null;
    const user=getUser(req.session.userId);
    return user&&user.auth_version===req.session.version?user:null;
  }
  function pendingUser(req){
    if(!req.session?.pendingId||!req.session.pendingAt||now()-req.session.pendingAt>=5*MINUTE)return null;
    const user=getUser(req.session.pendingId);
    return user&&user.mfa_secret&&user.auth_version===req.session.pendingVersion?user:null;
  }
  function publicUser(user){return {name:user.name,email:user.email,mfaEnabled:!!user.mfa_secret,createdAt:user.created_at};}
  function state(req){
    const user=validUser(req);
    return {csrfToken:req.session.csrf, authenticated:!!user, mfaPending:!user&&!!pendingUser(req),
      user:user?publicUser(user):null, signedInAt:user?req.session.authAt:null,
      session:{idleMinutes:30,absoluteHours:8,secureCookie:config.production},
      setupPending:!!(user&&req.session.setup&&now()-req.session.setup.at<5*MINUTE)};
  }
  const regenerate=req=>new Promise((resolve,reject)=>req.session.regenerate(e=>e?reject(e):resolve()));
  const save=req=>new Promise((resolve,reject)=>req.session.save(e=>e?reject(e):resolve()));
  async function authorize(req,user){
    await regenerate(req);req.session.csrf=randomToken();req.session.userId=user.id;req.session.version=user.auth_version;req.session.authAt=now();await save(req);
  }
  async function beginChallenge(req,user){
    await regenerate(req);req.session.csrf=randomToken();req.session.pendingId=user.id;req.session.pendingVersion=user.auth_version;req.session.pendingAt=now();await save(req);
  }
  function requireUser(req,res,next){
    const user=validUser(req);
    if(!user)return res.status(401).json({error:'Sign in to continue.'});
    req.user=user; next();
  }
  function requirePending(req,res,next){
    const user=pendingUser(req);
    if(!user)return res.status(401).json({error:'Sign-in challenge expired. Sign in again.'});
    req.user=user;next();
  }
  function guestOnly(req,res,next){
    if(validUser(req)||pendingUser(req))return res.status(409).json({error:'Finish or sign out of the current session first.'});
    next();
  }
  // State-changing routes use session-bound CSRF tokens; cross-site browser requests are rejected.
  app.use('/api',(req,res,next)=>{
    if(['GET','HEAD','OPTIONS'].includes(req.method))return next();
    if(!req.is('application/json'))return res.status(415).json({error:'Use application/json.'});
    if((req.get('Origin')&&req.get('Origin')!==config.origin)||req.get('Sec-Fetch-Site')==='cross-site'||
      !safeEqual(req.session.csrf,req.get('X-CSRF-Token'))) {
      logger.warn('csrf_rejected');return res.status(403).json({error:'Request verification failed. Refresh the page and try again.'});
    }
    next();
  });
  const loginIP=limiter({windowMs:15*MINUTE,limit:25,skipSuccessfulRequests:true});
  const loginAccount=limiter({windowMs:15*MINUTE,limit:8,skipSuccessfulRequests:true,
    keyGenerator:req=>crypto.createHash('sha256').update(req.validated.email).digest('hex')});
  const registerLimit=limiter({windowMs:60*MINUTE,limit:12});
  const otpIP=limiter({windowMs:5*MINUTE,limit:20});
  const otpAccount=limiter({windowMs:5*MINUTE,limit:8,keyGenerator:req=>'user:'+req.user.id});
  const settingsLimit=limiter({windowMs:15*MINUTE,limit:12,keyGenerator:req=>'settings:'+req.user.id});
  const settingsIP=limiter({windowMs:15*MINUTE,limit:25});
  app.get('/healthz',(req,res)=>res.json({status:'ok'}));
  app.get('/api/session',async(req,res)=>{
    if(!req.session.csrf){req.session.csrf=randomToken();await save(req);}
    res.json(state(req));
  });
  app.post('/api/register',registerLimit,guestOnly,validate('register'),async(req,res)=>{
    const {name,email,password}=req.validated;
    const hashed=await bcrypt.hash(password,config.rounds);
    // Same public response for a new or existing account; never overwrite credentials.
    const result=db.prepare('INSERT INTO users(name,email,password_hash,created_at) VALUES(?,?,?,?) ON CONFLICT(email) DO NOTHING').run(name,email,hashed,now());
    logger.info(result.changes?'registration_completed':'registration_duplicate');
    res.status(200).json({message:'Registration processed. If this is your new account, sign in with the password you chose.'});
  });
  app.post('/api/login',loginIP,guestOnly,validate('login'),loginAccount,async(req,res)=>{
    const {email,password}=req.validated;
    const user=db.prepare('SELECT * FROM users WHERE email=?').get(email);
    const matches=await bcrypt.compare(password,user?user.password_hash:dummyHash);
    if(!user||!matches){logger.warn('login_rejected');return res.status(401).json({error:genericLogin});}
    // Re-read after async hashing so a concurrent MFA settings change cannot be bypassed.
    const fresh=getUser(user.id);
    if(!fresh||fresh.auth_version!==user.auth_version)return res.status(401).json({error:genericLogin});
    if(fresh.mfa_secret){await beginChallenge(req,fresh);logger.info('mfa_challenge');}
    else{await authorize(req,fresh);logger.info('login_success');}
    res.json(state(req));
  });
  function verifyCode(secret,code,afterStep=-1){
    const result=verifySync({secret,token:code,epoch:Math.floor(now()/1000),epochTolerance:30,afterTimeStep:Math.max(0,afterStep)});
    return result.valid?result.timeStep:null;
  }
  app.post('/api/login/verify',otpIP,requirePending,otpAccount,validate('otp'),async(req,res)=>{
    const user=req.user,step=verifyCode(decryptSecret(user.mfa_secret,config.mfaKey),req.validated.code,user.last_step);
    if(step===null||!db.prepare('UPDATE users SET last_step=? WHERE id=? AND last_step<? AND auth_version=?').run(step,user.id,step,user.auth_version).changes){
      logger.warn('mfa_rejected');return res.status(401).json({error:'Invalid or already-used code. Wait for the next code and try again.'});
    }
    const fresh=getUser(user.id);
    if(fresh.auth_version!==user.auth_version)return res.status(401).json({error:'Sign in again.'});
    await authorize(req,fresh);logger.info('mfa_login_success');res.json(state(req));
  });
  app.post('/api/logout',async(req,res)=>{
    await new Promise((resolve,reject)=>req.session.destroy(e=>e?reject(e):resolve()));
    res.clearCookie(cookieName,cookieOptions);logger.info('logout');res.json({message:'Signed out.'});
  });
  app.post('/api/mfa/setup',settingsIP,requireUser,settingsLimit,validate('setup'),async(req,res)=>{
    if(req.user.mfa_secret)return res.status(409).json({error:'Two-factor authentication is already enabled.'});
    if(!await bcrypt.compare(req.validated.password,req.user.password_hash))return res.status(401).json({error:'Current password is incorrect.'});
    const current=getUser(req.user.id);
    if(!current||current.auth_version!==req.user.auth_version||current.mfa_secret)return res.status(409).json({error:'Account changed. Refresh and sign in again.'});
    const secret=generateSecret();
    req.session.setup={encrypted:encryptSecret(secret,config.mfaKey),at:now()};
    const uri=generateURI({issuer:'Secure Login System',label:req.user.email,secret});
    const qr=await QRCode.toDataURL(uri,{width:240,margin:2,errorCorrectionLevel:'M'});
    await save(req);
    res.json({qr,secret,expiresInSeconds:300});
  });
  app.post('/api/mfa/confirm',settingsIP,requireUser,settingsLimit,validate('otp'),async(req,res)=>{
    const setup=req.session.setup,user=req.user;
    if(!setup||now()-setup.at>=5*MINUTE||user.mfa_secret)return res.status(409).json({error:'Setup expired or already enabled. Start again.'});
    const step=verifyCode(decryptSecret(setup.encrypted,config.mfaKey),req.validated.code);
    if(step===null)return res.status(400).json({error:'Invalid authenticator code.'});
    if(!db.prepare('UPDATE users SET mfa_secret=?,last_step=?,auth_version=auth_version+1 WHERE id=? AND mfa_secret IS NULL AND auth_version=?')
      .run(setup.encrypted,step,user.id,user.auth_version).changes)return res.status(409).json({error:'Account changed. Sign in again.'});
    await authorize(req,getUser(user.id));logger.info('mfa_enabled');res.json(state(req));
  });
  app.post('/api/mfa/disable',settingsIP,requireUser,settingsLimit,validate('disable'),async(req,res)=>{
    const user=req.user;
    if(!user.mfa_secret)return res.status(409).json({error:'Two-factor authentication is not enabled.'});
    if(!await bcrypt.compare(req.validated.password,user.password_hash))return res.status(401).json({error:'Current password is incorrect.'});
    const step=verifyCode(decryptSecret(user.mfa_secret,config.mfaKey),req.validated.code,user.last_step);
    if(step===null)return res.status(401).json({error:'Invalid or already-used code.'});
    if(!db.prepare('UPDATE users SET mfa_secret=NULL,last_step=-1,auth_version=auth_version+1 WHERE id=? AND auth_version=? AND last_step<?')
      .run(user.id,user.auth_version,step).changes)return res.status(409).json({error:'Account changed. Sign in again.'});
    await authorize(req,getUser(user.id));logger.info('mfa_disabled');res.json(state(req));
  });
  app.get('/api/account',requireUser,(req,res)=>res.json({user:publicUser(req.user),signedInAt:req.session.authAt}));
  app.use((req,res)=>res.status(404).json({error:'Not found.'}));
  app.use((err,req,res,next)=>{
    // Never emit request bodies, credentials, stack traces, URLs or session identifiers.
    logger.error('request_error',{category:err.type==='entity.too.large'?'body_limit':err.type==='entity.parse.failed'?'invalid_json':'internal'});
    if(res.headersSent)return next(err);
    if(err.type==='entity.too.large')return res.status(413).json({error:'Request too large.'});
    if(err.type==='entity.parse.failed')return res.status(400).json({error:'Malformed JSON.'});
    res.status(500).json({error:'Unexpected server error.'});
  });
  return {app,db,close:()=>{store.close();db.close();}};
}
module.exports={createApp};
