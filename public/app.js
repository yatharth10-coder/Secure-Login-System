'use strict';
const $=id=>document.getElementById(id);
const show=(id,value=true)=>{$(id).hidden=!value;};
const put=(id,value)=>{$(id).textContent=value;};
let state=null,busy=false,activeMode='login';
function notice(message='',error=false){
  put('notice',message);$('notice').classList.toggle('error',error);show('notice',!!message);
}
function clearSetup(){show('setup-details',false);$('qr-image').removeAttribute('src');$('setup-key').value='';$('confirm-form').reset();}
function resetPasswords(){
  for(const button of document.querySelectorAll('[data-reveal]')){
    $(button.dataset.reveal).type='password';button.textContent='Show';button.setAttribute('aria-label','Show password');
  }
}
function resetForms(){for(const form of document.querySelectorAll('form'))form.reset();resetPasswords();}
function setMode(mode){
  activeMode=mode;
  show('login-view',mode==='login');show('register-view',mode==='register');show('challenge-view',mode==='challenge');show('auth-tabs',mode!=='challenge');
  for(const item of ['login','register']){
    const el=$('tab-'+item);el.classList.toggle('active',mode===item);el.setAttribute('aria-pressed',String(mode===item));
  }
}
const date=value=>value?new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'short'}).format(new Date(value)):'—';
function render(){
  show('loading',false);show('auth-view',!state.authenticated);show('dashboard-view',state.authenticated);
  if(state.authenticated){
    put('page-title','Account security');put('page-subtitle','Manage your authenticated session and configure two-factor protection.');
    put('welcome-name','Welcome, '+state.user.name);put('account-email',state.user.email);
    put('profile-name',state.user.name);put('profile-email',state.user.email);put('profile-created',date(state.user.createdAt));put('profile-login',date(state.signedInAt));
    put('profile-cookie',state.session.secureCookie?'Enabled (HTTPS)':'Off · local HTTP');
    const enabled=state.user.mfaEnabled;
    put('mfa-metric',enabled?'Enabled':'Not enabled');put('mfa-metric-note',enabled?'Authenticator required at sign-in':'Add a second verification step');
    $('mfa-metric').classList.toggle('mint',enabled);put('mfa-badge',enabled?'ENABLED':'NOT ENABLED');
    show('mfa-off',!enabled);show('mfa-on',enabled);if(enabled)clearSetup();
  }else{
    put('page-title','Your account. Protected.');put('page-subtitle','An authentication workspace with server-side sessions and optional two-factor verification.');
    clearSetup();setMode(state.mfaPending?'challenge':(activeMode==='register'?'register':'login'));
  }
}
async function request(path,body){
  const options={credentials:'same-origin',cache:'no-store',headers:{Accept:'application/json'}};
  if(body!==undefined){options.method='POST';options.headers['Content-Type']='application/json';options.headers['X-CSRF-Token']=state?.csrfToken||'';options.body=JSON.stringify(body);}
  const response=await fetch(path,options);let data;
  try{data=await response.json();}catch{throw Error('The server returned an unexpected response.');}
  if(!response.ok){
    const error=Error(data.error||'Request unsuccessful.');error.status=response.status;throw error;
  }
  return data;
}
async function refresh(){state=await request('/api/session');render();}
async function action(fn){
  if(busy)return;busy=true;notice();
  const controls=[...document.querySelectorAll('button,input')];controls.forEach(x=>x.disabled=true);
  try{await fn();}catch(e){
    if(e.status===401||e.status===403){try{await refresh();}catch{}}
    notice(e.message||'Could not connect. Try again.',true);
  }finally{busy=false;controls.forEach(x=>x.disabled=false);}
}
function bindForm(id,fn){
  $(id).addEventListener('submit',event=>{event.preventDefault();const data=Object.fromEntries(new FormData(event.currentTarget));action(()=>fn(data));});
}
for(const button of document.querySelectorAll('[data-reveal]')){
  button.addEventListener('click',()=>{const field=$(button.dataset.reveal),visible=field.type==='text';field.type=visible?'password':'text';button.textContent=visible?'Show':'Hide';button.setAttribute('aria-label',visible?'Show password':'Hide password');});
}
for(const button of document.querySelectorAll('[data-tab]'))button.addEventListener('click',()=>{notice();resetForms();setMode(button.dataset.tab);});
$('tab-login').addEventListener('click',()=>{notice();resetForms();setMode('login');});
$('tab-register').addEventListener('click',()=>{notice();resetForms();setMode('register');});
$('register-password').addEventListener('input',()=>{const value=$('register-password').value;const bytes=new TextEncoder().encode(value).length;put('password-hint',value?value.length+' characters · '+bytes+'/72 UTF-8 bytes. Minimum 15 characters.':'At least 15 characters; up to 72 UTF-8 bytes.');});
bindForm('register-form',async data=>{
  if(data.password!==$('register-confirm').value)throw Error('Passwords do not match.');
  if(new TextEncoder().encode(data.password).length>72)throw Error('Password exceeds the 72-byte bcrypt limit.');
  const result=await request('/api/register',data);resetForms();setMode('login');$('login-email').value=data.email;notice(result.message);
});
bindForm('login-form',async data=>{state=await request('/api/login',data);resetForms();render();notice(state.mfaPending?'Password verified. Enter your authenticator code.':'Signed in successfully.');});
bindForm('challenge-form',async data=>{state=await request('/api/login/verify',data);resetForms();render();notice('Signed in with two-factor authentication.');});
async function logout(){await request('/api/logout',{});resetForms();clearSetup();activeMode='login';await refresh();notice('Signed out. Your session has been ended.');}
$('logout').addEventListener('click',()=>action(logout));$('cancel-challenge').addEventListener('click',()=>action(logout));
bindForm('setup-form',async data=>{
  const result=await request('/api/mfa/setup',data);$('setup-form').reset();resetPasswords();
  $('qr-image').src=result.qr;$('setup-key').value=result.secret;show('setup-details');notice('Scan the setup QR code, then verify a current code.');
});
bindForm('confirm-form',async data=>{state=await request('/api/mfa/confirm',data);resetForms();clearSetup();render();notice('Two-factor authentication enabled. Other sessions are invalidated.');});
bindForm('disable-form',async data=>{state=await request('/api/mfa/disable',data);resetForms();render();notice('Two-factor authentication disabled. Other sessions are invalidated.');});
refresh().catch(e=>{put('loading','Could not connect to the server. Refresh this page after starting the application.');notice(e.message,true);});
