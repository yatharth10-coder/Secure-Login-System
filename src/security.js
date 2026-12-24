'use strict';
const {randomBytes,createCipheriv,createDecipheriv,timingSafeEqual}=require('node:crypto');
const Joi=require('joi');
const email=Joi.string().trim().lowercase().email({tlds:{allow:false}}).max(254).required();
const password=Joi.string().min(1).max(72).custom((value,h)=>Buffer.byteLength(value,'utf8')>72?h.error('string.max',{limit:72}):value).required();
const newPassword=password.min(15);
const name=Joi.string().trim().min(1).max(60).pattern(/^[\p{L}\p{M}\p{N} .'-]+$/u).required();
const code=Joi.string().pattern(/^\d{6}$/).required();
const schemas={
  register:Joi.object({name,email,password:newPassword}).required(),
  login:Joi.object({email,password}).required(),
  otp:Joi.object({code}).required(),
  setup:Joi.object({password}).required(),
  disable:Joi.object({password,code}).required(),
};
function validate(schema) {
  return (req,res,next)=>{
    const result=schemas[schema].validate(req.body,{abortEarly:false,allowUnknown:false,convert:true});
    if(result.error) return res.status(400).json({error:schema==='register'?'Enter a valid name, email and a password of 15–72 bytes (at least 15 characters).':schema==='otp'?'Enter a six-digit authenticator code.':'Invalid input. Check the fields and try again.'});
    req.validated=result.value; next();
  };
}
function randomToken(){return randomBytes(32).toString('hex');}
function safeEqual(a,b) {
  if(typeof a!=='string'||typeof b!=='string'||a.length!==b.length)return false;
  const x=Buffer.from(a),y=Buffer.from(b);return x.length===y.length&&timingSafeEqual(x,y);
}
function encryptSecret(secret,key){
  const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv);
  const encrypted=Buffer.concat([cipher.update(secret,'utf8'),cipher.final()]);
  return [iv,cipher.getAuthTag(),encrypted].map(x=>x.toString('base64url')).join('.');
}
function decryptSecret(value,key) {
  const [iv,tag,data]=value.split('.').map(x=>Buffer.from(x,'base64url'));
  const cipher=createDecipheriv('aes-256-gcm',key,iv);cipher.setAuthTag(tag);
  return Buffer.concat([cipher.update(data),cipher.final()]).toString('utf8');
}
module.exports={validate,randomToken,safeEqual,encryptSecret,decryptSecret};
