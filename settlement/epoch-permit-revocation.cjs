"use strict";
// QER1, permit ID, raw SLH-DSA-SHA2-128f signature. Authentication
// is independent of publication height, settlement and prior acceptance.
const R="QPVM/EPOCH-CONTINUATION-REVOKE/v1";
function createPermitRevocation(p,wire,pin,publicKey,shadowVerify){
 const A="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
 const need=(v,m)=>{if(!v)throw Error(m)};
 function raw(s){
   need(typeof s==="string"&&s.length===22784&&/^[A-Za-z0-9_-]+$/.test(s),"revocation signature encoding");
   const a=new Uint8Array(17088);
   for(let i=0,j=0;i<s.length;i+=4){const n=A.indexOf(s[i])*262144+A.indexOf(s[i+1])*4096+A.indexOf(s[i+2])*64+A.indexOf(s[i+3]);a[j++]=n>>>16;a[j++]=n>>>8;a[j++]=n}
   return a;
 }
 function encode(a){
   need(a.length===17088,"revocation signature length");let s="";
   for(let i=0;i<a.length;i+=3){const n=a[i]*65536+a[i+1]*256+a[i+2];s+=A[n>>>18]+A[n>>>12&63]+A[n>>>6&63]+A[n&63]}
   return s;
 }
 const statement=()=>({version:1,permit:pin,action:"revoke"});
 const verify=s=>{try{raw(s);return shadowVerify(statement(),s,publicKey,R)===true}catch{return false}};
 function payload(s){need(verify(s),"invalid permit revocation");return p.cat(p.bytes("51455231"),p.bytes(pin),raw(s))}
 const script=s=>wire.push(payload(s));
 function decode(s){
   try{
     const a=wire.unpush(s,17124);
     need(a.length===17124&&p.hex(a.slice(0,4))==="51455231"&&p.hex(a.slice(4,36))===pin,"permit revocation frame");
     const sig=encode(a.slice(36));need(verify(sig)&&script(sig)===s,"canonical permit revocation");
     return sig;
   }catch{return null}
 }
 return Object.freeze({statement,verify,payload,script,decode});
}
module.exports={R,createPermitRevocation};
