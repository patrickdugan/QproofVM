// Disposable instrumentation of the exact pinned SLH-DSA implementation.
// Count compression-function calls, not constraint counts or a proof trace.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

type Stats={slh_calls:number;slh_sha256_blocks:number;slh_sha512_family_blocks:number;
  slh_ns:number;owner_ecdsa_calls:number;owner_ecdsa_ns:number;
  native_sha256_calls:number;native_sha256_blocks:number;native_sha384_calls:number;native_sha384_blocks:number;
  native_ripemd160_calls:number;native_ripemd160_blocks:number};
const fresh=():Stats=>({slh_calls:0,slh_sha256_blocks:0,slh_sha512_family_blocks:0,
  slh_ns:0,owner_ecdsa_calls:0,owner_ecdsa_ns:0,native_sha256_calls:0,native_sha256_blocks:0,
  native_sha384_calls:0,native_sha384_blocks:0,native_ripemd160_calls:0,native_ripemd160_blocks:0});
let active:Stats|null=null,inside=0,installed=false;
function patch(obj:object,kind:'slh_sha256_blocks'|'slh_sha512_family_blocks'){
  let p:any=Object.getPrototypeOf(obj);
  while(p&&!Object.prototype.hasOwnProperty.call(p,'process'))p=Object.getPrototypeOf(p);
  assert(p&&typeof p.process==='function','missing noble compression hook');
  const original=p.process;
  p.process=function(...args:unknown[]){
    if(active&&inside)active[kind]++;
    return original.apply(this,args);
  };
}
export async function install(){
  if(installed)return;
  const req=createRequire(import.meta.url);
  const pqReq=createRequire(req.resolve('@noble/post-quantum/slh-dsa.js'));
  const module=await import(pathToFileURL(pqReq.resolve('@noble/hashes/sha2.js')).href);
  patch(module.sha256.create(),'slh_sha256_blocks');
  patch(module.sha512.create(),'slh_sha512_family_blocks');
  active=fresh();inside=1;
  module.sha256(new Uint8Array(0));module.sha256(new Uint8Array(64));
  module.sha512(new Uint8Array(0));module.sha512(new Uint8Array(128));
  assert.equal(active.slh_sha256_blocks,3,'SHA256 hook calibration');
  assert.equal(active.slh_sha512_family_blocks,3,'SHA512 hook calibration');
  active=null;inside=0;installed=true;
}
export function start(){assert(installed&&!active);active=fresh();}
export function finish(){assert(active);const r=active;active=null;return r;}
export function slhVerify<T>(fn:()=>T):T{
  if(!active)return fn();
  active.slh_calls++;inside++;const t=process.hrtime.bigint();
  try{return fn();}finally{inside--;active.slh_ns+=Number(process.hrtime.bigint()-t);}
}
export function ownerVerify<T>(fn:()=>T):T{
  if(!active)return fn();
  active.owner_ecdsa_calls++;const t=process.hrtime.bigint();
  try{return fn();}finally{active.owner_ecdsa_ns+=Number(process.hrtime.bigint()-t);}
}
export function nativeHash(kind:'sha256'|'sha384'|'ripemd160',bytes:number){
  if(!active)return;
  if(kind==='sha256'){active.native_sha256_calls++;active.native_sha256_blocks+=Math.ceil((bytes+9)/64);}
  if(kind==='sha384'){active.native_sha384_calls++;active.native_sha384_blocks+=Math.ceil((bytes+17)/128);}
  if(kind==='ripemd160'){active.native_ripemd160_calls++;active.native_ripemd160_blocks+=Math.ceil((bytes+9)/64);}
}
