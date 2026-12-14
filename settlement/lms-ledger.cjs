"use strict";

// Research-only POSIX reservation ledger. Each slot is burned by creating a
// permanent marker before signature generation. A failed operation may lose a
// slot. Reorgs do not clear markers. This cannot defend disk rollback, cloned
// private keys, malicious deletion, or an untrusted filesystem.
const fs=require("node:fs"),path=require("node:path");
const assert=(v,m)=>{if(!v)throw Error(m)};
const syncDir=dir=>{const fd=fs.openSync(dir,"r");try{fs.fsyncSync(fd)}finally{fs.closeSync(fd)}};
function initialize(dir,keyId){
  assert(/^[a-f0-9]{64}$/.test(keyId),"key identifier");
  fs.mkdirSync(dir,{mode:0o700}); // Existing directory is a hard error.
  const fd=fs.openSync(path.join(dir,"key-id"),"wx",0o600);
  try{fs.writeFileSync(fd,keyId+"\n");fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
  syncDir(dir);syncDir(path.dirname(dir));
}
function reserve(dir,keyId,slot){
  assert(/^[a-f0-9]{64}$/.test(keyId),"key identifier");
  assert(Number.isInteger(slot)&&slot>=0&&slot<32,"slot range");
  assert(fs.readFileSync(path.join(dir,"key-id"),"utf8")===keyId+"\n","ledger key mismatch");
  const marker=path.join(dir,"burn-"+String(slot).padStart(2,"0"));
  // Atomic exclusive creation arbitrates concurrent callers. Even a
  // partially created or empty marker counts as burned on reopening.
  const fd=fs.openSync(marker,"wx",0o600);
  try{fs.writeFileSync(fd,"reserved\n");fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
  syncDir(dir);
}
function signAfterReserve(dir,keyId,slot,sign){
  reserve(dir,keyId,slot);
  // Never invoke signer until the reservation is durable on the stated FS.
  // If signing or delivery fails, the reservation remains consumed.
  return sign();
}
module.exports={initialize,reserve,signAfterReserve};
if(require.main===module){
 const os=require("node:os"),cp=require("node:child_process");
 if(process.argv[2]==="reserve"){try{reserve(process.argv[3],process.argv[4],Number(process.argv[5]));process.exitCode=0}catch{process.exitCode=2}}
 else{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm09-ledger-")),dir=path.join(root,"ledger"),key="12".repeat(32);
  let checks=0;const ok=(v,m)=>{assert(v,m);checks++},reject=fn=>{try{fn();return false}catch{return true}};
  try{
   initialize(dir,key);ok(reject(()=>initialize(dir,key)),"no reset");
   ok(signAfterReserve(dir,key,0,()=>7)===7,"reserve before release");
   ok(reject(()=>signAfterReserve(dir,key,0,()=>{throw Error("must not sign")})),"duplicate rejected");
   ok(reject(()=>signAfterReserve(dir,key,1,()=>{throw Error("simulated signing failure")})),"signing failure");
   ok(reject(()=>reserve(dir,key,1)),"failed signing burned");
   fs.closeSync(fs.openSync(path.join(dir,"burn-02"),"wx"));syncDir(dir);
   ok(reject(()=>reserve(dir,key,2)),"empty marker burned");
   ok(reject(()=>reserve(dir,"34".repeat(32),3)),"wrong key");
   ok(reject(()=>reserve(dir,key,32)),"slot limit");
   const args=[__filename,"reserve",dir,key,"3"];
   Promise.all(Array.from({length:8},()=>new Promise((resolve,reject)=>{const c=cp.spawn(process.execPath,args,{stdio:"ignore"});c.once("error",reject);c.once("exit",resolve)}))).then(results=>{
    ok(results.filter(x=>x===0).length===1&&results.filter(x=>x===2).length===7,"one concurrent reservation winner");
    ok(reject(()=>reserve(dir,key,3)),"restart sees durable marker");
    for(let i=4;i<32;i++)reserve(dir,key,i);
    for(let i=0;i<32;i++)ok(reject(()=>reserve(dir,key,i)),"exhausted");
    console.log(JSON.stringify({status:"PASS",checks,concurrent_processes:8,successful_reservations:1,slots:32,limitations:["POSIX fixture-only ledger; no power-loss or disk-rollback certification","protected durable storage and unique seed custody required","no reorg-based slot reuse"]},null,2));
   }).catch(e=>{console.error(e);process.exitCode=1}).finally(()=>fs.rmSync(root,{recursive:true,force:true}));
  }catch(e){fs.rmSync(root,{recursive:true,force:true});throw e}
 }
}
