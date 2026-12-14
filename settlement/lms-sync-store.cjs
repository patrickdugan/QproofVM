"use strict";

// Sequential local client only. Atomic replacement + fsync on a trusted,
// non-rollback POSIX filesystem. Neither peer inventory nor peer history
// may reset local safety state. No automatic history adoption.
const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");
const need=(v,m)=>{if(!v)throw Error(m)};
const copy=x=>JSON.parse(JSON.stringify(x));
const canonical=x=>x===null||typeof x!=="object"?JSON.stringify(x):Array.isArray(x)?"["+x.map(canonical).join(",")+"]":"{"+Object.keys(x).sort().map(k=>JSON.stringify(k)+":"+canonical(x[k])).join(",")+"}";
const syncDir=dir=>{const fd=fs.openSync(dir,"r");try{fs.fsyncSync(fd)}finally{fs.closeSync(fd)}};
function createDir(dir){fs.mkdirSync(dir,{mode:0o700});syncDir(path.dirname(dir));syncDir(dir)}
function read(file,limit){
  const st=fs.statSync(file);need(st.isFile()&&st.size<=limit,"sync storage size");
  const text=fs.readFileSync(file,"utf8"),v=JSON.parse(text);need(text===canonical(v)+"\n","noncanonical stored object");return v;
}
function exists(file){try{fs.lstatSync(file);return true}catch(e){if(e.code==="ENOENT")return false;throw e}}
function put(dir,name,value,limit,exclusive=false){
  const final=path.join(dir,name),text=canonical(value)+"\n";
  need(Buffer.byteLength(text)<=limit,"sync storage write size");
  const tmp=path.join(dir,".tmp-"+crypto.randomBytes(16).toString("hex")),fd=fs.openSync(tmp,"wx",0o600);
  try{try{fs.writeFileSync(fd,text);fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
    if(exclusive){fs.linkSync(tmp,final)}else fs.renameSync(tmp,final);
    syncDir(dir);
  }finally{if(exists(tmp)){fs.unlinkSync(tmp);syncDir(dir)}}
}
const SNAP_LIMIT=262144,FORK_LIMIT=16*1024*1024,TRUST_LIMIT=16384;
function openSyncArchive(dir,key,kit,retirement){
  const file=path.join(dir,"snapshot.json");
  const snapshot=()=>kit.checked(key,read(file,SNAP_LIMIT));
  snapshot();
  const status=()=>kit.status(key,snapshot());
  function merge(remote){
    const old=snapshot(),next=kit.join(key,old,remote),before=kit.snapshotId(key,old),after=kit.snapshotId(key,next);
    if(before!==after)put(dir,"snapshot.json",next,SNAP_LIMIT);
    return {status:kit.status(key,next).status,changed:before!==after,snapshot_id:after,retirement:kit.status(key,next)};
  }
  function observe(record){
    if(!retirement.observe(key,record))return {status:"INVALID_OBSERVATION"};
    return merge(kit.normalize(key,[record])).retirement;
  }
  function importProof(e){
    if(!retirement.validate(e,key))return {status:"INVALID_PROOF"};
    return merge(kit.normalize(key,[e.first,e.second])).retirement;
  }
  function receive(records){return merge(kit.normalize(key,records))}
  function receivePacket(script){
    const records=kit.decode(key,script);if(!records)return {status:"INVALID_PACKET"};
    return receive(records);
  }
  return {directory:path.resolve(dir),key,keyId:retirement.keyId(key),snapshot,status,merge,observe,importProof,receive,receivePacket,inventory:()=>kit.inventory(key,snapshot()),delta:i=>kit.delta(key,snapshot(),i)};
}
function initializeSyncArchive(dir,key,kit,retirement){
  const initial=kit.normalize(key,[]);createDir(dir);put(dir,"snapshot.json",initial,SNAP_LIMIT,true);
  return openSyncArchive(dir,key,kit,retirement);
}
function openForkJournal(dir,trust,history,kit){
  trust=copy(trust);
  need(canonical(read(path.join(dir,"trust.json"),TRUST_LIMIT))===canonical(trust),"fork journal trust mismatch");
  const file=path.join(dir,"fork.json"),observedFile=path.join(dir,"observed.json");
  function retained(genesis){
    if(!exists(file))return null;
    const e=read(file,FORK_LIMIT);
    need(kit.validate(trust,genesis,e),"invalid retained fork");
    return {status:"LIFECYCLE_FORK",evidence_id:kit.evidenceId(trust,genesis,e),evidence:e};
  }
  function latch(genesis,e){
    need(kit.validate(trust,genesis,e),"invalid fork proof");
    const prior=retained(genesis);if(prior)return prior;
    put(dir,"fork.json",e,FORK_LIMIT,true);return retained(genesis);
  }
  function synchronizeLocal(){
    const {genesis,steps}=history.load(),prior=retained(genesis);
    if(prior)return {genesis,steps,prior};
    let observed=read(observedFile,FORK_LIMIT);
    const r=kit.compare(trust,genesis,steps,observed);
    need(r.status!=="PEER_HISTORY_REJECTED","invalid retained observed lineage");
    if(r.status==="LIFECYCLE_FORK")return {genesis,steps,prior:latch(genesis,r.evidence)};
    if(r.status==="LOCAL_EXTENDS_PEER"){
      observed=copy(steps);put(dir,"observed.json",observed,FORK_LIMIT);
    }
    return {genesis,steps,observed};
  }
  function status(){
    const s=synchronizeLocal();
    return s.prior||{status:"NO_OBSERVED_FORK",observed_generation:s.observed.length};
  }
  status();
  function importProof(e){
    const {genesis}=history.load();
    if(!kit.validate(trust,genesis,e))return {status:"INVALID_FORK_PROOF"};
    return latch(genesis,e);
  }
  function inspect(peerSteps){
    const s=synchronizeLocal();if(s.prior)return s.prior;
    const {genesis,steps,observed}=s,r=kit.compare(trust,genesis,steps,peerSteps);
    if(r.status==="PEER_HISTORY_REJECTED")return r;
    if(r.status==="LIFECYCLE_FORK")return latch(genesis,r.evidence);
    // A peer can equivocate with another peer before either extension is
    // locally adopted. Persist a verified observed lineage, separately
    // from the agreed local history. Never auto-adopt it.
    const against=kit.compare(trust,genesis,observed,peerSteps);
    need(against.status!=="PEER_HISTORY_REJECTED","inconsistent peer validation");
    if(against.status==="LIFECYCLE_FORK")return latch(genesis,against.evidence);
    if(against.status==="PEER_EXTENDS_LOCAL")put(dir,"observed.json",copy(peerSteps),FORK_LIMIT);
    return r;
  }
  return {directory:path.resolve(dir),status,importProof,inspect};
}
function initializeForkJournal(dir,trust,history,kit){
  const {steps}=history.load();createDir(dir);put(dir,"trust.json",copy(trust),TRUST_LIMIT,true);put(dir,"observed.json",copy(steps),FORK_LIMIT,true);
  return openForkJournal(dir,trust,history,kit);
}
function forkGuard(journal,base,history){
  function check(){
    try{const r=journal.status();return r.status==="LIFECYCLE_FORK"?r:null}
    catch(e){return {status:"UNKNOWN_LIFECYCLE",reason:e.message}}
  }
  return {
    select(...args){return check()||base.select(...args)},
    bind(...args){return check()||base.bind(...args)},
    append(step,...args){
      need(!check(),"lifecycle fork or unavailable journal");
      const r=journal.inspect([...history.load().steps,step]);
      need(r.status==="PEER_EXTENDS_LOCAL","conflicting or invalid rotation");
      return history.append(step,...args);
    }
  };
}
module.exports={openSyncArchive,initializeSyncArchive,openForkJournal,initializeForkJournal,forkGuard};
