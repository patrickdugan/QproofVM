"use strict";

// Local append-only public observation archive and signed delegation history.
// Trusted non-rollback POSIX storage; serialize all policy calls for a contract.
// Hard-link publication makes completed records visible atomically. No deletion
// or automatic reset API. Filesystem rollback/cloning is outside this model.
const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");
const need=(x,m)=>{if(!x)throw Error(m)};
const syncDir=dir=>{const fd=fs.openSync(dir,"r");try{fs.fsyncSync(fd)}finally{fs.closeSync(fd)}};
function mkdir(dir){fs.mkdirSync(dir,{mode:0o700});syncDir(path.dirname(dir));syncDir(dir)}
function read(file){const st=fs.lstatSync(file);need(st.isFile()&&st.size<=131072,"archive record size");return JSON.parse(fs.readFileSync(file,"utf8"))}
function put(dir,name,value){
  const canonical=x=>x===null||typeof x!=="object"?JSON.stringify(x):Array.isArray(x)?"["+x.map(canonical).join(",")+"]":"{"+Object.keys(x).sort().map(k=>JSON.stringify(k)+":"+canonical(x[k])).join(",")+"}";
  const final=path.join(dir,name),content=canonical(value)+"\n",tmp=path.join(dir,".tmp-"+crypto.randomBytes(16).toString("hex"));
  const fd=fs.openSync(tmp,"wx",0o600);
  try{
    fs.writeFileSync(fd,content);fs.fsyncSync(fd);fs.closeSync(fd);
  }catch(e){try{fs.closeSync(fd)}catch{}try{fs.unlinkSync(tmp)}catch{}throw e}
  try{
    try{fs.linkSync(tmp,final)}catch(e){if(e.code!=="EEXIST")throw e;const st=fs.lstatSync(final);need(st.isFile()&&st.size<=131072&&fs.readFileSync(final,"utf8")===content,"conflicting durable record")}
    syncDir(dir);
  }finally{fs.unlinkSync(tmp);syncDir(dir)}
}
function openArchive(dir,key,kit){
  const keyId=kit.keyId(key),meta=read(path.join(dir,"key.json"));
  need(meta.version===1&&meta.public_key===key&&meta.key_id===keyId,"archive key mismatch");
  function records(){
    const names=fs.readdirSync(dir).filter(x=>x!=="key.json"&&!x.startsWith(".tmp-")).sort();
    need(names.length<=128,"observation archive capacity");
    const out=[];
    for(const name of names){
      const m=name.match(/^(obs|proof)-([0-9a-f]{64})\.json$/);need(m,"unknown archive file");
      const r=read(path.join(dir,name));
      if(m[1]==="obs"){const v=kit.observe(key,r);need(v&&v.id===m[2],"invalid archived observation");out.push(r)}
      else{need(kit.validate(r,key)&&kit.proofId(r)===m[2],"invalid archived evidence");out.push(r.first,r.second)}
    }
    return out;
  }
  const status=()=>kit.summarize(key,records());
  function observe(r){
    const v=kit.observe(key,r);if(!v)return {status:"INVALID_OBSERVATION"};
    if(status().status==="LMS_KEY_RETIRED")return status();
    put(dir,"obs-"+v.id+".json",v.record);return status();
  }
  function importProof(e){
    if(!kit.validate(e,key))return {status:"INVALID_PROOF"};
    if(status().status==="LMS_KEY_RETIRED")return status();
    put(dir,"proof-"+kit.proofId(e)+".json",e);return status();
  }
  return {key,keyId,status,observe,importProof};
}
function initializeArchive(dir,key,kit){
  mkdir(dir);put(dir,"key.json",{version:1,public_key:key,key_id:kit.keyId(key)});return openArchive(dir,key,kit);
}
function initializeHistory(dir,trust,genesis,rotation){
  rotation.replay(trust,genesis,[]);
  mkdir(dir);put(dir,"genesis.json",genesis);return openHistory(dir,trust,rotation);
}
function openHistory(dir,trust,rotation){
  trust=JSON.parse(JSON.stringify(trust));
  function load(){
    const genesis=read(path.join(dir,"genesis.json"));
    const names=fs.readdirSync(dir).filter(x=>x!=="genesis.json"&&!x.startsWith(".tmp-")).sort();
    need(names.length<=128,"history limit");
    const steps=names.map((name,i)=>{
      need(name==="rotation-"+String(i+1).padStart(3,"0")+".json","noncontiguous rotation history");
      return read(path.join(dir,name));
    });
    return {genesis,steps,head:rotation.replay(trust,genesis,steps)};
  }
  function append(step,local,newArchive,oldArchive){
    const {genesis,steps,head}=load();
    need(oldArchive.key===head.head.descriptor.lms_public_key,"current key archive required");
    const oldStatus=oldArchive.status();
    if(oldStatus.status==="LMS_KEY_RETIRED")need(step.statement.reason==="reuse","retired key requires evidence-bound recovery");
    const next=rotation.checkAppend(trust,genesis,steps,step,local);
    need(newArchive.key===next.head.descriptor.lms_public_key&&newArchive.status().status==="NO_OBSERVED_REUSE","replacement key retired/missing");
    if(step.statement.reason==="reuse")need(oldArchive.importProof(step.evidence).status==="LMS_KEY_RETIRED","recovery proof retained");
    put(dir,"rotation-"+String(steps.length+1).padStart(3,"0")+".json",step);
    return load().head;
  }
  return {load,append,public_key:trust.public_key};
}
// Always recheck local lifecycle, stored evidence, and canonical view at use.
// This adapter requires serialized calls, and does not make the chain scan or
// trusted local recovery assertions itself.
function guard(history,archive,registration,retirement){
  function select(local,view){
    try{
      const head=history.load().head;
      if(head.pin!==local.delegation_pin||archive.key!==head.head.descriptor.lms_public_key||local.public_key!==history.public_key||local.delegation_signature!==head.head.signature)return {status:"STALE_DELEGATION"};
      const prior=archive.status();if(prior.status==="LMS_KEY_RETIRED")return {status:"LMS_KEY_RETIRED",evidence:prior.evidence};
      // Include all observed local events, regardless of window/depth. Direct
      // mempool/side-branch observations are supplied separately by caller.
      need(view&&Array.isArray(view.events),"local view");
      const visited=new Set();let attempts=0;
      const proofPrefix="6a4dd40a51505230"+archive.key;
      for(const event of view.events){
        need(event&&typeof event.script==="string","local event");
        if(visited.has(event.script))continue;visited.add(event.script);
        const r=registration.decode(event.script);
        if(r&&r.delegation===head.pin){
          if(++attempts>128)return {status:"OBSERVATION_BUDGET_EXCEEDED"};
          const observed=archive.observe(r);
          if(observed.status==="LMS_KEY_RETIRED")return {status:observed.status,evidence:observed.evidence};
        } else {
          // A proof is self-authenticating for a pinned key; its carrier is
          // not required to be final or canonical. Scope budget to archive.key.
          if(event.script.length!==5552||!event.script.startsWith(proofPrefix))continue;
          if(++attempts>128)return {status:"OBSERVATION_BUDGET_EXCEEDED"};
          const proof=retirement.decode(event.script);
          if(proof&&proof.public_key===archive.key){
            const observed=archive.importProof(proof);
            if(observed.status==="LMS_KEY_RETIRED")return {status:observed.status,evidence:observed.evidence};
          }
        }
      }
      return registration.select(local,view);
    }catch(e){return {status:"UNKNOWN_LIFECYCLE",reason:e.message}}
  }
  function bind(local,view,bindingLocal,bundle,q){
    const selected=select(local,view);
    if(selected.status!=="LMS_SELECTED")return {status:selected.status};
    return registration.bind(selected,local,bindingLocal,bundle,q);
  }
  return {select,bind};
}
module.exports={initializeArchive,openArchive,initializeHistory,openHistory,guard};
