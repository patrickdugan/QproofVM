"use strict";
// Local serialized public evidence archive. No rollback or deletion defense.
// The caller supplies a verified session and independent root journal.
const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");
const need=(v,m)=>{if(!v)throw Error(m)};
const terminal=s=>["LIFECYCLE_GRANT_REVOKED","LIFECYCLE_KEY_RETIRED","DELEGATED_CHOICE_CONFLICT"].includes(s.status);
const syncDir=dir=>{const fd=fs.openSync(dir,"r");try{fs.fsyncSync(fd)}finally{fs.closeSync(fd)}};
function put(dir,state,exclusive=false){
  const file=path.join(dir,"state.json"),tmp=path.join(dir,".tmp-"+crypto.randomBytes(16).toString("hex")),fd=fs.openSync(tmp,"wx",0o600);
  try{
    try{fs.writeFileSync(fd,JSON.stringify(state)+"\n");fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
    if(exclusive)fs.linkSync(tmp,file);else fs.renameSync(tmp,file);
    syncDir(dir);
  }finally{if(fs.existsSync(tmp)){fs.unlinkSync(tmp);syncDir(dir)}}
}
function openGrantArchive(dir,session){
  const load=()=>{
    const file=path.join(dir,"state.json"),stat=fs.statSync(file);
    need(stat.isFile()&&stat.size<=262144,"archive size");
    const s=JSON.parse(fs.readFileSync(file,"utf8"));
    need(s&&Object.keys(s).sort().join(",")==="grant,records,revocation,version"&&s.version===1&&s.grant===session.pin,"archive grant pin");
    const rows=session.normalize(s.records);
    need(JSON.stringify(rows.map(r=>r.record))===JSON.stringify(s.records),"noncanonical archive observations");
    need(s.revocation===null||session.verifyRevocation(s.revocation),"archive revocation");
    return s;
  };
  const status=()=>{const s=load();return session.summarize(s.records,s.revocation)};
  status();
  function merge(records){
    // Validate all input before any state write.
    need(Array.isArray(records)&&records.length<=2,"bounded observation batch");
    const incoming=records.map(r=>{const v=session.observe(r);need(v,"invalid observation");return v.record});
    const old=load(),s={...old,records:old.records.slice()};
    let r=session.summarize(s.records,s.revocation);
    for(const rec of incoming){
      if(terminal(r))break;
      s.records=session.normalize([...s.records,rec]).map(x=>x.record);
      r=session.summarize(s.records,s.revocation);
    }
    if(JSON.stringify(old)!==JSON.stringify(s))put(dir,s);
    return r;
  }
  function observe(r){if(!session.observe(r))return {status:"INVALID_OBSERVATION"};return merge([r])}
  function importProof(e){if(!session.validProof(e))return {status:"INVALID_PROOF"};return merge([e.first,e.second])}
  function revoke(s){
    if(!session.verifyRevocation(s))return {status:"INVALID_REVOCATION"};
    const old=load();if(old.revocation===null)put(dir,{...old,revocation:s});
    return status();
  }
  function ingest(script){
    const r=session.decode(script);if(r)return observe(r);
    const e=session.decodeProof(script);if(e)return importProof(e);
    const s=session.decodeRevocation(script);if(s)return revoke(s);
    return {status:"INVALID_CARRIER"};
  }
  return {directory:path.resolve(dir),pin:session.pin,status,observe,importProof,revoke,ingest};
}
function initializeGrantArchive(dir,session){
  fs.mkdirSync(dir,{mode:0o700});syncDir(path.dirname(dir));syncDir(dir);
  put(dir,{version:1,grant:session.pin,records:[],revocation:null},true);
  return openGrantArchive(dir,session);
}
function evaluateCandidate(session,archive,history,journal,oldArchive,local,view,adopted,requireRecovery=true){
  try{
    const root=journal.status();
    if(root.status!=="NO_OBSERVED_FORK")return {status:root.status==="LIFECYCLE_FORK"?root.status:"UNKNOWN_ROOT_LIFECYCLE"};
    const h=history.load(),g=session.grant;
    if(!session.current(h.genesis,h.steps)||archive.pin!==session.pin)return {status:"STALE_LIFECYCLE_GRANT"};
    if(root.observed_generation>h.steps.length)return {status:"ROOT_EXTENSION_OBSERVED"};
    need(oldArchive.key===session.previous_key,"previous key archive");
    const prior=oldArchive.status();
    if(g.reason==="reuse"&&prior.status!=="LMS_KEY_RETIRED")return {status:"RECOVERY_EVIDENCE_NOT_RETAINED"};
    if(g.reason==="voluntary"&&prior.status!=="NO_OBSERVED_REUSE")return {status:"PREVIOUS_KEY_RETIRED"};
    const uint=n=>Number.isSafeInteger(n)&&n>=0&&n<=0xffffffff&&!Object.is(n,-0),hex=x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
    need(local&&view&&uint(local.tip_height)&&view.tip_height===local.tip_height&&local.tip_height>=g.publication_from&&view.complete_from===g.publication_from&&view.complete_through===view.tip_height&&Array.isArray(view.events),"complete matching local scan");
    const events=view.events.map(e=>{
      need(e&&uint(e.height)&&e.height>=g.publication_from&&e.height<=view.tip_height&&uint(e.tx_index)&&uint(e.vout)&&hex(e.txid)&&typeof e.script==="string","local event");return e;
    }).sort((a,b)=>a.height-b.height||a.tx_index-b.tx_index||a.vout-b.vout);
    const seen=new Set();let attempts=0;
    // Branch-independent learning includes observed carriers outside the
    // canonical authorization window. Do not treat a foreign grant's
    // signature as a choice, but retain same-key exposure evidence.
    for(const e of events){
      if(seen.has(e.script))continue;seen.add(e.script);
      if(!/^6a4d[0-9a-f]{4}514c(?:4334|4634|5234)/.test(e.script))continue;
      if(++attempts>128)return {status:"LIFECYCLE_OBSERVATION_BUDGET"};
      archive.ingest(e.script);
    }
    const state=archive.status();
    if(terminal(state))return state;
    if(requireRecovery&&(local.parent_unspent!==true||local.no_accepted_successor!==true))return {status:"RECOVERY_GUARD_FAILED"};
    if(view.tip_height<g.publication_end+g.min_depth-1)return {status:"LIFECYCLE_WINDOW_UNSETTLED"};
    for(const e of events){
      if(e.height<=g.publication_from||e.height>g.publication_end)continue;
      const r=session.decode(e.script),v=r&&session.observe(r);
      if(!v?.choice)continue;
      const c=v.choice;
      if(local.approved_choice!==c.choice_id)return {status:"DELEGATED_CHOICE_NOT_APPROVED"};
      if(adopted){
        // Revalidate a previously authorized local adoption at the current
        // canonical tip. Never treat a peer's claimed adoption height as
        // authorization; only the durable successor store calls this path.
        const publication={height:e.height,txid:e.txid,vout:e.vout};
        const same=(x,y)=>JSON.stringify(x)===JSON.stringify(y);
        if(!uint(adopted.adoption_height)||adopted.adoption_height<g.publication_end+g.min_depth-1||adopted.adoption_height>c.next.policy.activation_height||view.tip_height<adopted.adoption_height||
           adopted.choice_id!==c.choice_id||!same(adopted.publication,publication)||session.recordId(adopted.record)!==session.recordId(r))
          return {status:"ADOPTION_PUBLICATION_CHANGED"};
        return {status:"DELEGATED_CANDIDATE_CURRENT",grant:session.pin,choice:c,publication};
      }
      if(view.tip_height>c.next.policy.activation_height)return {status:"DELEGATED_ACTIVATION_PASSED"};
      // Explicitly typed candidate: no legacy root-signed delegation or
      // rotation entry is minted, no append or adoption takes place.
      return {status:"DELEGATED_CANDIDATE_READY",grant:session.pin,choice:c,publication:{height:e.height,txid:e.txid,vout:e.vout}};
    }
    return {status:"NO_CANONICAL_DELEGATED_CHOICE"};
  }catch(e){return {status:"UNKNOWN_LIFECYCLE_GRANT",reason:e.message}}
}
function authorizeCandidate(session,archive,history,journal,oldArchive,local,view){
  return evaluateCandidate(session,archive,history,journal,oldArchive,local,view,null);
}
function revalidateCandidate(session,archive,history,journal,oldArchive,local,view,adopted){
  if(!adopted||typeof adopted!=="object")return {status:"ADOPTION_REQUIRED"};
  return evaluateCandidate(session,archive,history,journal,oldArchive,local,view,adopted);
}
// Evidence replay only; insufficient for new adoption or registration.
function revalidateAdoptedEvidence(session,archive,history,journal,oldArchive,local,view,adopted){
  if(!adopted||typeof adopted!=="object")return {status:"ADOPTION_REQUIRED"};
  return evaluateCandidate(session,archive,history,journal,oldArchive,local,view,adopted,false);
}
module.exports={initializeGrantArchive,openGrantArchive,authorizeCandidate,revalidateCandidate,revalidateAdoptedEvidence};
