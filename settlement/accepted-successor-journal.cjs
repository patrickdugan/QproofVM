"use strict";

// A single terminal accepted transition per pinned delegated parent.
// The I/O adapter is local serialized nonrollback storage; replay is the
// trusted verifier closure, never a peer-supplied authorization result.
function makeAcceptedJournal(p,wire,scope,grant,loadAdoption,io,mode=null){
 const same=wire.same,cp=x=>JSON.parse(p.canonical(x)),need=(v,m)=>{if(!v)throw Error(m)};
 const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(k=>Object.hasOwn(o,k));
 const hex=x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
 const fields=["plan","mapping","plan_certificate","plan_signature","transition","transition_signature","raw"];
 const pick=h=>cp(Object.fromEntries(fields.map(k=>[k,h[k]])));
 // Explicit mode-specific domains and identity relation; old records and
 // hashes remain byte-for-byte unchanged in the default first-hop mode.
 const authId=e=>p.objectHash(mode?.authTag??"QPVM/DELEGATED-ANCHOR-AUTHORIZATION/v1",e);
 const recordId=r=>p.objectHash(mode?.recordTag??"QPVM/ACCEPTED-SUCCESSOR-RECORD/v1",r);
 const authStatus=mode?.authStatus??"DELEGATED_ANCHOR_AUTHORIZATION_REPLAYED";
 const frozenStatus=mode?.frozenStatus??"ACCEPTED_SUCCESSOR_FROZEN";
 function expected(header){
   const s=header.transition,t=p.parse(header.raw);
   need(Object.keys(scope).every(k=>same(s[k],scope[k]))&&s.successor_vout===0&&hex(s.next_state_root),"accepted transition scope");
   return {epoch:s.epoch,seal:{txid:t.txid,vout:0},state_root:s.next_state_root};
 }
 function checkAuth(header,a,id){
   const saved=loadAdoption(),s=header.transition,x=expected(header);
   need(saved&&same(saved.descriptor.scope,scope)&&
     (mode?mode.identity(saved,a):a.grant===grant&&a.choice===saved.adoption.choice_id&&a.successor_id===saved.adoption.successor_id)&&
     id===authId(a)&&a.anchor_txid===x.seal.txid&&
     a.raw_hash===p.H("QPVM/DELEGATED-ANCHOR-RAW/v1",p.bytes(header.raw))&&
     a.transition_hash===p.objectHash("QPVM/DYNAMIC/TRANSITION/v1",s)&&
     a.plan_pin===p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",header.plan_certificate),
     "accepted authorization identity");
   return x;
 }
 function validate(envelope){
   need(exact(envelope,["record_id","record"]),"accepted envelope");
   const r=envelope.record;
   need(exact(r,["version","scope","grant","authorization_id","authorization","header","trace","successor"])&&
     r.version===1&&same(r.scope,scope)&&r.grant===grant&&exact(r.header,fields)&&
     envelope.record_id===recordId(r),"accepted record integrity/scope");
   const x=checkAuth(r.header,r.authorization,r.authorization_id);
   need(same(x,r.successor)&&Array.isArray(r.trace)&&p.tree(r.trace).root===r.header.transition.trace_root,
     "retained trace/transition identity");
   return cp(envelope);
 }
 function load(){const e=io.read();return e===null?null:validate(e)}
 function verify(bindingLocal,header,trace,a){
   const x=checkAuth(header,a.evidence,a.evidence_id);
   const result=mode?.verifyExecution?mode.verifyExecution(bindingLocal,header,trace):p.verifyEvidence(bindingLocal.manifest,bindingLocal.manifestSig,bindingLocal.standing,
     header.transition,header.transition_signature,header.raw,trace,bindingLocal.prior);
   need(result.status==="VALID_EVIDENCE"&&same(result.successor,x),
     "full execution verification: "+(result.reason||result.status));
   return x;
 }
 function answer(status,e,a){
   return {status,record_id:e.record_id,authorization_id:e.record.authorization_id,
     successor:cp(e.record.successor),computation:"FULL_TRACE_VERIFIED",funding_state:a.funding_state};
 }
 function current(bindingLocal,replay){
   try{
     const e=load();if(!e)return {status:"ACCEPTED_SUCCESSOR_REQUIRED"};
     const r=e.record,a=replay(r.header,e);
     if(a.status!==authStatus)
       return {status:frozenStatus,cause:mode?.inheritCause?(a.cause||a.status):a.status,record_id:e.record_id};
     if(a.evidence_id!==r.authorization_id||!same(a.evidence,r.authorization))
       return {status:frozenStatus,cause:"AUTHORIZATION_CHANGED",record_id:e.record_id};
     verify(bindingLocal,r.header,r.trace,a);
     return answer(mode?.currentStatus??"ACCEPTED_SUCCESSOR_CURRENT",e,a);
   }catch(e){return {status:"UNKNOWN_ACCEPTED_SUCCESSOR",reason:e.message}}
 }
 function accept(bindingLocal,header,trace,replay){
   try{
     const old=load();
     if(header==null||trace==null)return {status:"ACCEPTED_DATA_REQUIRED"};
     const h=pick(header),t=cp(trace);
     if(old){
       if(!same(h,old.record.header)||!same(t,old.record.trace))
         return {status:"ACCEPTED_SUCCESSOR_RETAINED",record_id:old.record_id};
       return current(bindingLocal,replay);
     }
     const a=replay(h,null);
     if(a.status!==authStatus)return a;
     if(a.funding_state!=="ALL_UNSPENT")return {status:"ACCEPTANCE_FUNDING_SPENT"};
     const successor=verify(bindingLocal,h,t,a);
     const r=cp({version:1,scope,grant,authorization_id:a.evidence_id,authorization:a.evidence,
       header:h,trace:t,successor});
     const e=validate({record_id:recordId(r),record:r});
     io.write(e); // exclusive durable publication; never replace an accepted record
     const stored=load();need(stored&&same(e,stored),"durable accepted record");
     return answer(mode?.acceptedStatus??"DELEGATED_SUCCESSOR_ACCEPTED",stored,a);
   }catch(e){return {status:"UNKNOWN_ACCEPTED_SUCCESSOR",reason:e.message}}
 }
 load();
 return Object.freeze({load,accept,current});
}
module.exports={makeAcceptedJournal};
