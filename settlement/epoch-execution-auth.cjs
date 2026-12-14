"use strict";

// QPVM-20: one adopted LMS tree authenticates plan registration,
// transition and later continuation links through the existing QPL9
// message relation. Each purpose has a distinct typed digest/authority.
// All observed records share the SAME per-tree retirement archive.
function createExecutionAuth(p,wire,reg,ret){
 const need=(v,m)=>{if(!v)throw Error(m)},same=wire.same;
 const hex=(x,n=32)=>typeof x==="string"&&x.length===2*n&&/^[0-9a-f]+$/.test(x);
 const planPin=c=>p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",c);
 const planBody=c=>p.objectHash("QPVM/EPOCH-LMS-PLAN-BODY/v1",c);
 const transitionDelegation=(child,c)=>p.objectHash("QPVM/EPOCH-LMS-TRANSITION-AUTHORITY/v1",{child_id:child,plan_pin:planPin(c)});
 const transitionBody=(child,c,s)=>p.objectHash("QPVM/EPOCH-LMS-TRANSITION-BODY/v1",{child_id:child,plan_pin:planPin(c),statement:s});
 const transitionRecord=(child,c,s,sig)=>({delegation:transitionDelegation(child,c),body:transitionBody(child,c,s),signature:sig});
 function anchor(child,c,s,sig){
   need(hex(child)&&hex(sig,1292),"scoped LMS anchor encoding");
   const r=transitionRecord(child,c,s,sig);
   return p.H("QPVM/EPOCH-LMS-ANCHOR/v1",p.bytes(r.delegation),p.bytes(r.body),p.hash(p.bytes(sig)));
 }
 function checkPlan(a,selected,c,sig){
   const r={delegation:selected.delegation,body:selected.body,signature:selected.signature};
   need(r.delegation===a.child_id&&r.body===planBody(c)&&r.signature===sig&&hex(sig,1292)&&
     ret.observe(a.descriptor.lms_public_key,r),"exact LMS-authorized selected plan");
   return {pin:planPin(c),digest:r.body};
 }
 function authenticate(a,c,s,sig){
   const r=transitionRecord(a.child_id,c,s,sig);
   need(ret.observe(a.descriptor.lms_public_key,r),"scoped LMS transition signature");
   return anchor(a.child_id,c,s,sig);
 }
 function checkHeader(a,binding,header,archive){
   const r=transitionRecord(a.child_id,header.plan_certificate,header.transition,header.transition_signature);
   const v=ret.observe(a.descriptor.lms_public_key,r);
   if(!v)return {status:"INVALID_SCOPED_LMS_TRANSITION"};
   // Learn an authenticated signature before examining the raw anchor.
   // A genuine distinct same-slot observation is adverse evidence even
   // when the associated statement is invalid or its anchor is orphaned.
   const learned=archive.observe(r);
   if(learned.status!=="NO_OBSERVED_REUSE")return learned;
   const out=p.verifyScopedHeader(binding.manifest,binding.manifestSig,binding.standing,
     header.transition,header.transition_signature,header.raw,binding.prior,
     (s,sig)=>authenticate(a,header.plan_certificate,s,sig));
   return out.status==="VALID_SCOPED_HEADER"?{status:"SCOPED_HEADER_VALID",txid:out.successor.seal.txid}:out;
 }
 function full(a,binding,header,trace){
   return p.verifyScopedEvidence(binding.manifest,binding.manifestSig,binding.standing,
     header.transition,header.transition_signature,header.raw,trace,binding.prior,
     (s,sig)=>authenticate(a,header.plan_certificate,s,sig));
 }
 return Object.freeze({planPin,planBody,transitionDelegation,transitionBody,transitionRecord,anchor,checkPlan,checkHeader,full});
}
module.exports={createExecutionAuth};
