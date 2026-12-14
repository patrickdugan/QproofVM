"use strict";
const {makeAcceptedJournal}=require("./accepted-successor-journal.cjs");
const {AUTH_TAG,replayEpochAnchor}=require("./epoch-anchor-replay.cjs");
const {R,createPermitRevocation}=require("./epoch-permit-revocation.cjs");
const {createExecutionAuth}=require("./epoch-execution-auth.cjs");

// QPVM-17A: one cross-epoch continuation from a verified, accepted QPVM-16
// parent. A fresh SLH permit is explicit scope authorization; the previous
// registration LMS key chooses the next key. It signs a QPL9 body under a
// distinct delegation ID so the original archive also detects slot reuse.
function createContinuationKit(p,wire,pins,reg,ret,shadowVerify,planContext,mode=null){
 const C="QPVM/EPOCH-CONTINUATION-PERMIT/v1",need=(v,m)=>{if(!v)throw Error(m)},same=wire.same,cp=x=>JSON.parse(p.canonical(x));
 const hex=(x,n=32)=>typeof x==="string"&&x.length===2*n&&/^[0-9a-f]+$/.test(x);
 const uint=(n,max=0xffffffff)=>Number.isSafeInteger(n)&&n>=0&&n<=max&&!Object.is(n,-0);
 const exact=(x,ks)=>x&&typeof x==="object"&&!Array.isArray(x)&&Object.getPrototypeOf(x)===Object.prototype&&Object.keys(x).length===ks.length&&ks.every(k=>Object.hasOwn(x,k));
 const keys=["publication_from","publication_end","activation_height","window","min_depth"];
 const domain=mode?.execution?"QPVM/EPOCH-EXECUTION-DERIVED":mode?.template?"QPVM/EPOCH-TEMPLATE-DERIVED":"QPVM/EPOCH-CONTINUATION";
 const execution=mode?.execution?createExecutionAuth(p,wire,reg,ret):null;
 const authTag=mode?.template?domain+"-ANCHOR-AUTHORIZATION/v1":AUTH_TAG;
 const id=x=>p.objectHash(domain+"-PERMIT-ID/v1",x);
 function prepare(L,options){
   need(L&&hex(L.record_id)&&hex(L.authorization_id)&&hex(L.authority_id)&&uint(L.anchor_height)&&uint(L.anchor_depth,144)&&L.anchor_depth>0&&
     uint(L.successor.epoch,0xfffffffe)&&L.successor.epoch===L.previous_scope.epoch&&hex(L.successor.state_root)&&
     Array.isArray(L.historical_keys)&&L.historical_keys.length<=256&&L.historical_keys.includes(L.registration_key)&&
     L.historical_keys.every(k=>hex(k,56)&&k.startsWith("0000000500000004"))&&
     new Set(L.historical_keys.map(k=>k.slice(16,48))).size===L.historical_keys.length,"accepted lineage");
   need(exact(options,keys),"permit policy fields");
   const {publication_from:f,publication_end:e,activation_height:a,window:w,min_depth:d}=options;
   need(uint(f)&&uint(e)&&e>f&&e-f<=144&&uint(a)&&uint(w,144)&&w>0&&uint(d,144)&&d>0&&
     f>=L.anchor_height+L.anchor_depth-1&&a>=e+d-1&&a-e<=144&&uint(a+w),"bounded post-acceptance policy");
   const scope={...L.previous_scope,epoch:L.successor.epoch+1,parent:L.successor.seal};
   const exactPermit={version:1,predecessor:L.record_id,predecessor_authorization:L.authorization_id,predecessor_authority:L.authority_id,
     lineage_hash:p.objectHash("QPVM/EPOCH-CONTINUATION-LINEAGE/v1",L),scope,previous_state_root:L.successor.state_root,...options};
   return mode?.template?mode.derive(L,exactPermit):exactPermit;
 }
 function open(L,permit,signature){
   const options=Object.fromEntries(keys.map(k=>[k,permit[k]]));
   const expected=prepare(L,options);
   need(same(expected,permit)&&(mode?.template?mode.authorize(L,expected,signature):shadowVerify(expected,signature,L.public_key,C)),"root continuation permit");
   const pin=id(expected),link_id=p.objectHash(domain+"-LINK/v1",{predecessor:L.record_id,authority:L.authority_id,...(mode?.template?{template:expected.template,epoch:expected.scope.epoch}:{})});
   const policy={activation_height:permit.activation_height,window:permit.window,min_depth:permit.min_depth};
   function descriptor(key){
     need(L.historical_keys.every(k=>k!==key&&k.slice(16,48)!==key.slice(16,48)),"historical LMS key/tree exclusion");
     return reg.descriptor(expected.scope,policy,key);
   }
   function choice(d){
     need(same(d,descriptor(d.lms_public_key)),"child descriptor");
     return p.objectHash(domain+"-CHOICE/v1",{permit:pin,descriptor:d});
   }
   function observe(r){return r?.delegation===link_id?ret.observe(L.registration_key,r):null}
   const childId=d=>p.objectHash(domain+"-CHILD/v1",{link:link_id,choice:choice(d),descriptor:reg.id(d)});
   const revoke=createPermitRevocation(p,wire,pin,L.public_key,shadowVerify);
   return {permit:cp(expected),pin,link_id,descriptor,choice,childId,observe,revoke,...(execution?{execution}:{})};
 }
 // All I/O is local, exclusive and durable in the integrated caller. A
 // trusted parentReplay closure independently replays the complete old
 // accepted journal and lineage. No peer-supplied status can replace it.
 function attach(lineage,parentReplay,io){
   const get=io.get,put=io.put;
   function config(){
     const c=get("permit");if(!c)return null;
     const L=lineage();need(L,"retained ancestor required");
     const s=open(L,c.permit,c.signature);
     need(exact(c,["permit","signature","pinned_height"])&&uint(c.pinned_height)&&
       c.pinned_height>=L.anchor_height+L.anchor_depth-1&&c.pinned_height<=s.permit.publication_from,"pinned local permit");
     return {c,L,s};
   }
   function preflight(ctx){
     const L=lineage();if(!L)return {status:"CONTINUATION_ANCESTOR_REQUIRED"};
     const blocked=mode?.status?.(ctx,L);if(blocked)return blocked;
     const a=parentReplay(ctx);
     if(a.status!=="ACCEPTED_SUCCESSOR_CURRENT")return {status:"CONTINUATION_ANCESTOR_FROZEN",cause:a.cause||a.status};
     need(a.record_id===L.record_id&&a.authorization_id===L.authorization_id&&same(a.successor,L.successor),"current ancestor identity");
     const v=ctx.view,x=ctx.child;
     need(v&&x&&uint(v.tip_height)&&hex(v.tip_hash)&&x.tip_hash===v.tip_hash&&x.tip_height===v.tip_height&&
       same(x.parent,L.successor.seal)&&same(ctx.child_binding.prior,L.successor),"same local tip and exact accepted parent state");
     return {status:"CONTINUATION_PARENT_CURRENT",L,v,x};
   }
   function observeRevocation(signature){
     try{
       const z=config();if(!z)return {status:"CONTINUATION_PERMIT_REQUIRED"};
       if(!z.s.revoke.verify(signature))return {status:"INVALID_CONTINUATION_REVOCATION"};
       const old=get("revocation");
       if(old)need(z.s.revoke.verify(old.signature),"corrupt permit revocation");
       else put("revocation",{signature});
       return {status:"CONTINUATION_PERMIT_REVOKED"};
     }catch(e){return {status:"UNKNOWN_CONTINUATION",reason:e.message}}
   }
   function revocationStatus(z,v){
     const old=get("revocation");
     if(old){need(exact(old,["signature"])&&z.s.revoke.verify(old.signature),"corrupt retained revocation");return {status:"CONTINUATION_PERMIT_REVOKED"}}
     // Scan before ancestor preflight: an independently verified local
     // carrier must remain sticky even while an ancestor is frozen.
     const events=rows({v,s:z.s}),seen=new Set();let attempts=0;
     for(const e of events){
       if(!/^6a4d[0-9a-f]{4}51455231/.test(e.script)||seen.has(e.script))continue;
       seen.add(e.script);
       if(++attempts>128)return {status:"CONTINUATION_REVOCATION_BUDGET"};
       const sig=z.s.revoke.decode(e.script);
       if(sig!==null){put("revocation",{signature:sig});return {status:"CONTINUATION_PERMIT_REVOKED"}}
     }
     return null;
   }
   function guard(ctx){
     const z=config(),revoked=z?revocationStatus(z,ctx.view):null;
     const r=preflight(ctx);if(r.status!=="CONTINUATION_PARENT_CURRENT")return r;
     if(!z)return {status:"CONTINUATION_PERMIT_REQUIRED"};
     need(same(r.L,z.L),"ancestor changed");
     if(revoked)return revoked;
     const alt=get("permit-conflict");
     if(alt){const a=open(z.L,alt.permit,alt.signature);need(a.pin!==z.s.pin,"invalid retained permit conflict");return {status:"CONTINUATION_PERMIT_CONFLICT"}}
     need(ctx.child.approved_permit===z.s.pin,"local permit approval");
     return {...r,...z};
   }
   function live(r){return r.x.parent_unspent===true&&r.x.no_accepted_successor===true}
   function pin(ctx,permit,signature){
     try{
       const r=preflight(ctx);if(r.status!=="CONTINUATION_PARENT_CURRENT")return r;
       if(config())return {status:"CONTINUATION_PERMIT_RETAINED"};
       const s=open(r.L,permit,signature);
       need(live(r)&&r.x.approved_permit===s.pin&&r.v.tip_height<=permit.publication_from,"permit approval before publication window and live child parent");
       put("permit",{permit,signature,pinned_height:r.v.tip_height});
       return {status:"CONTINUATION_PERMIT_PINNED",permit_id:s.pin,link_id:s.link_id};
     }catch(e){return {status:"UNKNOWN_CONTINUATION",reason:e.message}}
   }
   function observePermit(permit,signature){
     try{
       const z=config();if(!z)return {status:"CONTINUATION_PERMIT_REQUIRED"};
       const s=open(z.L,permit,signature);
       if(s.pin===z.s.pin)return {status:"CONTINUATION_SAME_PERMIT"};
       if(!get("permit-conflict"))put("permit-conflict",{permit,signature});
       return {status:"CONTINUATION_PERMIT_CONFLICT"};
     }catch(e){return {status:"INVALID_CONTINUATION_PERMIT",reason:e.message}}
   }
   function rows(r){
     const v=r.v;
     need(v.complete_through===v.tip_height&&uint(v.complete_from)&&v.complete_from<=r.s.permit.publication_from&&Array.isArray(v.events),"complete inherited scan");
     return v.events.map(e=>{need(e&&uint(e.height)&&e.height>=v.complete_from&&e.height<=v.tip_height&&uint(e.tx_index)&&uint(e.vout)&&hex(e.txid)&&typeof e.script==="string","chain event");return e})
       .sort((a,b)=>a.height-b.height||a.tx_index-b.tx_index||a.vout-b.vout);
   }
   const loc=e=>({height:e.height,txid:e.txid,vout:e.vout});
   function choiceStatus(r,events){
     const s=r.s,g=s.permit,stored=get("link-first"),fork=get("link-conflict");
     if(stored)need(s.observe(stored),"invalid retained link");
     if(fork){need(stored&&s.observe(fork)&&stored.body!==fork.body,"invalid retained link conflict");return {status:"CONTINUATION_CHOICE_CONFLICT"}}
     let first=stored,chosen=null,attempts=0;
     const seen=new Map();
     for(const e of events){
       // Cache authentication, not eligibility. A byte-identical carrier
       // first seen outside the window may be retransmitted inside it.
       if(!seen.has(e.script)){
         const rec=reg.decode(e.script);
         if(!rec||rec.delegation!==s.link_id){seen.set(e.script,null);continue}
         if(++attempts>128)return {status:"CONTINUATION_OBSERVATION_BUDGET"};
         if(!s.observe(rec)){seen.set(e.script,null);continue}
         if(!first){put("link-first",rec);first=rec}
         if(first.body!==rec.body){put("link-conflict",rec);return {status:"CONTINUATION_CHOICE_CONFLICT"}}
         seen.set(e.script,rec);
       }
       const rec=seen.get(e.script);
       if(rec&&!chosen&&e.height>g.publication_from&&e.height<=g.publication_end)chosen={record:rec,publication:loc(e)};
     }
     if(r.v.tip_height<g.publication_end+g.min_depth-1)return {status:"CONTINUATION_WINDOW_UNSETTLED"};
     return chosen?{status:"CONTINUATION_CHOICE_SELECTED",...chosen}:{status:"CONTINUATION_NO_CHOICE"};
   }
   function loadAdoption(z=config()){
     if(!z)return null;
     const a=get("child");if(!a)return null;
     const s=z.s,g=s.permit;
     need(exact(a,["descriptor","child_id","record","publication","adoption_height"])&&
       a.child_id===s.childId(a.descriptor)&&s.observe(a.record)&&s.choice(a.descriptor)===a.record.body&&
       exact(a.publication,["height","txid","vout"])&&uint(a.publication.height)&&hex(a.publication.txid)&&uint(a.publication.vout)&&
       a.publication.height>g.publication_from&&a.publication.height<=g.publication_end&&uint(a.adoption_height)&&
       a.adoption_height>=g.publication_end+g.min_depth-1&&a.adoption_height<=g.activation_height,"retained child adoption");
     return a;
   }
   function adopt(ctx,descriptor){
     try{
       const r=guard(ctx);if(r.status!=="CONTINUATION_PARENT_CURRENT")return r;
       if(loadAdoption(r))return {status:"CONTINUATION_CHILD_RETAINED"};
       const x=choiceStatus(r,rows(r));if(x.status!=="CONTINUATION_CHOICE_SELECTED")return x;
       if(!live(r)||r.v.tip_height>r.s.permit.activation_height)return {status:"CONTINUATION_RECOVERY_GUARD"};
       if(descriptor==null)return {status:"CONTINUATION_CHOICE_DATA_REQUIRED",digest:x.record.body};
       need(r.s.choice(descriptor)===x.record.body&&r.x.approved_choice===x.record.body,"exact locally approved choice");
       const archive=io.archive(descriptor.lms_public_key,true);
       need(archive.status().status==="NO_OBSERVED_REUSE","fresh child archive");
       const a={descriptor,child_id:r.s.childId(descriptor),record:x.record,publication:x.publication,adoption_height:r.v.tip_height};
       put("child",a);return {status:"CONTINUATION_CHILD_ADOPTED",...loadAdoption(r)};
     }catch(e){return {status:"UNKNOWN_CONTINUATION",reason:e.message}}
   }
   function selectInternal(ctx,evidenceOnly=false){
     try{
       const r=guard(ctx);if(r.status!=="CONTINUATION_PARENT_CURRENT")return r;
       const events=rows(r),x=choiceStatus(r,events);if(x.status!=="CONTINUATION_CHOICE_SELECTED")return x;
       const a=loadAdoption(r);if(!a)return {status:"CONTINUATION_CHILD_REQUIRED"};
       need(r.x.approved_choice===a.record.body,"child choice approval");
       if(!same(x.publication,a.publication)||!same(x.record,a.record)||r.v.tip_height<a.adoption_height)return {status:"CONTINUATION_CHOICE_REORG"};
       const archive=io.archive(a.descriptor.lms_public_key,false);
       let state=archive.status();if(state.status==="LMS_KEY_RETIRED")return state;
       const g=r.s.permit,end=g.activation_height+g.window,seen=new Map();
       let first=null,attempts=0;
       for(const e of events){
         if(!/^6a4d[0-9a-f]{4}(51504c39|51505230)/.test(e.script))continue;
         if(!seen.has(e.script)){
           if(++attempts>128)return {status:"CONTINUATION_OBSERVATION_BUDGET"};
           const rec=reg.decode(e.script);
           if(rec){
             const v=ret.observe(a.descriptor.lms_public_key,rec);
             if(v){
               state=archive.observe(rec);if(state.status==="LMS_KEY_RETIRED")return state;
               seen.set(e.script,rec);
             }else seen.set(e.script,null);
           }else{
             const proof=ret.decode(e.script);
             if(proof&&proof.public_key===a.descriptor.lms_public_key){state=archive.importProof(proof);if(state.status==="LMS_KEY_RETIRED")return state}
             seen.set(e.script,null);
           }
         }
         const rec=seen.get(e.script);
         if(rec&&!first&&rec.delegation===a.child_id&&e.height>g.activation_height&&e.height<=end)first={...rec,...loc(e)};
       }
       if(!evidenceOnly){
         if(loadAccepted())return {status:"CONTINUATION_ACCEPTED_RETAINED"};
         if(!live(r))return {status:"CONTINUATION_RECOVERY_GUARD"};
         if(g.anchor_deadline!==undefined&&r.v.tip_height>=g.anchor_deadline)return {status:"TEMPLATE_ANCHOR_DEADLINE"};
       }
       if(r.v.tip_height<end+g.min_depth-1)return {status:"CONTINUATION_REGISTRATION_UNSETTLED"};
       return first?{status:"CONTINUATION_REGISTRATION_SELECTED",child_id:a.child_id,predecessor:r.L.record_id,selected:first}:{status:"CONTINUATION_NO_REGISTRATION"};
     }catch(e){return {status:"UNKNOWN_CONTINUATION",reason:e.message}}
   }
   function select(ctx){return selectInternal(ctx,false)}
   function bindSelected(ctx,sel,bundle,binding=ctx.child_binding){
     if(sel.status!=="CONTINUATION_REGISTRATION_SELECTED")return sel;
     if(bundle==null)return {status:"LMS_DATA_REQUIRED",digest:sel.selected.body};
     try{
       const z=config(),a=loadAdoption(z),cert=bundle.plan_certificate,sig=bundle.plan_signature;
       const r=sel.selected;
       need(sel.child_id===a.child_id&&sel.predecessor===z.L.record_id&&r.delegation===a.child_id&&
         ret.observe(a.descriptor.lms_public_key,{delegation:r.delegation,body:r.body,signature:r.signature})&&
         same(binding.prior,z.L.successor)&&binding.manifest.enrollment.public_key===z.L.public_key&&
         same(pins.scopeOf(cert),a.descriptor.scope),"exact scoped child plan");
       const pin=p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",cert);
       if(execution){
         execution.checkPlan(a,r,cert,sig);
         // Existing certificate compiler rechecks root manifest/standing,
         // program, native funding scripts, mapping and amounts.
         const c=ctx.q.planCertificate(binding,bundle.plan,bundle.mapping);
         need(same(c.certificate,cert),"LMS plan certificate mismatch");
       }else{
         need(reg.digest(cert,sig)===r.body&&shadowVerify(cert,sig,z.L.public_key,planContext),"exact root-signed child plan");
         ctx.q.checkedPlan({...binding,plan_pin:pin},bundle.plan,bundle.mapping,cert,sig);
       }
       return {status:"CONTINUATION_PLAN_BOUND",pin,child_id:a.child_id,predecessor:z.L.record_id,digest:sel.selected.body};
     }catch(e){return {status:"CONTINUATION_PLAN_REJECTED",reason:e.message}}
   }
   function bind(ctx,bundle){return bindSelected(ctx,select(ctx),bundle)}
   // Separate domain and file from the first accepted record. In the shared
   // local journal envelope the grant field holds this permit ID, with its
   // distinct record domain and explicit identity relation.
   function journal(){
     const z=config(),a=z&&loadAdoption(z);
     if(!a){need(!get("accepted"),"accepted record without continuation config/adoption");return null}
     const g=z.s.permit;
     return makeAcceptedJournal(p,wire,a.descriptor.scope,z.s.pin,()=>loadAdoption(z),{
       read:()=>get("accepted"),write:e=>put("accepted",e)
     },{
       authTag,recordTag:domain+"-ACCEPTED-RECORD/v1",
       authStatus:"CONTINUATION_ANCHOR_AUTHORIZATION_REPLAYED",acceptedStatus:"CONTINUATION_SUCCESSOR_ACCEPTED",
       currentStatus:"CONTINUATION_SUCCESSOR_CURRENT",frozenStatus:"CONTINUATION_SUCCESSOR_FROZEN",inheritCause:true,
       ...(execution?{verifyExecution:(binding,header,trace)=>execution.full(a,binding,header,trace)}:{}),
       identity:(saved,e)=>e.version===(mode?.execution?3:mode?.template?2:1)&&(!mode?.template||e.template===g.template)&&
         (!mode?.execution||e.execution_auth==="scoped_lms_v1")&&e.predecessor===z.L.record_id&&e.predecessor_authorization===z.L.authorization_id&&
         e.predecessor_authority===z.L.authority_id&&e.lineage_hash===g.lineage_hash&&e.permit===z.s.pin&&
         e.link===z.s.link_id&&e.choice===saved.record.body&&e.child_id===saved.child_id&&same(e.link_publication,saved.publication)
     });
   }
   function loadAccepted(){if(!get("accepted"))return null;return journal().load()}
   function replay(ctx,header,retained){
     return replayEpochAnchor(p,wire,ctx,header,retained,x=>selectInternal(x,true),config,loadAdoption,bindSelected,authTag,
       execution?(a,binding,h)=>execution.checkHeader(a,binding,h,io.archive(a.descriptor.lms_public_key,false)):null);
   }
   function acceptAnchor(ctx,header,trace){
     try{
       const j=journal();if(!j)return {status:"CONTINUATION_CHILD_REQUIRED"};
       return j.accept(ctx.child_binding,header,trace,(h,r)=>replay(ctx,h,r));
     }catch(e){return {status:"UNKNOWN_ACCEPTED_SUCCESSOR",reason:e.message}}
   }
   function replayAccepted(ctx){
     try{
       const j=journal();if(!j)return {status:"CONTINUATION_CHILD_REQUIRED"};
       return j.current(ctx.child_binding,(h,r)=>replay(ctx,h,r));
     }catch(e){return {status:"UNKNOWN_ACCEPTED_SUCCESSOR",reason:e.message}}
   }
   function acceptedLineage(){
     const e=loadAccepted();if(!e)return null;
     const z=config(),a=loadAdoption(z),r=e.record;
     need(z&&a&&same(r.scope,a.descriptor.scope)&&r.successor.epoch===z.L.successor.epoch+1,"retained continuation lineage");
     return cp({version:1,record_id:e.record_id,authorization_id:r.authorization_id,successor:r.successor,
       previous_scope:r.scope,public_key:z.L.public_key,authority_id:a.child_id,registration_key:a.descriptor.lms_public_key,
       historical_keys:[...z.L.historical_keys,a.descriptor.lms_public_key],anchor_height:r.authorization.anchor_height,
       anchor_depth:z.s.permit.min_depth});
   }
   // Authenticated off-chain QPL9 observations use the same retirement
   // archive as chain records. No new acceptance is created by delivery.
   function observeLMS(record){
     try{
       const a=loadAdoption();if(!a)return {status:"CONTINUATION_CHILD_REQUIRED"};
       if(!ret.observe(a.descriptor.lms_public_key,record))return {status:"INVALID_OBSERVATION"};
       return io.archive(a.descriptor.lms_public_key,false).observe(record);
     }catch(e){return {status:"UNKNOWN_CONTINUATION",reason:e.message}}
   }
   loadAccepted(); // validate retained identity when reopening the store
   return Object.freeze({pin,observePermit,observeRevocation,observeLMS,adopt,select,bind,adoption:()=>loadAdoption(),acceptAnchor,replayAccepted,accepted:loadAccepted,lineage:acceptedLineage});
 }
 return {C,R,id,prepare,open,attach};
}
module.exports={createContinuationKit};
