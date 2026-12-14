"use strict";
const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");
const {authorizeCandidate,revalidateCandidate,revalidateAdoptedEvidence}=require("./lifecycle-grant-store.cjs");
const {replayDelegatedAnchor}=require("./delegated-anchor-replay.cjs");
const {makeAcceptedJournal}=require("./accepted-successor-journal.cjs");
const {createContinuationKit}=require("./epoch-continuation.cjs");
const {createBoundedLineage}=require("./bounded-lineage.cjs");
const {createTemplatePermitKit}=require("./epoch-template-permit.cjs");
const {createSyncKit}=require("./lms-sync.cjs");
const {initializeSyncArchive,openSyncArchive}=require("./lms-sync-store.cjs");
const need=(v,m)=>{if(!v)throw Error(m)};
const syncDir=dir=>{const fd=fs.openSync(dir,"r");try{fs.fsyncSync(fd)}finally{fs.closeSync(fd)}};
function read(file){
 const s=fs.statSync(file);need(s.isFile()&&s.size<=16*1024*1024,"successor storage size");
 return JSON.parse(fs.readFileSync(file,"utf8"));
}
function exists(file){try{fs.lstatSync(file);return true}catch(e){if(e.code==="ENOENT")return false;throw e}}
function put(dir,name,data){
 const final=path.join(dir,name),temp=path.join(dir,".tmp-"+crypto.randomBytes(16).toString("hex")),fd=fs.openSync(temp,"wx",0o600);
 try{try{fs.writeFileSync(fd,JSON.stringify(data)+"\n");fs.fsyncSync(fd)}finally{fs.closeSync(fd)}fs.linkSync(temp,final);syncDir(dir)}
 finally{fs.unlinkSync(temp);syncDir(dir)}
}

// One terminal delegated hop after an independently verified legacy prefix.
// No fabricated SLH signature and no implicit promotion into legacy history.
function createSuccessorKit(p,wire,pins,reg,ret,rot,lms,grantKit,shadowVerify,planContext){
 const same=wire.same,cp=x=>JSON.parse(p.canonical(x)),uint=n=>Number.isSafeInteger(n)&&n>=0&&n<=0xffffffff&&!Object.is(n,-0),hex=x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
 const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(k=>Object.hasOwn(o,k));
 const id=(grant,choice,next)=>p.objectHash("QPVM/DELEGATED-SUCCESSOR/v1",{grant,choice,descriptor:reg.id(next)});
 function open(dir,config,initialize=false){
   const c=cp(config);
   const archiveFields={history:"history",journal:"journal",old_archive:"oldArchive",grant_archive:"grantArchive",successor_archive:"successorArchive"},archiveNames=Object.keys(archiveFields);
   need(exact(c.archives,archiveNames)&&archiveNames.every(k=>typeof c.archives[k]==="string"&&path.isAbsolute(c.archives[k])&&path.resolve(c.archives[k])===c.archives[k])&&new Set(Object.values(c.archives)).size===archiveNames.length,"distinct pinned local archive paths");
   const prepared=grantKit.prepare(c.trust,c.genesis,c.steps);
   const session=prepared.open(c.grant,c.signature,c.grant_pin,c.evidence);
   if(initialize){fs.mkdirSync(dir,{mode:0o700});syncDir(path.dirname(dir));syncDir(dir);put(dir,"config.json",c)}
   need(same(read(path.join(dir,"config.json")),c),"local pinned config mismatch");
   const adoptFile=path.join(dir,"adoption.json"),conflictFile=path.join(dir,"grant-conflict.json");
   function loadAdoption(){
     if(!exists(adoptFile))return null;
     const a=read(adoptFile),v=session.observe(a.record);
     need(exact(a,["version","grant","choice_id","successor_id","adoption_height","publication","record"])&&a.version===1&&a.grant===session.pin&&v?.choice&&v.choice.choice_id===a.choice_id&&a.successor_id===id(a.grant,a.choice_id,v.choice.next),"stored adoption signature/identity");
     const g=session.grant,d=v.choice.next,loc=a.publication;
     need(exact(loc,["height","txid","vout"])&&uint(loc.height)&&hex(loc.txid)&&uint(loc.vout)&&loc.height>g.publication_from&&loc.height<=g.publication_end&&uint(a.adoption_height)&&a.adoption_height>=g.publication_end+g.min_depth-1&&a.adoption_height<=d.policy.activation_height,"stored adoption policy");
     return {adoption:a,descriptor:d};
   }
   const acceptedFile=path.join(dir,"accepted.json");
   const acceptedJournal=makeAcceptedJournal(p,wire,c.trust.scope,session.pin,loadAdoption,{
     read:()=>exists(acceptedFile)?read(acceptedFile):null,
     write:e=>put(dir,"accepted.json",e)
   });
   function verifyGrantConflict(e){
     try{
       need(exact(e,["grant","signature","evidence"])&&grantKit.id(e.grant)!==session.pin,"same grant");
       // Open the alternative against this exact independently authenticated
       // prefix. A different scope, generation or root cannot freeze us.
       prepared.open(e.grant,e.signature,grantKit.id(e.grant),e.evidence);return true;
     }catch{return false}
   }
   function grantConflict(){
     if(!exists(conflictFile))return null;
     const e=read(conflictFile);need(verifyGrantConflict(e),"corrupt retained grant conflict");return e;
   }
   function observeGrant(e){
     if(!verifyGrantConflict(e))return {status:"INVALID_OR_SAME_GRANT"};
     if(!grantConflict())put(dir,"grant-conflict.json",cp(e));
     return {status:"ROOT_GRANT_CONFLICT",evidence:grantConflict()};
   }
   function events(view,from){
     need(view&&uint(view.tip_height)&&view.tip_height>=from&&view.complete_from===from&&view.complete_through===view.tip_height&&Array.isArray(view.events),"complete local scan");
     return view.events.map(e=>{
       need(e&&uint(e.height)&&e.height>=from&&e.height<=view.tip_height&&uint(e.tx_index)&&uint(e.vout)&&hex(e.txid)&&typeof e.script==="string","local event");return e;
     }).sort((a,b)=>a.height-b.height||a.tx_index-b.tx_index||a.vout-b.vout);
   }
   function preflight(env,local,view){
     if(!env||archiveNames.some(k=>env[archiveFields[k]]?.directory!==c.archives[k]))return {status:"LOCAL_ARCHIVE_MISMATCH"};
     const root=env.journal.status();
     if(root.status!=="NO_OBSERVED_FORK")return {status:root.status==="LIFECYCLE_FORK"?root.status:"UNKNOWN_ROOT_LIFECYCLE"};
     const conflict=grantConflict();if(conflict)return {status:"ROOT_GRANT_CONFLICT",evidence:conflict};
     if(env.history.public_key!==c.trust.public_key)return {status:"ROOT_IDENTITY_MISMATCH"};
     if(local?.approved_grant!==session.pin)return {status:"DELEGATED_GRANT_NOT_APPROVED"};
     if(local.tip_height!==view?.tip_height)return {status:"UNKNOWN_SUCCESSOR_VIEW"};
     return null;
   }
   function adopt(env,local,view){
     try{
       const blocked=preflight(env,local,view);if(blocked)return blocked;
       if(loadAdoption())return {status:"ADOPTION_ALREADY_RECORDED"};
       const ready=authorizeCandidate(session,env.grantArchive,env.history,env.journal,env.oldArchive,local,view);
       if(ready.status!=="DELEGATED_CANDIDATE_READY")return ready;
       const loc=ready.publication,rows=events(view,session.grant.publication_from).filter(e=>e.height===loc.height&&e.txid===loc.txid&&e.vout===loc.vout);
       need(rows.length===1,"unique canonical choice");
       const record=session.decode(rows[0].script),v=record&&session.observe(record);
       need(v?.choice&&v.choice.choice_id===ready.choice.choice_id,"exact adopted carrier");
       const d=v.choice.next;
       need(env.successorArchive.key===d.lms_public_key&&env.successorArchive.status().status==="NO_OBSERVED_REUSE","fresh successor archive");
       const a={version:1,grant:session.pin,choice_id:v.choice.choice_id,successor_id:id(session.pin,v.choice.choice_id,d),adoption_height:view.tip_height,publication:loc,record};
       put(dir,"adoption.json",a);
       return {status:"DELEGATED_SUCCESSOR_ADOPTED",...loadAdoption()};
     }catch(e){return {status:"UNKNOWN_SUCCESSOR",reason:e.message}}
   }
   function current(env,local,view,evidenceOnly=false){
     const blocked=preflight(env,local,view);if(blocked)return blocked;
     // The retained accepted record blocks new authority even on an orphaned
     // branch and even if a caller supplies a stale no-successor flag.
     if(!evidenceOnly&&acceptedJournal.load())return {status:"ACCEPTED_SUCCESSOR_RETAINED"};
     const saved=loadAdoption();if(!saved)return {status:"ADOPTION_REQUIRED"};
     const r=(evidenceOnly?revalidateAdoptedEvidence:revalidateCandidate)(session,env.grantArchive,env.history,env.journal,env.oldArchive,local,view,saved.adoption);
     if(r.status!=="DELEGATED_CANDIDATE_CURRENT")return r;
     need(same(saved.descriptor,r.choice.next),"adoption descriptor mismatch");
     need(env.successorArchive.key===saved.descriptor.lms_public_key,"successor archive key");
     const prior=env.successorArchive.status();if(prior.status==="LMS_KEY_RETIRED")return prior;
     return {status:"DELEGATED_SUCCESSOR_CURRENT",...saved};
   }
   function selectInView(env,local,view,evidenceOnly=false){
     try{
       const cur=current(env,local,view,evidenceOnly);if(cur.status!=="DELEGATED_SUCCESSOR_CURRENT")return cur;
       const d=cur.descriptor,sid=cur.adoption.successor_id,{activation_height,window,min_depth}=d.policy,end=activation_height+window,horizon=view.tip_height-min_depth+1;
       const rows=events(view,session.grant.publication_from),seen=new Set(),valid=new Map();let first=null,attempts=0;
       // Learn signed observations independently of authorization window.
       // Existing QPL9 messages carry a distinct typed successor ID here.
       // Records under the same key but different IDs still expose slots.
       for(const e of rows){
         if(seen.has(e.script))continue;seen.add(e.script);
         if(!/^6a4d[0-9a-f]{4}(51504c39|51505230)/.test(e.script))continue;
         if(++attempts>128)return {status:"REGISTRATION_BUDGET_EXCEEDED"};
         const r=reg.decode(e.script);
         if(r){
           const v=ret.observe(d.lms_public_key,r);if(!v)continue;
           const learned=env.successorArchive.observe(r);if(learned.status==="LMS_KEY_RETIRED")return learned;
           if(r.delegation!==sid||e.height<=activation_height||e.height>end)continue;
           if(!valid.has(v.id)){const record={...r,slot:v.slot,height:e.height,txid:e.txid,vout:e.vout};valid.set(v.id,record);if(!first)first=record}
         }else{
           const proof=ret.decode(e.script);
           if(proof&&proof.public_key===d.lms_public_key){const learned=env.successorArchive.importProof(proof);if(learned.status==="LMS_KEY_RETIRED")return learned}
         }
       }
       if(horizon<end)return {status:"REGISTRATION_UNSETTLED",end,horizon};
       return first?{status:"DELEGATED_REGISTRATION_SELECTED",successor_id:sid,selected:first,valid_records:valid.size,end,horizon}:{status:"NO_REGISTRATION",end,horizon};
     }catch(e){return {status:"UNKNOWN_SUCCESSOR",reason:e.message}}
   }
   function select(env,local,view){return selectInView(env,local,view,false)}
   function bindSelected(selected,bindingLocal,bundle,q){
     if(selected.status!=="DELEGATED_REGISTRATION_SELECTED")return selected;
     if(bundle==null)return {status:"LMS_DATA_REQUIRED",digest:selected.selected.body};
     try{
       const saved=loadAdoption(),{descriptor:d,adoption:a}=saved,r=selected.selected;
       need(r.delegation===a.successor_id&&ret.observe(d.lms_public_key,{delegation:r.delegation,body:r.body,signature:r.signature}),"delegated successor registration signature");
       const cert=bundle.plan_certificate,sig=bundle.plan_signature;
       need(same(pins.scopeOf(cert),d.scope)&&reg.digest(cert,sig)===r.body,"exact scoped signed body");
       need(bindingLocal?.manifest?.enrollment?.public_key===c.trust.public_key&&shadowVerify(cert,sig,c.trust.public_key,planContext),"root plan authorization");
       const pin=p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",cert);
       q.checkedPlan({...bindingLocal,plan_pin:pin},bundle.plan,bundle.mapping,cert,sig);
       return {status:"DELEGATED_PLAN_BOUND",pin,digest:r.body,successor_id:a.successor_id};
     }catch(e){return {status:"LMS_REJECTED",reason:e.message}}
   }
   function bind(env,local,view,bindingLocal,bundle,q){
     return bindSelected(select(env,local,view),bindingLocal,bundle,q);
   }
   // Only the scoped replay wrapper uses the evidence-only selection.
   function replayAnchor(env,local,view,bindingLocal,header,snapshot,q){
     return replayDelegatedAnchor(p,wire,local,view,bindingLocal,header,snapshot,q,
       ()=>selectInView(env,local,view,true),loadAdoption,bindSelected);
   }
   // Journal, rather than a peer or the legacy lifecycle history, supplies
   // the live accepted-state flags. Historical facts still come from the
   // independently verified local chain reader. Anchor depth is pinned to
   // the adopted descriptor's minimum depth for this acceptance mode.
   function acceptedReplay(env,local,view,bindingLocal,snapshot,q,header,retained){
     const saved=loadAdoption();
     if(!saved)return {status:"ADOPTION_REQUIRED"};
     if(!snapshot){
       // Even when a reorg has removed the anchor, a complete local carrier
       // scan may deliver sticky adverse evidence. Never treat this scan
       // alone as a successful accepted-state replay.
       const r=selectInView(env,local,view,true);
       return r.status==="DELEGATED_REGISTRATION_SELECTED"?{status:"UNKNOWN_ANCHOR_VIEW"}:r;
     }
     return replayAnchor(env,{...local,no_accepted_successor:retained===null},view,bindingLocal,header,
       {...snapshot,accepted_successor:retained?.record.successor??null,min_anchor_depth:saved.descriptor.policy.min_depth},q);
   }
   function acceptAnchor(env,local,view,bindingLocal,header,trace,snapshot,q){
     return acceptedJournal.accept(bindingLocal,header,trace,
       (h,r)=>acceptedReplay(env,local,view,bindingLocal,snapshot,q,h,r));
   }
   function replayAccepted(env,local,view,bindingLocal,snapshot,q){
     return acceptedJournal.current(bindingLocal,
       (h,r)=>acceptedReplay(env,local,view,bindingLocal,snapshot,q,h,r));
   }
   // Derive cross-epoch lineage from the exact accepted record and the
   // independently verified, pinned legacy + delegated configuration.
   // This accessor provides signing inputs only; current use always
   // passes replayAccepted at the same stable tip.
   function continuationLineage(){
     const e=acceptedJournal.load();if(!e)return null;
     const a=loadAdoption(),r=e.record;
     need(a&&same(r.scope,c.trust.scope),"accepted predecessor scope");
     return cp({version:1,record_id:e.record_id,authorization_id:r.authorization_id,
       successor:r.successor,previous_scope:c.trust.scope,public_key:c.trust.public_key,
       authority_id:a.adoption.successor_id,registration_key:a.descriptor.lms_public_key,
       historical_keys:[c.genesis.descriptor,...c.steps.map(s=>s.next.descriptor)].map(d=>d.lms_public_key).concat(session.grant.authority_key,a.descriptor.lms_public_key),
       anchor_height:r.authorization.anchor_height,anchor_depth:a.descriptor.policy.min_depth});
   }
   const childSync=createSyncKit(p,wire,reg,ret);
   const firstEpoch=c.trust.scope.epoch+1;
   const rootReplay=ctx=>replayAccepted(ctx.env,ctx.local,ctx.view,ctx.binding,ctx.snapshot,ctx.q);
   const exactPinned=()=>exists(path.join(dir,"continuation-permit.json"));
   const templatePinned=()=>exists(path.join(dir,"template-root-template.json"));
   const executionPinned=()=>exists(path.join(dir,"execution-root-template.json"));
   need([exactPinned(),templatePinned(),executionPinned()].filter(Boolean).length<=1,"conflicting local continuation modes");
   function rootIO(prefix){
     return {get:name=>{const f=path.join(dir,prefix+"-root-"+name+".json");return exists(f)?read(f):null},
       put:(name,value)=>put(dir,prefix+"-root-"+name+".json",value)};
   }
   const templatePolicy=createTemplatePermitKit(p,wire,shadowVerify);
   const executionPolicy=createTemplatePermitKit(p,wire,shadowVerify,true);
   const templateStore=templatePolicy.attach(continuationLineage,rootReplay,rootIO("template"),()=>!exactPinned()&&!executionPinned());
   const executionStore=executionPolicy.attach(continuationLineage,rootReplay,rootIO("execution"),()=>!exactPinned()&&!templatePinned());
   const continuationKit=createContinuationKit(p,wire,pins,reg,ret,shadowVerify,planContext,{
     status:()=>templatePinned()||executionPinned()?{status:"CONTINUATION_MODE_CONFLICT"}:null
   });
   const templateKit=createContinuationKit(p,wire,pins,reg,ret,shadowVerify,planContext,templateStore.mode);
   const executionKit=createContinuationKit(p,wire,pins,reg,ret,shadowVerify,planContext,executionStore.mode);
   function continuationIO(epoch,isTemplate=false,isExecution=false){
     // Preserve the previously qualified epoch-two filenames; later
     // epochs have disjoint local records and independent LMS archives.
     const prefix=isExecution?"execution-epoch-"+epoch:isTemplate?"template-epoch-"+epoch:epoch===firstEpoch?"continuation":"continuation-epoch-"+epoch;
     const childDir=path.join(dir,prefix+"-key");
     return {get:name=>{const f=path.join(dir,prefix+"-"+name+".json");return exists(f)?read(f):null},
       put:(name,value)=>put(dir,prefix+"-"+name+".json",value),
       archive:(key,initialize)=>initialize&&!exists(childDir)?initializeSyncArchive(childDir,key,childSync,ret):openSyncArchive(childDir,key,childSync,ret)};
   }
   const continuation=continuationKit.attach(continuationLineage,rootReplay,continuationIO(firstEpoch));
   const bounded=createBoundedLineage(continuationKit,c.trust.scope.epoch,continuationLineage,continuation,continuationIO);
   const templateIO=e=>continuationIO(e,true);
   const templateFirst=templateKit.attach(continuationLineage,rootReplay,templateIO(firstEpoch));
   const templateBounded=createBoundedLineage(templateKit,c.trust.scope.epoch,continuationLineage,templateFirst,templateIO);
   const template=Object.freeze({pin:templateStore.pin,observeTemplate:templateStore.observeTemplate,
     observeRevocation:templateStore.observeRevocation,scan:templateStore.scan,session:L=>templateStore.session(L,templateKit),
     continuation:templateFirst,bounded:templateBounded});
   const executionIO=e=>continuationIO(e,false,true);
   const executionFirst=executionKit.attach(continuationLineage,rootReplay,executionIO(firstEpoch));
   const executionBounded=createBoundedLineage(executionKit,c.trust.scope.epoch,continuationLineage,executionFirst,executionIO);
   const executionTemplate=Object.freeze({pin:executionStore.pin,observeTemplate:executionStore.observeTemplate,
     observeRevocation:executionStore.observeRevocation,scan:executionStore.scan,session:L=>executionStore.session(L,executionKit),
     continuation:executionFirst,bounded:executionBounded});
   loadAdoption();grantConflict();
   // All legacy paths in this mode must be routed through this interlock.
   // The old low-level APIs are deliberately unchanged and remain separate.
   function legacyGate(){return {status:"DELEGATED_MODE_PINNED"}}
   return Object.freeze({session,adoption:loadAdoption,observeGrant,adopt,select,bind,replayAnchor,acceptAnchor,replayAccepted,accepted:acceptedJournal.load,continuationLineage,continuation,bounded,template,executionTemplate,legacyGate});
 }
 return {id,initialize:(dir,c)=>open(dir,c,true),open};
}
module.exports={createSuccessorKit};
