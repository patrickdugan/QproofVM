"use strict";
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {setup}=require("./lifecycle-grant-test.cjs"),{createSuccessorKit}=require("./delegated-successor.cjs"),{createForkKit,createSyncKit}=require("./lms-sync.cjs");
const {initializeHistory}=require("./lms-observer.cjs"),{initializeForkJournal,initializeSyncArchive}=require("./lms-sync-store.cjs"),{initializeGrantArchive,openGrantArchive}=require("./lifecycle-grant-store.cjs");
function run(p,wire,pins){
 const f=setup(p,wire,pins),{kit,prepared,trust,a,ab,reg,ret,rot,grant,signature,session:s,opts,evidence,key,h,rootSign,verify,lms,one,two,rev,record}=f;
 const nextKit=createSuccessorKit(p,wire,pins,reg,ret,rot,lms,kit,verify,"PLAN"),fork=createForkKit(p,wire,rot),sync=createSyncKit(p,wire,reg,ret);
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm15-test-")),d=n=>path.join(dir,n);
 const config=(ga,sa)=>({trust,genesis:a,steps:[],grant,signature,grant_pin:s.pin,evidence,archives:{history:d("history"),journal:d("journal"),old_archive:d("old"),grant_archive:d(ga),successor_archive:d(sa)}});
 const cfg=config("grant","next-key");
 let checks=0;const ok=(v,m)=>{if(!v)throw Error(m);checks++},reject=fn=>{try{fn();return false}catch{return true}};
 try{
  const history=initializeHistory(d("history"),trust,a,rot),journal=initializeForkJournal(d("journal"),trust,history,fork),oldArchive=initializeSyncArchive(d("old"),s.previous_key,sync,ret);
  oldArchive.importProof(evidence);
  let grantArchive=initializeGrantArchive(d("grant"),s),successorArchive=initializeSyncArchive(d("next-key"),one.key,sync,ret),store=nextKit.initialize(d("adopt"),cfg);
  let env={history,journal,oldArchive,grantArchive,successorArchive};
  const choice=s.observe(one).choice,approved=choice.choice_id,sid=nextKit.id(s.pin,approved,choice.next);
  const local=tip=>({tip_height:tip,approved_grant:s.pin,approved_choice:approved,parent_unspent:true,no_accepted_successor:true});
  const ev=(height,script,i=0)=>({height,tx_index:i,txid:h(height*100+i),vout:0,script});
  const marker=ev(15,s.script(one)),view=(tip,events)=>({tip_height:tip,complete_from:14,complete_through:tip,events:events.filter(e=>e.height<=tip)});
  ok(sid!==reg.id(choice.next),"mode-separated successor id");
  ok(store.legacyGate().status==="DELEGATED_MODE_PINNED","legacy interlock");
  ok(store.select(env,local(17),view(17,[marker])).status==="ADOPTION_REQUIRED","no implicit adoption");
  ok(store.adopt(env,{...local(17),approved_grant:h(99)},view(17,[marker])).status==="DELEGATED_GRANT_NOT_APPROVED","wrong grant approval");
  ok(store.adopt(env,{...local(17),approved_choice:h(99)},view(17,[marker])).status==="DELEGATED_CHOICE_NOT_APPROVED","wrong choice approval");
  ok(store.adopt(env,local(16),view(16,[marker])).status==="LIFECYCLE_WINDOW_UNSETTLED","unsettled adoption");
  ok(store.adopt(env,local(18),view(18,[marker])).status==="DELEGATED_ACTIVATION_PASSED","expired adoption");
  ok(store.adopt(env,{...local(17),parent_unspent:false},view(17,[marker])).status==="RECOVERY_GUARD_FAILED","parent guard");
  ok(store.adopt({...env,successorArchive:oldArchive},local(17),view(17,[marker])).status==="LOCAL_ARCHIVE_MISMATCH","archive association guard");
  const adopted=store.adopt(env,local(17),view(17,[marker]));
  ok(adopted.status==="DELEGATED_SUCCESSOR_ADOPTED"&&adopted.adoption.successor_id===sid&&wire.same(adopted.descriptor,choice.next),"exact durable adoption");
  ok(store.adopt(env,local(17),view(17,[marker])).status==="ADOPTION_ALREADY_RECORDED","no replacement");
  ok(history.load().steps.length===0,"separate legacy history unchanged");
  ok(reject(()=>nextKit.initialize(d("adopt"),cfg)),"no archive reset");
  store=nextKit.open(d("adopt"),cfg);ok(store.adoption().adoption.successor_id===sid,"reopen adoption");
  const certA={...trust.scope,plan_hash:h(101),funding_txid:h(102),mapping_hash:h(103)},certB={...certA,plan_hash:h(104)};
  const sa=rootSign(certA,"PLAN"),sb=rootSign(certB,"PLAN"),bodyA=reg.digest(certA,sa),bodyB=reg.digest(certB,sb);
  const body=(cert,sig)=>({plan_certificate:cert,plan_signature:sig,plan:{},mapping:[]}),bundleA=body(certA,sa),bundleB=body(certB,sb);
  const rA=record(one.key,sid,bodyA,0),rB=record(one.key,sid,bodyB,1),legacy=record(one.key,reg.id(choice.next),bodyA,2);
  const erA=ev(18,reg.script(rA.delegation,rA.body,rA.signature)),erB=ev(19,reg.script(rB.delegation,rB.body,rB.signature)),erLegacy=ev(18,reg.script(legacy.delegation,legacy.body,legacy.signature),1);
  const v=view(21,[erB,marker,erA,erLegacy]);
  ok(store.select(env,local(20),view(20,[marker,erA,erB])).status==="REGISTRATION_UNSETTLED","registration depth");
  ok(store.select(env,local(21),view(21,[marker,erLegacy])).status==="NO_REGISTRATION","legacy delegation id does not register");
  ok(store.select(env,local(21),v).selected.body===bodyA,"earliest typed registration selected");
  let qCalls=0;const q={checkedPlan(l,plan,map,cert,sig){qCalls++;if(!l.validFunding||!wire.same(cert,certA)||sig!==sa)throw Error("verified funding boundary");return true}};
  const binding={manifest:{enrollment:{public_key:trust.public_key}},validFunding:true};
  ok(store.bind(env,local(21),v,binding,null,q).status==="LMS_DATA_REQUIRED"&&qCalls===0,"withheld first body");
  ok(store.bind(env,local(21),v,binding,bundleB,q).status==="LMS_REJECTED"&&qCalls===0,"no fallback to later registration");
  ok(store.bind(env,local(21),v,{...binding,validFunding:false},bundleA,q).status==="LMS_REJECTED","funding rejected");
  ok(store.bind(env,local(21),v,{...binding,manifest:{enrollment:{public_key:"B".repeat(67)}}},bundleA,q).status==="LMS_REJECTED","different manifest root");
  const bound=store.bind(env,local(21),v,binding,bundleA,q);
  ok(bound.status==="DELEGATED_PLAN_BOUND"&&bound.pin===p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",certA),"root signed plan checked");
  ok(store.select(env,local(21),view(21,[erA])).status==="NO_CANONICAL_DELEGATED_CHOICE","orphaned adoption publication");
  ok(store.select(env,local(21),view(21,[{...marker,height:16},erA])).status==="ADOPTION_PUBLICATION_CHANGED","moved publication cannot silently replace adoption");
  ok(store.select(env,local(21),v).status==="DELEGATED_REGISTRATION_SELECTED","exact original view restored");
  ok(store.select(env,{...local(21),no_accepted_successor:false},v).status==="RECOVERY_GUARD_FAILED","successor guard checked at use");
  ok(store.select(env,local(21),{...v,complete_from:15}).status==="UNKNOWN_LIFECYCLE_GRANT","incomplete scan fails");
  const alt=prepared.descriptor({...opts,max_activation:21},evidence),altSig=rootSign(alt,kit.C),otherGrant={grant:alt,signature:altSig,evidence};
  ok(store.observeGrant({...otherGrant,signature}).status==="INVALID_OR_SAME_GRANT","invalid grant ignored");
  ok(store.observeGrant({grant,signature,evidence}).status==="INVALID_OR_SAME_GRANT","same grant not conflict");
  ok(store.observeGrant(otherGrant).status==="ROOT_GRANT_CONFLICT","different valid root grant same prefix freezes");
  store=nextKit.open(d("adopt"),cfg);
  ok(store.select(env,local(21),v).status==="ROOT_GRANT_CONFLICT","grant conflict persists");
  const cleanGrant=initializeGrantArchive(d("clean-grant"),s);
  ok(store.select({...env,grantArchive:cleanGrant},local(21),v).status==="LOCAL_ARCHIVE_MISMATCH","fresh archive cannot replace pinned local evidence");
  // Independent fixtures with separate local stores expose each terminal cause.
  function another(name){
   const localCfg=config(name+"g",name+"s"),st=nextKit.initialize(d(name),localCfg),ga=initializeGrantArchive(d(name+"g"),s),sa=initializeSyncArchive(d(name+"s"),one.key,sync,ret),e={...env,grantArchive:ga,successorArchive:sa};
   ok(st.adopt(e,local(17),view(17,[marker])).status==="DELEGATED_SUCCESSOR_ADOPTED","independent adoption");
   return {st,e};
  }
  const conflict=another("conflict");
  ok(conflict.st.select(conflict.e,local(21),view(21,[marker,erA,ev(21,s.script(two))])).status==="DELEGATED_CHOICE_CONFLICT","late valid choice freezes");
  ok(conflict.st.select(conflict.e,local(21),v).status==="DELEGATED_CHOICE_CONFLICT","orphan cannot clear");
  const revoked=another("revoked");
  revoked.e.grantArchive.revoke(rev);
  ok(revoked.st.bind(revoked.e,local(21),v,binding,bundleA,q).status==="LIFECYCLE_GRANT_REVOKED","revoked grant blocks bind");
  const reused=another("reused"),rr=record(one.key,sid,bodyB,0,2);
  ok(reused.st.select(reused.e,local(21),view(21,[marker,erA,ev(21,reg.script(rr.delegation,rr.body,rr.signature))])).status==="LMS_KEY_RETIRED","late successor reuse");
  ok(reused.st.select(reused.e,local(21),v).status==="LMS_KEY_RETIRED","reuse persists");
  const root=another("root");journal.inspect([ab]);
  ok(root.st.select(root.e,local(21),v).status==="ROOT_EXTENSION_OBSERVED","root extension conflicts with separate mode");
  const altEntry=f.entry(key(8),18),altStep=f.step(1,a,altEntry,"reuse",evidence);
  journal.inspect([altStep]);
  ok(root.st.select(root.e,local(21),v).status==="LIFECYCLE_FORK","original root fork precedence");
  ok(store.select(env,local(21),v).status==="LIFECYCLE_FORK","root fork precedes grant conflict");
  ok(reject(()=>nextKit.open(d("adopt"),{...cfg,grant:alt,signature:altSig,grant_pin:kit.id(alt)})),"pinned config cannot switch");
  fs.writeFileSync(path.join(d("root"),"adoption.json"),"{}");
  ok(reject(()=>nextKit.open(d("root"),config("rootg","roots"))),"corrupt adoption fails closed");
  return {status:"PASS",checks,limitations:["symbolic signature oracles, real serialized POSIX stores","funding boundary stub in model; actual funded plans in native campaign","one terminal delegated hop; no legacy history promotion"]};
 }finally{fs.rmSync(dir,{recursive:true,force:true})}
}
module.exports={run};
if(require.main===module){
 const crypto=require("node:crypto"),{createProtocol}=require("../qpvm/protocol.cjs"),{createWireKit}=require("./compact-wire.cjs"),{createPinKit}=require("./plan-pin.cjs");
 const p=createProtocol(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest()),()=>false),w=createWireKit(p),pins=createPinKit(p,w,()=>false,"PLAN");
 console.log(JSON.stringify(run(p,w,pins),null,2));
}
