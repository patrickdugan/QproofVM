"use strict";
const {createProtocol}=require("../qpvm/protocol.cjs"),{createWireKit}=require("./compact-wire.cjs"),
 {createPinKit}=require("./plan-pin.cjs"),{createLMSRegistration}=require("./lms-registration.cjs"),{createRetirementKit}=require("./lms-retirement.cjs"),
 {createContinuationKit}=require("./epoch-continuation.cjs"),{createBoundedLineage}=require("./bounded-lineage.cjs"),{createTemplatePermitKit}=require("./epoch-template-permit.cjs");
function run(hash){
 const h=n=>n.toString(16).padStart(64,"0"),pk="A".repeat(67),sigs=new Map(),lmsSigs=new Set();let p,checks=0,sigCounter=0;
 const ok=(v,m)=>{if(!v)throw Error(m);checks++},reject=f=>{try{f();return false}catch{return true}};
 const verify=(o,s,key,c)=>key===pk&&sigs.get(c+"|"+p.canonical(o))===s;
 p=createProtocol(hash,verify);const wire=createWireKit(p),same=wire.same,pins=createPinKit(p,wire,verify,"PLAN");
 const lms={slot:s=>s[3],verify:(key,msg,s)=>lmsSigs.has([p.hex(key),p.hex(msg),p.hex(s)].join(":"))};
 const reg=createLMSRegistration(p,wire,pins,lms,verify,"PLAN"),ret=createRetirementKit(p,wire,lms,reg),kit=createContinuationKit(p,wire,pins,reg,ret,verify,"PLAN");
 const key=n=>"0000000500000004"+n.toString(16).padStart(2,"0").repeat(48);
 const old=key(1),authority=key(2),parentKey=key(3),childKey=key(4),otherKey=key(5);
 const enrollment={outpoint:{txid:h(10),vout:1},receipt_digest:"33".repeat(64),public_key:pk,key_id:"key_"+"4".repeat(96),cutoff_height:10,anchor_cutoff_height:11,min_depth:2};
 const program=[{op:"add",arg:9},{op:"xor",arg:17},{op:"add",arg:4}],genesis={txid:h(12),vout:0};
 const manifest={version:1,network:"signet",chain_id:h(11),nonce:h(9),enrollment,genesis_seal:genesis,initial_state_root:p.stateRoot(7),seal_script:"0020"+h(8),program};
 const scope={version:1,manifest_hash:p.manifestHash(manifest),network:manifest.network,chain_id:manifest.chain_id,epoch:1,parent:genesis,role:"operator"};
 const state=p.traceFor(7,program).at(-1),trace=p.traceFor(state,program);
 const L={version:1,record_id:h(20),authorization_id:h(21),authority_id:h(22),successor:{epoch:1,seal:{txid:h(23),vout:0},state_root:p.stateRoot(state)},previous_scope:scope,public_key:pk,registration_key:parentKey,historical_keys:[old,authority,parentKey],anchor_height:30,anchor_depth:2};
 const opts={publication_from:31,publication_end:33,activation_height:35,window:3,min_depth:2};
 const sign=(o,c)=>{const s="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[sigCounter++].repeat(22784);sigs.set(c+"|"+p.canonical(o),s);return s};
 const manifestSig=sign(manifest,p.C.manifest),standing={status:"standing",digest:enrollment.receipt_digest,key_id:enrollment.key_id,public_key:pk,network:manifest.network,outpoint:enrollment.outpoint.txid+":1",cutoff_height:10,anchor_cutoff_height:11,min_depth:2};
 const permit=kit.prepare(L,opts),sig=sign(permit,kit.C),session=kit.open(L,permit,sig),desc=session.descriptor(childKey),body=session.choice(desc),cid=session.childId(desc);
 const auth=(key,delegation,body,slot,marker=1)=>{
   const raw=Uint8Array.from({length:1292},()=>marker);raw[0]=raw[1]=raw[2]=0;raw[3]=slot;
   const signature=p.hex(raw);lmsSigs.add([key,p.hex(reg.message(delegation,body)),signature].join(":"));return {delegation,body,signature};
 };
 const choice=auth(parentKey,session.link_id,body,3),second=auth(parentKey,session.link_id,session.choice(session.descriptor(otherKey)),4);
 const cert={...permit.scope,plan_hash:h(40),funding_txid:h(41),mapping_hash:h(42)},certB={...cert,plan_hash:h(43)};
 const sa=sign(cert,"PLAN"),sb=sign(certB,"PLAN"),bundle={plan:{},mapping:[1],plan_certificate:cert,plan_signature:sa},other={...bundle,plan_certificate:certB,plan_signature:sb};
 const rA=auth(childKey,cid,reg.digest(cert,sa),0),rB=auth(childKey,cid,reg.digest(certB,sb),1),foreign=auth(childKey,reg.id(desc),reg.digest(cert,sa),2);
 const ev=(height,r,i=0)=>({height,tx_index:i,txid:h(height*100+i),vout:0,script:reg.script(r.delegation,r.body,r.signature)});
 const marker=ev(32,choice),a=ev(36,rA),b=ev(37,rB),f=ev(36,foreign,1);
 let parentStatus="ACCEPTED_SUCCESSOR_CURRENT";
 const parent=()=>({status:parentStatus,record_id:L.record_id,authorization_id:L.authorization_id,successor:L.successor,cause:"LIFECYCLE_GRANT_REVOKED"});
 function setup(){
   const data=new Map(),obs=new Map();
   const io={get:n=>data.has(n)?JSON.parse(JSON.stringify(data.get(n))):null,put:(n,x)=>{if(data.has(n))throw Error("exclusive");data.set(n,JSON.parse(JSON.stringify(x)))},
     archive:(key,init)=>{if(init&&!obs.has(key))obs.set(key,[]);const arr=obs.get(key);if(!arr)throw Error("archive missing");
       const status=()=>ret.summarize(key,arr),observe=r=>{if(!ret.observe(key,r))throw Error("signature");if(!arr.some(x=>same(x,r)))arr.push(r);return status()};
       return {status,observe,importProof:e=>{if(!ret.validate(e,key))throw Error("proof");observe(e.first);return observe(e.second)}}}};
   io.testData=data;io.testObs=obs;
   return {io,open:()=>kit.attach(()=>L,parent,io)};
 }
 const fund={txid:cert.funding_txid,chain_id:scope.chain_id,confirmed:true,outputs:[{vout:1,script:"0020"+h(50),value:100000,unspent:true}]};
 const ctx=(tip,events=[])=>({view:{tip_height:tip,tip_hash:h(tip),complete_from:14,complete_through:tip,events:events.filter(e=>e.height<=tip)},
   child:{tip_height:tip,tip_hash:h(tip),parent:L.successor.seal,parent_unspent:true,no_accepted_successor:true,approved_permit:session.pin,approved_choice:body},
   child_binding:{prior:L.successor,manifest,manifestSig,standing,funding:fund},q:{
     checkedPlan(l,plan,mapping,c,s){if(!same(l.prior,L.successor)||!same(c,cert)||s!==sa||l.validFunding===false||!same(l.funding,fund))throw Error("funding fixture")},
     checkClaimHeader(l,scope,s,sig,raw){const tx=p.parse(raw);if(!same(scope,permit.scope)||!Object.keys(scope).every(k=>same(s[k],scope[k]))||
       s.previous_state_root!==L.successor.state_root||!verify(s,sig,pk,p.C.transition)||tx.outputs[1].script!==p.TAG+p.anchor(s,sig)||p.intent(tx)!==s.intent_hash)throw Error("root claim fixture");return tx}
   }});

 const policy=createTemplatePermitKit(p,wire,verify,true),priorPolicy=createTemplatePermitKit(p,wire,verify);
 const settings={count:7,delay:0,publication_blocks:2,activation_delay:2,window:3,min_depth:2,anchor_grace:3,expiry_height:110};
 const template=policy.prepare(L,settings),templateSig=sign(template,policy.C),rootSession=policy.open(L,template,templateSig);
 ok(template.version===2&&template.execution_auth==="scoped_lms_v1","root expressly delegates execution");
 const oldTemplate=priorPolicy.prepare(L,settings),oldSig=sign(oldTemplate,priorPolicy.C);
 ok(reject(()=>policy.open(L,oldTemplate,oldSig))&&reject(()=>priorPolicy.open(L,template,templateSig)),"old template cannot confer execution authority");
 ok(rootSession.first_epoch===2&&rootSession.last_epoch===8,"signed finite epoch range");
 ok(reject(()=>policy.open({...L,record_id:h(5000)},template,templateSig)),"base substitution");
 ok(reject(()=>policy.open(L,{...template,count:6},templateSig)),"policy substitution");
 ok(reject(()=>policy.prepare(L,{...settings,count:8})),"depth bound");
 ok(reject(()=>policy.prepare(L,{...settings,expiry_height:40})),"insufficient lifetime");
 const copy=x=>JSON.parse(JSON.stringify(x)),mutableBase=copy(L),mutableTemplate=copy(template);
 const immutableSession=policy.open(mutableBase,mutableTemplate,templateSig);
 mutableBase.record_id=h(999);mutableTemplate.window=99;
 ok(immutableSession.next(L).options.window===3,"verified policy isolated from caller mutation");
 const localRoot=setup().io;let exactPinned=false;
 const rootStore=()=>policy.attach(()=>L,parent,localRoot,()=>!exactPinned);
 let templateStore=rootStore();
 const pctx={...ctx(31),approved_template:rootSession.pin};
 exactPinned=true;ok(templateStore.pin(pctx,template,templateSig).status==="UNKNOWN_TEMPLATE","exact mode excludes template");
 exactPinned=false;
 ok(templateStore.pin({...pctx,approved_template:h(999)},template,templateSig).status==="UNKNOWN_TEMPLATE","local approval required");
 ok(templateStore.pin({...ctx(32),approved_template:rootSession.pin},template,templateSig).status==="UNKNOWN_TEMPLATE","late template pin");
 ok(templateStore.pin(pctx,template,templateSig).status==="TEMPLATE_PINNED","one root template pinned");
 ok(templateStore.pin(pctx,template,templateSig).status==="TEMPLATE_RETAINED","exclusive root template");
 const exactKit=createContinuationKit(p,wire,pins,reg,ret,verify,"PLAN",{status:()=>templateStore.has()?{status:"CONTINUATION_MODE_CONFLICT"}:null});
 ok(exactKit.attach(()=>L,parent,setup().io).pin(ctx(31),permit,sig).status==="CONTINUATION_MODE_CONFLICT","no exact fallback");
 const ioByEpoch=new Map(),ioFor=e=>{if(!ioByEpoch.has(e))ioByEpoch.set(e,setup().io);return ioByEpoch.get(e)};
 function openChain(){
   templateStore=rootStore();
   const tk=createContinuationKit(p,wire,pins,reg,ret,verify,"PLAN",templateStore.mode);
   const first=tk.attach(()=>L,parent,ioFor(2));
   return {tk,chain:createBoundedLineage(tk,1,()=>L,first,ioFor)};
 }
 let {tk,chain}=openChain();
 const ds=templateStore.session(L,tk);
 ok(ds.reference===rootSession.pin&&ds.permit.version===3&&ds.permit.execution_auth==="scoped_lms_v1"&&ds.permit.template===rootSession.pin,"derived permit uses reference");
 ok(ds.session.pin!==session.pin&&ds.session.link_id!==session.link_id,"distinct permit/link domains");
 ok(reject(()=>tk.open(L,ds.permit,templateSig)),"root signature is not derived reference");
 ok(reject(()=>tk.open(L,{...ds.permit,window:4},ds.reference)),"derived schedule immutable");
 ok(reject(()=>kit.open(L,ds.permit,ds.reference)),"exact mode rejects template permit");
 const entries=[],events=[],expected=new Map(),saved=new Map(),records=new Map();
 let tip=31,initialState=state;
 const q={
   planCertificate(l,plan,map){const x=expected.get(l.prior.epoch+1);if(!x||!same(plan,{})||!same(map,[1])||!same(l.funding,x.fund)||!same(l.prior,x.prior)||l.standing.status!=="standing")throw Error("scoped plan funding");return {certificate:x.cert}},
   checkedPlan(){throw Error("legacy plan path invoked")},
   checkClaimHeader(){throw Error("legacy transition path invoked")}
 };
 function view(tip){return {tip_height:tip,tip_hash:h(tip),complete_from:14,complete_through:tip,events:events.filter(e=>e.height<=tip)}}
 function allCtx(tip){const v=view(tip);return {view:v,q,approved_template:rootSession.pin,epochs:entries.map(r=>({...r,child:{...r.child,tip_height:tip,tip_hash:v.tip_hash},
   child_snapshot:r.child_snapshot?{...r.child_snapshot,tip_height:tip,tip_hash:v.tip_hash}:null}))}}
 for(let epoch=2;epoch<=3;epoch++){
   const P=chain.predecessor(epoch),st=chain.at(epoch),z=templateStore.session(P,tk),ss=z.session,pol=z.permit;
   ok(pol.publication_from===tip&&pol.scope.epoch===epoch&&same(pol.scope.parent,P.successor.seal)&&pol.previous_state_root===P.successor.state_root,"deterministic successor scope");
   ok(P.historical_keys.length===epoch+1,"cumulative keys");
   for(const k of P.historical_keys)ok(reject(()=>ss.descriptor(k)),"historical key excluded");
   ok(reject(()=>ss.descriptor(P.historical_keys[0].slice(0,48)+"ff".repeat(32))),"historical tree excluded");
   const nextKey=key(epoch+20),dd=ss.descriptor(nextKey),body=ss.choice(dd),cid=ss.childId(dd);
   const ex=ss.execution,cc={...pol.scope,plan_hash:h(200+epoch),funding_txid:h(300+epoch),mapping_hash:h(400+epoch)},ff={...fund,txid:cc.funding_txid};
   const regRecord=auth(nextKey,cid,ex.planBody(cc),0),cs=regRecord.signature;
   expected.set(epoch,{cert:cc,prior:P.successor,fund:ff});
   const entry={epoch,child:{parent:P.successor.seal,parent_unspent:true,no_accepted_successor:true,approved_permit:ss.pin,approved_choice:body},
     child_binding:{prior:P.successor,manifest,manifestSig,standing,funding:ff},child_snapshot:null};entries.push(entry);
   ok(st.pin(allCtx(tip),pol,z.reference).status==="CONTINUATION_PERMIT_PINNED","derived permit pinned");
   events.push(ev(tip+1,auth(P.registration_key,ss.link_id,body,5)));
   ok(st.adopt(allCtx(tip+3),dd).status==="CONTINUATION_CHILD_ADOPTED","template key adoption");
   const bb={plan:{},mapping:[1],plan_certificate:cc,plan_signature:cs};
   events.push(ev(tip+5,regRecord));
   ok(st.bind(allCtx(tip+8),null).status==="LMS_DATA_REQUIRED","selected body required");
   ok(st.bind(allCtx(tip+8),bb).status==="CONTINUATION_PLAN_BOUND","scoped LMS plan bound");
   ok(st.bind(allCtx(tip+8),{...bb,plan_signature:sa}).status==="CONTINUATION_PLAN_REJECTED","root signed plan cannot substitute selected LMS signature");
   ok(st.bind(allCtx(tip+8),{...bb,plan_certificate:{...cc,plan_hash:h(999)}}).status==="CONTINUATION_PLAN_REJECTED","plan certificate substitution");
   ok(st.bind(allCtx(tip+8),{...bb,mapping:[0]}).status==="CONTINUATION_PLAN_REJECTED","funding mapping verified");
   ok(st.observeLMS({...regRecord,signature:"00".repeat(1292)}).status==="INVALID_OBSERVATION","forged observation ignored");
   ok(st.bind(allCtx(pol.anchor_deadline),bb).status==="TEMPLATE_ANCHOR_DEADLINE","live deadline");
   const tr=p.traceFor(initialState,program),blank={version:2,inputs:[{...P.successor.seal,script:"",sequence:0xfffffffe}],outputs:[{value:80000-epoch,script:manifest.seal_script},{value:0,script:p.TAG+p.ZERO}],locktime:0};
   const trans={...pol.scope,previous_state_root:P.successor.state_root,next_state_root:p.stateRoot(tr.at(-1)),trace_root:p.tree(tr).root,intent_hash:p.intent(p.parse(p.encodeTx(blank))),successor_vout:0};
   const transitionRec=auth(nextKey,ex.transitionDelegation(cid,cc),ex.transitionBody(cid,cc,trans),2),sigT=transitionRec.signature;
   const raw=p.encodeTx(blank,ex.anchor(cid,cc,trans,sigT)),header={...bb,transition:trans,transition_signature:sigT,raw};
   records.set(epoch,{cid,cc,trans,nextKey,regRecord,transitionRec,ex});
   const a={child_id:cid,descriptor:dd},binding=entry.child_binding;
   ok(ex.full(a,binding,header,tr).status==="VALID_EVIDENCE","actual scoped trace execution");
   ok(p.verifyEvidence(manifest,manifestSig,standing,trans,sigT,raw,tr,P.successor).status==="INVALID_EVIDENCE","legacy verifier rejects LMS signature");
   ok(ex.full(a,binding,{...header,transition_signature:cs},tr).status==="INVALID_EVIDENCE","plan signature cannot authorize transition");
   ok(ex.full({...a,child_id:h(888)},binding,header,tr).status==="INVALID_EVIDENCE","cross-child signature replay");
   ok(ex.full(a,binding,{...header,plan_certificate:{...cc,plan_hash:h(888)}},tr).status==="INVALID_EVIDENCE","transition binds exact plan");
   const bad=tr.slice();bad[1]^=1;
   const badStatement={...trans,trace_root:p.tree(bad).root};
   const badSig=auth(nextKey,ex.transitionDelegation(cid,cc),ex.transitionBody(cid,cc,badStatement),3).signature;
   const badRaw=p.encodeTx(blank,ex.anchor(cid,cc,badStatement,badSig));
   const badHeader={...bb,transition:badStatement,transition_signature:badSig,raw:badRaw};
   const badResult=ex.full(a,binding,badHeader,bad);
   ok(badResult.status==="INVALID_EVIDENCE"&&/execution/.test(badResult.reason),"matching-root signed fraud rejected by actual computation");
   ok(ex.full(a,{...binding,standing:{...standing,status:"unknown"}},header,tr).status==="INVALID_EVIDENCE","root standing remains required");
   entry.child.parent_unspent=false;
   entry.child_snapshot={parent:P.successor.seal,anchor:{txid:p.parse(raw).txid,height:tip+9,block_hash:h(500+epoch),raw},before:{height:tip+8,block_hash:h(600+epoch),parent_unspent:true,no_accepted_successor:true,funding:ff},funding_now:ff};
   const late=allCtx(pol.anchor_deadline+2),snap=late.epochs.at(-1).child_snapshot;
   snap.anchor={...snap.anchor,height:pol.anchor_deadline+1};snap.before={...snap.before,height:pol.anchor_deadline};
   const denied=st.acceptAnchor(late,header,tr);
   ok(denied.status==="UNKNOWN_CONTINUATION_ANCHOR_REPLAY"&&/deadline/.test(denied.reason)&&st.accepted()===null,"late anchor rejected: "+JSON.stringify(denied));
   tip+=10;
   const out=st.acceptAnchor(allCtx(tip),header,tr);
   ok(out.status==="CONTINUATION_SUCCESSOR_ACCEPTED"&&out.successor.epoch===epoch&&out.computation==="FULL_TRACE_VERIFIED","template full trace acceptance "+JSON.stringify(out));
   const record=st.accepted();ok(record.record.authorization.version===3&&record.record.authorization.execution_auth==="scoped_lms_v1"&&record.record.authorization.template===rootSession.pin,"template-specific authorization retained");
   saved.set(epoch,out.record_id);initialState=tr.at(-1);
 }
 ({tk,chain}=openChain());
 ok(chain.at(3).replayAccepted(allCtx(111)).record_id===saved.get(3),"historical replay after expiry");
 const cut=allCtx(tip);cut.epochs.shift();
 ok(chain.at(3).replayAccepted(cut).status==="UNKNOWN_BOUNDED_LINEAGE","missing ancestor rejected");
 const mix=allCtx(tip);mix.epochs[0].child.tip_hash=h(999);
 ok(chain.at(3).replayAccepted(mix).status==="UNKNOWN_BOUNDED_LINEAGE","mixed tip rejected");
 // Exercise all seven deterministic schedules; these synthetic later
 // lineage objects are sizing/bounds inputs, not accepted records.
 let P=chain.at(3).lineage(),derived=2;
 for(let epoch=4;epoch<=8;epoch++){
   const n=rootSession.next(P);ok(n.epoch===epoch,"later deterministic epoch");
   const freshKey=key(epoch+20);P={...P,record_id:h(710+epoch),authorization_id:h(720+epoch),authority_id:h(730+epoch),
     successor:{epoch,seal:{txid:h(740+epoch),vout:0},state_root:h(750+epoch)},previous_scope:{...P.previous_scope,epoch,parent:P.successor.seal},
     registration_key:freshKey,historical_keys:[...P.historical_keys,freshKey],anchor_height:n.options.activation_height+n.options.window+n.options.min_depth,anchor_depth:n.options.min_depth};
   derived++;
 }
 ok(derived===7&&reject(()=>rootSession.next(P)),"signed eighth continuation excluded");
 // Independent observer snapshot: retain actual positive records, then
 // learn a conflicting plan/transition same-slot signature off chain.
 const firstData=ioByEpoch.get(2),secondData=ioByEpoch.get(3);
 // Clone the RAM archive by replaying the exact authenticated observations
 // through its private test fixture state, then reopen the independent stores.
 const cloneIO=src=>{
   const dst=setup().io;
   for(const [k,v] of src.testData)dst.testData.set(k,copy(v));
   for(const [k,v] of src.testObs)dst.testObs.set(k,copy(v));
   return dst;
 };
 const reuseRoot=cloneIO(localRoot),reuseIO=new Map([[2,cloneIO(firstData)],[3,cloneIO(secondData)]]);
 const rs=policy.attach(()=>L,parent,reuseRoot),rk=createContinuationKit(p,wire,pins,reg,ret,verify,"PLAN",rs.mode);
 const buildReuse=()=>createBoundedLineage(rk,1,()=>L,rk.attach(()=>L,parent,reuseIO.get(2)),e=>reuseIO.get(e));
 let rc=buildReuse(),r=records.get(2);
 ok(rc.at(3).replayAccepted(allCtx(tip)).status==="CONTINUATION_SUCCESSOR_CURRENT","independent observer before cross-purpose retirement");
 const reuse=auth(r.nextKey,r.transitionRec.delegation,r.transitionRec.body,0,9);
 const proof=ret.proof(r.nextKey,r.regRecord,reuse);
 ok(ret.validate(proof,r.nextKey)&&rc.at(2).observeLMS(reuse).status==="LMS_KEY_RETIRED","plan/transition cross-purpose slot reuse");
 rc=buildReuse();
 ok(rc.at(3).replayAccepted(allCtx(tip)).cause==="LMS_KEY_RETIRED"&&rc.at(3).accepted().record_id===saved.get(3),"off-chain retirement sticky and inherited");
 const rev3=sign(rootSession.revocation(3),policy.R),revScript=rootSession.script(3,rev3);
 ok(rootSession.decode(revScript).epoch===3&&rootSession.decode(revScript).signature===rev3,"canonical epoch revocation");
 ok(rootSession.decode(revScript+"00")===null&&reject(()=>rootSession.revocation(9)),"malformed/out-of-range revocation");
 ok(templateStore.observeRevocation(2,rev3).status==="INVALID_TEMPLATE_REVOCATION","cross-epoch revocation rejected");
 events.push({height:tip+1,tx_index:0,txid:h(9000),vout:0,script:revScript});
 ok(chain.at(3).replayAccepted(allCtx(tip+1)).cause==="TEMPLATE_EPOCH_REVOKED","revocation freezes targeted accepted epoch");
 ok(chain.at(2).replayAccepted(allCtx(tip+1)).status==="CONTINUATION_SUCCESSOR_CURRENT","earlier epoch unaffected");
 events.pop();({tk,chain}=openChain());
 ok(chain.at(3).replayAccepted(allCtx(tip)).cause==="TEMPLATE_EPOCH_REVOKED"&&chain.at(3).accepted().record_id===saved.get(3),"sticky orphaned revocation");
 const alt=policy.prepare(L,{...settings,expiry_height:111}),altSig=sign(alt,policy.C);
 ok(templateStore.observeTemplate(alt,templateSig).status==="INVALID_TEMPLATE","forged competing template");
 ok(templateStore.observeTemplate(alt,altSig).status==="TEMPLATE_CONFLICT","valid competing template retained");
 ok(chain.at(2).replayAccepted(allCtx(tip)).cause==="TEMPLATE_CONFLICT","competing template freezes mode");
 const future=policy.attach(()=>L,parent,setup().io);
 ok(future.pin(pctx,template,templateSig).status==="TEMPLATE_PINNED","independent future-revocation observer");
 ok(future.observeRevocation(3,rev3).status==="TEMPLATE_EPOCH_REVOKED","future epoch revoked before derivation");
 ok(future.scan(view(31)).revoked[0]===3,"future revocation retained");
 ok(future.mode.status(pctx,L)===null,"future revocation permits earlier issuance");
 ok(future.mode.status({...pctx,view:view(tip)},chain.at(2).lineage()).status==="TEMPLATE_EPOCH_REVOKED","future revocation blocks later issuance");
 return {status:"PASS",checks,full_continuations:2,deterministic_schedule_slots:7,positive_template_signatures:1,positive_execution_root_signatures:0,
   total_positive_authorization_signature_bytes:17088+2*3*1292,prior_template_signature_bytes:17088+2*(2*17088+2*1292),
   revocation_payload_bytes:17128,limitations:["symbolic root/LMS signatures, base replay, local chain reader and funding certificate compiler fixture","actual protocol full execution and codec, two continuations, RAM archive; native qualification separate"]};
}
module.exports={run};
if(require.main===module){const crypto=require("node:crypto");console.log(JSON.stringify(run(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest())),null,2))}
