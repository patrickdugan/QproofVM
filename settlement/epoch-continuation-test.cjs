"use strict";
const {createProtocol}=require("../qpvm/protocol.cjs"),{createWireKit}=require("./compact-wire.cjs"),
 {createPinKit}=require("./plan-pin.cjs"),{createLMSRegistration}=require("./lms-registration.cjs"),{createRetirementKit}=require("./lms-retirement.cjs"),
 {createContinuationKit}=require("./epoch-continuation.cjs"),{createBoundedLineage}=require("./bounded-lineage.cjs");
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
 ok(permit.scope.epoch===2&&same(permit.scope.parent,L.successor.seal)&&permit.previous_state_root===L.successor.state_root,"derived epoch/state");
 ok(reject(()=>kit.open({...L,record_id:h(99)},permit,sig)),"wrong predecessor");
 ok(reject(()=>kit.open(L,permit,sa)),"forged root permit");
 ok(reject(()=>kit.prepare(L,{...opts,publication_from:30})),"pre-settlement window");
 for(const k of [old,authority,parentKey,old.slice(0,48)+"ff".repeat(32)])ok(reject(()=>session.descriptor(k)),"historical key or identifier");
 ok(cid!==reg.id(desc)&&session.link_id!==L.authority_id,"mode separated link and child ID");
 const main=setup();let st=main.open();
 ok(st.pin(ctx(32),permit,sig).status==="UNKNOWN_CONTINUATION","late local permit pin");
 ok(st.pin(ctx(31),permit,sig).status==="CONTINUATION_PERMIT_PINNED","root permit pinned");
 ok(st.pin(ctx(31),permit,sig).status==="CONTINUATION_PERMIT_RETAINED","exclusive permit");
 ok(st.adopt(ctx(33,[marker]),desc).status==="CONTINUATION_WINDOW_UNSETTLED","choice depth");
 ok(st.adopt(ctx(34,[marker]),null).status==="CONTINUATION_CHOICE_DATA_REQUIRED","withheld body");
 ok(st.adopt(ctx(34,[marker]),session.descriptor(otherKey)).status==="UNKNOWN_CONTINUATION","descriptor substitution");
 ok(st.adopt(ctx(34,[marker]),desc).status==="CONTINUATION_CHILD_ADOPTED","child adopted");
 st=main.open();ok(st.adoption().child_id===cid,"retained child reopened");
 ok(st.select(ctx(38,[marker,a,b])).status==="CONTINUATION_REGISTRATION_UNSETTLED","registration depth");
 ok(st.select(ctx(39,[marker,f])).status==="CONTINUATION_NO_REGISTRATION","legacy descriptor ID ineligible");
 const live=ctx(39,[b,marker,a,f]);
 ok(st.bind(live,null).status==="LMS_DATA_REQUIRED","first body withheld");
 ok(st.bind(live,other).status==="CONTINUATION_PLAN_REJECTED","no fallback");
 ok(st.bind({...live,child_binding:{...live.child_binding,validFunding:false}},bundle).status==="CONTINUATION_PLAN_REJECTED","funding rejected");
 ok(st.bind(live,bundle).status==="CONTINUATION_PLAN_BOUND","two-epoch scoped binding");
 ok(st.bind({...live,child:{...live.child,tip_hash:h(99)}},bundle).status==="UNKNOWN_CONTINUATION","mixed tip");
 ok(st.bind({...live,child_binding:{...live.child_binding,prior:{...L.successor,state_root:h(99)}}},bundle).status==="UNKNOWN_CONTINUATION","wrong prior state");
 ok(st.select({...live,child:{...live.child,parent_unspent:false}}).status==="CONTINUATION_RECOVERY_GUARD","consumed child parent");
 ok(st.select(ctx(39,[a])).status==="CONTINUATION_NO_CHOICE","orphaned link");
 ok(st.select(ctx(39,[{...marker,height:33},a])).status==="CONTINUATION_CHOICE_REORG","moved link");
 ok(st.bind(live,bundle).status==="CONTINUATION_PLAN_BOUND","exact link restored");
 parentStatus="ACCEPTED_SUCCESSOR_FROZEN";ok(st.bind(live,bundle).status==="CONTINUATION_ANCESTOR_FROZEN","inherited ancestor revocation");
 parentStatus="ACCEPTED_SUCCESSOR_CURRENT";
 function ready(){const x=setup(),s=x.open();ok(s.pin(ctx(31),permit,sig).status==="CONTINUATION_PERMIT_PINNED","independent pin");ok(s.adopt(ctx(34,[marker]),desc).status==="CONTINUATION_CHILD_ADOPTED","independent adoption");return x}
 const repeat=setup(),repeatStore=repeat.open();
 ok(repeatStore.pin(ctx(31),permit,sig).status==="CONTINUATION_PERMIT_PINNED","repeat fixture pin");
 ok(repeatStore.adopt(ctx(34,[ev(31,choice),marker]),desc).publication.height===32,"earlier out-of-window duplicate cannot suppress eligible link");
 ok(repeatStore.select(ctx(39,[ev(31,choice),marker,ev(35,rA),a])).selected.height===36,"earlier duplicate cannot suppress eligible registration");
 const oldRegistration=auth(parentKey,L.authority_id,h(77),3,3);
 const crossPurpose=ret.proof(parentKey,oldRegistration,choice);
 ok(ret.validate(crossPurpose,parentKey)&&ret.summarize(parentKey,[oldRegistration,choice]).status==="LMS_KEY_RETIRED","cross-purpose registration/link same-slot proof");
 const conflict=ready();
 ok(conflict.open().select(ctx(40,[marker,a,ev(40,second)])).status==="CONTINUATION_CHOICE_CONFLICT","late distinct link body");
 ok(conflict.open().select(live).status==="CONTINUATION_CHOICE_CONFLICT","link conflict persists after orphan");
 const reuse=ready(),reuseRecord=auth(childKey,cid,reg.digest(certB,sb),0,2);
 ok(reuse.open().select(ctx(40,[marker,a,ev(40,reuseRecord)])).status==="LMS_KEY_RETIRED","late child same-slot reuse");
 ok(reuse.open().select(live).status==="LMS_KEY_RETIRED","child retirement persists");
 const pc=ready(),alternative=kit.prepare(L,{...opts,window:4}),alt=sign(alternative,kit.C);
 ok(pc.open().observePermit(alternative,sig).status==="INVALID_CONTINUATION_PERMIT","invalid permit ignored");
 ok(pc.open().observePermit(alternative,alt).status==="CONTINUATION_PERMIT_CONFLICT","valid conflicting root permit");
 ok(pc.open().select(live).status==="CONTINUATION_PERMIT_CONFLICT","permit conflict retained");
 // Second acceptance: actual protocol computation and canonical tx codec,
 // symbolic cryptographic oracles/chain reader. The accepted journal must
 // independently replay ancestry, selection and full computation.
 const blank={version:2,inputs:[{...L.successor.seal,script:"",sequence:0xfffffffe}],outputs:[{value:80000,script:manifest.seal_script},{value:0,script:p.TAG+p.ZERO}],locktime:0};
 function headerFor(t){
   const transition={...permit.scope,previous_state_root:L.successor.state_root,next_state_root:p.stateRoot(t.at(-1)),trace_root:p.tree(t).root,intent_hash:p.intent(p.parse(p.encodeTx(blank))),successor_vout:0};
   const transition_signature=sign(transition,p.C.transition),raw=p.encodeTx(blank,p.anchor(transition,transition_signature));
   return {...bundle,transition,transition_signature,raw};
 }
 const head=headerFor(trace),badTrace=trace.slice();badTrace[1]^=1;const badHead=headerFor(badTrace);
 function consumed(h=head,tip=41,events=[marker,a,b,f]){
   const x=ctx(tip,events);return {...x,child:{...x.child,parent_unspent:false},child_snapshot:{tip_height:tip,tip_hash:x.view.tip_hash,parent:L.successor.seal,
     anchor:{txid:p.parse(h.raw).txid,height:40,block_hash:h===head? "aa".repeat(32):"bb".repeat(32),raw:h.raw},
     before:{height:39,block_hash:"cc".repeat(32),parent_unspent:true,no_accepted_successor:true,funding:fund},funding_now:fund}};
 }
 const secondState=ready();let j=secondState.open(),v2=consumed();
 ok(j.accepted()===null&&j.replayAccepted(v2).status==="ACCEPTED_SUCCESSOR_REQUIRED","no implicit second acceptance");
 ok(j.acceptAnchor(consumed(head,40),head,trace).status==="UNKNOWN_CONTINUATION_ANCHOR_REPLAY","child anchor pinned depth");
 ok(j.acceptAnchor(v2,head,null).status==="ACCEPTED_DATA_REQUIRED","withheld second trace");
 const fraud=j.acceptAnchor(consumed(badHead),badHead,badTrace);
 ok(fraud.status==="UNKNOWN_ACCEPTED_SUCCESSOR"&&/execution/.test(fraud.reason)&&j.accepted()===null,"genuinely signed bad second computation rejected");
 ok(j.acceptAnchor(v2,head,badTrace).status==="UNKNOWN_ACCEPTED_SUCCESSOR"&&j.accepted()===null,"mutated second trace rejected");
 ok(j.acceptAnchor({...v2,child_snapshot:{...v2.child_snapshot,tip_hash:h(99)}},head,trace).status==="UNKNOWN_CONTINUATION_ANCHOR_REPLAY","mixed historical tip");
 ok(j.acceptAnchor({...v2,child_snapshot:{...v2.child_snapshot,before:{...v2.child_snapshot.before,parent_unspent:false}}},head,trace).status==="UNKNOWN_CONTINUATION_ANCHOR_REPLAY","historical spent parent");
 ok(j.acceptAnchor({...v2,child_snapshot:{...v2.child_snapshot,anchor:{...v2.child_snapshot.anchor,height:39},before:{...v2.child_snapshot.before,height:38}}},head,trace).status==="UNKNOWN_CONTINUATION_ANCHOR_REPLAY","registration must predate child anchor");
 const spent={...fund,outputs:[{...fund.outputs[0],unspent:false}]};
 const spentView={...v2,child_snapshot:{...v2.child_snapshot,funding_now:spent}};
 ok(j.acceptAnchor(spentView,head,trace).status==="ACCEPTANCE_FUNDING_SPENT"&&j.accepted()===null,"spent funding blocks initial second acceptance");
 const accepted=j.acceptAnchor(v2,head,trace);
 ok(accepted.status==="CONTINUATION_SUCCESSOR_ACCEPTED"&&accepted.computation==="FULL_TRACE_VERIFIED"&&accepted.successor.epoch===2&&accepted.successor.state_root===p.stateRoot(trace.at(-1)),"full second computation accepted");
 const saved=j.accepted();
 ok(saved.record.authorization.predecessor===L.record_id&&saved.record.authorization.child_id===cid&&saved.record.authorization.permit===session.pin,"mixed lineage pinned in second authorization");
 j=secondState.open();ok(j.accepted().record_id===accepted.record_id&&j.replayAccepted(v2).status==="CONTINUATION_SUCCESSOR_CURRENT","reopen and independently replay second journal");
 ok(j.acceptAnchor(v2,head,trace).status==="CONTINUATION_SUCCESSOR_CURRENT","idempotent child acceptance");
 ok(j.acceptAnchor(v2,badHead,badTrace).status==="ACCEPTED_SUCCESSOR_RETAINED","no second journal replacement");
 ok(j.bind(live,bundle).status==="CONTINUATION_ACCEPTED_RETAINED","stale live flags cannot reopen child plan binding");
 ok(j.replayAccepted({...live,child_snapshot:null}).status==="CONTINUATION_SUCCESSOR_FROZEN"&&j.accepted().record_id===accepted.record_id,"orphan preserves second journal");
 ok(j.replayAccepted({...v2,child_snapshot:{...v2.child_snapshot,anchor:{...v2.child_snapshot.anchor,block_hash:h(98)}}}).cause==="AUTHORIZATION_CHANGED","relocated second anchor cannot silently replace");
 ok(j.replayAccepted(spentView).funding_state==="SOME_SPENT","later funding spend visible");
 ok(j.replayAccepted(consumed(head,42)).record_id===accepted.record_id,"tip advance and exact restoration");
 parentStatus="ACCEPTED_SUCCESSOR_FROZEN";
 ok(j.replayAccepted(v2).cause==="LIFECYCLE_GRANT_REVOKED"&&j.accepted().record_id===accepted.record_id,"accepted descendant inherits ancestor revocation");
 parentStatus="ACCEPTED_SUCCESSOR_CURRENT";
 const conflictView=consumed(head,42,[marker,a,ev(42,second)]);
 ok(j.replayAccepted(conflictView).cause==="CONTINUATION_CHOICE_CONFLICT","late link conflict freezes accepted descendant");
 j=secondState.open();ok(j.replayAccepted(v2).cause==="CONTINUATION_CHOICE_CONFLICT","link conflict remains after orphan/reopen");
 const reused=ready(),jr=reused.open();
 ok(jr.acceptAnchor(v2,head,trace).status==="CONTINUATION_SUCCESSOR_ACCEPTED","independent accepted child for retirement");
 ok(jr.replayAccepted(consumed(head,42,[marker,a,ev(42,reuseRecord)])).cause==="LMS_KEY_RETIRED","late child key reuse freezes accepted descendant");
 ok(reused.open().replayAccepted(v2).cause==="LMS_KEY_RETIRED","retirement survives reopen");
 const permitted=ready(),jp=permitted.open();
 ok(jp.acceptAnchor(v2,head,trace).status==="CONTINUATION_SUCCESSOR_ACCEPTED","independent accepted child for permit conflict");
 ok(jp.observePermit(alternative,alt).status==="CONTINUATION_PERMIT_CONFLICT"&&permitted.open().replayAccepted(v2).cause==="CONTINUATION_PERMIT_CONFLICT","conflicting permit freezes retained acceptance");
 const rooted=ready(),first=rooted.open();
 ok(first.acceptAnchor(v2,head,trace).status==="CONTINUATION_SUCCESSOR_ACCEPTED","bounded seed second acceptance");
 const ioByEpoch=new Map(),ioFor=e=>{if(!ioByEpoch.has(e))ioByEpoch.set(e,setup().io);return ioByEpoch.get(e)};
 let chain=createBoundedLineage(kit,1,()=>L,first,ioFor);
 ok(chain.first_epoch===2&&chain.max_epoch===8,"fixed seven-continuation limit");
 ok(reject(()=>chain.at(9))&&reject(()=>chain.at(1)),"out-of-range epochs");
 const entries=[{epoch:2,child:v2.child,child_binding:v2.child_binding,child_snapshot:v2.child_snapshot}],allEvents=[marker,a,b,f];
 const expectedPlans=new Map([[2,{cert,sig:sa,fund}]]),sessions=new Map([[2,session]]),acceptedRecords=new Map([[2,first.accepted().record_id]]);
 const genericQ={
   checkedPlan(l,plan,map,c,s){const x=expectedPlans.get(c.epoch);if(!x||!same(x.cert,c)||s!==x.sig||!same(x.fund,l.funding))throw Error("epoch funding/plan")},
   checkClaimHeader(l,sco,s,sig,raw){const tx=p.parse(raw);if(!Object.keys(sco).every(k=>same(s[k],sco[k]))||s.previous_state_root!==l.prior.state_root||!verify(s,sig,pk,p.C.transition)||tx.outputs[1].script!==p.TAG+p.anchor(s,sig)||p.intent(tx)!==s.intent_hash)throw Error("epoch claim");return tx}
 };
 function allCtx(tip){
   const v={tip_height:tip,tip_hash:h(tip),complete_from:14,complete_through:tip,events:allEvents.filter(e=>e.height<=tip)};
   return {view:v,q:genericQ,epochs:entries.map(r=>({...r,child:{...r.child,tip_height:tip,tip_hash:v.tip_hash},
     child_snapshot:r.child_snapshot?{...r.child_snapshot,tip_height:tip,tip_hash:v.tip_hash}:null}))};
 }
 let tip=41,initialState=trace.at(-1);
 for(let epoch=3;epoch<=8;epoch++){
   const P=chain.predecessor(epoch),st=chain.at(epoch),policy={publication_from:tip,publication_end:tip+2,activation_height:tip+4,window:3,min_depth:2};
   ok(P.record_id===acceptedRecords.get(epoch-1)&&P.historical_keys.length===epoch+1,"cumulative ancestor and keys epoch "+epoch);
   const pp=kit.prepare(P,policy),ps=sign(pp,kit.C),ss=kit.open(P,pp,ps),nextKey=key(epoch+5),dd=ss.descriptor(nextKey),body=ss.choice(dd),cid=ss.childId(dd);
   sessions.set(epoch,ss);
   for(const k of P.historical_keys)ok(reject(()=>ss.descriptor(k)),"historical key excluded at "+epoch);
   const treeAlias=P.historical_keys[0].slice(0,48)+"ff".repeat(32);
   ok(reject(()=>ss.descriptor(treeAlias)),"historical tree excluded at "+epoch);
   const cc={...pp.scope,plan_hash:h(200+epoch),funding_txid:h(300+epoch),mapping_hash:h(400+epoch)},cs=sign(cc,"PLAN"),ff={...fund,txid:cc.funding_txid};
   expectedPlans.set(epoch,{cert:cc,sig:cs,fund:ff});
   const entry={epoch,child:{parent:P.successor.seal,parent_unspent:true,no_accepted_successor:true,approved_permit:ss.pin,approved_choice:body},
     child_binding:{prior:P.successor,manifest,manifestSig,standing,funding:ff},child_snapshot:null};
   entries.push(entry);
   ok(st.pin(allCtx(tip),pp,ps).status==="CONTINUATION_PERMIT_PINNED","bounded permit "+epoch);
   allEvents.push(ev(tip+1,auth(P.registration_key,ss.link_id,body,5)));
   ok(st.adopt(allCtx(tip+3),dd).status==="CONTINUATION_CHILD_ADOPTED","bounded adoption "+epoch);
   const bundle={plan:{},mapping:[1],plan_certificate:cc,plan_signature:cs};
   allEvents.push(ev(tip+5,auth(nextKey,cid,reg.digest(cc,cs),0)));
   ok(st.bind(allCtx(tip+8),bundle).status==="CONTINUATION_PLAN_BOUND","bounded registration "+epoch);
   const tr=p.traceFor(initialState,program),sk={version:2,inputs:[{...P.successor.seal,script:"",sequence:0xfffffffe}],outputs:[{value:80000-epoch,script:manifest.seal_script},{value:0,script:p.TAG+p.ZERO}],locktime:0};
   const trans={...pp.scope,previous_state_root:P.successor.state_root,next_state_root:p.stateRoot(tr.at(-1)),trace_root:p.tree(tr).root,intent_hash:p.intent(p.parse(p.encodeTx(sk))),successor_vout:0};
   const ts=sign(trans,p.C.transition),raw=p.encodeTx(sk,p.anchor(trans,ts)),header={...bundle,transition:trans,transition_signature:ts,raw};
   entry.child.parent_unspent=false;
   entry.child_snapshot={parent:P.successor.seal,anchor:{txid:p.parse(raw).txid,height:tip+9,block_hash:h(500+epoch),raw},
     before:{height:tip+8,block_hash:h(600+epoch),parent_unspent:true,no_accepted_successor:true,funding:ff},funding_now:ff};
   tip+=10;
   const out=st.acceptAnchor(allCtx(tip),header,tr);
   ok(out.status==="CONTINUATION_SUCCESSOR_ACCEPTED"&&out.successor.epoch===epoch,"bounded full trace acceptance "+epoch+" "+JSON.stringify(out));
   acceptedRecords.set(epoch,out.record_id);initialState=tr.at(-1);
 }
 chain=createBoundedLineage(kit,1,()=>L,rooted.open(),ioFor);
 ok(chain.at(8).replayAccepted(allCtx(tip)).record_id===acceptedRecords.get(8),"eight accepted epochs replay after reopening");
 const truncated=allCtx(tip);truncated.epochs.splice(1,1);
 ok(chain.at(8).replayAccepted(truncated).status==="UNKNOWN_BOUNDED_LINEAGE","missing ancestor context");
 const mixed=allCtx(tip);mixed.epochs[2].child.tip_hash=h(999);
 ok(chain.at(8).replayAccepted(mixed).status==="UNKNOWN_BOUNDED_LINEAGE","mixed ancestor tip");
 const rev4=sign(sessions.get(4).revoke.statement(),kit.R),carrier=sessions.get(4).revoke.script(rev4);
 ok(sessions.get(4).revoke.decode(carrier)===rev4&&sessions.get(5).revoke.decode(carrier)===null,"permit-specific canonical revocation wire");
 ok(chain.at(5).observeRevocation(rev4).status==="INVALID_CONTINUATION_REVOCATION","cross-permit revocation rejected");
 ok(sessions.get(4).revoke.decode(carrier+"00")===null,"noncanonical revocation rejected");
 allEvents.push({height:tip+1,tx_index:0,txid:h(1001),vout:0,script:carrier});
 ok(chain.at(8).replayAccepted(allCtx(tip+1)).cause==="CONTINUATION_PERMIT_REVOKED","canonical revocation inherited by deepest descendant");
 allEvents.pop();
 chain=createBoundedLineage(kit,1,()=>L,rooted.open(),ioFor);
 ok(chain.at(8).replayAccepted(allCtx(tip)).cause==="CONTINUATION_PERMIT_REVOKED","revocation persists after orphan and reopen");
 ok(chain.at(3).replayAccepted(allCtx(tip)).status==="CONTINUATION_SUCCESSOR_CURRENT","earlier ancestor unaffected by later permit revocation");
 ok(chain.at(4).accepted().record_id===acceptedRecords.get(4)&&chain.at(8).accepted().record_id===acceptedRecords.get(8),"revocation retains records");
 const rev3=sign(sessions.get(3).revoke.statement(),kit.R);
 ok(chain.at(3).observeRevocation(rev3).status==="CONTINUATION_PERMIT_REVOKED"&&chain.at(3).replayAccepted(allCtx(tip)).cause==="CONTINUATION_PERMIT_REVOKED","authenticated off-chain direct revocation");
 return {status:"PASS",checks,accepted_epochs:8,continuations:7,revocation_payload_bytes:17124,limitations:["symbolic root/LMS signatures, parent replay and RAM archive; actual protocol codec, selection, and full execution replay","first epoch is a trusted fixture; epochs two through eight execute the continuation relation","native and integrated durable recursion qualification separate"]};
}
module.exports={run};
if(require.main===module){const crypto=require("node:crypto");console.log(JSON.stringify(run(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest())),null,2))}
