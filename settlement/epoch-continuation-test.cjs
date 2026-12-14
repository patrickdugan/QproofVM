"use strict";
const {createProtocol}=require("../qpvm/protocol.cjs"),{createWireKit}=require("./compact-wire.cjs"),
 {createPinKit}=require("./plan-pin.cjs"),{createLMSRegistration}=require("./lms-registration.cjs"),{createRetirementKit}=require("./lms-retirement.cjs"),
 {createContinuationKit}=require("./epoch-continuation.cjs");
function run(hash){
 const h=n=>n.toString(16).padStart(64,"0"),pk="A".repeat(67),sigs=new Map(),lmsSigs=new Set();let p,checks=0,sigCounter=0;
 const ok=(v,m)=>{if(!v)throw Error(m);checks++},reject=f=>{try{f();return false}catch{return true}};
 const verify=(o,s,key,c)=>key===pk&&sigs.get(c+"|"+p.canonical(o))===s;
 p=createProtocol(hash,verify);const wire=createWireKit(p),same=wire.same,pins=createPinKit(p,wire,verify,"PLAN");
 const lms={slot:s=>s[3],verify:(key,msg,s)=>lmsSigs.has([p.hex(key),p.hex(msg),p.hex(s)].join(":"))};
 const reg=createLMSRegistration(p,wire,pins,lms,verify,"PLAN"),ret=createRetirementKit(p,wire,lms,reg),kit=createContinuationKit(p,wire,pins,reg,ret,verify,"PLAN");
 const key=n=>"0000000500000004"+n.toString(16).padStart(2,"0").repeat(48);
 const old=key(1),authority=key(2),parentKey=key(3),childKey=key(4),otherKey=key(5);
 const scope={version:1,manifest_hash:h(10),network:"signet",chain_id:h(11),epoch:1,parent:{txid:h(12),vout:0},role:"operator"};
 const L={version:1,record_id:h(20),authorization_id:h(21),authority_id:h(22),successor:{epoch:1,seal:{txid:h(23),vout:0},state_root:h(24)},previous_scope:scope,public_key:pk,registration_key:parentKey,historical_keys:[old,authority,parentKey],anchor_height:30,anchor_depth:2};
 const opts={publication_from:31,publication_end:33,activation_height:35,window:3,min_depth:2};
 const sign=(o,c)=>{const s="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[sigCounter++].repeat(22784);sigs.set(c+"|"+p.canonical(o),s);return s};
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
 const ctx=(tip,events=[])=>({view:{tip_height:tip,tip_hash:h(tip),complete_from:14,complete_through:tip,events:events.filter(e=>e.height<=tip)},
   child:{tip_height:tip,tip_hash:h(tip),parent:L.successor.seal,parent_unspent:true,no_accepted_successor:true,approved_permit:session.pin,approved_choice:body},
   child_binding:{prior:L.successor,manifest:{enrollment:{public_key:pk}}},q:{checkedPlan(l,plan,mapping,c,s){if(!same(l.prior,L.successor)||!same(c,cert)||s!==sa||l.validFunding===false)throw Error("funding fixture")}}});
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
 return {status:"PASS",checks,limitations:["symbolic signatures/parent replay and RAM archive; real protocol codec, selection and policy","one cross-epoch child only; no second transition acceptance"]};
}
module.exports={run};
if(require.main===module){const crypto=require("node:crypto");console.log(JSON.stringify(run(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest())),null,2))}
