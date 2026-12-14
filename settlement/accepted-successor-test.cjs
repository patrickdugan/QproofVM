"use strict";
const {createProtocol}=require("../qpvm/protocol.cjs"),{createWireKit}=require("./compact-wire.cjs");
const {makeAcceptedJournal}=require("./accepted-successor-journal.cjs");

// Actual protocol full-trace verifier and canonical codec, with symbolic
// root signature oracle and a symbolic verified authorization/chain reader.
function run(hash,makeIO){
 const h=n=>n.toString(16).padStart(64,"0"),sigs=new Map(),pk="A".repeat(67);
 let p;const verify=(o,s,key,c)=>key===pk&&sigs.get(c+"|"+p.canonical(o))===s;
 p=createProtocol(hash,verify);const wire=createWireKit(p),same=wire.same;
 let nonce=0,checks=0;
 const ok=(v,m)=>{if(!v)throw Error(m);checks++};
 const sign=(o,c)=>{const s="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[nonce++].repeat(22784);sigs.set(c+"|"+p.canonical(o),s);return s};
 const parent={txid:h(1),vout:0},program=[{op:"add",arg:9},{op:"xor",arg:17},{op:"add",arg:4}],trace=p.traceFor(7,program);
 const enrollment={outpoint:{txid:h(2),vout:1},receipt_digest:"33".repeat(64),public_key:pk,key_id:"key_"+"4".repeat(96),cutoff_height:10,anchor_cutoff_height:11,min_depth:2};
 const manifest={version:1,network:"signet",chain_id:h(3),nonce:h(4),enrollment,genesis_seal:parent,initial_state_root:p.stateRoot(7),seal_script:"0020"+h(5),program};
 const scope={version:1,manifest_hash:p.manifestHash(manifest),network:manifest.network,chain_id:manifest.chain_id,epoch:1,parent,role:"operator"};
 const standing={status:"standing",digest:enrollment.receipt_digest,key_id:enrollment.key_id,public_key:pk,network:manifest.network,outpoint:enrollment.outpoint.txid+":1",cutoff_height:10,anchor_cutoff_height:11,min_depth:2};
 const binding={manifest,manifestSig:sign(manifest,p.C.manifest),standing,prior:{epoch:0,seal:parent,state_root:manifest.initial_state_root}};
 const blank={version:2,inputs:[{...parent,script:"",sequence:0xfffffffe}],outputs:[{value:10000,script:manifest.seal_script},{value:0,script:p.TAG+p.ZERO}],locktime:0};
 const transition={...scope,previous_state_root:binding.prior.state_root,next_state_root:p.stateRoot(trace.at(-1)),trace_root:p.tree(trace).root,intent_hash:p.intent(p.parse(p.encodeTx(blank))),successor_vout:0};
 const transition_signature=sign(transition,p.C.transition),raw=p.encodeTx(blank,p.anchor(transition,transition_signature));
 const plan_certificate={...scope,plan_hash:h(6),funding_txid:h(7),mapping_hash:h(8)};
 const header={plan:{fixture:true},mapping:[0],plan_certificate,plan_signature:sign(plan_certificate,"PLAN"),transition,transition_signature,raw};
 const grant=h(9),sid=h(10),choice=h(11),saved={descriptor:{scope},adoption:{successor_id:sid,choice_id:choice}};
 const evidence={version:1,grant,choice,successor_id:sid,registration:{height:20,txid:h(12),vout:0},signed_body:h(13),plan_pin:p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",plan_certificate),anchor_txid:p.parse(raw).txid,anchor_block:h(14),anchor_height:22,pre_anchor_block:h(15),raw_hash:p.H("QPVM/DELEGATED-ANCHOR-RAW/v1",p.bytes(raw)),transition_hash:p.objectHash("QPVM/DYNAMIC/TRANSITION/v1",transition)};
 const id=e=>p.objectHash("QPVM/DELEGATED-ANCHOR-AUTHORIZATION/v1",e);
 const auth={status:"DELEGATED_ANCHOR_AUTHORIZATION_REPLAYED",evidence,evidence_id:id(evidence),funding_state:"ALL_UNSPENT"};
 const io=makeIO("main"),open=()=>makeAcceptedJournal(p,wire,scope,grant,()=>saved,io);
 let j=open(),calls=0;
 const replay=(h,r)=>{calls++;ok(same(h,header),"exact stored header passed to replay");return auth};
 ok(j.load()===null,"empty journal");
 ok(j.current(binding,replay).status==="ACCEPTED_SUCCESSOR_REQUIRED","no implicit acceptance");
 ok(j.accept(binding,header,null,replay).status==="ACCEPTED_DATA_REQUIRED"&&calls===0,"withheld trace");
 const wrong=trace.slice();wrong[1]^=1;
 ok(j.accept(binding,header,wrong,replay).status==="UNKNOWN_ACCEPTED_SUCCESSOR"&&j.load()===null,"invalid intermediate state rejected");
 // Authenticate the bad trace itself and reproduce the exact anchor and
 // authorization identity. The rejection must be computation, not hashing.
 const falseTransition={...transition,trace_root:p.tree(wrong).root};
 const falseSig=sign(falseTransition,p.C.transition),falseRaw=p.encodeTx(blank,p.anchor(falseTransition,falseSig));
 const falseHeader={...header,transition:falseTransition,transition_signature:falseSig,raw:falseRaw};
 const falseEvidence={...evidence,anchor_txid:p.parse(falseRaw).txid,raw_hash:p.H("QPVM/DELEGATED-ANCHOR-RAW/v1",p.bytes(falseRaw)),transition_hash:p.objectHash("QPVM/DYNAMIC/TRANSITION/v1",falseTransition)};
 const denied=j.accept(binding,falseHeader,wrong,()=>({...auth,evidence:falseEvidence,evidence_id:id(falseEvidence)}));
 ok(denied.status==="UNKNOWN_ACCEPTED_SUCCESSOR"&&/execution/.test(denied.reason)&&j.load()===null,"signed fraudulent trace with matching root rejected by VM execution");
 ok(j.accept({...binding,standing:{...standing,status:"unknown"}},header,trace,replay).status==="UNKNOWN_ACCEPTED_SUCCESSOR"&&j.load()===null,"standing is rechecked");
 ok(j.accept(binding,header,trace,()=>({...auth,funding_state:"SOME_SPENT"})).status==="ACCEPTANCE_FUNDING_SPENT"&&j.load()===null,"spent funding blocks first acceptance");
 const a=j.accept(binding,header,trace,replay);
 ok(a.status==="DELEGATED_SUCCESSOR_ACCEPTED"&&a.computation==="FULL_TRACE_VERIFIED","verified honest transition");
 const e=j.load();ok(e.record_id===a.record_id&&same(e.record.successor,a.successor),"durable successor");
 j=open();ok(j.load().record_id===a.record_id,"reopen same record");
 ok(j.accept(binding,header,trace,replay).status==="ACCEPTED_SUCCESSOR_CURRENT","idempotent acceptance");
 ok(j.current(binding,replay).record_id===a.record_id,"replay without peer-supplied header or trace");
 ok(j.accept(binding,{...header,plan_signature:"B".repeat(22784)},trace,replay).status==="ACCEPTED_SUCCESSOR_RETAINED","substitution blocked");
 ok(j.accept(binding,header,wrong,replay).status==="ACCEPTED_SUCCESSOR_RETAINED","replacement trace blocked");
 for(const cause of ["UNKNOWN_ANCHOR_VIEW","LIFECYCLE_GRANT_REVOKED","DELEGATED_CHOICE_CONFLICT","LMS_KEY_RETIRED","LIFECYCLE_FORK"]){
   const r=j.current(binding,()=>({status:cause}));
   ok(r.status==="ACCEPTED_SUCCESSOR_FROZEN"&&r.cause===cause&&j.load().record_id===a.record_id,"frozen "+cause);
 }
 const moved={...evidence,anchor_block:h(16)};
 ok(j.current(binding,()=>({...auth,evidence:moved,evidence_id:id(moved)})).cause==="AUTHORIZATION_CHANGED","relocated anchor freezes record");
 ok(j.current(binding,()=>({...auth,funding_state:"SOME_SPENT"})).funding_state==="SOME_SPENT","subsequent funding spend visible");
 ok(j.current(binding,replay).status==="ACCEPTED_SUCCESSOR_CURRENT","restored exact view");
 ok(j.current({...binding,standing:{...standing,status:"unknown"}},replay).status==="UNKNOWN_ACCEPTED_SUCCESSOR","current local standing mandatory");
 const other=makeIO("other"),fresh=makeAcceptedJournal(p,wire,scope,grant,()=>saved,other);
 ok(fresh.accept(binding,header,trace,()=>({...auth,evidence:{...evidence,grant:h(99)}})).status==="UNKNOWN_ACCEPTED_SUCCESSOR"&&fresh.load()===null,"wrong grant rejected");
 const corrupt=JSON.parse(JSON.stringify(e));corrupt.record.successor.state_root=h(99);
 io.corrupt(corrupt);let rejected=false;try{open()}catch{rejected=true}ok(rejected,"corrupt record rejected at reopen");
 return {status:"PASS",checks,limitations:["symbolic root signatures and authorization/chain adapter; full trace and canonical hash checked","one terminal record"]};
}
module.exports={run};
if(require.main===module){
 const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),crypto=require("node:crypto");
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm16b-model-"));
 try{
   const out=run(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest()),name=>{
     const file=path.join(dir,name+".json");
     return {read:()=>fs.existsSync(file)?JSON.parse(fs.readFileSync(file,"utf8")):null,
       write:x=>fs.writeFileSync(file,JSON.stringify(x),{flag:"wx",mode:0o600}),
       corrupt:x=>fs.writeFileSync(file,JSON.stringify(x))};
   });
   console.log(JSON.stringify({...out,storage:"actual POSIX exclusive-write fixture; integrated durable fsync store in native campaign"},null,2));
 }finally{fs.rmSync(dir,{recursive:true,force:true})}
}
