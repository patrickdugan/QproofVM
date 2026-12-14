"use strict";

async function runBindingTests(b,previous,createProtocol,createEnrollmentAdapter,createScriptKit,createDynamicKit,createBindingKit){
  let captured;
  await previous.run(b,(hash,verify)=>{
    const p=createProtocol(hash,verify);
    return {...p,verifyEvidence(...args){const r=p.verifyEvidence(...args);if(!captured&&r.status==="VALID_EVIDENCE")captured={p,args};return r}};
  },createEnrollmentAdapter);
  if(!captured)throw Error("missing signed QPVM02 fixture");
  const {p,args}=captured,[manifest,manifestSig,standing,original,originalSig,raw,trace,prior]=args;
  const k=createScriptKit(b.Q),d=createDynamicKit(k,b.Q),q=createBindingKit(p,k,d,b.xo);
  const scheme=b.Sf["SLH-DSA-SHA2-128f"],keys=scheme.keygen(Uint8Array.from({length:32},(_,i)=>i+1));
  const pub=b.fy(Uint8Array.of(...scheme.prefix,...keys.publicKey));
  if(pub!==manifest.enrollment.public_key)throw Error("fixture key mismatch");
  const sign=(v,c)=>b.fy(scheme.sign(b.Ye(b.ct(v)),keys.secretKey,b.Ye(c)));
  const clone=x=>JSON.parse(JSON.stringify(x));
  let checks=0;const groups={},modes={};let group="setup";
  const ok=(c,m)=>{if(!c)throw Error(group+": "+m);checks++;groups[group]=(groups[group]||0)+1};
  try {
    for(const mode of ["raw","checked"]){
      group=mode;
      const slots=trace.map((_,i)=>d.fixture("binding-"+mode+"-"+i,mode==="checked"));
      const plan=q.makePlan(manifest.program,slots.map(x=>x.pub),mode),compiled=q.compile(plan);
      const mapping=compiled.rows.map((_,i)=>compiled.rows.length-i+3);
      // Locally checked synthetic output view. Native confirmation is tested separately.
      let local={manifest,manifestSig,standing,prior,funding:{txid:p.objectHash("QPVM/TEST/FUNDING/v1",plan),chain_id:manifest.chain_id,confirmed:true,outputs:compiled.rows.map((row,i)=>({vout:mapping[i],script:row.spk,value:100000,unspent:true})).reverse()}};
      const plan_certificate=q.planCertificate(local,plan,mapping).certificate,plan_signature=sign(plan_certificate,q.C.plan);
      local={...local,plan_pin:p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",plan_certificate)};
      function bundle(t){
        const transition={...original,trace_root:p.tree(t).root,next_state_root:p.stateRoot(t.at(-1))};
        const transition_signature=sign(transition,p.C.transition);
        const openings=t.map((x,i)=>d.open(slots[i].secrets,x).map(k.hex));
        const transcript_certificate=q.transcriptCertificate(plan_certificate,transition,openings);
        const transcript_signature=sign(transcript_certificate,q.C.transcript);
        return {plan,mapping,plan_certificate,plan_signature,transition,transition_signature,raw:p.encodeTx(p.parse(raw),p.anchor(transition,transition_signature)),trace:t,openings,transcript_certificate,transcript_signature};
      }
      const good=bundle(trace.slice()),r=q.verify(local,good);
      ok(r.status==="AUTHENTICATED_TRACE"&&r.fraud.length===0,"honest trace "+JSON.stringify(r));
      const changed=trace.slice();changed[1]^=1;
      const wrong=bundle(changed),fr=q.verify(local,wrong);
      ok(fr.status==="AUTHENTICATED_FRAUD","authorized fraud "+JSON.stringify(fr));
      const expected=mode==="checked"?[[0,"byte"],[1,"low"]]:[[0,"byte"],[1,"byte"]];
      ok(JSON.stringify(fr.fraud.map(x=>[x.index,x.lane]))===JSON.stringify(expected),"exact wrong steps");
      for(const f of fr.fraud){
        const i=compiled.rows.findIndex(x=>x.kind==="fraud"&&x.index===f.index&&x.lane===f.lane);
        ok(f.outpoint.txid===local.funding.txid&&f.outpoint.vout===mapping[i]&&k.checkP2WSH(k.bytes(compiled.rows[i].spk),f.witness.map(k.bytes)).ok,"mapped fraud proof");
      }
      const high=trace.slice();high[2]^=16;
      const highBundle=bundle(high),hr=q.verify(local,highBundle);
      ok(hr.status==="AUTHENTICATED_FRAUD"&&hr.fraud.some(x=>x.index===1&&x.lane===(mode==="checked"?"high":"byte")),"high lane");
      const eq=q.equivocation(local,good,wrong,1),eqi=compiled.rows.findIndex(x=>x.kind==="equivocation"&&x.index===1);
      ok(eq.status==="AUTHENTICATED_EQUIVOCATION"&&eq.outpoint.vout===mapping[eqi],"equivocation proof");
      ok(k.checkP2WSH(k.bytes(compiled.rows[eqi].spk),eq.witness.map(k.bytes)).ok,"native predicate accepts equivocation witness");
      ok(q.equivocation(local,good,good,1).status==="REJECTED","same transcript");
      ok(q.equivocation(local,good,wrong,0).status==="REJECTED","same slot value");
      function reject(label,bundle=good,view=local){const r=q.verify(view,bundle);ok(r.status==="REJECTED",label+" accepted")}
      reject("unconfirmed funding",good,{...local,funding:{...local.funding,confirmed:false}});
      reject("wrong chain",good,{...local,funding:{...local.funding,chain_id:"ff".repeat(32)}});
      reject("wrong funding txid",good,{...local,funding:{...local.funding,txid:"ff".repeat(32)}});
      reject("missing local plan pin",good,{...local,plan_pin:undefined});
      reject("wrong local plan pin",good,{...local,plan_pin:"ff".repeat(32)});
      reject("bad standing",good,{...local,standing:{...standing,status:"rejected"}});
      reject("bad manifest signature",good,{...local,manifestSig:good.plan_signature});
      for(const [label,patch] of [["spent output",{unspent:false}],["wrong output script",{script:"51"}],["wrong output amount",{value:99999}]]){
        const funding=clone(local.funding);Object.assign(funding.outputs[0],patch);reject(label,good,{...local,funding});
      }
      const dup=clone(good);dup.mapping[1]=dup.mapping[0];reject("duplicate mapping",dup);
      const reversed={...good,mapping:good.mapping.slice().reverse()};reject("reordered mapping",reversed);
      const planChanged=clone(good);planChanged.plan.program[0].arg^=1;reject("program substitution",planChanged);
      const keyChanged=clone(good);keyChanged.plan.slots[1]=clone(keyChanged.plan.slots[0]);reject("duplicate slot",keyChanged);
      reject("wrong plan signature context",{...good,plan_signature:sign(plan_certificate,q.C.transcript)});
      reject("wrong transcript context",{...good,transcript_signature:sign(good.transcript_certificate,q.C.plan)});
      reject("wrong transition signature",{...good,transition_signature:good.plan_signature});
      reject("wrong transaction anchor",{...good,raw:p.encodeTx(p.parse(raw),"ff".repeat(32))});
      reject("changed trace without authorization",{...good,trace:changed});
      reject("substituted trace certificate",{...good,transcript_certificate:wrong.transcript_certificate,transcript_signature:wrong.transcript_signature});
      function resignOpenings(openings){
        const cert=q.transcriptCertificate(plan_certificate,good.transition,openings);
        return {...good,openings,transcript_certificate:cert,transcript_signature:sign(cert,q.C.transcript)};
      }
      reject("missing opening",resignOpenings(good.openings.slice(0,-1)));
      const swapped=clone(good.openings);swapped[1]=d.open(slots[0].secrets,trace[1]).map(k.hex);reject("other slot valid digit",resignOpenings(swapped));
      const wrongValue=clone(good.openings);wrongValue[1]=d.open(slots[1].secrets,trace[1]^1).map(k.hex);reject("signed other value",resignOpenings(wrongValue));
      const broken=clone(good.openings);broken[0][0]="00".repeat(32);reject("signed wrong preimage",resignOpenings(broken));
      const extra=clone(good.openings);extra[0].push("");reject("extra witness item",resignOpenings(extra));
      modes[mode]={plan_hash:r.plan_hash,trace_root:r.trace_root,outputs:compiled.rows.length,fraud_outputs:compiled.rows.filter(x=>x.kind==="fraud").length,equivocation_outputs:compiled.rows.filter(x=>x.kind==="equivocation").length,wrong_trace_proofs:fr.fraud.map(x=>({index:x.index,lane:x.lane,vout:x.outpoint.vout,witness_items:x.witness.length})),high_trace_proofs:hr.fraud.map(x=>({index:x.index,lane:x.lane,vout:x.outpoint.vout})),equivocation_vout:eq.outpoint.vout};
    }
    return {status:"PASS",checks,groups,modes,limitations:["actual upstream SLH-DSA signatures with synthetic Q-Proof enrollment and synthetic local funding view","local manifest, prior state, standing and canonical funding view must be established independently","locally pinned plan certificate; initial pin selection and cross-epoch key lifecycle remain external","full publication required; no interactive bisection or native payout authorization","native Script authenticates slot openings, not the external SLH-DSA/Merkle transcript"]};
  }finally{keys.secretKey.fill(0)}
}

module.exports={runBindingTests};
if(require.main===module){
  const fs=require("node:fs"),crypto=require("node:crypto"),previous=require("../qpvm/test.cjs"),p=require("../qpvm/protocol.cjs"),a=require("../qpvm/enrollment.cjs"),s=require("./script.cjs"),d=require("./dynamic.cjs"),q=require("./binding.cjs");
  const file=process.argv[2];if(!file)throw Error("usage: node settlement/binding-test.cjs /path/to/pinned/upstream.js");
  const raw=fs.readFileSync(file),sha=crypto.createHash("sha1").update("blob "+raw.length+"\0").update(raw).digest("hex");
  if(sha!=="e1f2b963f4f2497b9db97cd1c4bed5f394ed8434")throw Error("wrong upstream bundle");
  runBindingTests(previous.loadPinnedBundle(raw.toString("utf8")),previous,p.createProtocol,a.createEnrollmentAdapter,s.createScriptKit,d.createDynamicKit,q.createBindingKit).then(x=>console.log(JSON.stringify(x,null,2))).catch(e=>{console.error(e);process.exitCode=1});
}
