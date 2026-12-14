"use strict";
const {createRetirementKit,createRotationKit}=require("./lms-retirement.cjs"),{createLMSRegistration}=require("./lms-registration.cjs");

// Symbolic signatures only for exhaustive policy/storage tests. Native
// campaign uses real RFC 8554 and upstream SLH-DSA.
function fixture(p,wire,pins){
  const h=n=>n.toString(16).padStart(64,"0"),pub="A".repeat(67),authorized=new Map(),valid=new Set();
  const shadowVerify=(v,s,k,c)=>k===pub&&authorized.get(s)===c+":"+p.canonical(v);
  let nonce=0;
  function sign(v,c){const s="A".repeat(22776)+(++nonce).toString(16).padStart(8,"0");authorized.set(s,c+":"+p.canonical(v));return s}
  const fake={slot:s=>s[3],verify:(key,msg,s)=>valid.has(p.hex(key)+":"+p.hex(msg)+":"+p.hex(s))};
  const reg=createLMSRegistration(p,wire,pins,fake,shadowVerify,"PLAN"),ret=createRetirementKit(p,wire,fake,reg),rot=createRotationKit(p,wire,reg,ret,shadowVerify);
  const key=i=>"0000000500000004"+i.toString(16).padStart(32,"0")+h(i+100);
  const scope={version:1,manifest_hash:h(1),network:"signet",chain_id:h(2),epoch:1,parent:{txid:h(3),vout:0},role:"operator"};
  function entry(k,activation){
    const descriptor=reg.descriptor(scope,{activation_height:activation,window:3,min_depth:2},k);
    return {descriptor,signature:sign(descriptor,reg.C)};
  }
  const a=entry(key(1),10),b=entry(key(2),14),c=entry(key(3),18),pin=reg.id(a.descriptor);
  const trust={scope,public_key:pub,initial_pin:pin};
  function record(k,dp,body,slot,marker=1){
    const s=new Uint8Array(1292);s[3]=slot;s[8]=marker;
    valid.add(k+":"+p.hex(reg.message(dp,body))+":"+p.hex(s));
    return {delegation:dp,body,signature:p.hex(s)};
  }
  const one=record(key(1),pin,h(10),0),two=record(key(1),pin,h(11),0,2),other=record(key(1),pin,h(12),1);
  const same=record(key(1),pin,h(10),0,3),cross=record(key(1),h(999),h(11),0,4);
  const evidence=ret.proof(key(1),one,two);
  function step(g,from,to,reason,e=null){
    const statement=rot.statement(g,from.descriptor,to.descriptor,reason,e);
    return {next:to,statement,signature:sign(statement,rot.C),evidence:e};
  }
  const ab=step(1,a,b,"reuse",evidence),bc=step(2,b,c,"voluntary");
  const guardFor=(s,tip)=>({tip_height:tip,parent_unspent:true,no_accepted_successor:true,approved_rotation:rot.id(s.statement)});
  const local=e=>({scope,policy:e.descriptor.policy,public_key:pub,delegation:e.descriptor,delegation_signature:e.signature,delegation_pin:reg.id(e.descriptor)});
  const event=(r,height,j=0)=>({height,tx_index:j,vout:0,txid:h(height*8+j),script:reg.script(r.delegation,r.body,r.signature)});
  const view=(tip,events,from=10)=>({tip_height:tip,complete_from:from,complete_through:tip,events:events.filter(e=>e.height<=tip)});
  return {p,wire,h,key,a,b,c,reg,ret,rot,trust,one,two,other,same,cross,evidence,ab,bc,entry,record,step,guardFor,local,event,view};
}
function runPolicy(p,wire,pins){
  const f=fixture(p,wire,pins),{ret,rot,key,one,two,other,same,cross,evidence,trust,a,b,c,ab,bc,entry,step,guardFor}=f;
  let checks=0;const ok=(v,m)=>{if(!v)throw Error(m);checks++},reject=fn=>{try{fn();return false}catch{return true}};
  ok(ret.validate(evidence,key(1)),"proof authentic");
  ok(!ret.validate(evidence,key(2)),"wrong key");
  ok(ret.proofId(evidence)===ret.proofId(ret.proof(key(1),two,one)),"canonical pair");
  ok(ret.proofPayload(evidence).length===2772,"proof wire size");
  ok(wire.same(ret.decode(ret.script(evidence)),evidence),"proof roundtrip");
  ok(ret.decode(ret.script(evidence)+"00")===null,"trailing bytes");
  for(let i=0;i<ret.script(evidence).length;i+=2)ok(ret.decode(ret.script(evidence).slice(0,i))===null,"truncation");
  ok(reject(()=>ret.proof(key(1),one,one)),"identical duplicate");
  ok(reject(()=>ret.proof(key(1),one,other)),"different slot");
  ok(ret.validate(ret.proof(key(1),one,same),key(1)),"same message different signature");
  ok(ret.validate(ret.proof(key(1),one,cross),key(1)),"cross-delegation");
  ok(ret.observe(key(1),{...one,body:f.h(999)})===null,"wrong message");
  const records=[one,two,other,same,cross,one];
  // All subsets, both forward and reverse order; duplicate records are
  // collapsed. Distinct valid records sharing a slot imply retirement.
  for(let mask=0;mask<64;mask++){
    const xs=records.filter((_,i)=>mask&(1<<i)),ys=xs.slice().reverse();
    const x=ret.summarize(key(1),xs),y=ret.summarize(key(1),ys);
    const ids=new Set(xs.filter(r=>r!==other).map(ret.recordId));
    ok(x.status===(ids.size>=2?"LMS_KEY_RETIRED":"NO_OBSERVED_REUSE"),"retirement set semantics");
    ok(wire.same(x,y),"order-independent summary");
    if(x.status==="LMS_KEY_RETIRED")ok(ret.validate(x.evidence,key(1)),"emitted proof");
  }
  ok(rot.replay(trust,a,[]).generation===0,"genesis");
  ok(rot.replay(trust,a,[ab,bc]).pin===f.reg.id(c.descriptor),"signed lineage replay");
  ok(rot.checkAppend(trust,a,[],ab,guardFor(ab,14)).generation===1,"recovery accepted");
  for(const patch of [{tip_height:13},{tip_height:15},{parent_unspent:false},{no_accepted_successor:false},{approved_rotation:f.h(999)}]){
    ok(reject(()=>rot.checkAppend(trust,a,[],ab,{...guardFor(ab,14),...patch})),"recovery guard");
  }
  ok(reject(()=>rot.replay({...trust,initial_pin:f.h(999)},a,[ab])),"initial pin substitution");
  ok(reject(()=>rot.replay(trust,a,[{...ab,evidence:null}])),"missing recovery proof");
  ok(reject(()=>rot.replay(trust,a,[{...ab,signature:b.signature}])),"wrong signature context");
  ok(reject(()=>rot.replay(trust,a,[bc])),"skip generation");
  ok(reject(()=>rot.replay(trust,a,[ab,ab])),"replay rotation");
  const back=entry(key(1),18);
  ok(reject(()=>rot.replay(trust,a,[ab,step(2,b,back,"voluntary")])),"old key under new descriptor");
  const repeated=entry(key(2).slice(0,48)+f.h(987),18);
  ok(reject(()=>rot.replay(trust,a,[ab,step(2,b,repeated,"voluntary")])),"identifier reuse");
  const early=entry(key(4),13);
  ok(reject(()=>rot.replay(trust,a,[step(1,a,early,"reuse",evidence)])),"overlapping window");
  return {status:"PASS",checks,subsets:64,proof_bytes:2772,limitations:["symbolic signature oracle for policy only","real LMS and SLH tested separately on native regtest","retirement conditional on observed evidence and trusted nonrollback history"]};
}
function runStorage(p,wire,pins){
  const fs=require("node:fs"),path=require("node:path"),os=require("node:os"),{initializeArchive,openArchive,initializeHistory,openHistory,guard}=require("./lms-observer.cjs");
  const f=fixture(p,wire,pins),{ret,rot,key,one,two,other,evidence,trust,a,b,c,ab,bc,guardFor,local,view,event,h}=f;
  const root=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm10-store-"));
  let checks=0;const ok=(v,m)=>{if(!v)throw Error(m);checks++},reject=fn=>{try{fn();return false}catch{return true}};
  const da=path.join(root,"a"),db=path.join(root,"b"),dc=path.join(root,"c"),dh=path.join(root,"history"),dp=path.join(root,"peer"),badDir=path.join(root,"bad");
  try{
    let aa=initializeArchive(da,key(1),ret),history=initializeHistory(dh,trust,a,rot);
    const bb=initializeArchive(db,key(2),ret),cc=initializeArchive(dc,key(3),ret);
    ok(reject(()=>initializeArchive(da,key(1),ret)),"no reset archive");
    ok(reject(()=>initializeHistory(dh,trust,a,rot)),"no reset history");
    ok(aa.observe(one).observations===1,"observe");
    ok(aa.observe({signature:one.signature,body:one.body,delegation:one.delegation}).observations===1,"canonical duplicate");
    ok(aa.observe({...one,body:h(999)}).status==="INVALID_OBSERVATION"&&aa.status().observations===1,"invalid not persisted");
    ok(aa.observe(other).status==="NO_OBSERVED_REUSE","other slot");
    ok(aa.observe(two).status==="LMS_KEY_RETIRED","same slot");
    aa=openArchive(da,key(1),ret);history=openHistory(dh,trust,rot);
    ok(aa.status().status==="LMS_KEY_RETIRED","restart");
    ok(guard(history,aa,f.reg,ret).select(local(a),view(15,[event(one,12)])).status==="LMS_KEY_RETIRED","clean canonical replay blocked");
    const peer=initializeArchive(dp,key(1),ret);
    const bad={...evidence,first:{...evidence.first,body:h(999)}};
    ok(peer.importProof(bad).status==="INVALID_PROOF","invalid proof");
    ok(peer.importProof(evidence).status==="LMS_KEY_RETIRED","public proof import");
    ok(openArchive(dp,key(1),ret).status().status==="LMS_KEY_RETIRED","proof import persists");
    const corrupt=initializeArchive(badDir,key(1),ret);
    fs.writeFileSync(path.join(badDir,"obs-"+h(555)+".json"),"{}");
    ok(reject(()=>corrupt.status()),"corrupt observation fails closed");
    ok(guard(history,corrupt,f.reg,ret).select(local(a),view(15,[])).status==="UNKNOWN_LIFECYCLE","corrupt guard fails closed");
    const wrong=initializeArchive(path.join(root,"wrong"),key(3),ret);
    ok(reject(()=>history.append(ab,guardFor(ab,14),wrong,aa)),"wrong replacement archive");
    ok(history.append(ab,guardFor(ab,14),bb,aa).pin===f.reg.id(b.descriptor),"durable recovery");
    history=openHistory(dh,trust,rot);
    ok(history.load().head.generation===1,"durable generation");
    ok(guard(history,aa,f.reg,ret).select(local(a),view(15,[])).status==="STALE_DELEGATION","old head stale");
    ok(history.append(bc,guardFor(bc,18),cc,bb).generation===2,"voluntary fresh rotation");
    ok(reject(()=>history.append(bc,guardFor(bc,18),cc,bb)),"stale append");
    ok(history.load().head.generation===2,"no head reset");
    fs.writeFileSync(path.join(dh,"rotation-004.json"),"{}");
    ok(reject(()=>history.load()),"history gap fails closed");
    return {status:"PASS",checks,limitations:["mock signature oracle; real signatures in native suite","POSIX trusted storage, sequential calls; no disk rollback or power-loss certification"]};
  }finally{fs.rmSync(root,{recursive:true,force:true})}
}
module.exports={fixture,runPolicy,runStorage};
if(require.main===module){
  const crypto=require("node:crypto"),{createProtocol}=require("../qpvm/protocol.cjs"),{createWireKit}=require("./compact-wire.cjs"),{createPinKit}=require("./plan-pin.cjs");
  const p=createProtocol(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest()),()=>false),wire=createWireKit(p),pins=createPinKit(p,wire,()=>false,"PLAN");
  console.log(JSON.stringify(process.argv[2]==="storage"?runStorage(p,wire,pins):runPolicy(p,wire,pins),null,2));
}
