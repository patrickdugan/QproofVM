"use strict";
const {fixture}=require("./lms-retirement-test.cjs");
const {createKnownArmKit}=require("./known-arm.cjs");
const {createForkKit}=require("./lms-sync.cjs");
const {createCompactForkKit,createFragmentKit}=require("./lifecycle-wire.cjs");

function runModel(p,wire,pins){
  const f=fixture(p,wire,pins),{reg,ret,rot,trust,a,b,ab,one,same,evidence,h,key,entry,step}=f;
  const fork=createForkKit(p,wire,rot),full=createCompactForkKit(p,wire,reg,ret,rot,fork),known=createKnownArmKit(p,wire,reg,ret,rot);
  let checks=0;const ok=(v,m)=>{if(!v)throw Error(m);checks++},reject=fn=>{try{fn();return false}catch{return true}},copy=x=>JSON.parse(JSON.stringify(x));
  const d=entry(key(4),14),ad=step(1,a,d,"reuse",evidence),ad2=step(1,a,d,"reuse",ret.proof(key(1),one,same)),av=step(1,a,d,"voluntary");
  const session=known.open(trust,a,[ab]),packet=session.encode(0,ad);
  function parity(local,other,g,expectedBytes){
    const k=known.open(trust,a,local),bytes=k.encode(g-1,other),r=k.decode(bytes);
    const e=fork.compare(trust,a,local,[...local.slice(0,g-1),other]).evidence;
    ok(r&&r.status==="VERIFIED_KNOWN_ARM_FORK"&&wire.same(r.evidence,e),"exact full evidence parity");
    ok(r.evidence_id===fork.evidenceId(trust,a,e),"stable full proof ID");
    ok(bytes.length===expectedBytes,"conditional transport size");
    return {generation:g,qpf2_bytes:full.encode(trust,a,e).length,qpk3_bytes:bytes.length,retirement_mode:bytes[69]};
  }
  const modes=[parity([ab],ad,1,34308),parity([ab],ad2,1,37080),parity([ab],av,1,34308)];
  ok(packet[69]===2&&session.encode(0,ad2)[69]===1&&session.encode(0,av)[69]===0,"three canonical modes");
  const reverse=known.open(trust,a,[ad]),rev=reverse.decode(reverse.encode(0,ab));
  ok(rev.evidence_id===session.decode(packet).evidence_id,"either known arm yields same conflict ID");
  ok(reverse.decode(packet)===null,"different known arm cannot decode packet");
  ok(known.open(trust,a,[]).decode(packet)===null,"missing cache unavailable");
  const resigned=step(1,a,b,"reuse",evidence);
  const re=known.open(trust,a,[resigned]).decode(packet);
  ok(re&&re.evidence_id===rev.evidence_id&&fork.validate(trust,a,re.evidence),"alternate valid signature of same statement");
  ok(reject(()=>session.encode(0,resigned)),"same statement never a fork");
  const t=copy(trust),g=copy(a),hist=copy([ab]),isolated=known.open(t,g,hist);
  t.initial_pin=h(999);g.signature="";hist[0].signature="";const exposed=isolated.context(0);exposed.known.signature="";
  ok(isolated.decode(packet)?.evidence_id===rev.evidence_id,"private immutable validated cache");
  for(const offset of [0,4,5,36,37,68,69,70,126,130,132,packet.length-1]){
    const bad=packet.slice();bad[offset]^=1;
    ok(session.decode(bad)===null,"tampered field "+offset);
  }
  ok(session.decode(packet.slice(0,-1))===null,"truncated packet");
  ok(session.decode(p.cat(packet,Uint8Array.of(0)))===null,"trailing packet bytes");
  const explicitShared=p.cat(packet.slice(0,69),Uint8Array.of(1),ret.proofPayload(evidence),packet.slice(70));
  ok(session.decode(explicitShared)===null,"noncanonical explicit shared proof");
  const invalidReuse=session.encode(0,ad2);invalidReuse[70+80]^=1;
  ok(session.decode(invalidReuse)===null,"invalid carried reuse evidence");
  ok(reject(()=>session.encode(0,step(1,a,entry(key(1),14),"voluntary"))),"historical key reuse rejected");
  ok(reject(()=>session.encode(0,step(1,a,entry(key(1).slice(0,48)+h(999),14),"voluntary"))),"historical tree identifier rejected");
  ok(reject(()=>session.encode(0,step(1,a,entry(key(7),13),"voluntary"))),"overlapping window rejected");
  const bad=copy(ad);bad.next.descriptor.scope.epoch++;
  ok(reject(()=>session.encode(0,bad)),"scope substitution rejected");
  ok(reject(()=>known.open({...trust,initial_pin:h(999)},a,[ab])),"wrong local trust pin");
  ok(reject(()=>known.open(trust,a,Array(1))),"sparse history");
  let chain=[ab],prev=b;
  for(let g=2;g<=128;g++){
    const next=entry(key(100+g),10+4*g),s=step(g,prev,next,"voluntary");chain.push(s);prev=next;
  }
  const scaling=[];
  for(const g of [2,4,8,16,32,64,128]){
    const local=chain.slice(0,g),prior=g===1?a:local[g-2].next;
    const alt=step(g,prior,entry(key(1000+g),10+4*g),"voluntary");
    const row=parity(local,alt,g,34308);scaling.push(row);
    ok(row.qpf2_bytes===38+(g+1)*34239+2772,"full proof growth formula");
  }
  const long=known.open(trust,a,chain);
  ok(long.decode(packet)?.evidence_id===rev.evidence_id,"old generation evidence survives later local history");
  ok(long.context(127).generation===127&&long.context(128).known===null,"boundary prefix indexes");
  ok(reject(()=>long.context(129)),"out-of-range index");
  const fragments=createFragmentKit(p,wire,known.max_bytes),packed=fragments.pack(packet);
  ok(packed.count===2&&packed.total===packet.length,"two fragments");
  ok(fragments.assemble(packed.root,[packed.scripts[1]]).status==="INCOMPLETE","one fragment insufficient");
  const assembled=fragments.assemble(packed.root,[...packed.scripts].reverse());
  ok(assembled.status==="COMPLETE"&&session.decode(assembled.data)?.evidence_id===rev.evidence_id,"reordered fragment roundtrip");
  let imports=0;const journal={importProof(e){ok(fork.validate(trust,a,e),"legacy durable import receives valid full proof");imports++;return {status:"LIFECYCLE_FORK"}}};
  ok(session.importProof(journal,packet).status==="LIFECYCLE_FORK"&&imports===1,"legacy journal import");
  ok(known.open(trust,a,[]).importProof(journal,packet).status==="INVALID_OR_UNAVAILABLE_KNOWN_ARM"&&imports===1,"unavailable known arm cannot latch");
  return {status:"PASS",checks,modes,scaling,fragment_count:packed.count,fragment_payload_bytes:packed.payloads.reduce((s,x)=>s+x.length,0),limitations:["symbolic signatures in model","QPK3 requires locally verified exact common prefix and known arm","journal import remains full replay"]};
}
module.exports={runModel};
if(require.main===module){
  const crypto=require("node:crypto"),{createProtocol}=require("../qpvm/protocol.cjs"),{createWireKit}=require("./compact-wire.cjs"),{createPinKit}=require("./plan-pin.cjs");
  const p=createProtocol(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest()),()=>false),wire=createWireKit(p),pins=createPinKit(p,wire,()=>false,"PLAN");
  console.log(JSON.stringify(runModel(p,wire,pins),null,2));
}
