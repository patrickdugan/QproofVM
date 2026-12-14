"use strict";
const {fixture}=require("./lms-retirement-test.cjs"),{createLifecycleGrantKit}=require("./lifecycle-grant.cjs");

function setup(p,wire,pins){
  const f=fixture(p,wire,pins),{trust,a,reg,ret,rot,evidence,key,h}=f;
  const roots=new Map(),valid=new Set();let n=0;
  const rootSign=(v,c)=>{const s="A".repeat(22776)+(++n).toString(16).padStart(8,"0");roots.set(s,c+":"+p.canonical(v));return s};
  const verify=(v,s,k,c)=>k===trust.public_key&&roots.get(s)===c+":"+p.canonical(v);
  const lms={slot:s=>s[3],verify:(k,m,s)=>valid.has(p.hex(k)+":"+p.hex(m)+":"+p.hex(s))};
  const kit=createLifecycleGrantKit(p,wire,reg,ret,rot,lms,verify),prepared=kit.prepare(trust,a,[]);
  const opts={authority_key:key(100),publication_end:16,min_activation:17,max_activation:20,window:3,min_depth:2,reason:"reuse"};
  const grant=prepared.descriptor(opts,evidence),signature=rootSign(grant,kit.C),session=prepared.open(grant,signature,kit.id(grant),evidence);
  function signed(k,activation,slot,marker=1,gid=session.pin,auth=grant.authority_key){
    const s=new Uint8Array(1292);s[3]=slot;s[8]=marker;
    valid.add(auth+":"+p.hex(session.message(k,activation,gid))+":"+p.hex(s));
    return {grant:gid,key:k,activation,signature:p.hex(s)};
  }
  const one=signed(key(2),17,0),two=signed(key(3),18,1),repeat=signed(key(2),17,2),reuse=signed(key(2),17,0,2),out=signed(key(4),21,0,3),cross=signed(key(2),17,0,4,h(999));
  return {...f,kit,prepared,opts,grant,signature,session,rootSign,verify,lms,signed,one,two,repeat,reuse,out,cross,rev:rootSign(session.revocation(),kit.R)};
}
function runModel(p,wire,pins){
  const f=setup(p,wire,pins),{kit,prepared,trust,a,ab,reg,rot,grant,signature,session:s,opts,evidence,key,h,rootSign,signed,one,two,repeat,reuse,out,cross,rev}=f;
  let checks=0;const ok=(v,m)=>{if(!v)throw Error(m);checks++},reject=fn=>{try{fn();return false}catch{return true}},copy=x=>JSON.parse(JSON.stringify(x));
  ok(grant.generation===1&&grant.previous===trust.initial_pin&&grant.publication_from===14,"exact predecessor and settled height");
  ok(reject(()=>prepared.open(grant,signature,h(9),evidence)),"wrong pin");
  ok(reject(()=>prepared.open(grant,signature,s.pin,null)),"missing pinned recovery proof");
  ok(reject(()=>prepared.open({...grant,generation:2},signature,s.pin,evidence)),"generation substitution");
  ok(reject(()=>prepared.open({...grant,scope:{...grant.scope,epoch:2}},signature,s.pin,evidence)),"scope substitution");
  ok(reject(()=>prepared.open(grant,rootSign(grant,kit.R),s.pin,evidence)),"wrong root context");
  ok(reject(()=>prepared.descriptor({...opts,authority_key:key(1)},evidence)),"historical authority key excluded");
  ok(reject(()=>prepared.descriptor({...opts,authority_key:key(1).slice(0,48)+h(999)},evidence)),"historical authority identifier excluded");
  for(const patch of [{publication_end:14},{min_activation:16},{max_activation:16},{window:0},{min_depth:145},{reason:"voluntary"}])
    ok(reject(()=>prepared.descriptor({...opts,...patch},evidence)),"invalid grant option");
  for(const k of [key(1),key(1).slice(0,48)+h(999),grant.authority_key,grant.authority_key.slice(0,48)+h(999)])ok(reject(()=>s.candidate(k,17)),"excluded successor key/identifier");
  for(let height=0;height<=24;height++){
    const r=signed(key(7),height,5,1),v=s.observe(r);
    ok(v&&!!v.choice===(height>=17&&height<=20),"authorization range and exposure");
  }
  ok(s.observe(one).choice.choice_id===rot.id(s.candidate(one.key,one.activation).statement),"exact rotation choice");
  ok(s.observe({...one,key:key(5)})===null&&s.observe({...one,activation:18})===null,"altered signed fields");
  ok(s.observe(out).choice===null&&s.observe(cross).choice===null,"ineligible but authenticated exposure");
  ok(s.payload(one).length===1388&&wire.same(s.decode(s.script(one)),one),"canonical choice carrier");
  ok(s.decode(s.script(one)+"00")===null&&s.decode(s.script(one).slice(0,-2))===null,"choice malformed lengths");
  ok(s.summarize([one,one,repeat]).status==="ONE_DELEGATED_CHOICE","duplicate and distinct-slot same statement");
  ok(s.summarize([one,two]).status==="DELEGATED_CHOICE_CONFLICT","different choices different slots");
  for(const r of [reuse,out,cross]){
    const e=s.conflict(one,r);
    ok(e.kind==="LIFECYCLE_KEY_RETIRED"&&s.validProof(e),"same-slot exposure regardless eligibility");
    ok(s.proofId(e)===s.proofId(s.conflict(r,one)),"order independent proof");
    ok(wire.same(s.decodeProof(s.proofScript(e)),e),"reuse proof roundtrip");
  }
  const fork=s.conflict(one,two);
  ok(s.proofPayload(fork).length===2804&&wire.same(s.decodeProof(s.proofScript(fork)),fork),"choice conflict carrier");
  ok(s.decodeProof(s.proofScript(fork)+"00")===null&&!s.validProof({...fork,kind:"LIFECYCLE_KEY_RETIRED"}),"proof canonical and typed");
  ok(reject(()=>s.conflict(one,repeat))&&reject(()=>s.conflict(one,one)),"same choice and exact replay no fork");
  const damaged={...fork,second:{...fork.second,activation:19}};
  ok(!s.validProof(damaged),"damaged proof");
  ok(s.verifyRevocation(rev)&&s.revokePayload(rev).length===17124&&s.decodeRevocation(s.revokeScript(rev))===rev,"root revocation roundtrip");
  ok(!s.verifyRevocation(signature)&&!s.verifyRevocation(rootSign(s.revocation(),kit.C)),"revocation context");
  ok(s.summarize([one],rev).status==="LIFECYCLE_GRANT_REVOKED","independent revoke");
  ok(s.current(a,[])&&!s.current(a,[ab]),"prefix currentness");
  const nextPrepared=kit.prepare(trust,a,[ab]),nextGrant=nextPrepared.descriptor({...opts,publication_end:20,min_activation:21,max_activation:24,reason:"voluntary"},null);
  ok(nextGrant.generation===2&&nextGrant.prefix_id!==grant.prefix_id,"second generation grant");
  ok(reject(()=>nextPrepared.open(grant,signature,s.pin,evidence)),"stale grant cannot reenter");
  const alternateGrant=prepared.descriptor({...opts,max_activation:21},evidence),alternate=prepared.open(alternateGrant,rootSign(alternateGrant,kit.C),kit.id(alternateGrant),evidence);
  ok(alternate.observe(one).choice===null,"different grant cannot authorize choice");
  const c=s.candidate(one.key,one.activation),badEntry={next:{descriptor:c.next,signature:one.signature},statement:c.statement,signature:one.signature,evidence};
  ok(reject(()=>rot.replay(trust,a,[badEntry])),"LMS capability is not a legacy root signature");
  const records=[one,two,repeat,reuse,out,cross];let subsets=0;
  for(let mask=0;mask<64;mask++){
    const rs=records.filter((_,i)=>mask&(1<<i)),r=s.summarize(rs),r2=s.summarize(rs.slice().reverse());
    ok(wire.same(r,r2),"summary permutation invariance");subsets++;
    if(r.evidence)ok(s.validProof(r.evidence),"emitted proof verifies");
  }
  return {status:"PASS",checks,subsets,choice_payload_bytes:1388,conflict_payload_bytes:2804,revocation_payload_bytes:17124,limitations:["symbolic signature oracles; separate native suite uses actual LMS/SLH","scoped candidate authorization only; legacy promotion remains separately root signed"]};
}
function runStorage(p,wire,pins){
  const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),{initializeGrantArchive,openGrantArchive,authorizeCandidate}=require("./lifecycle-grant-store.cjs");
  const f=setup(p,wire,pins),{session:s,one,two,reuse,cross,rev,a,ab,h,grant}=f,dir=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm14-store-"));
  let checks=0;const ok=(v,m)=>{if(!v)throw Error(m);checks++},reject=fn=>{try{fn();return false}catch{return true}},d=n=>path.join(dir,n);
  try{
    let ar=initializeGrantArchive(d("a"),s);
    const history={load:()=>({genesis:a,steps:[]})},journal={status:()=>({status:"NO_OBSERVED_FORK",observed_generation:0})},old={key:s.previous_key,status:()=>({status:"LMS_KEY_RETIRED"})};
    const approved=s.candidate(one.key,one.activation).choice_id,local={tip_height:17,parent_unspent:true,no_accepted_successor:true,approved_choice:approved};
    const ev=(r,height,j=0)=>({height,tx_index:j,vout:0,txid:h(height*8+j),script:s.script(r)}),view=(tip,events)=>({tip_height:tip,complete_from:grant.publication_from,complete_through:tip,events:events.filter(e=>e.height<=tip)});
    const gate=(v,l=local,j=journal,o=old,hist=history)=>authorizeCandidate(s,ar,hist,j,o,l,v);
    ok(reject(()=>initializeGrantArchive(d("a"),s)),"no reset");
    ok(gate(view(16,[ev(one,15)]),{...local,tip_height:16}).status==="LIFECYCLE_WINDOW_UNSETTLED","depth");
    const eligible=view(17,[ev(one,15),ev(one,16)]);
    ok(gate(eligible).status==="DELEGATED_CANDIDATE_READY","settled choice");
    ok(gate(eligible,{...local,approved_choice:h(999)}).status==="DELEGATED_CHOICE_NOT_APPROVED","local exact choice");
    ok(gate(eligible,{...local,parent_unspent:false}).status==="RECOVERY_GUARD_FAILED","unspent parent");
    ok(gate(eligible,{...local,no_accepted_successor:false}).status==="RECOVERY_GUARD_FAILED","successor guard");
    ok(gate(view(18,[ev(one,15)]),{...local,tip_height:18}).status==="DELEGATED_ACTIVATION_PASSED","activation missed");
    ok(gate({...eligible,complete_through:16}).status==="UNKNOWN_LIFECYCLE_GRANT","incomplete scan");
    ok(gate(view(17,[])).status==="NO_CANONICAL_DELEGATED_CHOICE","orphan loses canonical eligibility");
    ok(ar.status().status==="ONE_DELEGATED_CHOICE","orphan preserves observation");
    ok(gate(eligible,local,{status:()=>({status:"LIFECYCLE_FORK"})}).status==="LIFECYCLE_FORK","legacy root latch preserved");
    ok(gate(eligible,local,{status:()=>({status:"NO_OBSERVED_FORK",observed_generation:1})}).status==="ROOT_EXTENSION_OBSERVED","root extension blocks alternate proposal mode");
    ok(gate(eligible,local,journal,{...old,status:()=>({status:"NO_OBSERVED_REUSE"})}).status==="RECOVERY_EVIDENCE_NOT_RETAINED","prior retirement required");
    ok(gate(eligible,local,journal,old,{load:()=>({genesis:a,steps:[ab]})}).status==="STALE_LIFECYCLE_GRANT","adopted history advanced");
    ok(gate(view(17,[ev(one,15),ev(two,17)])).status==="DELEGATED_CHOICE_CONFLICT","out-of-window alternative freezes");
    ar=openGrantArchive(d("a"),s);
    ok(gate(eligible).status==="DELEGATED_CHOICE_CONFLICT","reopen clean view cannot clear");
    const peer=initializeGrantArchive(d("peer"),s);
    ok(peer.importProof(s.conflict(one,two)).status==="DELEGATED_CHOICE_CONFLICT","portable fork");
    ok(openGrantArchive(d("peer"),s).status().status==="DELEGATED_CHOICE_CONFLICT","portable fork persists");
    const r=initializeGrantArchive(d("reuse"),s);r.observe(one);
    ok(r.observe(cross).status==="LIFECYCLE_KEY_RETIRED","foreign grant same key reuse");
    ok(r.observe(reuse).status==="LIFECYCLE_KEY_RETIRED","retirement monotone");
    const revoked=initializeGrantArchive(d("revoke"),s);revoked.observe(one);
    ok(revoked.revoke(rev).status==="LIFECYCLE_GRANT_REVOKED","root revokes locally");
    ok(openGrantArchive(d("revoke"),s).observe(one).status==="LIFECYCLE_GRANT_REVOKED","revocation survives replay and reopen");
    const bad=initializeGrantArchive(d("bad"),s);fs.writeFileSync(path.join(d("bad"),"state.json"),"{}");
    ok(reject(()=>bad.status()),"corrupt local archive");
    return {status:"PASS",checks,limitations:["symbolic signatures, real POSIX writes","serialized nonrollback local storage; no global revocation"]};
  }finally{fs.rmSync(dir,{recursive:true,force:true})}
}
module.exports={setup,runModel,runStorage};
if(require.main===module){
 const crypto=require("node:crypto"),{createProtocol}=require("../qpvm/protocol.cjs"),{createWireKit}=require("./compact-wire.cjs"),{createPinKit}=require("./plan-pin.cjs");
 const p=createProtocol(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest()),()=>false),w=createWireKit(p),pins=createPinKit(p,w,()=>false,"PLAN");
 console.log(JSON.stringify(process.argv[2]==="storage"?runStorage(p,w,pins):runModel(p,w,pins),null,2));
}
