"use strict";
const {fixture}=require("./lms-retirement-test.cjs"),{createSyncKit,createForkKit}=require("./lms-sync.cjs");

function runModel(p,wire,pins){
  const f=fixture(p,wire,pins),{reg,ret,rot,trust,a,b,c,ab,bc,one,two,other,same,cross,key,record,entry,step,evidence,h}=f;
  const sync=createSyncKit(p,wire,reg,ret),fork=createForkKit(p,wire,rot),k=key(1),records=[one,two,other,same,cross];
  const checks={algebra:0,codec:0,forks:0};let group="algebra";
  const ok=(v,m)=>{if(!v)throw Error(group+": "+m);checks[group]++},reject=fn=>{try{fn();return false}catch{return true}};
  const eq=wire.same,subsets=Array.from({length:32},(_,mask)=>records.filter((_,i)=>mask&(1<<i))),states=subsets.map(rs=>sync.normalize(k,rs));
  const retired=s=>ret.summarize(k,s.records).status==="LMS_KEY_RETIRED";
  for(let i=0;i<32;i++){
    const s=states[i];
    ok(eq(s,sync.normalize(k,subsets[i].slice().reverse())),"normalization order");
    ok(eq(s,sync.join(k,s,s)),"idempotence");
    ok(retired(s)===(subsets[i].filter(r=>r!==other).length>=2),"sufficient statistic");
  }
  for(let i=0;i<32;i++)for(let j=0;j<32;j++){
    const a=states[i],b=states[j],expected=states[i|j],joined=sync.join(k,a,b);
    ok(eq(joined,expected),"join equals normalized union");
    ok(!retired(a)||retired(joined),"retirement monotone");
    // Since the inventory is for the same authenticated snapshot, the
    // missing records alone suffice for the same join.
    const d=sync.delta(k,a,sync.inventory(k,b));
    ok(eq(sync.join(k,b,sync.normalize(k,d)),expected),"anti-entropy delta");
  }
  // Exhaustive abstract associativity per slot, plus concrete hash record
  // comparisons over a deterministic set of triples.
  let abstract=0;
  const min2=m=>{let result=0,count=0;for(let i=0;i<5;i++)if(m&(1<<i)){result|=1<<i;if(++count===2)break}return result};
  for(let a=0;a<32;a++)for(let b=0;b<32;b++)for(let c=0;c<32;c++){
    const x=min2(min2(a|b)|c),y=min2(a|min2(b|c));ok(x===y&&x===min2(a|b|c),"per-slot min2 associativity");abstract++;
  }
  for(let i=0;i<128;i++){
    const a=states[i%32],b=states[(i*13+7)%32],c=states[(i*19+11)%32];
    ok(eq(sync.join(k,sync.join(k,a,b),c),sync.join(k,a,sync.join(k,b,c))),"concrete associativity");
    ok(eq(sync.join(k,a,b),sync.join(k,b,a)),"concrete commutativity");
  }
  const large=[];
  for(let q=0;q<32;q++)for(let j=0;j<3;j++)large.push(record(k,trust.initial_pin,h(1000+q*3+j),q,j+11));
  const bounded=sync.normalize(k,large);
  ok(bounded.records.length===64&&retired(bounded),"two per slot bound");
  ok(eq(bounded,sync.normalize(k,large.slice().reverse())),"full capacity order");
  ok(reject(()=>sync.normalize(k,Array(129).fill(one))),"input limit");
  ok(reject(()=>sync.checked(k,{...states[1],records:[one,one]})),"noncanonical snapshot");
  ok(reject(()=>sync.join(k,states[1],{...states[2],public_key:key(2)})),"foreign key");
  ok(reject(()=>sync.join(k,states[1],{...states[2],records:[{...two,body:h(999)}]})),"invalid peer record");
  const dishonest={...sync.inventory(k,states[31]),ids:sync.inventory(k,states[31]).ids};
  ok(sync.delta(k,states[31],dishonest).length===0&&retired(states[31]),"inventory cannot reset safety");
  ok(reject(()=>sync.delta(k,states[31],{...dishonest,ids:[h(2),h(1)]})),"inventory order");
  group="codec";
  for(const rs of [[one],[two,one],large.slice(0,8)]){
    const data=sync.packet(k,rs),script=sync.script(k,rs),decoded=sync.decode(k,script);
    ok(data.length===61+1356*rs.length,"wire length");
    ok(eq(sync.normalize(k,decoded),sync.normalize(k,rs)),"packet roundtrip");
    ok(sync.decode(key(2),script)===null,"wrong key");
    ok(sync.decode(k,script+"00")===null,"trailing byte");
    for(const n of [0,2,8,120,script.length-2])ok(sync.decode(k,script.slice(0,n))===null,"truncation");
    const bad=script.slice(0,-2)+(script.endsWith("00")?"01":"00");
    ok(sync.decode(k,bad)===null,"signature mutation");
  }
  ok(reject(()=>sync.packet(k,[]))&&reject(()=>sync.packet(k,large.slice(0,9))),"packet count limits");
  ok(reject(()=>sync.packet(k,[one,one])),"packet duplicates");
  group="forks";
  const d=entry(key(4),14),ad=step(1,a,d,"reuse",evidence),e=entry(key(5),18),be=step(2,b,e,"voluntary");
  ok(fork.compare(trust,a,[],[]).status==="SAME_LINEAGE","genesis equality");
  ok(fork.compare(trust,a,[],[ab]).status==="PEER_EXTENDS_LOCAL","extension");
  ok(fork.compare(trust,a,[ab,bc],[ab]).status==="LOCAL_EXTENDS_PEER","stale peer");
  ok(fork.compare(trust,a,[ab],[step(1,a,b,"reuse",evidence)]).status==="SAME_LINEAGE","same statement different valid signature");
  for(const [x,y,g] of [[[ab],[ad],1],[[ab,bc],[ab,be],2]]){
    const r=fork.compare(trust,a,x,y),s=fork.compare(trust,a,y,x);
    ok(r.status==="LIFECYCLE_FORK"&&r.generation===g,"fork generation");
    ok(fork.validate(trust,a,r.evidence),"public proof valid");
    ok(fork.evidenceId(trust,a,r.evidence)===fork.evidenceId(trust,a,s.evidence),"symmetric identity");
    ok(!fork.validate(trust,a,{...r.evidence,second:r.evidence.first}),"same statement not fork");
    ok(!fork.validate(trust,a,{...r.evidence,second:{...r.evidence.second,signature:a.signature}}),"invalid signature");
    ok(!fork.validate({...trust,initial_pin:h(999)},a,r.evidence),"different root");
  }
  ok(fork.compare(trust,a,[ab],[{...ad,signature:a.signature}]).status==="PEER_HISTORY_REJECTED","invalid peer cannot latch");
  ok(reject(()=>fork.compare(trust,a,[{...ab,signature:a.signature}],[])),"invalid local history fails closed");
  return {status:"PASS",checks:Object.values(checks).reduce((a,b)=>a+b,0),groups:checks,concrete_subsets:32,concrete_pair_cases:1024,abstract_associativity_cases:abstract,concrete_triple_cases:128,max_retained_records_per_key:64,packet_payload_bytes:{one:1417,two:2773,eight:10909},limitations:["symbolic signature oracles for this model; real LMS/SLH tested in separate regtest","verified records only; inventories are hints","fork evidence identifies root-signed incompatible histories, not consensus or misconduct"]};
}

function runStorage(p,wire,pins){
  const fs=require("node:fs"),path=require("node:path"),os=require("node:os"),{initializeHistory,openHistory}=require("./lms-observer.cjs"),{initializeSyncArchive,openSyncArchive,initializeForkJournal,openForkJournal,forkGuard}=require("./lms-sync-store.cjs");
  const f=fixture(p,wire,pins),{reg,ret,rot,trust,a,b,ab,one,two,other,same,cross,key,entry,step,evidence,h,guardFor}=f;
  const sync=createSyncKit(p,wire,reg,ret),fork=createForkKit(p,wire,rot),k=key(1);
  const root=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm11-store-")),dir=n=>path.join(root,n);
  let checks=0;const ok=(v,m)=>{if(!v)throw Error(m);checks++},reject=fn=>{try{fn();return false}catch{return true}};
  try{
    let x=initializeSyncArchive(dir("x"),k,sync,ret),y=initializeSyncArchive(dir("y"),k,sync,ret),z=initializeSyncArchive(dir("z"),k,sync,ret);
    ok(reject(()=>initializeSyncArchive(dir("x"),k,sync,ret)),"no reset");
    ok(x.observe(one).status==="NO_OBSERVED_REUSE"&&y.observe(two).status==="NO_OBSERVED_REUSE","split observation");
    const before=x.inventory();
    ok(x.receivePacket(sync.script(key(2),[f.record(key(2),h(100),h(101),0)])).status==="INVALID_PACKET","other key ignored");
    ok(reject(()=>x.receive([other,{...two,body:h(999)}]))&&wire.same(x.inventory(),before),"atomic rejection");
    const dx=x.delta(y.inventory()),dy=y.delta(x.inventory());
    x.receivePacket(sync.script(k,dy));y.receivePacket(sync.script(k,dx));
    ok(x.status().status==="LMS_KEY_RETIRED"&&y.status().status==="LMS_KEY_RETIRED","merge discovers split reuse");
    ok(wire.same(x.snapshot(),y.snapshot()),"converged summaries");
    x=openSyncArchive(dir("x"),k,sync,ret);y=openSyncArchive(dir("y"),k,sync,ret);
    ok(x.status().status==="LMS_KEY_RETIRED"&&y.status().status==="LMS_KEY_RETIRED","reopen retired");
    ok(!x.merge(sync.normalize(k,[])).changed,"empty peer no reset");
    ok(!x.merge(x.snapshot()).changed,"replay no-op");
    ok(z.importProof(evidence).status==="LMS_KEY_RETIRED","late import");
    z.receive([other,same,cross]);x.merge(z.snapshot());y.merge(x.snapshot());z.merge(y.snapshot());
    ok(wire.same(x.snapshot(),y.snapshot())&&wire.same(x.snapshot(),z.snapshot()),"three-way merge");
    ok(x.status().status==="LMS_KEY_RETIRED"&&ret.validate(evidence,k),"retirement and old proof remain valid");
    ok(reject(()=>openSyncArchive(dir("x"),key(2),sync,ret)),"wrong stored key");
    const corrupt=initializeSyncArchive(dir("bad"),k,sync,ret);fs.writeFileSync(path.join(dir("bad"),"snapshot.json"),"{}");
    ok(reject(()=>corrupt.status()),"corrupt snapshot fails closed");
    let history=initializeHistory(dir("history"),trust,a,rot),journal=initializeForkJournal(dir("journal"),trust,history,fork);
    const base={select:()=>({status:"BASE_SELECTED"}),bind:()=>({status:"BASE_BOUND"})};
    const fresh=initializeSyncArchive(dir("fresh"),b.descriptor.lms_public_key,sync,ret);
    let guarded=forkGuard(journal,base,history);
    ok(guarded.select().status==="BASE_SELECTED","clean journal");
    ok(journal.inspect([ab]).status==="PEER_EXTENDS_LOCAL"&&history.load().head.generation===0,"observed extension not adopted");
    journal=openForkJournal(dir("journal"),trust,history,fork);
    ok(journal.status().observed_generation===1,"observed extension persists");
    const alt=entry(key(4),14),ad=step(1,a,alt,"reuse",evidence);
    ok(journal.inspect([{...ad,signature:a.signature}]).status==="PEER_HISTORY_REJECTED","bad peer ignored");
    const conflict=journal.inspect([ad]);
    ok(conflict.status==="LIFECYCLE_FORK"&&history.load().head.generation===0,"peer-peer fork before adoption");
    history=openHistory(dir("history"),trust,rot);journal=openForkJournal(dir("journal"),trust,history,fork);guarded=forkGuard(journal,base,history);
    ok(guarded.select().status==="LIFECYCLE_FORK"&&guarded.bind().status==="LIFECYCLE_FORK","durable guard latch");
    ok(reject(()=>guarded.append(ab,guardFor(ab,14),fresh,x)),"fork blocks append");
    ok(journal.inspect([]).status==="LIFECYCLE_FORK","stale peer cannot clear");
    const peerHistory=initializeHistory(dir("peer-history"),trust,a,rot),peerJournal=initializeForkJournal(dir("peer-journal"),trust,peerHistory,fork);
    ok(peerJournal.importProof(conflict.evidence).status==="LIFECYCLE_FORK","independent peer imports fork proof");
    ok(openForkJournal(dir("peer-journal"),trust,peerHistory,fork).status().evidence_id===conflict.evidence_id,"fork proof persists");
    const cleanHistory=initializeHistory(dir("clean-history"),trust,a,rot),cleanJournal=initializeForkJournal(dir("clean-journal"),trust,cleanHistory,fork),cleanGuard=forkGuard(cleanJournal,base,cleanHistory);
    ok(cleanGuard.append(ab,guardFor(ab,14),fresh,x).generation===1,"explicitly agreed nonconflicting append");
    ok(cleanJournal.status().observed_generation===1,"local append observed");
    fs.writeFileSync(path.join(dir("journal"),"fork.json"),"{}");
    ok(guarded.select().status==="UNKNOWN_LIFECYCLE","corrupt fork fails closed");
    return {status:"PASS",checks,limitations:["mock signatures; real cryptography in native suite","serialized trusted POSIX filesystem; no disk rollback or global consensus"]};
  }finally{fs.rmSync(root,{recursive:true,force:true})}
}
module.exports={runModel,runStorage};
if(require.main===module){
  const crypto=require("node:crypto"),{createProtocol}=require("../qpvm/protocol.cjs"),{createWireKit}=require("./compact-wire.cjs"),{createPinKit}=require("./plan-pin.cjs");
  const p=createProtocol(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest()),()=>false),w=createWireKit(p),pins=createPinKit(p,w,()=>false,"PLAN");
  console.log(JSON.stringify(process.argv[2]==="storage"?runStorage(p,w,pins):runModel(p,w,pins),null,2));
}
