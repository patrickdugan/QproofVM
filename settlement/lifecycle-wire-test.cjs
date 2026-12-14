"use strict";
const {fixture}=require("./lms-retirement-test.cjs"),{createForkKit}=require("./lms-sync.cjs"),{createCompactForkKit,createFragmentKit,createChoiceKit}=require("./lifecycle-wire.cjs");

function runModel(p,wire,pins){
  const f=fixture(p,wire,pins),{reg,ret,rot,trust,a,b,c,ab,bc,one,two,same,evidence,h,key,entry,step}=f;
  const fork=createForkKit(p,wire,rot),codec=createCompactForkKit(p,wire,reg,ret,rot,fork),frags=createFragmentKit(p,wire,codec.max_bytes),choice=createChoiceKit(p,wire,rot);
  const checks={proof:0,fragments:0,choice:0};let group="proof";
  const ok=(v,m)=>{if(!v)throw Error(group+": "+m);checks[group]++},reject=fn=>{try{fn();return false}catch{return true}};
  const d=entry(key(4),14),ad=step(1,a,d,"reuse",evidence),altProof=ret.proof(key(1),one,same),ad2=step(1,a,d,"reuse",altProof);
  const e=entry(key(5),18),be=step(2,b,e,"voluntary"),v=step(1,a,d,"voluntary");
  const cases=[[[ab],[ad],1,1],[[ab],[ad2],1,2],[[ab],[v],1,1],[[step(1,a,b,"voluntary")],[v],1,0],[[ab,bc],[ab,be],2,1]];
  const measured=[];
  for(const [left,right,generation,pool] of cases){
    const proof=fork.compare(trust,a,left,right).evidence;
    ok(!!proof,"fork evidence");
    const data=codec.encode(trust,a,proof),decoded=codec.decode(trust,a,data);
    ok(data.length===38+(generation+1)*codec.step_bytes+pool*2772,"exact size");
    ok(wire.same(decoded,proof),"exact logical proof roundtrip");
    ok(fork.evidenceId(trust,a,decoded)===fork.evidenceId(trust,a,proof),"same proof identity");
    ok(codec.decode({...trust,initial_pin:h(999)},a,data)===null,"wrong pin");
    ok(codec.decode(trust,a,data.slice(0,-1))===null,"truncation");
    ok(codec.decode(trust,a,p.cat(data,Uint8Array.of(0)))===null,"trailing bytes");
    const badSig=data.slice();badSig[badSig.length-1]^=1;
    ok(codec.decode(trust,a,badSig)===null,"invalid SLH signature");
    const badRef=data.slice();badRef[38+pool*2772+62]=254;
    ok(codec.decode(trust,a,badRef)===null,"bad evidence index");
    measured.push({generation,pool,binary_bytes:data.length,json_bytes:p.canonical(proof).length});
  }
  const proof=fork.compare(trust,a,[ab],[ad]).evidence,data=codec.encode(trust,a,proof);
  group="fragments";
  const bnd=frags.pack(data),scripts=bnd.scripts;
  ok(bnd.count===3&&bnd.total===data.length,"three fragments");
  for(let mask=0;mask<8;mask++){
    const ss=scripts.filter((_,i)=>mask&(1<<i)),r=frags.assemble(bnd.root,ss);
    ok(r.status===(mask===7?"COMPLETE":"INCOMPLETE"),"all availability subsets");
    if(mask===7)ok(wire.same(codec.decode(trust,a,r.data),proof),"full proof after assembly");
  }
  for(const i of [0,1,2]){
    const s=scripts[i],mut=s.slice(0,-2)+(s.endsWith("00")?"01":"00");
    ok(frags.decode(bnd.root,s)?.index===i,"valid fragment");
    ok(frags.decode(bnd.root,mut)===null,"corrupted chunk");
    ok(frags.decode(h(999),s)===null,"other root");
    ok(frags.decode(bnd.root,s+"00")===null,"trailing data");
    const r=frags.assemble(bnd.root,[...scripts,mut,s]);ok(r.status==="COMPLETE"&&r.invalid===1,"duplicates and invalid noise");
  }
  for(const order of [[0,1,2],[0,2,1],[1,0,2],[1,2,0],[2,0,1],[2,1,0]]){
    const r=frags.assemble(bnd.root,order.map(i=>scripts[i]));
    ok(r.status==="COMPLETE"&&r.data.every((v,i)=>v===data[i]),"order independence");
  }
  for(const n of [1,23999,24000,24001,48000,48001]){
    const v=Uint8Array.from({length:n},(_,i)=>i&255),pp=frags.pack(v),r=frags.assemble(pp.root,pp.scripts);
    ok(pp.count===Math.ceil(n/24000)&&r.status==="COMPLETE"&&r.data.every((x,i)=>x===v[i]),"fragment boundary");
  }
  ok(reject(()=>frags.assemble(bnd.root,Array(513).fill(scripts[0]))),"scan limit");
  // A commitment to a complete byte string is not a valid fork proof.
  const corrupt=data.slice();corrupt[corrupt.length-1]^=1;const packed=frags.pack(corrupt);
  ok(frags.assemble(packed.root,packed.scripts).status==="COMPLETE"&&codec.decode(trust,a,corrupt)===null,"transport completeness not semantic validity");
  group="choice";
  const future=entry(key(7),18),approved=step(1,a,future,"reuse",evidence),id=rot.id(approved.statement),wrong=rot.id(ad.statement);
  const ev=(height,d,j=0)=>({height,tx_index:j,vout:0,txid:h(height*8+j),script:choice.script(d)});
  const view=(tip,events)=>({tip_height:tip,complete_from:14,complete_through:tip,events:events.filter(e=>e.height<=tip)});
  // Old settled height=14, successor activation=18, depth=2,
  // admissible publication heights=15..17.
  let timing=0;
  for(let height=14;height<=19;height++)for(let tip=14;tip<=20;tip++){
    const r=choice.select(trust,a,[],approved,id,view(tip,[ev(height,id),ev(15,wrong,1)]));
    const horizon=tip-1,eligible=height>14&&height<=17&&height<=horizon;
    const expected=tip>18?"CHOICE_ACTIVATION_PASSED":eligible?"CHOICE_PUBLISHED":horizon>=17?"CHOICE_WINDOW_EXPIRED":"WAITING_CHOICE";
    ok(r.status===expected,"publication grid "+height+":"+tip+" "+r.status);timing++;
  }
  const accepted=view(16,[ev(15,id)]);
  ok(choice.select(trust,a,[],approved,wrong,accepted).status==="UNKNOWN_CHOICE","wrong local approval");
  ok(choice.select(trust,a,[],approved,id,{...accepted,complete_through:15}).status==="UNKNOWN_CHOICE","incomplete view");
  ok(choice.select(trust,a,[],{...approved,signature:a.signature},id,accepted).status==="UNKNOWN_CHOICE","unsigned choice");
  ok(choice.select(trust,a,[],ab,rot.id(ab.statement),view(14,[])).status==="NO_PUBLICATION_INTERVAL","no feasible window");
  ok(choice.decode(choice.script(id))===id&&choice.decode(choice.script(id)+"00")===null,"marker codec");
  ok(choice.select(trust,a,[],approved,id,view(18,[ev(15,wrong),ev(16,id),ev(17,id)])).height===16,"matching marker earliest, unapproved ignored");
  let calls=0;const history={load:()=>({genesis:a,steps:[]})},guarded={append:()=>{calls++;return {generation:1}}};
  ok(choice.append(trust,history,guarded,approved,{tip_height:16,approved_rotation:id},accepted,{},{}).generation===1&&calls===1,"publication wrapper calls existing guard");
  ok(reject(()=>choice.append(trust,history,guarded,approved,{tip_height:15,approved_rotation:id},accepted,{},{}))&&calls===1,"stale tip cannot append");
  ok(reject(()=>choice.append(trust,history,guarded,approved,{tip_height:16,approved_rotation:id},view(16,[]),{},{}))&&calls===1,"missing marker cannot append");
  const frozen={append:()=>{throw Error("fork")}};
  ok(reject(()=>choice.append(trust,history,frozen,approved,{tip_height:16,approved_rotation:id},accepted,{},{})),"publication cannot bypass frozen guard");
  return {status:"PASS",checks:Object.values(checks).reduce((s,n)=>s+n,0),groups:checks,proof_cases:measured,timing_grid:timing,fragment_count:bnd.count,fragment_payload_bytes:bnd.payloads.reduce((s,x)=>s+x.length,0),marker_bytes:choice.payload(id).length,limitations:["symbolic signature oracles in reference policy; native fixture uses real signatures","fragment roots are transport addresses, not trust anchors","publication marker requires preagreed exact signed choice"]};
}
module.exports={runModel};
if(require.main===module){
  const crypto=require("node:crypto"),{createProtocol}=require("../qpvm/protocol.cjs"),{createWireKit}=require("./compact-wire.cjs"),{createPinKit}=require("./plan-pin.cjs");
  const p=createProtocol(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest()),()=>false),w=createWireKit(p),pins=createPinKit(p,w,()=>false,"PLAN");
  console.log(JSON.stringify(runModel(p,w,pins),null,2));
}
