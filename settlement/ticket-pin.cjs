"use strict";

function createTicketKit(p,wire,pins,shadowVerify,planContext){
  const C="QPVM/PLAN-ALLOWLIST/v1",need=(x,m)=>{if(!x)throw Error(m)},hex=x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
  const uint=(x,max=0xffffffff)=>Number.isSafeInteger(x)&&x>=0&&x<=max&&!Object.is(x,-0);
  const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(k=>Object.hasOwn(o,k));
  const byte=(...a)=>Uint8Array.of(...a),bytes=p.bytes,cat=p.cat,le2=x=>byte(x&255,x>>>8);
  const leaf=(index,digest)=>p.H("QPVM/TICKET/LEAF/v1",le2(index),bytes(digest));
  const pad=index=>p.H("QPVM/TICKET/PAD/v1",le2(index));
  const node=(a,b)=>p.H("QPVM/TICKET/NODE/v1",bytes(a),bytes(b));
  const wrap=(count,top)=>p.H("QPVM/TICKET/ROOT/v1",le2(count),bytes(top));
  const digest=(certificate,signature)=>p.H("QPVM/TICKET/BODY/v1",pins.payload(certificate,signature));
  const scopeFields=["version","manifest_hash","network","chain_id","epoch","parent","role"];
  function scopeValid(s){
    return exact(s,scopeFields)&&s.version===1&&hex(s.manifest_hash)&&["signet","testnet4"].includes(s.network)&&hex(s.chain_id)&&uint(s.epoch)&&s.epoch>0&&exact(s.parent,["txid","vout"])&&hex(s.parent.txid)&&uint(s.parent.vout)&&s.role==="operator";
  }
  function policyValid(a){return exact(a,["activation_height","window","min_depth"])&&uint(a.activation_height)&&uint(a.window,144)&&a.window>0&&uint(a.min_depth,144)&&a.min_depth>0&&uint(a.activation_height+a.window);}
  function tree(digests){
    need(Array.isArray(digests)&&digests.length>=1&&digests.length<=256&&Object.keys(digests).length===digests.length&&Array.from({length:digests.length},(_,i)=>hex(digests[i])).every(Boolean),"candidate digests");
    const sorted=digests.slice().sort();need(new Set(sorted).size===sorted.length,"duplicate digest");
    const count=sorted.length,width=2**Math.ceil(Math.log2(count)),levels=[Array.from({length:width},(_,i)=>i<count?leaf(i,sorted[i]):pad(i))];
    while(levels.at(-1).length>1){const l=levels.at(-1);levels.push(Array.from({length:l.length/2},(_,i)=>node(l[2*i],l[2*i+1])))}
    return {count,root:wrap(count,levels.at(-1)[0]),proof(d){
      let i=sorted.indexOf(d);need(i>=0,"not allowlisted");const index=i,branch=[];
      for(let l=0;l<levels.length-1;l++){branch.push(levels[l][i^1]);i>>=1}
      return {digest:d,index,branch};
    }};
  }
  function certificate(scope,policy,t){
    need(scopeValid(scope)&&policyValid(policy)&&t&&uint(t.count,256)&&t.count>0&&hex(t.root),"delegation certificate");
    return {version:1,scope:JSON.parse(JSON.stringify(scope)),policy:JSON.parse(JSON.stringify(policy)),count:t.count,root:t.root};
  }
  const id=c=>p.objectHash("QPVM/TICKET/DELEGATION/v1",c);
  function membership(c,proof){
    try{
      need(exact(proof,["digest","index","branch"])&&hex(proof.digest)&&uint(proof.index,c.count-1)&&Array.isArray(proof.branch)&&proof.branch.length===Math.ceil(Math.log2(c.count))&&Object.keys(proof.branch).length===proof.branch.length&&Array.from({length:proof.branch.length},(_,i)=>hex(proof.branch[i])).every(Boolean),"membership proof");
      let x=leaf(proof.index,proof.digest),i=proof.index;
      for(const b of proof.branch){x=i&1?node(b,x):node(x,b);i>>=1}
      return wrap(c.count,x)===c.root;
    }catch{return false}
  }
  function payload(delegation,proof){
    need(hex(delegation)&&exact(proof,["digest","index","branch"])&&hex(proof.digest)&&uint(proof.index,255)&&Array.isArray(proof.branch)&&proof.branch.length<=8&&Object.keys(proof.branch).length===proof.branch.length&&Array.from({length:proof.branch.length},(_,i)=>hex(proof.branch[i])).every(Boolean),"ticket record");
    return cat(bytes("51505438"),bytes(delegation),bytes(proof.digest),byte(proof.index),...proof.branch.map(bytes));
  }
  function decode(script){
    try{
      const b=wire.unpush(script,325);need(b.length>=69&&(b.length-69)%32===0&&p.hex(b.slice(0,4))==="51505438","ticket format");
      const record={delegation:p.hex(b.slice(4,36)),proof:{digest:p.hex(b.slice(36,68)),index:b[68],branch:Array.from({length:(b.length-69)/32},(_,i)=>p.hex(b.slice(69+32*i,101+32*i)))}};
      need(wire.push(payload(record.delegation,record.proof))===script,"canonical ticket");
      return record;
    }catch{return null}
  }
  function validateLocal(local){
    const {scope,policy,public_key,delegation,delegation_signature,delegation_pin}=local;
    need(scopeValid(scope)&&policyValid(policy)&&typeof public_key==="string"&&public_key.length===67,"local authenticated scope/policy");
    need(exact(delegation,["version","scope","policy","count","root"])&&delegation.version===1&&wire.same(delegation.scope,scope)&&wire.same(delegation.policy,policy)&&uint(delegation.count,256)&&delegation.count>0&&hex(delegation.root),"delegation fields");
    need(hex(delegation_pin)&&id(delegation)===delegation_pin,"local delegation pin");
    need(shadowVerify(delegation,delegation_signature,public_key,C),"delegation signature");
    return delegation;
  }
  // The delegation pin and policy MUST be established before activation.
  // A complete chain view is a local trust boundary.
  function select(local,view){
    try{
      const c=validateLocal(local),{activation_height,window,min_depth}=c.policy,end=activation_height+window;
      need(view&&uint(view.tip_height)&&view.tip_height>=activation_height&&view.complete_from===activation_height&&view.complete_through===view.tip_height&&Array.isArray(view.events),"complete canonical view");
      const horizon=view.tip_height-min_depth+1;
      if(horizon<end)return {status:"REGISTRATION_UNSETTLED",end,horizon};
      const events=view.events.map(e=>{
        need(e&&uint(e.height)&&e.height>=activation_height&&e.height<=view.tip_height&&uint(e.tx_index)&&uint(e.vout)&&hex(e.txid)&&typeof e.script==="string","local event");return e;
      }).filter(e=>e.height>activation_height&&e.height<=end).sort((a,b)=>a.height-b.height||a.tx_index-b.tx_index||a.vout-b.vout);
      const valid=new Map(),seen=new Set();let proof_attempts=0;
      for(const e of events){
        const r=decode(e.script);if(!r||r.delegation!==local.delegation_pin)continue;
        if(seen.has(e.script))continue;seen.add(e.script);proof_attempts++;
        if(!membership(c,r.proof))continue;
        if(!valid.has(r.proof.digest))valid.set(r.proof.digest,{digest:r.proof.digest,index:r.proof.index,height:e.height,txid:e.txid,vout:e.vout});
      }
      const all=[...valid.values()];
      return all.length?{status:"TICKET_SELECTED",end,horizon,delegation_pin:local.delegation_pin,selected:all[0],distinct_valid:all.length,proof_attempts,delegation_signature_checks:1}:{status:"NO_REGISTRATION",end,horizon,proof_attempts,delegation_signature_checks:1};
    }catch(e){return {status:"UNKNOWN_REGISTRATION_VIEW",reason:e.message}}
  }
  // `selected` is a local select() result for the same stable canonical view,
  // not an untrusted wire object. Never persist acceptance across a reorg.
  function bind(selected,local,bindingLocal,bundle,q){
    if(selected.status!=="TICKET_SELECTED")return {status:selected.status};
    if(bundle==null)return {status:"TICKET_DATA_REQUIRED",digest:selected.selected.digest};
    try{
      const c=validateLocal(local);
      need(selected.delegation_pin===id(c),"selected delegation");
      const cert=bundle.plan_certificate,sig=bundle.plan_signature;
      need(wire.same(pins.scopeOf(cert),c.scope),"plan scope");
      need(digest(cert,sig)===selected.selected.digest,"selected signed body digest");
      need(shadowVerify(cert,sig,local.public_key,planContext),"plan certificate signature");
      const pin=p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",cert);
      q.checkedPlan({...bindingLocal,plan_pin:pin},bundle.plan,bundle.mapping,cert,sig);
      return {status:"TICKET_BOUND",pin,digest:selected.selected.digest};
    }catch(e){return {status:"TICKET_REJECTED",digest:selected.selected.digest,reason:e.message}}
  }
  return {C,digest,tree,certificate,id,membership,payload,script:(d,r)=>wire.push(payload(d,r)),decode,select,bind};
}

function nakedSelection(ordered,knownValid,failClosed){
  for(const digest of ordered){
    if(knownValid.has(digest))return {status:"SELECTED",digest};
    if(failClosed)return {status:"UNRESOLVED",digest};
  }
  return {status:"NONE"};
}

function runTicketTests(p,wire,pins,make){
  let checks=0,proofCases=0;const ok=(x,m)=>{if(!x)throw Error(m);checks++};
  const h=x=>x.toString(16).padStart(64,"0"),scope={version:1,manifest_hash:h(1),network:"signet",chain_id:h(2),epoch:1,parent:{txid:h(3),vout:0},role:"operator"},policy={activation_height:10,window:3,min_depth:2},public_key="A".repeat(67);
  const a={...scope,plan_hash:h(4),funding_txid:h(5),mapping_hash:h(6)},b={...a,plan_hash:h(7)},sa="A".repeat(22784),sb="B".repeat(22784),delegationSig="C".repeat(22784);
  let authorized=null;
  const t=make(p,wire,pins,(c,s,key,ctx)=>key===public_key&&(ctx==="QPVM/PLAN-ALLOWLIST/v1"&&s===delegationSig&&authorized&&wire.same(c,authorized)||ctx==="PLAN"&&(wire.same(c,a)&&s===sa||wire.same(c,b)&&s===sb)),"PLAN");
  for(const n of [...Array.from({length:32},(_,i)=>i+1),33,63,64,65,127,128,129,255,256]){
    const ds=Array.from({length:n},(_,i)=>h(i+1)),tt=t.tree(ds);
    ok(t.tree(ds.slice().reverse()).root===tt.root,"order invariant");
    const c=t.certificate(scope,policy,tt);
    const sample=n<=32?ds:[ds[0],ds[Math.floor(n/2)],ds.at(-1)];
    for(const d of sample){
      const pr=tt.proof(d),s=t.script(t.id(c),pr);
      ok(t.membership(c,pr),"membership");
      ok(wire.same(t.decode(s),{delegation:t.id(c),proof:pr}),"ticket roundtrip");
      ok(!t.membership(c,{...pr,digest:h(999)}),"digest binding");
      ok(!t.membership(c,{...pr,index:n}),"padding index");
      if(pr.branch.length){const bad={...pr,branch:pr.branch.slice()};bad.branch[0]=h(999);ok(!t.membership(c,bad),"sibling binding")}
      ok(t.decode(s+"00")===null,"trailing bytes");proofCases++;
    }
  }
  const da=t.digest(a,sa),db=t.digest(b,sb),tt=t.tree([da,db]);authorized=t.certificate(scope,policy,tt);
  const local={scope,policy,public_key,delegation:authorized,delegation_signature:delegationSig,delegation_pin:t.id(authorized)};
  const ea=tt.proof(da),eb=tt.proof(db),noise={...ea,digest:h(999)};
  const event=(height,proof,j=0,delegation=local.delegation_pin)=>({height,tx_index:j,vout:0,txid:h(height*8+j),script:t.script(delegation,proof)});
  const view=(tip,events)=>({tip_height:tip,complete_from:10,complete_through:tip,events:events.filter(e=>e.height<=tip)});
  let timing=0;
  for(let ah=10;ah<=15;ah++)for(let bh=10;bh<=15;bh++)for(let tip=10;tip<=17;tip++){
    const r=t.select(local,view(tip,[event(ah,ea),event(bh,eb,1)]));timing++;
    if(tip-1<13)ok(r.status==="REGISTRATION_UNSETTLED","settlement");
    else{
      const good=[[ah,0,da],[bh,1,db]].filter(([h])=>h>10&&h<=13).sort((x,y)=>x[0]-y[0]||x[1]-y[1]);
      ok(good.length?r.status==="TICKET_SELECTED"&&r.selected.digest===good[0][2]:r.status==="NO_REGISTRATION","earliest member");
    }
  }
  const chain=view(15,[event(11,noise),event(12,ea),event(13,eb),event(13,ea,1)]);
  const chosen=t.select(local,chain);ok(chosen.status==="TICKET_SELECTED"&&chosen.selected.digest===da&&chosen.distinct_valid===2&&chosen.proof_attempts===3,"noise ignored and duplicate deduped");
  ok(t.bind(chosen,local,{},null,{}).status==="TICKET_DATA_REQUIRED","withheld first body");
  ok(t.bind(chosen,local,{}, {plan_certificate:b,plan_signature:sb},{}).status==="TICKET_REJECTED","no fallback");
  ok(t.bind(chosen,local,{}, {plan_certificate:a,plan_signature:sb},{}).status==="TICKET_REJECTED","exact signature bytes bound");
  const accepted=t.bind(chosen,local,{}, {plan_certificate:a,plan_signature:sa,plan:{},mapping:[]},{checkedPlan:()=>true});
  ok(accepted.status==="TICKET_BOUND","verified-input plan gate");
  ok(t.select({...local,delegation_pin:h(999)},chain).status==="UNKNOWN_REGISTRATION_VIEW","wrong root pin");
  ok(t.select({...local,policy:{...policy,window:4}},chain).status==="UNKNOWN_REGISTRATION_VIEW","policy substitution");
  ok(t.select({...local,scope:{...scope,epoch:2}},chain).status==="UNKNOWN_REGISTRATION_VIEW","epoch substitution");
  ok(t.select({...local,delegation_signature:sa},chain).status==="UNKNOWN_REGISTRATION_VIEW","signature context");
  ok(t.select(local,{...chain,complete_through:14}).status==="UNKNOWN_REGISTRATION_VIEW","incomplete scan");
  ok(t.select(local,view(15,[event(12,ea,0,h(999))])).status==="NO_REGISTRATION","cross-delegation replay");
  const order=[da,db];
  ok(nakedSelection(order,new Set([da,db]),false).digest===da&&nakedSelection(order,new Set([db]),false).digest===db,"naked commitment split view");
  ok(nakedSelection([h(999),db],new Set([db]),true).status==="UNRESOLVED","naked commitment fail-closed liveness");
  return {status:"PASS",checks,proof_cases:proofCases,timing_grid_cases:timing,max_members:256,single_member_payload_bytes:69,two_member_payload_bytes:t.payload(local.delegation_pin,ea).length,max_payload_bytes:325,full_signed_body_payload_bytes:pins.payload(a,sa).length,limitations:["reference uses mock signature oracle","pre-agreed signed allowlist and policy required","finite preauthorized bodies, no open-ended delegation","ticket authentication is client-side; underlying body may be withheld","no native payout guarantee"]};
}

module.exports={createTicketKit,nakedSelection,runTicketTests};
if(require.main===module){
 const crypto=require("node:crypto"),{createProtocol}=require("../qpvm/protocol.cjs"),{createWireKit}=require("./compact-wire.cjs"),{createPinKit}=require("./plan-pin.cjs");
 const p=createProtocol(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest()),()=>false),w=createWireKit(p),pins=createPinKit(p,w,()=>false,"PLAN");
 console.log(JSON.stringify(runTicketTests(p,w,pins,createTicketKit),null,2));
}
