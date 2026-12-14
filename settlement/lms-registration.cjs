"use strict";

function createLMSRegistration(p,wire,pins,lms,shadowVerify,planContext){
  const C="QPVM/PLAN-LMS-DELEGATION/v1",need=(x,m)=>{if(!x)throw Error(m)},hex=(x,n=32)=>typeof x==="string"&&x.length===2*n&&/^[0-9a-f]+$/.test(x);
  const uint=(x,max=0xffffffff)=>Number.isSafeInteger(x)&&x>=0&&x<=max&&!Object.is(x,-0);
  const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(k=>Object.hasOwn(o,k));
  const scopeKeys=["version","manifest_hash","network","chain_id","epoch","parent","role"];
  const copy=x=>JSON.parse(JSON.stringify(x));
  function scopeValid(s){
    return exact(s,scopeKeys)&&s.version===1&&hex(s.manifest_hash)&&["signet","testnet4"].includes(s.network)&&hex(s.chain_id)&&uint(s.epoch)&&s.epoch>0&&exact(s.parent,["txid","vout"])&&hex(s.parent.txid)&&uint(s.parent.vout)&&s.role==="operator";
  }
  function policyValid(a){return exact(a,["activation_height","window","min_depth"])&&uint(a.activation_height)&&uint(a.window,144)&&a.window>0&&uint(a.min_depth,144)&&a.min_depth>0&&uint(a.activation_height+a.window)}
  const keyValid=x=>hex(x,56)&&x.startsWith("0000000500000004");
  function descriptor(scope,policy,key){
    need(scopeValid(scope)&&policyValid(policy)&&keyValid(key),"delegation schema");
    return {version:1,scope:copy(scope),policy:copy(policy),lms_public_key:key};
  }
  const id=c=>p.objectHash("QPVM/LMS/DELEGATION/v1",c);
  const digest=(cert,sig)=>p.H("QPVM/LMS/BODY/v1",pins.payload(cert,sig));
  const message=(delegation,body)=>{need(hex(delegation)&&hex(body),"registration digests");return p.bytes(p.H("QPVM/LMS/MESSAGE/v1",p.bytes(delegation),p.bytes(body)))};
  function payload(delegation,body,signature){
    need(hex(delegation)&&hex(body)&&hex(signature,1292),"carrier");
    return p.cat(p.bytes("51504c39"),p.bytes(delegation),p.bytes(body),p.bytes(signature));
  }
  function decode(script){
    try{
      const b=wire.unpush(script,1360);need(b.length===1360&&p.hex(b.slice(0,4))==="51504c39","LMS carrier");
      const record={delegation:p.hex(b.slice(4,36)),body:p.hex(b.slice(36,68)),signature:p.hex(b.slice(68))};
      need(wire.push(payload(record.delegation,record.body,record.signature))===script,"canonical");
      return record;
    }catch{return null}
  }
  function validate(local){
    const {scope,policy,public_key,delegation,delegation_signature,delegation_pin}=local;
    need(typeof public_key==="string"&&public_key.length===67&&delegation&&wire.same(descriptor(scope,policy,delegation.lms_public_key),delegation),"local scope/policy");
    need(hex(delegation_pin)&&id(delegation)===delegation_pin,"pinned delegation");
    need(shadowVerify(delegation,delegation_signature,public_key,C),"delegation signature");
    return delegation;
  }
  function select(local,view){
    try{
      const c=validate(local),{activation_height,window,min_depth}=c.policy,end=activation_height+window;
      need(view&&uint(view.tip_height)&&view.tip_height>=activation_height&&view.complete_from===activation_height&&view.complete_through===view.tip_height&&Array.isArray(view.events),"complete canonical view");
      const horizon=view.tip_height-min_depth+1;
      if(horizon<end)return {status:"REGISTRATION_UNSETTLED",end,horizon};
      const events=view.events.map(e=>{
        need(e&&uint(e.height)&&e.height>=activation_height&&e.height<=view.tip_height&&uint(e.tx_index)&&uint(e.vout)&&hex(e.txid)&&typeof e.script==="string","local event");return e;
      }).filter(e=>e.height>activation_height&&e.height<=end).sort((a,b)=>a.height-b.height||a.tx_index-b.tx_index||a.vout-b.vout);
      const seen=new Set(),slots=new Map();let attempts=0,first=null;
      for(const e of events){
        const r=decode(e.script);if(!r||r.delegation!==local.delegation_pin||seen.has(e.script))continue;
        seen.add(e.script);
        if(++attempts>128)return {status:"REGISTRATION_BUDGET_EXCEEDED",end,horizon};
        const sig=p.bytes(r.signature),slot=lms.slot(sig);
        if(!uint(slot,31)||!lms.verify(p.bytes(c.lms_public_key),message(r.delegation,r.body),sig))continue;
        const rec={...r,slot,height:e.height,txid:e.txid,vout:e.vout};
        // Even a different valid signature on the same message is reuse.
        // Exact retransmission is deduped. Never choose a reused-key outcome.
        if(slots.has(slot))return {status:"LMS_REUSE_DETECTED",end,horizon,slot,first:slots.get(slot),second:rec,attempts};
        slots.set(slot,rec);if(first===null)first=rec;
      }
      return first?{status:"LMS_SELECTED",end,horizon,delegation_pin:local.delegation_pin,selected:first,valid_slots:slots.size,attempts}:{status:"NO_REGISTRATION",end,horizon,attempts};
    }catch(e){return {status:"UNKNOWN_REGISTRATION_VIEW",reason:e.message}}
  }
  function bind(selected,local,bindingLocal,bundle,q){
    if(selected.status!=="LMS_SELECTED")return {status:selected.status};
    if(bundle==null)return {status:"LMS_DATA_REQUIRED",digest:selected.selected.body};
    try{
      const c=validate(local),r=selected.selected;
      need(selected.delegation_pin===id(c)&&r.delegation===id(c)&&lms.verify(p.bytes(c.lms_public_key),message(r.delegation,r.body),p.bytes(r.signature)),"selected LMS authorization");
      const cert=bundle.plan_certificate,sig=bundle.plan_signature;
      need(wire.same(pins.scopeOf(cert),c.scope),"body scope");
      need(digest(cert,sig)===r.body,"exact signed body");
      need(shadowVerify(cert,sig,local.public_key,planContext),"body SLH signature");
      const pin=p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",cert);
      q.checkedPlan({...bindingLocal,plan_pin:pin},bundle.plan,bundle.mapping,cert,sig);
      return {status:"LMS_BOUND",pin,digest:r.body};
    }catch(e){return {status:"LMS_REJECTED",digest:selected.selected.body,reason:e.message}}
  }
  return {C,descriptor,id,digest,message,payload,script:(d,b,s)=>wire.push(payload(d,b,s)),decode,select,bind};
}

function runRegistrationTests(p,wire,pins,make){
  let checks=0;const ok=(x,m)=>{if(!x)throw Error(m);checks++};
  const h=x=>x.toString(16).padStart(64,"0"),scope={version:1,manifest_hash:h(1),network:"signet",chain_id:h(2),epoch:1,parent:{txid:h(3),vout:0},role:"operator"},policy={activation_height:10,window:3,min_depth:2},public_key="A".repeat(67),key="0000000500000004"+"ab".repeat(48);
  const a={...scope,plan_hash:h(4),funding_txid:h(5),mapping_hash:h(6)},b={...a,plan_hash:h(7)},sa="A".repeat(22784),sb="B".repeat(22784),ds="C".repeat(22784);
  let delegation=null;
  const oracle=(c,s,pk,ctx)=>pk===public_key&&(ctx==="QPVM/PLAN-LMS-DELEGATION/v1"&&s===ds&&delegation&&wire.same(c,delegation)||ctx==="PLAN"&&(wire.same(c,a)&&s===sa||wire.same(c,b)&&s===sb));
  const valid=new Set(),fake={slot:s=>s[3],verify:(pk,m,s)=>p.hex(pk)===key&&valid.has(p.hex(m)+":"+p.hex(s))};
  const t=make(p,wire,pins,fake,oracle,"PLAN");
  delegation=t.descriptor(scope,policy,key);const pin=t.id(delegation);
  const local={scope,policy,public_key,delegation,delegation_signature:ds,delegation_pin:pin};
  const da=t.digest(a,sa),db=t.digest(b,sb);
  function auth(d,q,marker=1){
    const s=new Uint8Array(1292);s[3]=q;s[8]=marker;const sig=p.hex(s);
    valid.add(p.hex(t.message(pin,d))+":"+sig);return sig;
  }
  const as=auth(da,0),bs=auth(db,1),reuse=auth(db,0,2),sameBodyReuse=auth(da,0,3);
  const ev=(height,d,s,j=0,dp=pin)=>({height,tx_index:j,vout:0,txid:h(height*8+j),script:t.script(dp,d,s)});
  const view=(tip,events)=>({tip_height:tip,complete_from:10,complete_through:tip,events:events.filter(e=>e.height<=tip)});
  const rr=t.decode(t.script(pin,da,as));ok(wire.same(rr,{delegation:pin,body:da,signature:as}),"codec");
  ok(t.decode(t.script(pin,da,as)+"00")===null,"trailing");
  let timing=0;
  for(let ah=10;ah<=15;ah++)for(let bh=10;bh<=15;bh++)for(let tip=10;tip<=17;tip++){
    const r=t.select(local,view(tip,[ev(ah,da,as),ev(bh,db,bs,1)]));timing++;
    if(tip-1<13)ok(r.status==="REGISTRATION_UNSETTLED","settlement");
    else{const good=[[ah,0,da],[bh,1,db]].filter(([h])=>h>10&&h<=13).sort((x,y)=>x[0]-y[0]||x[1]-y[1]);
      ok(good.length?r.status==="LMS_SELECTED"&&r.selected.body===good[0][2]:r.status==="NO_REGISTRATION","canonical order")}
  }
  const chain=view(15,[ev(11,h(999),as),ev(12,da,as),ev(13,db,bs),ev(13,da,as,1)]);
  const chosen=t.select(local,chain);
  ok(chosen.status==="LMS_SELECTED"&&chosen.selected.body===da&&chosen.valid_slots===2&&chosen.attempts===3,"invalid signature ignored; exact duplicate deduped");
  for(const [body,s] of [[db,reuse],[da,sameBodyReuse]])ok(t.select(local,view(15,[ev(11,da,as),ev(12,body,s)])).status==="LMS_REUSE_DETECTED","two valid nonidentical signatures at one slot");
  ok(t.select(local,view(15,[ev(11,da,as),ev(14,db,reuse)])).status==="LMS_SELECTED","out-of-window evidence not selection input");
  ok(t.select(local,view(15,[ev(12,da,as,0,h(999))])).status==="NO_REGISTRATION","cross-delegation replay");
  ok(t.select({...local,policy:{...policy,window:4}},chain).status==="UNKNOWN_REGISTRATION_VIEW","policy substitution");
  ok(t.select({...local,delegation_pin:h(999)},chain).status==="UNKNOWN_REGISTRATION_VIEW","pin substitution");
  ok(t.select({...local,delegation_signature:sa},chain).status==="UNKNOWN_REGISTRATION_VIEW","wrong SLH context");
  ok(t.select(local,{...chain,complete_through:14}).status==="UNKNOWN_REGISTRATION_VIEW","incomplete scan");
  ok(t.bind(chosen,local,{},null,{}).status==="LMS_DATA_REQUIRED","withheld first");
  ok(t.bind(chosen,local,{}, {plan_certificate:b,plan_signature:sb},{}).status==="LMS_REJECTED","no fallback");
  ok(t.bind(chosen,local,{}, {plan_certificate:a,plan_signature:sa,plan:{},mapping:[]},{checkedPlan:()=>true}).status==="LMS_BOUND","verified-input funding gate");
  const spam=Array.from({length:129},(_,i)=>ev(12,h(1000+i),as,i));
  ok(t.select(local,view(15,spam)).status==="REGISTRATION_BUDGET_EXCEEDED","fail closed budget");
  return {status:"PASS",checks,timing_grid_cases:timing,carrier_bytes:t.payload(pin,da,as).length,limitations:["mock registration signature oracle; RFC vector and real native fixture are separate","local prior delegation agreement required","visible same-slot reuse fails closed; hidden or out-of-window reuse is not detected by selection","no native payout guarantee"]};
}

module.exports={createLMSRegistration,runRegistrationTests};
if(require.main===module){
 const crypto=require("node:crypto"),{createProtocol}=require("../qpvm/protocol.cjs"),{createWireKit}=require("./compact-wire.cjs"),{createPinKit}=require("./plan-pin.cjs");
 const p=createProtocol(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest()),()=>false),w=createWireKit(p),pins=createPinKit(p,w,()=>false,"PLAN");
 console.log(JSON.stringify(runRegistrationTests(p,w,pins,createLMSRegistration),null,2));
}
