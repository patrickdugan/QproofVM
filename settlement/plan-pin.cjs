"use strict";

function createPinKit(p,wire,shadowVerify,planContext){
  const U=Uint8Array,need=(v,m)=>{if(!v)throw Error(m)},hex=(v,n=32)=>typeof v==="string"&&v.length===n*2&&/^[0-9a-f]+$/.test(v);
  const uint=(v,max=0xffffffff)=>Number.isSafeInteger(v)&&v>=0&&v<=max&&!Object.is(v,-0);
  const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(x=>Object.hasOwn(o,x));
  const cat=p.cat,bytes=p.bytes,byte=(...x)=>U.of(...x),le=x=>byte(x&255,x>>>8&255,x>>>16&255,x>>>24);
  const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  function from64(s){
    need(typeof s==="string"&&s.length===22784&&/^[A-Za-z0-9_-]+$/.test(s),"SLH signature");
    const b=new U(17088);let j=0;
    for(let i=0;i<s.length;i+=4){const x=(alphabet.indexOf(s[i])<<18)|(alphabet.indexOf(s[i+1])<<12)|(alphabet.indexOf(s[i+2])<<6)|alphabet.indexOf(s[i+3]);b[j++]=x>>16;b[j++]=x>>8;b[j++]=x}
    return b;
  }
  function to64(b){
    need(b.length===17088,"signature length");let s="";
    for(let i=0;i<b.length;i+=3){const x=b[i]*65536+b[i+1]*256+b[i+2];s+=alphabet[x>>>18]+alphabet[x>>>12&63]+alphabet[x>>>6&63]+alphabet[x&63]}
    return s;
  }
  const fields=["version","manifest_hash","network","chain_id","epoch","parent","role","plan_hash","funding_txid","mapping_hash"];
  function validCert(c){
    return exact(c,fields)&&c.version===1&&hex(c.manifest_hash)&&["signet","testnet4"].includes(c.network)&&hex(c.chain_id)&&uint(c.epoch)&&c.epoch>0&&exact(c.parent,["txid","vout"])&&hex(c.parent.txid)&&uint(c.parent.vout)&&c.role==="operator"&&hex(c.plan_hash)&&hex(c.funding_txid)&&hex(c.mapping_hash);
  }
  function payload(c,sig){
    need(validCert(c),"certificate schema");
    return cat(bytes("51505037"),byte(c.network==="signet"?1:2),bytes(c.manifest_hash),bytes(c.chain_id),le(c.epoch),bytes(c.parent.txid),le(c.parent.vout),bytes(c.plan_hash),bytes(c.funding_txid),bytes(c.mapping_hash),from64(sig));
  }
  function decode(script){
    try{
      const b=wire.unpush(script,18000);need(b.length===17293&&p.hex(b.slice(0,4))==="51505037","pin format");
      let i=4;
      const take=n=>{const x=b.slice(i,i+n);i+=n;return x},h=()=>p.hex(take(32)),u=()=>{const x=take(4);return x[0]+256*x[1]+65536*x[2]+16777216*x[3]};
      const network=take(1)[0];need(network===1||network===2,"network");
      const certificate={version:1,network:network===1?"signet":"testnet4",manifest_hash:h(),chain_id:h(),epoch:u(),parent:{txid:h(),vout:u()},role:"operator",plan_hash:h(),funding_txid:h(),mapping_hash:h()};
      const signature=to64(take(17088));
      need(i===b.length&&wire.push(payload(certificate,signature))===script,"canonical registration");
      return {certificate,signature};
    }catch{return null}
  }
  const scopeKeys=["version","manifest_hash","network","chain_id","epoch","parent","role"];
  const scopeOf=c=>Object.fromEntries(scopeKeys.map(k=>[k,c[k]]));
  // This scope and the activation/window policy are established locally from
  // the authenticated manifest/prior state. They are not chosen by a relay.
  // The local reader provides a complete canonical scan including empty blocks.
  function select(local,view){
    try{
      const {scope,public_key,activation_height,window,min_depth}=local;
      need(exact(scope,scopeKeys)&&validCert({...scope,plan_hash:"00".repeat(32),funding_txid:"00".repeat(32),mapping_hash:"00".repeat(32)})&&typeof public_key==="string"&&public_key.length===67,"local scope");
      need(uint(activation_height)&&uint(window,144)&&window>0&&uint(min_depth,144)&&min_depth>0,"local policy");
      const end=activation_height+window;
      need(uint(end)&&view&&uint(view.tip_height)&&view.complete_from===activation_height&&view.complete_through===view.tip_height&&view.tip_height>=activation_height&&Array.isArray(view.events),"complete canonical view");
      const horizon=view.tip_height-min_depth+1;
      if(horizon<end)return {status:"REGISTRATION_UNSETTLED",end,horizon};
      const events=view.events.map(e=>{
        need(e&&uint(e.height)&&e.height>=activation_height&&e.height<=view.tip_height&&uint(e.tx_index)&&uint(e.vout)&&hex(e.txid)&&typeof e.script==="string","local event");
        return e;
      }).filter(e=>e.height>activation_height&&e.height<=end).sort((a,b)=>a.height-b.height||a.tx_index-b.tx_index||a.vout-b.vout);
      const seen=new Map(),valid=new Map();let attempts=0;
      for(const e of events){
        const r=decode(e.script);if(!r||!wire.same(scopeOf(r.certificate),scope))continue;
        const key=p.objectHash("QPVM/PIN/CANDIDATE/v1",r);
        if(seen.has(key))continue;
        // A bounded client must fail closed rather than omit earlier records.
        if(++attempts>128)return {status:"REGISTRATION_BUDGET_EXCEEDED",end,horizon};
        const good=shadowVerify(r.certificate,r.signature,public_key,planContext);seen.set(key,good);
        if(!good)continue;
        const pin=p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",r.certificate);
        if(!valid.has(pin))valid.set(pin,{pin,certificate:r.certificate,signature:r.signature,height:e.height,txid:e.txid,vout:e.vout});
      }
      const all=[...valid.values()];
      return all.length?{status:"PIN_SELECTED",end,horizon,selected:all[0],distinct_valid:all.length,signature_attempts:attempts}:{status:"NO_REGISTRATION",end,horizon,signature_attempts:attempts};
    }catch(e){return {status:"UNKNOWN_REGISTRATION_VIEW",reason:e.message}}
  }
  function bind(selected,local,bundle,q){
    if(selected.status!=="PIN_SELECTED")return {status:selected.status};
    if(bundle==null)return {status:"PINNED_DATA_REQUIRED",pin:selected.selected.pin};
    try{
      const {pin,certificate,signature}=selected.selected;
      need(wire.same(bundle.plan_certificate,certificate),"selected certificate mismatch");
      // Require the actually published signature for reproducibility, not a
      // second signature or a later candidate. q checks real plan/funding.
      need(bundle.plan_signature===signature,"selected signature mismatch");
      q.checkedPlan({...local,plan_pin:pin},bundle.plan,bundle.mapping,certificate,signature);
      return {status:"PIN_BOUND",pin};
    }catch(e){return {status:"PINNED_PLAN_REJECTED",pin:selected.selected.pin,reason:e.message}}
  }
  return {payload,script:(c,s)=>wire.push(payload(c,s)),decode,select,bind,scopeOf};
}

function runPinTests(p,wire,make){
  let checks=0;const ok=(v,m)=>{if(!v)throw Error(m);checks++};
  const h=n=>n.toString(16).padStart(64,"0"),scope={version:1,manifest_hash:h(1),network:"signet",chain_id:h(2),epoch:1,parent:{txid:h(3),vout:0},role:"operator"},public_key="A".repeat(67);
  const a={...scope,plan_hash:h(4),funding_txid:h(5),mapping_hash:h(6)},b={...a,plan_hash:h(7)};
  const sa="A".repeat(22784),sb="B".repeat(22784);
  const kit=make(p,wire,(c,s,key,ctx)=>key===public_key&&ctx==="PLAN"&&(wire.same(c,a)&&s===sa||wire.same(c,b)&&s===sb),"PLAN");
  const local={scope,public_key,activation_height:10,window:3,min_depth:2};
  const event=(height,c,s,j=0)=>({height,tx_index:j,vout:0,txid:h(height*8+j),script:kit.script(c,s)});
  const view=(tip,events)=>({tip_height:tip,complete_from:10,complete_through:tip,events:events.filter(e=>e.height<=tip)});
  for(const [c,s] of [[a,sa],[b,sb]]){
    ok(wire.same(kit.decode(kit.script(c,s)),{certificate:c,signature:s}),"roundtrip");
    ok(kit.decode(kit.script(c,s)+"00")===null,"trailing bytes");
  }
  for(let ah=10;ah<=15;ah++)for(let bh=10;bh<=15;bh++)for(let tip=10;tip<=17;tip++){
    const r=kit.select(local,view(tip,[event(ah,a,sa),event(bh,b,sb,1)]));
    if(tip-1<13)ok(r.status==="REGISTRATION_UNSETTLED","settlement window");
    else{
      const good=[[ah,0,a],[bh,1,b]].filter(([h])=>h>10&&h<=13).sort((x,y)=>x[0]-y[0]||x[1]-y[1]);
      ok(good.length?r.status==="PIN_SELECTED"&&wire.same(r.selected.certificate,good[0][2]):r.status==="NO_REGISTRATION","canonical earliest");
    }
  }
  const r=kit.select(local,view(15,[event(11,a,sb),event(12,b,sb),event(13,b,sb,1),event(13,a,sa,2)]));
  ok(r.status==="PIN_SELECTED"&&wire.same(r.selected.certificate,b)&&r.distinct_valid===2&&r.signature_attempts===3,"invalid skipped, duplicate deduped");
  ok(kit.bind(r,{},null,{}).status==="PINNED_DATA_REQUIRED","missing first plan fails closed");
  ok(kit.bind(r,{}, {plan_certificate:a,plan_signature:sa},{}).status==="PINNED_PLAN_REJECTED","no fallback to later");
  ok(kit.bind(r,{}, {plan_certificate:b,plan_signature:sb,plan:{},mapping:[]},{checkedPlan:()=>true}).status==="PIN_BOUND","verified-input binding gate");
  ok(kit.select(local,{...view(15,[]),complete_through:14}).status==="UNKNOWN_REGISTRATION_VIEW","incomplete scan");
  ok(kit.select(local,view(15,[event(12,{...a,epoch:2},sa)])).status==="NO_REGISTRATION","cross-epoch replay");
  ok(kit.select(local,view(15,[event(12,{...a,parent:{txid:h(99),vout:0}},sa)])).status==="NO_REGISTRATION","cross-parent replay");
  return {status:"PASS",checks,timing_grid_cases:288,registration_payload_bytes:kit.payload(a,sa).length,limitations:["mock signature oracle for reference timing model","full real SLH signature tested by native harness","locally fixed scope and activation policy","first authenticated certificate wins even if plan data unavailable"]};
}

module.exports={createPinKit,runPinTests};
if(require.main===module){const crypto=require("node:crypto"),{createProtocol}=require("../qpvm/protocol.cjs"),{createWireKit}=require("./compact-wire.cjs");const p=createProtocol(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest()),()=>false);console.log(JSON.stringify(runPinTests(p,createWireKit(p),createPinKit),null,2));}
