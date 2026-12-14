"use strict";

function createWireKit(p){
  const U=Uint8Array, need=(v,m)=>{if(!v)throw Error(m)}, hex=(v,n)=>typeof v==="string"&&v.length===n*2&&/^[0-9a-f]+$/.test(v);
  const uint=(v,max)=>Number.isSafeInteger(v)&&v>=0&&v<=max&&!Object.is(v,-0);
  const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(x=>Object.hasOwn(o,x));
  const cat=p.cat, bytes=p.bytes, byte=(...v)=>U.of(...v);
  const ascii=s=>U.from(s,c=>c.charCodeAt(0));
  const same=(a,b)=>p.canonical(a)===p.canonical(b);
  function push(data){
    const n=data.length;need(n>=1&&n<=65535,"push length");
    return p.hex(cat(byte(0x6a),n<=75?byte(n):n<=255?byte(0x4c,n):byte(0x4d,n&255,n>>8),data));
  }
  function unpush(s,max){
    need(typeof s==="string"&&s.length<=2*(max+4),"script size");
    const b=bytes(s);need(b[0]===0x6a,"data carrier");
    let n=b[1],i=2;
    if(n===0x4c){n=b[i++];need(n>75,"minimal push")}
    else if(n===0x4d){n=b[i]+256*b[i+1];i+=2;need(n>255,"minimal push")}
    else need(n<=75,"push opcode");
    need(n>=1&&n<=max&&b.length===i+n,"push length/trailing");
    return b.slice(i);
  }
  const nib=v=>v===0?"":v.toString(16).padStart(2,"0");
  function encodeRecord(r){
    need(r&&r.version===1&&hex(r.session,32)&&uint(r.seq,15),"record header");
    let code,tail;
    if(r.kind==="request"){
      need(exact(r,["version","session","seq","kind","request"]),"request fields");
      const a=r.request;
      if(exact(a,["kind","index"])&&a.kind==="opening"&&uint(a.index,255)){code=0;tail=byte(a.index)}
      else{need(exact(a,["kind","level","index"])&&a.kind==="split"&&uint(a.level,8)&&a.level>=1&&uint(a.index,255),"split request");code=1;tail=byte(a.level,a.index)}
    }else{
      need(r.kind==="response"&&exact(r,["version","session","seq","kind","request_hash","response"])&&hex(r.request_hash,32),"response fields");
      const a=r.response;
      if(exact(a,["left","right"])&&hex(a.left,32)&&hex(a.right,32)){code=3;tail=cat(bytes(r.request_hash),bytes(a.left),bytes(a.right))}
      else{
        need(exact(a,["merkle","opening"])&&exact(a.merkle,["index","state","branch"]),"opening response");
        const {index,state,branch}=a.merkle,o=a.opening;
        need(uint(index,255)&&uint(state,255)&&Array.isArray(branch)&&branch.length<=8&&Object.keys(branch).length===branch.length&&Array.from({length:branch.length},(_,i)=>hex(branch[i],32)).every(Boolean),"Merkle fields");
        const digits=[state&15,state>>4,((state&15)+(state>>4))&15];
        need(Array.isArray(o)&&o.length===6&&Object.keys(o).length===6&&digits.every((v,i)=>hex(o[2*i],32)&&o[2*i+1]===nib(v)),"checked opening digits");
        code=2;tail=cat(bytes(r.request_hash),byte(index,state,branch.length),...branch.map(bytes),...digits.map((_,i)=>bytes(o[2*i])));
      }
    }
    return cat(bytes(r.session),byte(r.seq,code),tail);
  }
  function payload(records){
    need(Array.isArray(records)&&records.length>=1&&records.length<=32&&Object.keys(records).length===records.length,"batch count");
    return cat(ascii("QPA7"),byte(records.length),...records.map(encodeRecord));
  }
  function decode(s){
    try{
      const b=unpush(s,16384);need(p.hex(b.slice(0,4))==="51504137","batch magic");
      let i=4;
      const take=n=>{need(uint(n,16384)&&i+n<=b.length,"truncated");const a=b.slice(i,i+n);i+=n;return a};
      const u=()=>take(1)[0],h=()=>p.hex(take(32)),n=u(),records=[];
      need(n>=1&&n<=32,"batch count");
      for(let j=0;j<n;j++){
        const session=h(),seq=u(),code=u();need(seq<=15&&code<=3,"record header");
        if(code===0)records.push({version:1,session,seq,kind:"request",request:{kind:"opening",index:u()}});
        else if(code===1)records.push({version:1,session,seq,kind:"request",request:{kind:"split",level:u(),index:u()}});
        else{
          const request_hash=h();let response;
          if(code===3)response={left:h(),right:h()};
          else{
            const index=u(),state=u(),depth=u();need(depth<=8,"branch depth");
            const branch=Array.from({length:depth},h),digits=[state&15,state>>4,((state&15)+(state>>4))&15];
            response={merkle:{index,state,branch},opening:digits.flatMap(v=>[h(),nib(v)])};
          }
          records.push({version:1,session,seq,kind:"response",request_hash,response});
        }
      }
      need(i===b.length&&push(payload(records))===s,"noncanonical batch");
      return records;
    }catch{return null}
  }
  function expand(view,clock){
    // Preserve chain coordinates and in-batch order. The clock's strict
    // inter-block order remains unchanged. Legacy JSON records still work.
    return {...view,events:view.events.flatMap(e=>{
      const records=decode(e.script);return records?records.map(r=>({...e,script:clock.script(r)})):[e];
    })};
  }
  return {push,unpush,payload,script:r=>push(payload(r)),decode,expand,same};
}

function runWireTests(p,w,clock){
  const checks={codec:0,timing:0};let group="codec";
  function ok(v,m){if(!v)throw Error(m);checks[group]++}
  const h=i=>i.toString(16).padStart(64,"0"),session=h(31);
  const nib=v=>v===0?"":v.toString(16).padStart(2,"0");
  const req=(seq,request,s=session)=>clock.requestRecord(s,seq,request);
  const res=(r,response)=>clock.responseRecord(r,response);
  const records=[];
  for(let state=0;state<256;state++)for(let depth=0;depth<=8;depth++){
    const r=req(state%16,{kind:"opening",index:state}),digits=[state&15,state>>4,((state&15)+(state>>4))&15];
    const rr=res(r,{merkle:{index:state,state,branch:Array.from({length:depth},(_,i)=>h(i+1))},opening:digits.flatMap((v,i)=>[h(16+i),nib(v)])});
    const s=w.script([r,rr]);ok(w.same(w.decode(s),[r,rr]),"opening roundtrip");
    ok(w.decode(s+"00")===null,"trailing byte");
    records.push(rr);
  }
  for(let level=1;level<=8;level++)for(let index=0;index<256;index++){
    const r=req(index%16,{kind:"split",level,index}),rr=res(r,{left:h(81),right:h(82)});
    ok(w.same(w.decode(w.script([r,rr])),[r,rr]),"split roundtrip");
  }
  const batch=records.slice(-32);ok(w.same(w.decode(w.script(batch)),batch),"max batch");
  for(const r of [records[0],records.at(-1)]){
    const s=w.script([r]);for(let i=0;i<s.length;i+=2)ok(w.decode(s.slice(0,i))===null,"truncation");
  }
  let rejected=false;try{w.script(Array(33).fill(records[0]))}catch{rejected=true}ok(rejected,"count limit");
  const bad=JSON.parse(JSON.stringify(records[0]));bad.response.opening[1]="01";rejected=false;try{w.script([bad])}catch{rejected=true}ok(rejected,"digit mismatch");
  const a=req(0,{kind:"opening",index:0}),b=res(a,records[0].response),policy={request_window:3,response_window:3,min_depth:2},anchor_txid=h(99);
  function makeAudit(){let done=false;return {session,anchor_txid,policy,state:()=>done?{status:"TRACE_ROOT_MATCH"}:{status:"REQUEST",request:a.request},accept(x){if(!w.same(x,b.response))return {status:"REJECTED_RESPONSE"};done=true;return {status:"TRACE_ROOT_MATCH"}}}}
  const event=(height,script,j=0)=>({height,tx_index:j,vout:0,txid:h(height*8+j),script});
  const v=(tip,events)=>({anchor_height:10,anchor_txid,tip_height:tip,complete_from:10,complete_through:tip,events:events.filter(e=>e.height<=tip)});
  group="timing";
  for(let rh=10;rh<=15;rh++)for(let sh=10;sh<=19;sh++)for(let tip=10;tip<=20;tip++){
    const legacy=v(tip,[event(rh,clock.script(a)),event(sh,clock.script(b),1)]);
    const compact=v(tip,[event(rh,w.script([a])),event(sh,w.script([b]),1)]);
    ok(w.same(clock.replay(makeAudit,legacy),clock.replay(makeAudit,w.expand(compact,clock))),"clock parity");
  }
  const noise=req(0,{kind:"opening",index:0},h(32));
  const noiseResponse=res(noise,b.response);
  const batched=v(15,[event(11,w.script([noise,a,a])),event(12,w.script([noiseResponse,b,b]))]);
  ok(clock.replay(makeAudit,w.expand(batched,clock)).status==="TRACE_ROOT_MATCH","independent batches");
  const preplay=v(15,[event(11,w.script([a,b]))]);ok(clock.replay(makeAudit,w.expand(preplay,clock)).status==="RESPONSE_WINDOW_EXPIRED","same-block response excluded");
  const small=w.payload([a]).length,big=w.payload([b]).length;
  return {status:"PASS",checks:checks.codec+checks.timing,groups:checks,opening_codec_cases:256*9,split_codec_cases:8*256,timing_grid_cases:660,max_batch:32,sample_single_request_bytes:small,sample_single_response_depth0_bytes:big,limitations:["checked v2 slot openings only","binary carrier preserves original request hash and clock semantics","batching does not accelerate same-session strict inter-block dependencies"]};
}

module.exports={createWireKit,runWireTests};
if(require.main===module){const crypto=require("node:crypto"),{createProtocol}=require("../qpvm/protocol.cjs"),{createClockKit}=require("./audit-clock.cjs");const p=createProtocol(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest()),()=>false);console.log(JSON.stringify(runWireTests(p,createWireKit(p),createClockKit(p)),null,2));}
