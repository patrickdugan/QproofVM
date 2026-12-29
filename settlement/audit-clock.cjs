"use strict";

function createClockKit(p){
  const tag="51504136",need=(v,m)=>{if(!v)throw Error(m)},hex=x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
  const uint=(x,max=0xffffffff)=>Number.isSafeInteger(x)&&!Object.is(x,-0)&&x>=0&&x<=max;
  const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(x=>Object.hasOwn(o,x));
  const same=(a,b)=>p.canonical(a)===p.canonical(b);
  const requestRecord=(session,seq,request)=>({version:1,session,seq,kind:"request",request});
  function responseRecord(req,response){
    return {version:1,session:req.session,seq:req.seq,kind:"response",request_hash:p.objectHash("QPVM/AUDIT/REQUEST/v1",req),response};
  }
  function validRecord(r){
    if(!r||r.version!==1||!hex(r.session)||!uint(r.seq,15))return false;
    return r.kind==="request"?exact(r,["version","session","seq","kind","request"]):
      r.kind==="response"&&exact(r,["version","session","seq","kind","request_hash","response"])&&hex(r.request_hash);
  }
  function payload(r){
    need(validRecord(r),"record format");
    const s=p.canonical(r);need(s.length<=4096,"record bytes");
    return tag+p.hex(Uint8Array.from(s,c=>c.charCodeAt(0)));
  }
  // Only one minimal data push, no extra opcodes. Full body published on-chain.
  function script(r){
    const body=payload(r),n=body.length/2;
    return "6a"+(n<=75?n.toString(16).padStart(2,"0"):n<=255?"4c"+n.toString(16).padStart(2,"0"):"4d"+(n&255).toString(16).padStart(2,"0")+(n>>8).toString(16).padStart(2,"0"))+body;
  }
  function decode(s){
    try{
      if(typeof s!=="string"||s.length>8208||!s.startsWith("6a"))return null;
      const b=p.bytes(s);let i=2,n=b[1];
      if(n===76){n=b[i++];if(n<=75)return null}
      else if(n===77){n=b[i]+256*b[i+1];i+=2;if(n<=255)return null}
      else if(n>75)return null;
      if(i+n!==b.length||n<5||n>4100||p.hex(b.slice(i,i+4))!==tag)return null;
      const body=b.slice(i+4);if(body.some(x=>x<32||x>126))return null;
      const text=String.fromCharCode(...body),r=JSON.parse(text);
      if(!validRecord(r)||p.canonical(r)!==text||script(r)!==s)return null;
      return r;
    }catch{return null}
  }
  // Local full-node snapshot, complete for all blocks from the anchor to
  // the tip. It is a local trust boundary, not a peer-provided proof.
  function replay(makeAudit,view){
    const audit=makeAudit(),pol=audit.policy;
    const result=(status,extra={})=>({status,session:audit.session,...extra});
    try{
      need(exact(pol,["request_window","response_window","min_depth"])&&uint(pol.request_window,144)&&pol.request_window>=1&&uint(pol.response_window,144)&&pol.response_window>=1&&uint(pol.min_depth,144)&&pol.min_depth>=1,"audit clock policy");
      need(view&&uint(view.anchor_height)&&uint(view.tip_height)&&view.anchor_height<=view.tip_height&&hex(view.anchor_txid)&&view.anchor_txid===audit.anchor_txid,"local anchor/view");
      need(view.complete_from===view.anchor_height&&view.complete_through===view.tip_height&&Array.isArray(view.events),"complete canonical scan");
      const horizon=view.tip_height-pol.min_depth+1;
      if(horizon<view.anchor_height)return result("ANCHOR_UNSETTLED",{horizon});
      const events=view.events.map(e=>{
        need(e&&uint(e.height)&&e.height>=view.anchor_height&&e.height<=view.tip_height&&uint(e.tx_index)&&uint(e.vout)&&hex(e.txid)&&typeof e.script==="string","local event");
        return {...e,record:decode(e.script)};
      }).filter(e=>e.height<=horizon&&e.record&&e.record.session===audit.session).sort((a,b)=>a.height-b.height||a.tx_index-b.tx_index||a.vout-b.vout);
      let previous=view.anchor_height,seq=0,rounds=[];
      const out=(status,extra={})=>result(status,{horizon,rounds,...extra});
      let s=audit.state();
      while(s.status==="REQUEST"){
        need(seq<=15,"round limit");
        const req=requestRecord(audit.session,seq,s.request),reqEnd=previous+pol.request_window;
        // A round starts in a strictly later block. This prevents a prior
        // round from being satisfied by a same-block preplay.
        const r=events.find(e=>e.height>previous&&e.height<=reqEnd&&e.record.kind==="request"&&e.record.seq===seq&&same(e.record,req));
        if(!r)return out(horizon>=reqEnd?"REQUEST_WINDOW_EXPIRED":"WAITING_REQUEST",{seq,deadline:reqEnd});
        const respEnd=r.height+pol.response_window;
        const reqHash=p.objectHash("QPVM/AUDIT/REQUEST/v1",req);
        const candidates=events.filter(e=>e.height>r.height&&e.height<=respEnd&&e.record.seq===seq&&e.record.kind==="response"&&e.record.request_hash===reqHash);
        // Invalid public submissions are not attributable to the operator.
        // Evaluate each on a fresh replay of the previously accepted rounds.
        let chosen=null,next=null,invalid=0;
        for(const e of candidates){
          const trial=makeAudit();
          for(const x of rounds)trial.accept(x.response);
          const t=trial.accept(e.record.response);
          if(t.status==="REJECTED_RESPONSE"||t.status==="UNAVAILABLE"){invalid++;continue}
          chosen=e;next=t;break;
        }
        if(!chosen)return out(horizon>=respEnd?"RESPONSE_WINDOW_EXPIRED":"WAITING_RESPONSE",{seq,deadline:respEnd,invalid_candidates:invalid});
        s=audit.accept(chosen.record.response);need(same(s,next),"deterministic audit replay");
        rounds.push({seq,request_height:r.height,response_height:chosen.height,request_txid:r.txid,response_txid:chosen.txid,response:chosen.record.response,invalid_before_valid:invalid});
        previous=chosen.height;seq++;
      }
      return out(s.status,{audit:s});
    }catch(e){return result("UNKNOWN_VIEW",{reason:e.message})}
  }
  return {requestRecord,responseRecord,payload,script,decode,replay};
}

function runClockTests(p,clock){
  let checks=0;const ok=(v,m)=>{if(!v)throw Error(m);checks++};
  const session="22".repeat(32),anchor_txid="33".repeat(32);
  const policy={request_window:3,response_window:3,min_depth:2};
  function makeAudit(){
    let i=0,done=null;
    return {session,anchor_txid,policy,state:()=>done||{status:"REQUEST",request:{kind:"opening",index:i}},accept(response){
      if(!response||response.value!==i)return {status:"REJECTED_RESPONSE"};
      i++;if(i===2)done={status:"TRACE_ROOT_MATCH",count:2};
      return done||{status:"REQUEST",request:{kind:"opening",index:i}};
    }};
  }
  const req0=clock.requestRecord(session,0,{kind:"opening",index:0});
  const res0=clock.responseRecord(req0,{value:0}),req1=clock.requestRecord(session,1,{kind:"opening",index:1}),res1=clock.responseRecord(req1,{value:1});
  for(const record of [req0,res0,req1,res1]){
    const s=clock.script(record);ok(p.canonical(clock.decode(s))===p.canonical(record),"roundtrip");
    ok(clock.decode(s+"00")===null,"extra opcode");
  }
  const event=(record,height,j=0)=>({height,tx_index:j,vout:0,txid:(height*8+j).toString(16).padStart(64,"0"),script:clock.script(record)});
  const view=(tip,events)=>({anchor_height:10,anchor_txid,tip_height:tip,complete_from:10,complete_through:tip,events:events.filter(e=>e.height<=tip)});
  const check=(tip,events,status)=>{const r=clock.replay(makeAudit,view(tip,events));ok(r.status===status,status+" got "+r.status);return r};
  for(let rh=10;rh<=15;rh++)for(let sh=10;sh<=19;sh++)for(let tip=10;tip<=20;tip++){
    const events=[event(req0,rh),event(res0,sh)],h=tip-1;
    let expected;
    if(h<10)expected="ANCHOR_UNSETTLED";
    else if(rh<=10||rh>13||rh>h)expected=h>=13?"REQUEST_WINDOW_EXPIRED":"WAITING_REQUEST";
    else if(sh<=rh||sh>rh+3||sh>h)expected=h>=rh+3?"RESPONSE_WINDOW_EXPIRED":"WAITING_RESPONSE";
    else expected=h>=sh+3?"REQUEST_WINDOW_EXPIRED":"WAITING_REQUEST";
    check(tip,events,expected);
  }
  const full=[event(req0,11),event(res0,14),event(req1,15),event(res1,18)];
  ok(check(19,full,"TRACE_ROOT_MATCH").rounds.length===2,"inclusive deadlines");
  check(18,full,"WAITING_RESPONSE"); // second response not yet settled
  check(19,full.filter(x=>x.height!==18),"RESPONSE_WINDOW_EXPIRED"); // reorg removes response
  const fake=clock.responseRecord(req0,{value:255});
  const contaminated=[event(req0,11),event(fake,12),event(res0,14),event(req1,15),event(res1,18)];
  ok(check(19,contaminated,"TRACE_ROOT_MATCH").rounds[0].invalid_before_valid===1,"invalid response cannot suppress valid one");
  check(15,[event(req0,11),event(fake,12)],"RESPONSE_WINDOW_EXPIRED");
  check(15,[event(req0,11),event({...res0,session:"44".repeat(32)},12)],"RESPONSE_WINDOW_EXPIRED");
  check(15,[event(req0,11),event(res1,12)],"RESPONSE_WINDOW_EXPIRED");
  ok(clock.replay(makeAudit,{...view(19,full),complete_through:18}).status==="UNKNOWN_VIEW","incomplete scan");
  ok(clock.replay(makeAudit,{...view(19,full),anchor_txid:"44".repeat(32)}).status==="UNKNOWN_VIEW","wrong anchor");
  const bad=clock.script(req0).replace(/^6a4c/,"6a4d");ok(clock.decode(bad)===null,"noncanonical push");
  return {status:"PASS",checks,timing_grid_cases:6*10*11,round_bound:16,limitations:["verified local canonical chain scan assumed","full record publication; no opaque hash can satisfy response","deadlines measure inclusion, not responsibility","no consensus-enforced response penalty"]};
}

module.exports={createClockKit,runClockTests};
if(require.main===module){
 const crypto=require("node:crypto"),{createProtocol}=require("../qpvm/protocol.cjs");
 const hash=x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest()),p=createProtocol(hash,()=>false);
 console.log(JSON.stringify(runClockTests(p,createClockKit(p)),null,2));
}
