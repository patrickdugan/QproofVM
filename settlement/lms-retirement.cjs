"use strict";

function createRetirementKit(p,wire,lms,registration){
  const need=(v,m)=>{if(!v)throw Error(m)},hex=(v,n)=>typeof v==="string"&&v.length===2*n&&/^[0-9a-f]+$/.test(v);
  const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(k=>Object.hasOwn(o,k));
  const validKey=key=>hex(key,56)&&key.startsWith("0000000500000004");
  function keyId(key){need(validKey(key),"LMS public key");return p.H("QPVM/LMS/RETIRE/KEY/v1",p.bytes(key))}
  function recordBytes(r){
    need(exact(r,["delegation","body","signature"]),"observation schema");
    return registration.payload(r.delegation,r.body,r.signature);
  }
  const recordId=r=>p.H("QPVM/LMS/RETIRE/OBS/v1",recordBytes(r));
  function observe(key,r){
    try{
      need(validKey(key),"LMS public key");recordBytes(r);
      const sig=p.bytes(r.signature),slot=lms.slot(sig);
      need(Number.isInteger(slot)&&slot>=0&&slot<32,"slot");
      need(lms.verify(p.bytes(key),registration.message(r.delegation,r.body),sig),"invalid signature");
      return {slot,id:recordId(r),record:{...r}};
    }catch{return null}
  }
  function proof(key,a,b){
    const x=observe(key,a),y=observe(key,b);
    need(x&&y&&x.slot===y.slot&&x.id!==y.id,"not distinct valid same-slot records");
    const pair=[x,y].sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
    return {version:1,public_key:key,first:pair[0].record,second:pair[1].record};
  }
  function validate(e,key=e?.public_key){
    try{
      need(exact(e,["version","public_key","first","second"])&&e.version===1&&e.public_key===key,"proof schema/key");
      return wire.same(e,proof(key,e.first,e.second));
    }catch{return false}
  }
  function proofPayload(e){
    need(validate(e),"invalid reuse proof");
    // QPR0 + full public key + two QPL9 bodies, without repeated QPL9 tags.
    return p.cat(p.bytes("51505230"),p.bytes(e.public_key),recordBytes(e.first).slice(4),recordBytes(e.second).slice(4));
  }
  function decode(script){
    try{
      const b=wire.unpush(script,2772);need(b.length===2772&&p.hex(b.slice(0,4))==="51505230","proof carrier");
      const key=p.hex(b.slice(4,60)),parse=x=>registration.decode(wire.push(p.cat(p.bytes("51504c39"),x)));
      const e={version:1,public_key:key,first:parse(b.slice(60,1416)),second:parse(b.slice(1416))};
      need(validate(e)&&wire.push(proofPayload(e))===script,"noncanonical proof");
      return e;
    }catch{return null}
  }
  function proofId(e){return p.H("QPVM/LMS/RETIRE/PROOF/v1",proofPayload(e))}
  function summarize(key,records){
    const slots=new Map(),ids=new Set();
    for(const r of records){
      const v=observe(key,r);need(v,"invalid stored observation");
      if(ids.has(v.id))continue;ids.add(v.id);
      if(!slots.has(v.slot))slots.set(v.slot,[]);
      slots.get(v.slot).push(v);
    }
    for(const slot of [...slots.keys()].sort((a,b)=>a-b)){
      const a=slots.get(slot).sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
      if(a.length>1){const evidence=proof(key,a[0].record,a[1].record);return {status:"LMS_KEY_RETIRED",key_id:keyId(key),slot,observations:ids.size,evidence,evidence_id:proofId(evidence)}}
    }
    return {status:"NO_OBSERVED_REUSE",key_id:keyId(key),observations:ids.size};
  }
  return {keyId,recordId,observe,proof,validate,proofPayload,proofId,script:e=>wire.push(proofPayload(e)),decode,summarize};
}

function createRotationKit(p,wire,registration,retirement,shadowVerify){
  const C="QPVM/PLAN-LMS-ROTATION/v1",ZERO="00".repeat(32),need=(x,m)=>{if(!x)throw Error(m)};
  const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(k=>Object.hasOwn(o,k));
  const uint=(x,max=0xffffffff)=>Number.isSafeInteger(x)&&x>=0&&x<=max&&!Object.is(x,-0);
  function delegation(scope,pub,entry){
    need(exact(entry,["descriptor","signature"]),"delegation entry");
    const c=entry.descriptor;
    need(c&&wire.same(c,registration.descriptor(scope,c.policy,c.lms_public_key)),"delegation scope/schema");
    need(shadowVerify(c,entry.signature,pub,registration.C),"delegation signature");
    return c;
  }
  function statement(generation,previous,next,reason,evidence=null){
    need(uint(generation,128)&&generation>0&&["reuse","voluntary"].includes(reason),"rotation fields");
    need(reason==="reuse"?retirement.validate(evidence,previous.lms_public_key):evidence===null,"rotation evidence");
    return {version:1,generation,previous:registration.id(previous),next:registration.id(next),reason,evidence_id:reason==="reuse"?retirement.proofId(evidence):ZERO};
  }
  const id=s=>p.objectHash("QPVM/LMS/ROTATION/v1",s);
  function start(trust,genesis){
    need(trust&&typeof trust.public_key==="string"&&trust.public_key.length===67&&typeof trust.initial_pin==="string","local trust/history");
    const scope=trust.scope,pub=trust.public_key,head=delegation(scope,pub,genesis);
    need(registration.id(head)===trust.initial_pin,"initial pin");
    return {scope,pub,head,entry:genesis,generation:0,used:new Set([retirement.keyId(head.lms_public_key)]),identifiers:new Set([head.lms_public_key.slice(16,48)])};
  }
  function advance(state,s){
    need(state.generation<128&&exact(s,["next","statement","signature","evidence"]),"rotation entry");
    const next=delegation(state.scope,state.pub,s.next),expect=statement(state.generation+1,state.head,next,s.statement?.reason,s.evidence);
    need(wire.same(s.statement,expect)&&shadowVerify(expect,s.signature,state.pub,C),"rotation signature or scope");
    const key=retirement.keyId(next.lms_public_key),identifier=next.lms_public_key.slice(16,48);
    need(!state.used.has(key)&&!state.identifiers.has(identifier),"previous LMS key or tree identifier cannot return");
    need(next.policy.activation_height>=state.head.policy.activation_height+state.head.policy.window+state.head.policy.min_depth-1,"overlapping registration windows");
    state.used.add(key);state.identifiers.add(identifier);state.head=next;state.entry=s.next;state.generation++;
    return state;
  }
  const result=state=>({generation:state.generation,head:state.entry,pin:registration.id(state.head),historical_key_ids:[...state.used]});
  function replay(trust,genesis,steps){
    need(Array.isArray(steps)&&steps.length<=128,"local trust/history");
    const state=start(trust,genesis);for(const s of steps)advance(state,s);
    return result(state);
  }
  // The only constructor for a prepared history verifies every locally
  // supplied entry. Its closure owns defensive copies; a remote digest
  // cannot construct a validation cache. Never use this for adoption.
  function prepareHistory(trust,genesis,steps){
    need(Array.isArray(steps)&&steps.length<=128,"local trust/history");
    const copy=x=>JSON.parse(p.canonical(x)),t=copy(trust),g=copy(genesis),xs=copy(steps);
    const snapshot=s=>({...s,used:new Set(s.used),identifiers:new Set(s.identifiers)});
    const state=start(t,g),states=[snapshot(state)],ids=xs.map(s=>id(s.statement));
    const commits=[p.objectHash("QPVM/LMS/PINNED-HISTORY/v1",{scope:t.scope,public_key:t.public_key,initial_pin:t.initial_pin})];
    for(let i=0;i<xs.length;i++){
      advance(state,xs[i]);states.push(snapshot(state));
      commits.push(p.H("QPVM/LMS/PINNED-HISTORY/STEP/v1",p.bytes(commits[i]),p.bytes(ids[i])));
    }
    function context(i){
      need(uint(i,xs.length),"prefix index");
      return copy({generation:i,prefix_id:commits[i],previous:states[i].head,initial_pin:t.initial_pin,scope:t.scope,known:i<xs.length?xs[i]:null,known_id:i<xs.length?ids[i]:null});
    }
    function verifyNext(i,step){
      need(uint(i,xs.length)&&i<128,"prefix index");
      const s=copy(step);
      advance(snapshot(states[i]),s);
      return s;
    }
    function fullFork(i,other){
      const c=context(i);need(c.known,"known arm unavailable");
      const s=verifyNext(i,other),otherId=id(s.statement);
      need(otherId!==c.known_id,"same rotation statement");
      const [first,second]=otherId<c.known_id?[s,c.known]:[c.known,s];
      const evidence={version:1,initial_pin:t.initial_pin,prefix:copy(xs.slice(0,i)),first,second};
      const evidence_id=p.objectHash("QPVM/LMS/FORK/v1",{initial_pin:t.initial_pin,prefix:ids.slice(0,i),first:id(first.statement),second:id(second.statement)});
      return {evidence,evidence_id};
    }
    return Object.freeze({length:xs.length,context,verifyNext,fullFork});
  }
  function checkAppend(trust,genesis,steps,step,local){
    const old=replay(trust,genesis,steps),candidate=replay(trust,genesis,[...steps,step]);
    need(local&&uint(local.tip_height)&&local.tip_height>=old.head.descriptor.policy.activation_height+old.head.descriptor.policy.window+old.head.descriptor.policy.min_depth-1,"prior window unsettled");
    need(local.parent_unspent===true&&local.no_accepted_successor===true,"local recovery guard");
    need(candidate.head.descriptor.policy.activation_height>=local.tip_height,"rotation activation already passed");
    need(local.approved_rotation===id(step.statement),"locally agreed successor rotation");
    return candidate;
  }
  return {C,statement,id,replay,checkAppend,prepareHistory};
}

module.exports={createRetirementKit,createRotationKit};
