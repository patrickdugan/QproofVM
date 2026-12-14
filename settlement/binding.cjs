"use strict";

function createBindingKit(p,k,d,shadowVerify,compact) {
  const C={plan:"QPVM/DYNAMIC-PLAN/v1",transcript:"QPVM/DYNAMIC-TRANSCRIPT/v1"};
  const need=(v,m)=>{if(!v)throw Error(m)};
  const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(x=>Object.hasOwn(o,x));
  const same=(a,b)=>p.canonical(a)===p.canonical(b);
  const hex=(x,n)=>typeof x==="string"&&x.length===2*n&&/^[0-9a-f]+$/.test(x);
  const uint=(x,max=0xffffffff)=>Number.isSafeInteger(x)&&!Object.is(x,-0)&&x>=0&&x<=max;
  const dense=a=>Array.isArray(a)&&Object.keys(a).length===a.length&&Array.from({length:a.length},(_,i)=>Object.hasOwn(a,i)).every(Boolean);
  const point=o=>exact(o,["txid","vout"])&&hex(o.txid,32)&&uint(o.vout);
  function makePlan(program,keys,mode="checked",version=1){
    return {version,mode,program:program.map(x=>({...x})),slots:keys.map(key=>key.map(table=>table.map(k.hex)))};
  }
  function compile(plan){
    need(exact(plan,["version","mode","program","slots"])&&(plan.version===1&&["raw","checked"].includes(plan.mode)||plan.version===2&&plan.mode==="checked"&&compact),"plan format");
    need(dense(plan.program)&&plan.program.length>=1&&plan.program.length<=255&&plan.program.every(x=>exact(x,["op","arg"])&&["add","xor"].includes(x.op)&&uint(x.arg,255)),"plan program");
    need(dense(plan.slots)&&plan.slots.length===plan.program.length+1,"slot count");
    const keys=plan.slots.map(slot=>{
      need(dense(slot)&&slot.length===(plan.mode==="checked"?3:2),"slot mode");
      return slot.map(table=>{need(dense(table)&&table.length===16&&table.every(x=>hex(x,32)),"table");return table.map(k.bytes)});
    });
    d.validateKeys(keys);
    const rows=[];
    function add(kind,index,lane,script){
      const t=k.tokens(script);need(t.bytes<=3600,"standard witness script size");
      rows.push({kind,index,lane,script,spk:k.hex(k.p2wsh(script))});
    }
    for(let i=0;i<plan.program.length;i++){
      const {op,arg}=plan.program[i],lanes=plan.version===1&&plan.mode==="checked"&&op==="xor"?["low","high"]:["byte"];
      for(const lane of lanes)add("fraud",i,lane,plan.version===2&&op==="xor"?compact.fraudScript(arg,keys[i],keys[i+1]):d.fraudScript(op,arg,keys[i],keys[i+1],lane));
    }
    for(let i=0;i<keys.length;i++)add("equivocation",i,"byte",d.equivocationScript(keys[i]));
    return {keys,rows,plan_hash:p.objectHash("QPVM/DYNAMIC/PLAN/v1",plan)};
  }
  function checkScope(local){
    const {manifest:m,manifestSig,standing,prior}=local,e=m.enrollment,mid=p.manifestHash(m);
    need(shadowVerify(m,manifestSig,e.public_key,p.C.manifest),"manifest signature");
    need(standing&&standing.status==="standing"&&standing.digest===e.receipt_digest&&standing.key_id===e.key_id&&standing.public_key===e.public_key&&standing.network===m.network&&standing.outpoint===e.outpoint.txid+":"+e.outpoint.vout&&standing.cutoff_height===e.cutoff_height&&standing.anchor_cutoff_height===e.anchor_cutoff_height&&standing.min_depth===e.min_depth,"local standing");
    need(exact(prior,["epoch","seal","state_root"])&&uint(prior.epoch,0xfffffffe)&&point(prior.seal)&&hex(prior.state_root,32),"prior scope");
    if(prior.epoch===0)need(same(prior.seal,m.genesis_seal)&&prior.state_root===m.initial_state_root,"genesis scope");
    return {version:1,manifest_hash:mid,network:m.network,chain_id:m.chain_id,epoch:prior.epoch+1,parent:prior.seal,role:"operator"};
  }
  // funding is a caller-supplied, independently verified canonical chain/UTXO view.
  // A peer's self-asserted `confirmed` or `unspent` flags are not evidence.
  function planCertificate(local,plan,mapping){
    const scope=checkScope(local),c=compile(plan),funding=local.funding;
    need(same(plan.program,local.manifest.program),"manifest program");
    need(funding&&funding.confirmed===true&&hex(funding.txid,32)&&funding.chain_id===scope.chain_id&&dense(funding.outputs),"local funding view");
    need(dense(mapping)&&mapping.length===c.rows.length&&mapping.every(v=>uint(v))&&new Set(mapping).size===mapping.length,"funding mapping");
    const map=c.rows.map((row,i)=>{
      const found=funding.outputs.filter(x=>x.vout===mapping[i]);
      need(found.length===1,"funded vout");
      const o=found[0];
      need(o.unspent===true&&o.script===row.spk&&uint(o.value,2100000000000000)&&o.value>0,"funded script/value/unspent");
      return {kind:row.kind,index:row.index,lane:row.lane,vout:o.vout,script:o.script,value:o.value};
    });
    const certificate={...scope,plan_hash:c.plan_hash,funding_txid:funding.txid,mapping_hash:p.objectHash("QPVM/DYNAMIC/MAPPING/v1",map)};
    return {scope,certificate,map,...c};
  }
  function checkedPlan(local,plan,mapping,certificate,sig){
    const c=planCertificate(local,plan,mapping);
    need(same(certificate,c.certificate),"plan certificate mismatch");
    need(local.plan_pin===p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",certificate),"locally pinned plan");
    need(shadowVerify(certificate,sig,local.manifest.enrollment.public_key,C.plan),"plan signature");
    return c;
  }
  // Same signed statement grammar and anchor checks as full-publication mode.
  // Endpoints and individual slot/trace openings are checked by the caller.
  function checkClaimHeader(local,scope,s,sig,raw){
    const m=local.manifest,prior=local.prior,t=p.parse(raw);
    need(s&&hex(s.trace_root,32)&&hex(s.next_state_root,32),"signed trace/state roots");
    const expected={...scope,previous_state_root:prior.state_root,next_state_root:s.next_state_root,trace_root:s.trace_root,intent_hash:p.intent(t),successor_vout:0};
    need(same(s,expected),"transition scope/intent");
    need(shadowVerify(s,sig,m.enrollment.public_key,p.C.transition),"transition signature");
    need(t.version===2&&t.inputs.length===1&&t.inputs[0].script===""&&t.inputs[0].txid===prior.seal.txid&&t.inputs[0].vout===prior.seal.vout&&t.outputs.length===2&&t.outputs[0].value>0&&t.outputs[0].script===m.seal_script&&t.outputs[1].value===0&&t.outputs[1].script===p.TAG+p.anchor(s,sig),"transaction anchor/template");
    return t;
  }
  function checkClaim(local,scope,s,sig,raw,trace){
    const m=local.manifest,prior=local.prior,t=p.parse(raw);
    need(dense(trace)&&trace.length===m.program.length+1,"complete trace");
    const root=p.tree(trace).root;
    const expected={...scope,previous_state_root:prior.state_root,next_state_root:p.stateRoot(trace.at(-1)),trace_root:root,intent_hash:p.intent(t),successor_vout:0};
    need(same(s,expected)&&p.stateRoot(trace[0])===prior.state_root,"transition scope/trace endpoints");
    need(shadowVerify(s,sig,m.enrollment.public_key,p.C.transition),"transition signature");
    need(t.version===2&&t.inputs.length===1&&t.inputs[0].script===""&&t.inputs[0].txid===prior.seal.txid&&t.inputs[0].vout===prior.seal.vout&&t.outputs.length===2&&t.outputs[0].value>0&&t.outputs[0].script===m.seal_script&&t.outputs[1].value===0&&t.outputs[1].script===p.TAG+p.anchor(s,sig),"transaction anchor/template");
    return root;
  }
  function transcriptCertificate(planCertificate,s,openings){
    return {version:1,plan_certificate_hash:p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",planCertificate),transition_hash:p.objectHash("QPVM/DYNAMIC/TRANSITION/v1",s),trace_root:s.trace_root,openings_hash:p.objectHash("QPVM/DYNAMIC/OPENINGS/v1",openings)};
  }
  function opening(key,value,encoded){
    const digits=d.digits(value,key.length===3);
    need(dense(encoded)&&encoded.length===digits.length*2,"opening length");
    for(let i=0;i<digits.length;i++){
      need(hex(encoded[i*2],32)&&encoded[i*2+1]===k.hex(k.num(digits[i])),"opening digit/value");
    }
    const w=encoded.map(k.bytes);
    need(k.evaluate(d.openingScript(key),w).ok,"opening authentication");
    return w;
  }
  function verify(local,bundle){
    try{
      const c=checkedPlan(local,bundle.plan,bundle.mapping,bundle.plan_certificate,bundle.plan_signature),s=bundle.transition;
      const root=checkClaim(local,c.scope,s,bundle.transition_signature,bundle.raw,bundle.trace);
      const expected=transcriptCertificate(c.certificate,s,bundle.openings);
      need(same(bundle.transcript_certificate,expected),"transcript certificate mismatch");
      need(shadowVerify(expected,bundle.transcript_signature,local.manifest.enrollment.public_key,C.transcript),"transcript signature");
      need(dense(bundle.openings)&&bundle.openings.length===c.keys.length,"all slot openings required");
      const witnesses=c.keys.map((key,i)=>opening(key,bundle.trace[i],bundle.openings[i]));
      const fraud=[];
      for(let j=0;j<c.rows.length;j++){
        const row=c.rows[j];if(row.kind!=="fraud")continue;
        const i=row.index,{op,arg}=bundle.plan.program[i],a=bundle.trace[i],b=bundle.trace[i+1],y=op==="add"?(a+arg)&255:a^arg;
        const wrong=row.lane==="byte"?y!==b:row.lane==="low"?(y&15)!==(b&15):(y>>4)!==(b>>4);
        const w=[...witnesses[i],...witnesses[i+1],row.script];
        need(k.checkP2WSH(k.bytes(row.spk),w).ok===wrong,"compiled fraud predicate");
        if(wrong)fraud.push({index:i,lane:row.lane,outpoint:{txid:local.funding.txid,vout:c.map[j].vout},witness:w.map(k.hex)});
      }
      return {status:fraud.length?"AUTHENTICATED_FRAUD":"AUTHENTICATED_TRACE",plan_hash:c.plan_hash,trace_root:root,fraud};
    }catch(e){return {status:"REJECTED",reason:e.message}}
  }
  function equivocation(local,left,right,index){
    try{
      const a=verify(local,left),b=verify(local,right);
      need(a.status!=="REJECTED"&&b.status!=="REJECTED"&&same(left.plan_certificate,right.plan_certificate)&&a.plan_hash===b.plan_hash,"same verified slot plan");
      need(uint(index,left.trace.length-1)&&left.trace[index]!==right.trace[index],"distinct slot values");
      const c=checkedPlan(local,left.plan,left.mapping,left.plan_certificate,left.plan_signature);
      const j=c.rows.findIndex(r=>r.kind==="equivocation"&&r.index===index);
      need(j>=0,"equivocation output");
      const row=c.rows[j],w=[...opening(c.keys[index],left.trace[index],left.openings[index]),...opening(c.keys[index],right.trace[index],right.openings[index]),row.script];
      need(k.checkP2WSH(k.bytes(row.spk),w).ok,"equivocation predicate");
      return {status:"AUTHENTICATED_EQUIVOCATION",index,outpoint:{txid:local.funding.txid,vout:c.map[j].vout},witness:w.map(k.hex)};
    }catch(e){return {status:"REJECTED",reason:e.message}}
  }
  return {C,makePlan,compile,planCertificate,transcriptCertificate,verify,equivocation,checkedPlan,checkClaimHeader,opening};
}

module.exports={createBindingKit};
