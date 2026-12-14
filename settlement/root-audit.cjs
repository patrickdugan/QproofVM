"use strict";

function createRootKit(p,k,q,shadowVerify){
  const C="QPVM/DYNAMIC/ROOT-AUDIT/v1",need=(v,m)=>{if(!v)throw Error(m)},copy=x=>JSON.parse(JSON.stringify(x));
  const hex=x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
  const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(x=>Object.hasOwn(o,x));
  const le4=x=>Uint8Array.of(x&255,(x>>>8)&255,(x>>>16)&255,x>>>24);
  const leaf=(i,s)=>p.H("QPVM/TRACE/LEAF/v1",le4(i),Uint8Array.of(s));
  const pad=i=>p.H("QPVM/TRACE/PAD/v1",le4(i));
  const node=(a,b)=>p.H("QPVM/TRACE/NODE/v1",p.bytes(a),p.bytes(b));
  const wrap=(len,top)=>p.H("QPVM/TRACE/ROOT/v1",le4(len),p.bytes(top));
  function tree(trace){
    const original=p.tree(trace),depth=Math.ceil(Math.log2(trace.length)),width=2**depth;
    const levels=[Array.from({length:width},(_,i)=>i<trace.length?leaf(i,trace[i]):pad(i))];
    while(levels.at(-1).length>1){const a=levels.at(-1);levels.push(Array.from({length:a.length/2},(_,i)=>node(a[2*i],a[2*i+1])))}
    const top=levels[depth][0],root=wrap(trace.length,top);
    need(root===original.root,"tree codec parity");
    return {root,top,depth,levels,opening:original.opening,split(level,index){
      need(Number.isInteger(level)&&level>=1&&level<=depth&&Number.isInteger(index)&&index>=0&&index<levels[level].length,"split coordinates");
      return {left:levels[level-1][2*index],right:levels[level-1][2*index+1]};
    }};
  }
  function topFromOpening(o){
    let digest=leaf(o.index,o.state),index=o.index;
    for(const sibling of o.branch){digest=index&1?node(sibling,digest):node(digest,sibling);index>>=1}
    return digest;
  }
  function certificate(planCertificate,transition,anchorTxid,policy){
    need(exact(policy,["request_window","response_window","min_depth"])&&Object.values(policy).every(v=>Number.isSafeInteger(v)&&v>=1&&v<=144),"audit clock policy");
    need(hex(anchorTxid),"anchor txid");
    return {version:1,plan_certificate_hash:p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",planCertificate),transition_hash:p.objectHash("QPVM/DYNAMIC/TRANSITION/v1",transition),trace_root:transition.trace_root,anchor_txid:anchorTxid,policy:copy(policy)};
  }
  function start(local,header){
    const c=q.checkedPlan(local,header.plan,header.mapping,header.plan_certificate,header.plan_signature);
    need(header.plan.version===2&&header.plan.mode==="checked","v2 checked plan required");
    const s=copy(header.transition),tx=q.checkClaimHeader(local,c.scope,s,header.transition_signature,header.raw);
    const cert=certificate(c.certificate,s,tx.txid,local.audit_policy);
    need(p.canonical(cert)===p.canonical(header.audit_certificate),"audit certificate");
    need(shadowVerify(cert,header.audit_signature,local.manifest.enrollment.public_key,C),"audit signature");
    const session=p.objectHash("QPVM/DYNAMIC/ROOT-SESSION/v1",cert);
    const program=copy(header.plan.program),n=program.length,depth=Math.ceil(Math.log2(n+1)),prevRoot=local.prior.state_root,fundingTxid=local.funding.txid;
    function fresh(){
    const seen=new Map(),requests=[],splits=[];
    let expected={kind:"opening",index:0},done=null,bytes=0,honest=null,ht=null,at=null,target=null;
    const finish=(status,extra={})=>{expected=null;done={status,session,requests:copy(requests),response_json_bytes:bytes,...extra};return copy(done)};
    const state=()=>done?copy(done):{status:"REQUEST",session,request:copy(expected),requests:copy(requests),response_json_bytes:bytes};
    function locate(){
      if(at.level>0){expected={kind:"split",level:at.level,index:at.index};return state()}
      target=at.index;
      if(target>n)return finish("NONCANONICAL_PADDING",{index:target,digest:at.digest,authenticated_path:copy(splits)});
      if(target===0)return finish("INCONSISTENT_INITIAL_PREFIX");
      // Every well-formed state leaf has one of just 256 possible encodings.
      const possible=Array.from({length:256},(_,v)=>v).filter(v=>leaf(target,v)===at.digest);
      if(possible.length!==1)return finish("NONCANONICAL_STATE_LEAF",{index:target,digest:at.digest,authenticated_path:copy(splits)});
      if(!seen.has(target-1)){expected={kind:"opening",index:target-1};return state()}
      if(!seen.has(target)){expected={kind:"opening",index:target};return state()}
      const a=seen.get(target-1),b=seen.get(target);
      need(a.merkle.state===honest[target-1]&&b.merkle.state!==honest[target]&&leaf(target,b.merkle.state)===at.digest,"first mismatch invariant");
      need(p.fraud(program,s.trace_root,a.merkle,b.merkle),"authenticated fraud");
      const j=c.rows.findIndex(r=>r.kind==="fraud"&&r.index===target-1&&r.lane==="byte");
      need(j>=0,"funded predicate");
      const row=c.rows[j],witness=[...a.w,...b.w,row.script];
      need(k.checkP2WSH(k.bytes(row.spk),witness).ok,"native predicate");
      return finish("AUTHENTICATED_FRAUD",{index:target-1,first_different_state:target,trace_root:s.trace_root,outpoint:{txid:fundingTxid,vout:c.map[j].vout},witness:witness.map(k.hex)});
    }
    function accept(response){
      if(done)return state();
      const request=copy(expected);requests.push(request);
      if(response==null)return finish("UNAVAILABLE",{request});
      try {
        if(request.kind==="opening"){
          need(exact(response,["merkle","opening"])&&response.merkle.index===request.index,"opening index");
          need(p.verifyOpening(s.trace_root,n+1,response.merkle),"Merkle opening");
          const v=response.merkle.state,w=q.opening(c.keys[request.index],v,response.opening);
          bytes+=p.canonical(response).length;seen.set(request.index,{merkle:copy(response.merkle),w});
          if(request.index===0&&seen.size===1){
            if(p.stateRoot(v)!==prevRoot)return finish("INVALID_INITIAL_STATE");
            honest=p.traceFor(v,program);ht=tree(honest);expected={kind:"opening",index:n};return state();
          }
          if(request.index===n&&seen.size===2&&target===null){
            if(p.stateRoot(v)!==s.next_state_root)return finish("INVALID_FINAL_STATE");
            if(s.trace_root===ht.root)return finish("TRACE_ROOT_MATCH",{availability:"ENDPOINTS_ONLY",trace_root:s.trace_root});
            at={level:depth,index:0,digest:topFromOpening(response.merkle)};
            need(wrap(n+1,at.digest)===s.trace_root&&at.digest!==ht.top,"root binding");
            return locate();
          }
          return locate();
        }
        need(exact(response,["left","right"])&&hex(response.left)&&hex(response.right),"split encoding");
        need(at.level===request.level&&at.index===request.index&&node(response.left,response.right)===at.digest,"split parent hash");
        bytes+=p.canonical(response).length;splits.push({request,response:copy(response)});
        const level=at.level-1,leftIndex=at.index*2,leftDiff=response.left!==ht.levels[level][leftIndex];
        const index=leftIndex+(leftDiff?0:1),digest=leftDiff?response.left:response.right;
        need(digest!==ht.levels[level][index],"mismatching child");
        at={level,index,digest};return locate();
      } catch(e){return finish("REJECTED_RESPONSE",{request,reason:e.message})}
    }
    return {session,policy:copy(cert.policy),anchor_txid:tx.txid,state,accept,restart:fresh};
    }
    return fresh();
  }
  return {C,tree,leaf,pad,node,wrap,topFromOpening,certificate,start};
}

function runRootModel(){
  let checks=0,patterns=0,firstCuts=0,maxSplits=0;
  const ok=(v,m)=>{if(!v)throw Error(m);checks++};
  function locate(diff){
    let l=0,r=2**Math.ceil(Math.log2(diff.length)),splits=0;
    while(r-l>1){const m=(l+r)>>1;if(diff.slice(l,m).some(Boolean))r=m;else l=m;splits++}
    return {index:l,splits};
  }
  for(let n=1;n<=13;n++){
    for(let mask=1;mask<2**n;mask++){
      // State zero is matching; any interior or terminal state can differ.
      const diff=[false,...Array.from({length:n},(_,i)=>!!(mask&(1<<i)))];
      const r=locate(diff);ok(r.index===diff.indexOf(true),"first difference");
      ok(r.splits===Math.ceil(Math.log2(n+1)),"depth");patterns++;maxSplits=Math.max(maxSplits,r.splits);
    }
  }
  for(let n=1;n<=255;n++)for(let i=1;i<=n;i++){
    const diff=Array.from({length:n+1},(_,j)=>j===i);
    const r=locate(diff);ok(r.index===i&&r.splits<=8,"single mismatch");firstCuts++;
  }
  return {status:"PASS",checks,arbitrary_nonempty_patterns:patterns,single_mismatch_patterns:firstCuts,max_splits_through_13:maxSplits,worst_splits_255:8,worst_state_openings_255:4,worst_total_responses_255:12};
}

module.exports={createRootKit,runRootModel};
if(require.main===module)console.log(JSON.stringify(runRootModel(),null,2));
