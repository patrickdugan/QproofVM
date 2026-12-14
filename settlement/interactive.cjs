"use strict";

// The equality invariant is maintained even if the bad trace reconverges
// internally. It localizes some wrong step, not necessarily the first one.
function nextIndex(lo,hi){return hi-lo===1?null:Math.floor((lo+hi)/2)}
function narrow(lo,hi,mid,equal){
  if(mid!==nextIndex(lo,hi))throw Error("unexpected midpoint");
  return equal?[mid,hi]:[lo,mid];
}

function createInteractiveKit(p,k,q,shadowVerify){
  const C="QPVM/DYNAMIC/INTERACTIVE/v1",need=(v,m)=>{if(!v)throw Error(m)};
  const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(x=>Object.hasOwn(o,x));
  const copy=o=>JSON.parse(JSON.stringify(o));
  function certificate(planCertificate,transition){
    return {version:1,plan_certificate_hash:p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",planCertificate),transition_hash:p.objectHash("QPVM/DYNAMIC/TRANSITION/v1",transition),trace_root:transition.trace_root};
  }
  function start(local,header){
    const c=q.checkedPlan(local,header.plan,header.mapping,header.plan_certificate,header.plan_signature);
    need(header.plan.version===2&&header.plan.mode==="checked","interactive v2 checked plan required");
    const s=copy(header.transition);
    q.checkClaimHeader(local,c.scope,s,header.transition_signature,header.raw);
    const cert=certificate(c.certificate,s);
    need(p.canonical(cert)===p.canonical(header.interactive_certificate),"interactive certificate");
    need(shadowVerify(cert,header.interactive_signature,local.manifest.enrollment.public_key,C),"interactive signature");
    const program=copy(header.plan.program),n=program.length,prevRoot=local.prior.state_root;
    const fundingTxid=local.funding.txid,seen=new Map(),requests=[];
    let expected=0,lo=0,hi=n,honest=null,done=null,bytes=0;
    function finish(status,extra={}){
      expected=null;
      done={status,requests:requests.slice(),response_json_bytes:bytes,...extra};
      return copy(done);
    }
    function state(){return done?copy(done):{status:"REQUEST",index:expected,requests:requests.slice(),response_json_bytes:bytes};}
    function accept(response){
      if(done)return state();
      const index=expected;requests.push(index);
      if(response==null)return finish("UNAVAILABLE",{index});
      try{
        need(exact(response,["merkle","opening"])&&response.merkle.index===index,"requested index");
        need(p.verifyOpening(s.trace_root,n+1,response.merkle),"Merkle opening");
        const value=response.merkle.state,w=q.opening(c.keys[index],value,response.opening);
        bytes+=p.canonical(response).length;
        seen.set(index,{merkle:copy(response.merkle),w});
        if(index===0){
          need(p.stateRoot(value)===prevRoot,"initial state");
          honest=p.traceFor(value,program);expected=n;return state();
        }
        if(index===n&&seen.size===2){
          need(p.stateRoot(value)===s.next_state_root,"signed final state");
          // Endpoint agreement alone cannot establish all steps.
          if(value===honest[n])return finish("ENDPOINT_AGREEMENT_UNCHECKED");
        } else {
          [lo,hi]=narrow(lo,hi,index,value===honest[index]);
        }
        const mid=nextIndex(lo,hi);
        if(mid!==null){expected=mid;return state();}
        const left=seen.get(lo),right=seen.get(hi);
        need(left&&right&&left.merkle.state===honest[lo]&&right.merkle.state!==honest[hi],"bisection invariant");
        need(p.fraud(program,s.trace_root,left.merkle,right.merkle),"authenticated wrong step");
        const j=c.rows.findIndex(r=>r.kind==="fraud"&&r.index===lo&&r.lane==="byte");
        need(j>=0,"funded step");
        const row=c.rows[j],witness=[...left.w,...right.w,row.script];
        need(k.checkP2WSH(k.bytes(row.spk),witness).ok,"native predicate");
        return finish("AUTHENTICATED_FRAUD",{index:lo,trace_root:s.trace_root,outpoint:{txid:fundingTxid,vout:c.map[j].vout},witness:witness.map(k.hex)});
      }catch(e){return finish("REJECTED_RESPONSE",{index,reason:e.message});}
    }
    return {state,accept};
  }
  return {C,certificate,start};
}

function runLocalizationModel(){
  let checks=0,cases=0,maxQueries=0;const need=(v,m)=>{if(!v)throw Error(m);checks++};
  for(let n=1;n<=13;n++){
    // bit j=1 means the claimed state at index j+1 matches the honest state.
    // State 0 matches; final state differs. Enumerate all interior patterns.
    for(let mask=0;mask<2**(n-1);mask++){
      let lo=0,hi=n,queries=2;
      const equal=i=>i===0||i<n&&!!(mask&(1<<(i-1)));
      let mid;
      while((mid=nextIndex(lo,hi))!==null){[lo,hi]=narrow(lo,hi,mid,equal(mid));queries++;}
      need(hi===lo+1&&equal(lo)&&!equal(hi),"edge invariant");
      need(queries<=2+Math.ceil(Math.log2(n)),"round bound");
      cases++;maxQueries=Math.max(maxQueries,queries);
    }
  }
  for(let n=1;n<=255;n++)for(let cut=1;cut<=n;cut++){
    let lo=0,hi=n,queries=2,mid;
    while((mid=nextIndex(lo,hi))!==null){[lo,hi]=narrow(lo,hi,mid,mid<cut);queries++;}
    need(lo===cut-1&&hi===cut&&queries<=2+Math.ceil(Math.log2(n)),"single fault cut");
  }
  return {status:"PASS",checks,all_interior_patterns:cases,single_cut_patterns:32640,max_queries_through_13:maxQueries,worst_openings_255:10,full_publication_openings_255:256};
}
module.exports={createInteractiveKit,runLocalizationModel,nextIndex,narrow};
if(require.main===module)console.log(JSON.stringify(runLocalizationModel(),null,2));
