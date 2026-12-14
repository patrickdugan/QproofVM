"use strict";

function runTests(api) {
  const {step,traceValid,classify,enrollment,sameWitnessRedirect}=api;
  let checks=0;
  const assert=(c,label)=>{if(!c) throw Error(label);checks++};
  const keys=["completeView","finalView","spent","bundleAvailable","anchorValid",
    "intentValid","scopeValid","standingValid","pqValid","successorValid","traceValid"];
  const counts={};
  for(let mask=0;mask<(1<<keys.length);mask++){
    const e=Object.fromEntries(keys.map((k,i)=>[k,Boolean(mask&(1<<i))]));
    const verdict=classify(e);
    counts[verdict]=(counts[verdict]||0)+1;
    const accepts=e.completeView&&e.finalView&&e.spent&&e.bundleAvailable&&
      e.anchorValid&&e.intentValid&&e.scopeValid&&e.standingValid&&e.pqValid&&e.successorValid&&e.traceValid;
    assert((verdict==="ACCEPTED_SUCCESSOR")===accepts,"acceptance truth table "+mask);
    assert((verdict==="LIVE")===(e.completeView&&e.finalView&&!e.spent),"seal resurrection "+mask);
    assert((verdict==="UNKNOWN_CHAIN")===(!e.completeView||!e.finalView),"chain view "+mask);
    assert((verdict==="UNAVAILABLE_SPEND")===(e.completeView&&e.finalView&&e.spent&&!e.bundleAvailable),"availability "+mask);
  }
  const good=Object.fromEntries(keys.map(k=>[k,true]));
  assert(classify(good)==="ACCEPTED_SUCCESSOR","honest");
  for(const key of ["anchorValid","intentValid","scopeValid","standingValid","pqValid","successorValid","traceValid"])
    assert(classify({...good,[key]:false})==="REJECTED_SPEND","bad "+key);
  assert(classify({...good,pqValid:undefined})==="REJECTED_SPEND","missing signature verdict");
  assert(classify({...good,bundleAvailable:false})==="UNAVAILABLE_SPEND","withholding");
  assert(classify({...good,finalView:false})==="UNKNOWN_CHAIN","reorg");
  assert(classify({...good,spent:false})==="LIVE","unspent");
  const p=[{op:"add",arg:250},{op:"xor",arg:17},{op:"add",arg:3}];
  const t=[13,7,22,25];
  assert(traceValid(13,p,t,25),"honest trace");
  for(let i=0;i<t.length;i++) {
    const bad=t.slice();bad[i]=(bad[i]+1)&255;
    assert(!traceValid(13,p,bad,25),"trace substitution "+i);
  }
  assert(!traceValid(13,p,t,24),"output substitution");
  assert(!traceValid(13,[{op:"unknown",arg:0}],[13,13],13),"unknown instruction");
  assert(!traceValid(256,[],[256],256),"invalid initial state");
  assert(traceValid(13,[],[13],13),"empty program");
  assert(step(255,{op:"add",arg:1})===0,"wraparound");
  const early=enrollment(100,6,120,110), covert=enrollment(100,6,120,99);
  assert(early.policyAccepts&&early.beforeCompromise,"pre-compromise");
  assert(covert.policyAccepts&&!covert.beforeCompromise,"covert compromise indistinguishable to cutoff");
  assert(!enrollment(115,6,120,130).policyAccepts,"strict cutoff boundary");
  for(let mask=0;mask<16;mask++){
    const [checksOutputs,eccGate,eccBroken,witnessPublic]=[0,1,2,3].map(i=>Boolean(mask&(1<<i)));
    assert(sameWitnessRedirect({checksOutputs,eccGate,eccBroken,witnessPublic})===
      (witnessPublic&&!checksOutputs&&(!eccGate||eccBroken)),"redirect "+mask);
  }
  return {checks, enumerated_verifier_inputs:1<<keys.length, verdict_counts:counts,
    redirect_inputs:16, status:"PASS", scope:"abstract verified-input policy and toy VM; no cryptographic or Bitcoin execution"};
}

console.log(JSON.stringify(runTests(require("./model.cjs")),null,2));
