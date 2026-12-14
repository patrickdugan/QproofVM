// Explicit stylized economic model; no market observations or security claims.
function run(){
  let assertions=0;const eq=(a,b,m)=>{if(a!==b)throw Error(m);assertions++;};
  const pop=x=>{let n=0;while(x){n+=x&1;x>>=1;}return n;};
  let quorumCases=0;
  const thresholds=[];
  for(let n=1;n<=8;n++)for(let k=1;k<=n;k++){
    const qs=Array.from({length:1<<n},(_,i)=>i).filter(x=>pop(x)===k);
    let min=n;
    for(const a of qs)for(const b of qs){min=Math.min(min,pop(a&b));quorumCases++;}
    eq(min,Math.max(0,2*k-n),'minimum quorum intersection');
    for(let f=0;f<=n;f++){
      const honestIntersection=min>f,live=k<=n-f;
      eq(honestIntersection,2*k>n+f,'honest intersection');
      eq(live,k+f<=n,'availability');
      if(n===3||n===4)thresholds.push({n,k,f,honestIntersection,live,raw_runtime_signature_bytes:k*17088,all_member_setup_bytes:n*17088});
    }
  }
  let allocationCases=0;
  for(let v=0;v<=20;v++)for(let s=0;s<=v;s++)for(let x=0;x<=v;x++)for(let y=0;y<=v-x;y++){
    const a=Math.min(s,x),b=Math.min(s-a,y),burn=s-a-b;
    eq(a+b,Math.min(s,x+y),'sum');eq(burn,Math.max(0,(v-x-y)-(v-s)),'burn');
    eq(burn<=v-x-y,true,'fee bound');allocationCases++;
  }
  // a: share of accessible venue capacity adopting; r: recognized contract
  // provenance; c: share of adopters sharing pinned policy; q: delivery;
  // fpr: conditional honest failure; all are scenario parameters.
  // Strict known-contract gates deny missing; permissive gates accept missing.
  const profiles=[];
  for(const a of [0,.25,.5,.75,1])for(const r of [.5,1])for(const c of [.8,1])for(const q of [.5,.9,1]){
    const fpr=.01,cohort=a*r*c;
    const explicit=cohort*q,unknown=cohort*(1-q);
    const strictUnauthorized=1-cohort,permissiveUnauthorized=1-explicit;
    const strictHonestRejection=a*r*(1-c)+cohort*(1-q+q*fpr);
    const permissiveHonestRejection=a*r*(1-c)+cohort*q*fpr;
    for(const p of [explicit,unknown,strictUnauthorized,permissiveUnauthorized,strictHonestRejection,permissiveHonestRejection])eq(p>=-1e-12&&p<=1+1e-12,true,'probability bound');
    eq(Math.abs(explicit+unknown+strictUnauthorized-1)<1e-12,true,'capacity conservation');
    eq(strictUnauthorized<=permissiveUnauthorized+1e-12,true,'strict unknown');
    profiles.push({adoption:a,recognition:r,policy_agreement:c,availability:q,conditional_false_positive:fpr,
      explicit_unauthorized_rejection:explicit,unknown_quarantine:unknown,
      strict_unauthorized_accessible_capacity:strictUnauthorized,permissive_unauthorized_accessible_capacity:permissiveUnauthorized,
      strict_honest_rejection:strictHonestRejection,permissive_honest_rejection:permissiveHonestRejection});
  }
  return {status:'QPB01_MODEL_PASS',assertions,quorum_pairs:quorumCases,allocation_cases:allocationCases,
    threshold_cases:thresholds,adoption_scenarios:profiles,assumptions:'capacity-weighted one-shot venues, no strategic rerouting, all recognized cases have local enrolled policy; unrecognized/nonadopting capacity accepts; policy mismatch rejects honest deposits, can accept unauthorized under different convention; no empirical rates'};
}
console.log(JSON.stringify(run(),null,2));
