// QPROOF-02: synthetic client-side transition kernel. No cryptography, Bitcoin
// parsing, chain-state verification, networking or production serialization.
const MAX=2100000000000000;
const HEX=/^[0-9a-f]{64}$/;
const OUT=/^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$/;
function requireThat(x,msg){if(!x)throw Error(msg);}
function amount(x){requireThat(Number.isSafeInteger(x)&&x>=0&&x<=MAX,'bad amount');return x;}
function sum(xs){let s=0;for(const x of xs){s+=amount(x);requireThat(s<=MAX,'sum exceeds money range');}return s;}
function unique(xs){return new Set(xs).size===xs.length;}
function outpoint(s){return typeof s==='string'&&OUT.test(s)&&Number(s.split(':')[1])<=4294967295;}
function allocate(values,total){
  amount(total);sum(values);
  let left=total;return values.map(v=>{const n=Math.min(v,left);left-=n;return n;});
}
// Preconditions: tx and prev are independently validated, immutable input
// snapshots under the same verifier policy. recipients are verified bindings
// supplied by the wallet, not fields found in a Bitcoin transaction.
// Every input must have a resolved standing amount (including explicit zero).
function derive(tx,prev,recipients,policy){
  requireThat(policy&&['synthetic'].includes(policy.network)&&HEX.test(policy.epoch),'bad synthetic policy');
  requireThat(tx&&HEX.test(tx.id)&&Array.isArray(tx.inputs)&&tx.inputs.length>0&&Array.isArray(tx.outputs)&&tx.outputs.length>0,'bad tx');
  requireThat(tx.inputs.every(outpoint)&&unique(tx.inputs),'duplicate or bad input');
  requireThat(Array.isArray(prev)&&prev.length===tx.inputs.length,'unresolved input');
  requireThat(Array.isArray(recipients)&&recipients.length===tx.outputs.length,'unresolved recipient');
  for(let i=0;i<prev.length;i++){
    const p=prev[i];
    requireThat(p&&p.outpoint===tx.inputs[i]&&p.epoch===policy.epoch&&HEX.test(p.proof),'wrong predecessor/policy');
    requireThat(amount(p.standing)<=amount(p.value),'standing exceeds input value');
    requireThat(p.standing===0?p.owner===null:HEX.test(p.owner),'bad standing owner');
  }
  const inputTotal=sum(prev.map(p=>p.value)),outputTotal=sum(tx.outputs);
  requireThat(outputTotal<=inputTotal,'outputs exceed inputs');
  const standingIn=sum(prev.map(p=>p.standing));
  const shares=allocate(tx.outputs,standingIn);
  const outputs=shares.map((standing,i)=>{
    const key=recipients[i];
    requireThat(key===null||HEX.test(key),'bad recipient key');
    requireThat(standing===0||key!==null,'positive standing requires recipient binding');
    return {vout:i,value:tx.outputs[i],standing,owner:standing?key:null};
  });
  const standingOut=sum(shares);
  return {domain:'QPROOFVM/TRANSITION/synthetic-v0',network:policy.network,epoch:policy.epoch,txid:tx.id,
    inputs:prev.map(p=>({outpoint:p.outpoint,value:p.value,standing:p.standing,owner:p.owner,proof:p.proof})),
    outputs,fee:inputTotal-outputTotal,standingBurn:standingIn-standingOut};
}
// The callback is an explicit trust boundary. A real adapter must verify a
// domain-separated PQ signature over canonical manifest bytes by the named key.
// This prototype exercises only authorization coverage and exact binding.
function verify(tx,prev,recipients,policy,manifest,auth,check){
  const expected=derive(tx,prev,recipients,policy);
  const message=JSON.stringify(expected);
  requireThat(JSON.stringify(manifest)===message,'manifest mismatch');
  const keys=[...new Set(expected.inputs.filter(p=>p.standing>0).map(p=>p.owner))].sort();
  requireThat(Array.isArray(auth)&&auth.length===keys.length&&typeof check==='function','authorization coverage');
  const received=auth.map(a=>a&&a.key).sort();
  requireThat(JSON.stringify(received)===JSON.stringify(keys),'authorization keys');
  for(const a of auth)requireThat(check(a.key,message,a.signature)===true,'invalid authorization');
  return expected;
}
function runTests(){
  let passed=0;
  function eq(a,b,label){requireThat(JSON.stringify(a)===JSON.stringify(b),label);passed++;}
  function rejects(fn,label){let failed=false;try{fn();}catch(e){failed=true;}requireThat(failed,label);passed++;}
  const id=n=>n.toString(16).padStart(64,'0');
  const policy={network:'synthetic',epoch:id(90)};
  const tx={id:id(50),inputs:[id(1)+':0',id(2)+':0'],outputs:[100,100]};
  const prev=tx.inputs.map((outpoint,i)=>({outpoint,value:100,standing:100,owner:id(i+3),proof:id(i+11),epoch:policy.epoch}));
  const recipients=[id(5),id(6)];
  const manifest=derive(tx,prev,recipients,policy);
  // Test-only oracle tokens, explicitly not signature objects.
  const signed=JSON.stringify(manifest);
  const auth=prev.map(p=>({key:p.owner,signature:'fixture:'+p.owner}));
  const check=(key,msg,sig)=>msg===signed&&sig==='fixture:'+key;
  eq(verify(tx,prev,recipients,policy,manifest,auth,check).outputs.map(o=>o.standing),[100,100],'joint allocation');
  eq(verify(tx,prev,recipients,policy,manifest,[...auth].reverse(),check),manifest,'signature ordering');
  rejects(()=>verify(tx,prev,recipients,policy,manifest,[auth[0]],check),'missing signer');
  rejects(()=>verify(tx,prev,recipients,policy,manifest,[auth[0],auth[0]],check),'duplicate signer');
  rejects(()=>verify(tx,prev,recipients,policy,manifest,[auth[0],{...auth[1],signature:'bad'}],check),'bad signature');
  rejects(()=>verify(tx,prev,recipients,policy,{...manifest,fee:1},auth,check),'changed fee');
  rejects(()=>verify(tx,prev,[id(7),recipients[1]],policy,manifest,auth,check),'changed recipient');
  rejects(()=>derive(tx,prev.slice(0,1),recipients,policy),'missing predecessor');
  rejects(()=>derive({...tx,inputs:[tx.inputs[0],tx.inputs[0]]},[prev[0],prev[0]],recipients,policy),'duplicate outpoint');
  rejects(()=>derive(tx,[{...prev[0],standing:101},prev[1]],recipients,policy),'overclaim');
  rejects(()=>derive(tx,[{...prev[0],epoch:id(91)},prev[1]],recipients,policy),'wrong epoch');
  rejects(()=>derive(tx,prev,[null,recipients[1]],policy),'missing recipient');
  rejects(()=>derive({...tx,outputs:[100,101]},prev,recipients,policy),'inflation');
  rejects(()=>verify(tx,[{...prev[0],proof:id(99)},prev[1]],recipients,policy,manifest,auth,check),'changed predecessor');
  const feeTx={...tx,outputs:[90,90]};
  eq(derive(feeTx,prev,recipients,policy).standingBurn,20,'fee burn');
  const mixed=[prev[0],{...prev[1],standing:0,owner:null}];
  eq(derive(tx,mixed,recipients,policy).outputs.map(o=>o.standing),[100,0],'mixed input');
  const zero=prev.map(p=>({...p,standing:0,owner:null}));
  const zeroManifest=derive(tx,zero,recipients,policy);
  eq(verify(tx,zero,recipients,policy,zeroManifest,[],()=>false).outputs.map(o=>o.standing),[0,0],'resolved zero');
  const same=[prev[0],{...prev[1],owner:prev[0].owner}];
  const sameManifest=derive(tx,same,recipients,policy);
  eq(verify(tx,same,recipients,policy,sameManifest,[auth[0]],(k,m,s)=>m===JSON.stringify(sameManifest)&&s==='fixture:'+k),sameManifest,'one authorization per distinct key');
  let allocation_cases=0;
  for(let a=0;a<=8;a++)for(let b=0;b<=8;b++)for(let x=0;x<=a+b;x++)for(let y=0;y<=a+b-x;y++){
    const total=a+b,values=[x,y],out=allocate(values,total);
    eq(out.reduce((s,n)=>s+n,0),Math.min(total,x+y),'conservation fully standing');
    for(let t=0;t<=total;t++){
      const z=allocate(values,t);
      eq(z.reduce((s,n)=>s+n,0),Math.min(t,x+y),'conservation');
      eq(z.every((n,i)=>0<=n&&n<=values[i]),true,'output bound');
      if(t<total)eq(z.every((n,i)=>n<=allocate(values,t+1)[i]),true,'monotonicity');
      allocation_cases++;
    }
  }
  return {status:'PASS_SYNTHETIC_ONLY',assertions:passed,allocation_cases,joint_example:manifest.outputs,fee_burn:20};
}
console.log(JSON.stringify(runTests(),null,2));
