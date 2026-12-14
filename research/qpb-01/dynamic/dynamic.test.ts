import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { canonical, keyId, shadowIdentity, shadowSign } from './src/index';
import { DOMAIN, enrollPolicy, policyID, verifyGrant, type Scope, type Policy, type Statement, type Opening, type Certificate } from './qpb-dynamic';
const genesis='0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206';
const seeds=Array.from({length:16},(_,i)=>createHash('sha256').update('QPB DYNAMIC PUBLIC TEST ONLY '+i).digest());
const keys=seeds.map(s=>shadowIdentity(s).public_key);
const scope=(n:number,k:number):Scope=>({format:'qpb-dynamic-policy-regtest-v1',network:'regtest',genesis,
  contract:'11'.repeat(48),enrollment:'22'.repeat(48),edge:'disprove',role:'existing_verifiers',threshold:k,count:n});
const expected=(p:Policy):Statement=>({format:'qpb-dynamic-grant-regtest-v1',network:'regtest',genesis,
  contract:p.contract,enrollment:p.enrollment,edge:p.edge,policy_id:policyID(p),txid:'33'.repeat(32),
  raw_digest:'44'.repeat(48),outcome_digest:'55'.repeat(48),
  inputs:[{outpoint:'66'.repeat(32)+':0',value:200000,script:'0020'+'77'.repeat(32),prior:'88'.repeat(48)}],
  outputs:[{value:99000,script:'6a',shadow_key_id:null},{value:99000,script:'0014'+'99'.repeat(20),shadow_key_id:keyId(keys[0])}],fee:2000});
const cert=(s:Statement,o:Opening[],inds:number[]):Certificate=>({statement:s,signatures:inds.map(i=>({...o[i],signature:shadowSign(seeds[i],s,DOMAIN)}))});
const copy=<T>(x:T)=>structuredClone(x);
const size=(x:unknown)=>Buffer.byteLength(canonical(x));
const checks:string[]=[];
function ok(name:string,value:unknown,want:unknown){assert.deepEqual(value,want,name);checks.push(name);}
const {policy:p,openings:o}=enrollPolicy(scope(3,2),keys.slice(0,3)),s=expected(p),c=cert(s,o,[0,2]);
const start=performance.now();
ok('2 of 3 valid',verifyGrant(p,s,c).kind,'authorized');
const verifyMs=performance.now()-start;
const {policy:p4,openings:o4}=enrollPolicy(scope(4,3),keys.slice(0,4)),s4=expected(p4),c4=cert(s4,o4,[0,1,3]);
ok('3 of 4 valid',verifyGrant(p4,s4,c4).kind,'authorized');
ok('missing independent policy',verifyGrant(undefined,s,c).kind,'missing');
ok('missing independent outcome',verifyGrant(p,undefined,c).kind,'missing');
ok('withheld cert',verifyGrant(p,s,undefined).kind,'missing');
ok('under threshold',verifyGrant(p,s,{...c,signatures:c.signatures.slice(0,1)}).kind,'missing');
ok('duplicate signer',verifyGrant(p,s,{...c,signatures:[c.signatures[0],c.signatures[0]]}).kind,'invalid');
for(const [name,edit] of [
 ['wrong index',(x:Certificate)=>{x.signatures[0].index=1;}],
 ['wrong key',(x:Certificate)=>{x.signatures[0].key=keys[1];}],
 ['wrong sibling',(x:Certificate)=>{x.signatures[0].branch[0]='aa'.repeat(48);}],
 ['extra sibling',(x:Certificate)=>{x.signatures[0].branch.push('aa'.repeat(48));}],
 ['short path',(x:Certificate)=>{x.signatures[0].branch.pop();}],
 ['index overflow',(x:Certificate)=>{x.signatures[0].index=3;}],
 ['wrong signature',(x:Certificate)=>{x.signatures[0].signature=c.signatures[1].signature;}],
 ['short signature',(x:Certificate)=>{x.signatures[0].signature='AA';}],
] as [string,(x:Certificate)=>void][]){const x=copy(c);edit(x);ok(name,verifyGrant(p,s,x).kind,'invalid');}
for(const [name,edit] of [
 ['txid',(x:Statement)=>{x.txid='aa'.repeat(32);}],
 ['raw transaction digest',(x:Statement)=>{x.raw_digest='aa'.repeat(48);}],
 ['outcome',(x:Statement)=>{x.outcome_digest='aa'.repeat(48);}],
 ['outpoint',(x:Statement)=>{x.inputs[0].outpoint='aa'.repeat(32)+':0';}],
 ['prior proof',(x:Statement)=>{x.inputs[0].prior='aa'.repeat(48);}],
 ['input script',(x:Statement)=>{x.inputs[0].script='51';}],
 ['payout script',(x:Statement)=>{x.outputs[1].script='0014'+'aa'.repeat(20);}],
 ['recipient key',(x:Statement)=>{x.outputs[1].shadow_key_id=keyId(keys[2]);}],
 ['fee and amount',(x:Statement)=>{x.outputs[1].value--;x.fee++;}],
 ['ordered outputs',(x:Statement)=>{x.outputs.reverse();}],
] as [string,(x:Statement)=>void][]){
  const t=copy(s);edit(t);
  ok('peer '+name,verifyGrant(p,s,{...c,statement:t}).kind,'invalid');
  ok('rebound '+name,verifyGrant(p,t,{...c,statement:t}).kind,'invalid');
}
const rival=copy(s);rival.outputs[1].script='0014'+'aa'.repeat(20);
const rivalCert=cert(rival,o,[0,2]);
ok('fully signed rival refused against expected settlement',verifyGrant(p,s,rivalCert).kind,'invalid');
ok('different locally selected settlement is a different authorization question',verifyGrant(p,rival,rivalCert).kind,'authorized');
ok('changed enrollment',verifyGrant({...p,enrollment:'aa'.repeat(48)},s,c).kind,'invalid');
ok('changed threshold',verifyGrant({...p,threshold:1},s,c).kind,'invalid');
ok('changed edge',verifyGrant({...p,edge:'challenge'},s,c).kind,'invalid');
ok('changed root',verifyGrant({...p,root:'aa'.repeat(48)},s,c).kind,'invalid');
ok('wrong chain',verifyGrant(p,{...s,genesis:'aa'.repeat(32)},c).kind,'invalid');
const badInput=copy(s);badInput.inputs.push(copy(s.inputs[0]));badInput.fee+=s.inputs[0].value;
ok('duplicated input',verifyGrant(p,badInput,{...c,statement:badInput}).kind,'invalid');
const underfee=copy(s);underfee.fee--;
ok('incorrect fee',verifyGrant(p,underfee,{...c,statement:underfee}).kind,'invalid');
let rejected=false;try{enrollPolicy(scope(3,2),[keys[0],keys[0],keys[2]]);}catch{rejected=true;}
ok('duplicate setup key refused',rejected,true);
// A hostile/incompetently pinned roster can contain the same key at two
// distinct authenticated indices. The verifier must still count distinct IDs.
const q=scope(2,2);
const hash=(tag:string,x:unknown)=>createHash('sha384').update(DOMAIN+'/'+tag+'\0'+canonical(x)).digest('hex');
const left=hash('MEMBER',{scope:q,index:0,key:keys[0]}),right=hash('MEMBER',{scope:q,index:1,key:keys[0]});
const dupPolicy:Policy={...q,root:hash('NODE',{left,right})},ds=expected(dupPolicy),dSig=shadowSign(seeds[0],ds,DOMAIN);
ok('distinct member indices same signer rejected',verifyGrant(dupPolicy,ds,{statement:ds,signatures:[
 {index:0,key:keys[0],branch:[right],signature:dSig},{index:1,key:keys[0],branch:[left],signature:dSig}]}).kind,'invalid');
// A fresh key holder has its own valid SLH signature but no enrollment role.
const fresh=copy(c);fresh.signatures[0].key=keys[15];fresh.signatures[0].signature=shadowSign(seeds[15],s,DOMAIN);
ok('self-selected fresh shadow key is not entitlement',verifyGrant(p,s,fresh).kind,'invalid');
const profiles=[];
for(const [n,k] of [[2,2],[3,2],[4,3],[8,6],[16,11],[16,2]]){
  const {policy,openings}=enrollPolicy(scope(n,k),keys.slice(0,n));
  const openingBytes=size(openings.slice(0,k));
  // Metadata excluding equal signature payload and statement in both forms.
  const fullRosterBytes=size({keys:keys.slice(0,n),indices:Array.from({length:k},(_,i)=>i)});
  const merkleBytes=size({policy,openings:openings.slice(0,k)});
  const fullPolicyBytes=size({policy,keys:keys.slice(0,n),indices:Array.from({length:k},(_,i)=>i)});
  profiles.push({n,k,depth:openings[0].branch.length,opening_json_bytes:openingBytes,full_roster_json_bytes:fullRosterBytes,
    merkle_with_policy_json_bytes:merkleBytes,full_with_policy_json_bytes:fullPolicyBytes,raw_signature_bytes:k*17088});
}
for(const b of seeds)b.fill(0);
console.log(JSON.stringify({status:'QPB_DYNAMIC_GRANT_SUBRELATION_PASS',checks:checks.length,check_names:checks,
  verified_real_thresholds:['2/3','3/4'],certificate_json_bytes:[size(c),size(c4)],median_verify_ms_not_measured:true,
  single_2_of_3_sample_ms:verifyMs,profiles,full_bitvm_adapter:false,native_outcome_verified:false,
  permissionless_unknown_challenger_authority:false,pq_security_certified:false,keys_retained:false},null,2));
