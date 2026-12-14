import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {canonical,publicKeyOf,shadowIdentity,shadowSign,signCompact} from './src/index';
import {entry,plan,verifyBatch,eccDigest,pqContext,anchorDigest,batchID,type Scope,type Member,type Entry,type Header,type Certificate,type Request} from './qpb05-batch';
const GENESIS='0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206';
const digest=(alg:string,x:string)=>createHash(alg).update(x).digest('hex');
const seed=(label:string,i:number)=>Buffer.from(digest('sha256','QPB05 PUBLIC TEST ONLY/'+label+'/'+i),'hex');
const ecc=[0,1,2].map(i=>seed('ecc',i)),pq=[0,1,2].map(i=>seed('slh',i));
const members:Member[]=ecc.map((s,i)=>({role:i?'verifier':'operator',ecc:Buffer.from(publicKeyOf(s)).toString('hex'),pq:shadowIdentity(pq[i]).public_key}));
const scope:Scope={format:'qpb-batch-setup-regtest-v1',network:'regtest',genesis:GENESIS,policy:digest('sha384','synthetic policy'),salt:digest('sha256','fixture salt'),members};
const descriptors=Array.from({length:64},(_,i)=>{
 const funding=[0,1].map(j=>digest('sha256','synthetic outpoint/'+i+'/'+j)+':0');
 // Opaque synthetic setup descriptor, no valid native transaction implied.
 const contract_id=digest('sha384','synthetic contract/'+i);
 const descriptor={format:'synthetic-setup-only',network:'regtest',genesis:GENESIS,contract_id,funding,
   graph:digest('sha384','graph/'+i),conditions:digest('sha384','conditions/'+i),recipients:members.map(m=>m.ecc)};
 return entry(contract_id,descriptor,funding);
});
const checks:string[]=[];
const ok=(label:string,a:unknown,b:unknown)=>{assert.deepEqual(a,b,label);checks.push(label);};
function signed(h:Header):Certificate{
 const ecc_sigs=ecc.map(k=>Buffer.from(signCompact(eccDigest(h),k)).toString('hex'));
 return {header:h,ecc_sigs,pq_sigs:pq.map(k=>shadowSign(k,{header:h,ecc_sigs},pqContext))};
}
const clone=<T>(x:T)=>structuredClone(x),size=(x:unknown)=>Buffer.byteLength(canonical(x));
const profiles=[];
for(const n of [1,2,4,8,16,32,64]){
 const es=descriptors.slice(0,n),p=plan(scope,es),c=signed(p.header);
 const req=p.openings.map((opening,i)=>({expected:es[i],opening}));
 const t=performance.now(),v=verifyBatch(p.header,c,req),batch_ms=performance.now()-t;
 ok('batch '+n,v.kind,'authorized');assert(v.kind==='authorized');
 ok('exact signature count '+n,v.slh_checks,3);ok('all entries '+n,v.contracts,es.map(e=>e.contract_id));
 const individual=[];
 let single_ms=0;
 // Individual baseline uses the identical relation with count=1. This is
 // a controlled cryptographic cost comparator, not legacy QPB wire bytes.
 for(const e of es){
   const one=plan(scope,[e]),cert=signed(one.header),r={expected:e,opening:one.openings[0]};
   const t=performance.now();const got=verifyBatch(one.header,cert,[r]);single_ms+=performance.now()-t;
   assert.equal(got.kind,'authorized');individual.push({certificate:cert,openings:one.openings});
 }
 profiles.push({contracts:n,batch_setup_signatures:3,individual_setup_signatures:3*n,
   batch_raw_pq_bytes:3*17088,individual_raw_pq_bytes:n*3*17088,
   batch_bytes:size({certificate:c,openings:p.openings}),individual_bytes:size(individual),
   cold_one_bytes:size({certificate:c,openings:[p.openings[0]]}),warm_opening_bytes:size(p.openings[0]),
   batch_verify_ms:batch_ms,individual_verify_ms:single_ms,anchor_digest:anchorDigest(c),batch_id:batchID(p.header)});
}
const p=plan(scope,descriptors.slice(0,5)),cert=signed(p.header);
const req:Request[]=[{expected:descriptors[4],opening:p.openings[4]}];
ok('odd count padding verifies',verifyBatch(p.header,cert,req).kind,'authorized');
ok('missing local pin',verifyBatch(undefined,cert,req).kind,'missing');
ok('missing certificate',verifyBatch(p.header,undefined,req).kind,'missing');
ok('missing opening',verifyBatch(p.header,cert,[{expected:descriptors[4],opening:undefined}]).kind,'missing');
ok('wrong expected contract',verifyBatch(p.header,cert,[{expected:descriptors[3],opening:p.openings[4]}]).kind,'invalid');
ok('repeated opening',verifyBatch(p.header,cert,[req[0],req[0]]).kind,'invalid');
const other=plan({...scope,salt:digest('sha256','other batch')},descriptors.slice(0,5));
ok('cross-scope certificate',verifyBatch(other.header,cert,req).kind,'invalid');
for(const [name,edit] of [
 ['root',(x:Certificate)=>{x.header.root='aa'.repeat(48);}],
 ['count',(x:Certificate)=>{x.header.count=6;}],
 ['policy',(x:Certificate)=>{x.header.scope.policy='aa'.repeat(48);}],
 ['member role',(x:Certificate)=>{x.header.scope.members[1].role='operator';}],
 ['member key',(x:Certificate)=>{x.header.scope.members[1].pq=x.header.scope.members[2].pq;}],
 ['ECC approval',(x:Certificate)=>{x.ecc_sigs[0]='00'.repeat(64);}],
 ['SLH approval',(x:Certificate)=>{x.pq_sigs[0]='A'.repeat(22784);}],
 ['missing signer',(x:Certificate)=>{x.pq_sigs.pop();}],
 ['extra signer',(x:Certificate)=>{x.pq_sigs.push(x.pq_sigs[0]);}],
 ['ordered approvals',(x:Certificate)=>{x.pq_sigs.reverse();}],
] as [string,(x:Certificate)=>void][]){
 const x=clone(cert);edit(x);ok('certificate '+name,verifyBatch(p.header,x,req).kind,'invalid');
}
for(const [name,edit] of [
 ['index',(x:NonNullable<Request['opening']>)=>{x.index=3;}],
 ['index outside count',(x:NonNullable<Request['opening']>)=>{x.index=5;}],
 ['claim digest',(x:NonNullable<Request['opening']>)=>{x.entry.claim_digest='aa'.repeat(48);}],
 ['funding',(x:NonNullable<Request['opening']>)=>{x.entry.funding[0]='ab'.repeat(32)+':0';}],
 ['sibling',(x:NonNullable<Request['opening']>)=>{x.path[0]='aa'.repeat(48);}],
 ['short path',(x:NonNullable<Request['opening']>)=>{x.path.pop();}],
 ['long path',(x:NonNullable<Request['opening']>)=>{x.path.push('aa'.repeat(48));}],
] as [string,(x:NonNullable<Request['opening']>)=>void][]){
 const o=clone(p.openings[4]);edit(o);ok('opening '+name,verifyBatch(p.header,cert,[{expected:descriptors[4],opening:o}]).kind,'invalid');
}
// Local full-catalog checks; a selective opening cannot establish them.
assert.throws(()=>plan(scope,[descriptors[0],descriptors[0]]));checks.push('duplicate contract rejected');
const overlap=clone(descriptors[1]);overlap.funding[0]=descriptors[0].funding[0];
assert.throws(()=>plan(scope,[descriptors[0],overlap]));checks.push('overlapping roots rejected');
const dup=clone(scope);dup.members[2]=clone(dup.members[1]);
assert.throws(()=>plan(dup,[descriptors[0]]));checks.push('duplicate member rejected');
assert.throws(()=>plan(scope,[]));checks.push('empty batch rejected');
assert.throws(()=>plan(scope,[...descriptors,descriptors[0]]));checks.push('oversize batch rejected');
const wrongFunding=clone(descriptors[4]);wrongFunding.funding.reverse();
ok('ordered funding bound',verifyBatch(p.header,cert,[{expected:wrongFunding,opening:p.openings[4]}]).kind,'invalid');
const wrongClaim=entry(descriptors[4].contract_id,{format:'different descriptor'},descriptors[4].funding);
ok('exact descriptor bound',verifyBatch(p.header,cert,[{expected:wrongClaim,opening:p.openings[4]}]).kind,'invalid');
const changed=clone(cert);changed.ecc_sigs[0]='00'.repeat(64);
ok('anchor binds complete signed certificate',anchorDigest(changed)===anchorDigest(cert),false);
for(const k of [...ecc,...pq])k.fill(0);
console.log(JSON.stringify({status:'QPB05_BATCH_CONSENT_PASS',checks:checks.length,check_names:checks,profiles,
 individual_positive_verifications:127,batch_positive_sizes:7,local_full_catalog_premise:true,
 native_settlement_verified:false,actual_timestamp_verified:false,pq_security_certified:false,
 synthetic_public_test_keys:true},null,2));
