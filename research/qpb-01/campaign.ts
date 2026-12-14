import assert from 'node:assert/strict';
import * as bitcoin from 'bitcoinjs-lib';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { randomBytes } from 'node:crypto';
import { canonical, publicKeyOf, signCompact, shadowIdentity, shadowSign,
  writeDetached, bitcoinAttestations, type ProofNode } from './src/index';
import { NS,ENROLL,ZERO,RECIPIENT,CUSTODY,GENESIS,NET,hex,sha,H,signingDigest,at,scriptFor,vaultScript,p2wpkh,
  contractClaim,enrollmentID,zeroID,stampDigest,allocation,bindingStatement,Exchange,
  type Member,type ClaimBody,type Enrollment,type Stamped,type ZeroBody,type Binding,type Branch,type Link,
  type Evidence,type Policy,type Scan,type Verdict,type Role } from './qpb-standing';

const child=spawn('python3',[process.env.QPB_DRIVER!],{stdio:['pipe','pipe','inherit']});
const closed=once(child,'close'),lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
async function rpc<T>(...args:unknown[]):Promise<T>{child.stdin.write(JSON.stringify(args)+'\n');const a=await lines.next();assert(!a.done,'driver ended');return JSON.parse(a.value);}
const live=(d:string)=>rpc<boolean>('current',d);
const scan=()=>rpc<Scan>('scan');
const mine=(n:number)=>rpc<string[]>('mine',n);
const sk=[randomBytes(32),randomBytes(32),randomBytes(32)];
const qk=[randomBytes(32),randomBytes(32),randomBytes(32)];
const members:Member[]=sk.map((s,i)=>({ecc:hex(publicKeyOf(s)),pq:shadowIdentity(qk[i]).public_key}));
const pq=(i:number,x:unknown,c:string)=>shadowSign(qk[i],x,c);
const ecc=(i:number,x:unknown,c:string)=>hex(signCompact(signingDigest(c,x),sk[i]));
const secrets=[randomBytes(32),randomBytes(32),randomBytes(32)];
const scripts=secrets.map(s=>scriptFor(members.slice(0,2),hex(sha(s))));
const vaults=scripts.map(vaultScript);
const empty=():Evidence=>({enrollments:{},zeros:{},links:{},alternatives:{},linkAlternatives:{}});
const buf=(x:string)=>Buffer.from(x,'hex');
const concat=(...x:Uint8Array[])=>Buffer.concat(x);
function makeTx(inputs:{op:string;seq:number}[],outputs:{script:string;value:number}[]){
  const t=new bitcoin.Transaction();t.version=2;
  for(const x of inputs){const [id,i]=x.op.split(':');t.addInput(buf(id).reverse(),Number(i),x.seq);}
  for(const o of outputs)t.addOutput(buf(o.script),BigInt(o.value));
  return t;
}
function nativeSig(t:bitcoin.Transaction,i:number,script:string,value:number,k:number){
  return bitcoin.script.signature.encode(signCompact(t.hashForWitnessV0(i,buf(script),BigInt(value),bitcoin.Transaction.SIGHASH_ALL),sk[k]),bitcoin.Transaction.SIGHASH_ALL);
}
function terminal(op:string,j:number,role:Role,k:number,value:number,wrong=false){
  const t=makeTx([{op,seq:role==='normal'?2:0xfffffffd}],[{script:p2wpkh(members[k].ecc),value}]);
  const template=t.toHex(),s=scripts[j];
  const w=[Buffer.alloc(0),nativeSig(t,0,s,200000,0),nativeSig(t,0,s,200000,1)];
  if(role==='dispute')w.push(wrong?Buffer.alloc(32,0):secrets[j],Buffer.alloc(0));else w.push(Buffer.from([1]));
  w.push(buf(s));t.setWitness(0,w);
  assert.equal(t.getId(),bitcoin.Transaction.fromHex(template).getId());
  return {t,branch:{role,template,grants:[k]} as Branch};
}
function enroll(op:string,j:number,graph:Branch[]):Enrollment{
  const b:ClaimBody={format:'qpb-contract-regtest-v1',network:'regtest',genesis:GENESIS,salt:hex(randomBytes(32)),
    funding:{outpoint:op,value:200000,script:vaults[j]},witness_script:scripts[j],challenge:hex(sha(secrets[j])),
    members:members.slice(0,2),threshold:2,graph};
  const claim=contractClaim(b),ecc_sigs=[0,1].map(i=>ecc(i,claim,'SETUP-ECC'));
  return {claim,ecc_sigs,pq_sigs:[0,1].map(i=>pq(i,{claim,ecc_sigs},ENROLL))};
}
type Op={op:'sha256'|'append'|'prepend';arg?:Uint8Array};
function batch(digests:Buffer[]){
  const layers:Buffer[][]=[digests.map(d=>sha(concat(Uint8Array.of(0),d)))];
  while(layers.at(-1)!.length>1){const a=layers.at(-1)!,b:Buffer[]=[];
    for(let i=0;i<a.length;i+=2)b.push(sha(concat(Uint8Array.of(1),a[i],a[i+1]??a[i])));layers.push(b);}
  return {root:layers.at(-1)![0],path:(index:number):Op[]=>{
    const ops:Op[]=[{op:'prepend',arg:Uint8Array.of(0)},{op:'sha256'}];
    for(const a of layers.slice(0,-1)){
      const other=a[index^1]??a[index];
      if(index&1)ops.push({op:'prepend',arg:concat(Uint8Array.of(1),other)});
      else ops.push({op:'prepend',arg:Uint8Array.of(1)},{op:'append',arg:other});
      ops.push({op:'sha256'});index>>=1;
    }return ops;
  }};
}
function stamp<T extends Enrollment|ZeroBody>(body:T,index:number,b:ReturnType<typeof batch>,s:Scan,id:string):Stamped<T>{
  const r=new Map(s.records).get(id)!;const raw=buf(r.stripped),pos=raw.indexOf(b.root);
  assert(pos>=0&&raw.indexOf(b.root,pos+1)<0);
  assert.equal(hex(bitcoin.Transaction.fromHex(r.hex).outs[0].script),'6a20'+hex(b.root));
  const ops=b.path(index);
  ops.push({op:'prepend',arg:raw.subarray(0,pos)},{op:'append',arg:raw.subarray(pos+32)},{op:'sha256'},{op:'sha256'});
  let p=r.pos;for(const h of r.branch){ops.push({op:p&1?'prepend':'append',arg:buf(h).reverse()},{op:'sha256'},{op:'sha256'});p>>=1;}
  let node:ProofNode={attest:[{bitcoin:r.height}]};
  for(const op of ops.reverse())node={ops:[{...op,next:node}]};
  const ots=writeDetached(stampDigest(body),node);
  const a=bitcoinAttestations(ots,stampDigest(body));
  assert.equal(a.length,1);assert.equal(a[0].height,r.height);assert.equal(hex(a[0].message),new Map(s.roots).get(r.height));
  return {body,ots:Buffer.from(ots).toString('base64')};
}
function recipient(txid:string,i:number,value:number,k:number):Binding{
  const statement=bindingStatement(txid,i,value,p2wpkh(members[k].ecc),members[k]),ecc_sig=ecc(k,statement,'RECIPIENT-ECC');
  return {statement,ecc_sig,pq_sig:pq(k,{statement,ecc_sig},RECIPIENT)};
}
function signP2WPKH(t:bitcoin.Transaction,i:number,value:number,k:number){
  const code=hex(bitcoin.payments.p2pkh({pubkey:buf(members[k].ecc),network:NET}).output!);
  t.setWitness(i,[nativeSig(t,i,code,value,k),buf(members[k].ecc)]);
}
const clone=<T>(v:T)=>structuredClone(v);
const rawB=(x:unknown)=>Buffer.byteLength(canonical(x));
const checks:Record<string,string>={};
function check(name:string,got:unknown,want:unknown){assert.deepEqual(got,want,name);checks[name]='PASS';}
function accepted(v:Verdict,standing:number){assert(v.kind==='authorized');assert.equal(v.fact.standing,standing);return v.fact;}
function kind(v:Verdict){return v.kind;}
async function main(){
  const funding=await rpc<{txid:string;hex:string;vsize:number}>('fund',Object.fromEntries([
    ...vaults.map(v=>[bitcoin.address.fromOutputScript(buf(v),NET),.002]),
    [bitcoin.address.fromOutputScript(buf(p2wpkh(members[0].ecc)),NET),.0005]]));
  await mine(1);
  const f=bitcoin.Transaction.fromHex(funding.hex);
  const ops=vaults.map(v=>at(funding.txid,f.outs.findIndex(o=>hex(o.script)===v&&Number(o.value)===200000)));
  const zeroOp=at(funding.txid,f.outs.findIndex(o=>hex(o.script)===p2wpkh(members[0].ecc)&&Number(o.value)===50000));
  assert(ops.every(x=>!x.endsWith(':-1'))&&!zeroOp.endsWith(':-1'));
  const normal=ops.map((op,j)=>terminal(op,j,'normal',0,190000));
  const dispute=ops.map((op,j)=>terminal(op,j,'dispute',1,185000));
  check('premature normal spend refused',(await rpc<{allowed:boolean}>('test',normal[0].t.toHex())).allowed,false);
  const bad=terminal(ops[1],1,'dispute',1,185000,true);
  check('incorrect native dispute preimage refused',(await rpc<{allowed:boolean}>('test',bad.t.toHex())).allowed,false);
  const start=process.hrtime.bigint();
  const roots=ops.map((op,j)=>enroll(op,j,[normal[j].branch,dispute[j].branch]));
  const rivalNormal=terminal(ops[0],0,'normal',1,189000);
  const rival=enroll(ops[0],0,[rivalNormal.branch,dispute[0].branch]);
  const statement:ZeroBody['statement']={format:'qpb-zero-regtest-v1',network:'regtest',genesis:GENESIS,
    outpoint:zeroOp,value:50000,script:p2wpkh(members[0].ecc),salt:hex(randomBytes(32)),authority:members[2].pq};
  const zero:ZeroBody={statement,signature:pq(2,statement,ZERO)};
  const setupMs=Number(process.hrtime.bigint()-start)/1e6;
  const bodies=[...roots,rival,zero],b=batch(bodies.map(stampDigest));
  const anchor=await rpc<{txid:string;hex:string;vsize:number}>('fund',{data:hex(b.root)});
  const anchorBlocks=await mine(2),initial=await scan(),height=new Map(initial.records).get(anchor.txid)!.height;
  const stamped=bodies.map((x,i)=>stamp(x,i,b,initial,anchor.txid));
  const data=empty();for(let i=0;i<3;i++)data.enrollments[ops[i]]=stamped[i] as Stamped<Enrollment>;
  data.zeros[zeroOp]=stamped[4] as Stamped<ZeroBody>;
  const p:Policy={cutoff:height,depth:2,enrollmentPins:Object.fromEntries(ops.map((op,i)=>[op,enrollmentID(roots[i])])),
    zeroPins:{[zeroOp]:zeroID(zero)},zeroAuthority:members[2].pq};
  const open=(s:Scan,e:Evidence=data,policy:Policy=p,r:Record<string,Stamped<Enrollment>[] >={},l:Record<string,Link[]>={})=>new Exchange(s,policy,e,r,l,live);
  // Pre-signed normal and dispute transactions already existed before anchor.
  const unauthorized=terminal(ops[2],2,'normal',0,180000);
  const txs=[normal[0].t,dispute[1].t,unauthorized.t];
  for(const t of txs){check('Core accepts isolated spend '+t.getId().slice(0,8),(await rpc<{allowed:boolean}>('test',t.toHex())).allowed,true);check('broadcast exact tx '+t.getId().slice(0,8),await rpc<string>('send',t.toHex()),t.getId());}
  const settlementBlocks=await mine(2),s=await scan();
  const targets=txs.map(t=>at(t.getId()));
  let ex=open(s);
  const t0=performance.now(),a=accepted(await ex.current(targets[0]),190000),normalMs=performance.now()-t0;
  const normalWork=ex.metrics();
  accepted(await open(s).current(targets[1]),185000);
  check('exchange normal deposit',(await open(s).deposit(targets[0],p2wpkh(members[0].ecc),190000)).decision,'accept');
  check('exchange dispute deposit',(await open(s).deposit(targets[1],p2wpkh(members[1].ecc),185000)).decision,'accept');
  check('exchange unauthorized deposit',(await open(s).deposit(targets[2],p2wpkh(members[0].ecc),180000)).decision,'decline');
  check('exchange wrong recipient',(await open(s).deposit(targets[0],p2wpkh(members[1].ecc),190000)).decision,'decline');
  check('complete ECC compromise: confirmed unauthorized settlement',kind(await open(s).current(targets[2])),'unauthorized');
  const missing=clone(data);delete missing.enrollments[ops[0]];
  check('withheld enrollment',kind(await open(s,missing).current(targets[0])),'missing');
  check('exchange missing evidence quarantined',(await open(s,missing).deposit(targets[0],p2wpkh(members[0].ecc),190000)).decision,'quarantine');
  const badStamp=clone(data);badStamp.enrollments[ops[0]].ots=stamped[1].ots;
  check('wrong timestamp leaf',kind(await open(s,badStamp).current(targets[0])),'invalid');
  const oldCut={...p,cutoff:height-1};
  check('cutoff before timestamp',kind(await open(s,data,oldCut).current(targets[0])),'invalid');
  check('peer omits independently retained eligible rival',kind(await open(s,data,p,{[ops[0]]:[stamped[3] as Stamped<Enrollment>]}).current(targets[0])),'conflicting');
  const peer=clone(data);peer.alternatives[ops[0]]=[stamped[3] as Stamped<Enrollment>];
  check('peer presents eligible rival',kind(await open(s,peer).current(targets[0])),'conflicting');
  check('exchange conflict quarantined',(await open(s,peer).deposit(targets[0],p2wpkh(members[0].ecc),190000)).decision,'quarantine');
  check('hidden rival negative control',kind(await open(s).current(targets[0])),'authorized');
  const altered=clone(data);altered.enrollments[ops[0]].body.claim.graph[0].grants[0]=1;
  check('altered graph',kind(await open(s,altered).current(targets[0])),'invalid');
  const unsigned=clone(data);unsigned.enrollments[ops[0]].body.pq_sigs[0]='A'.repeat(22784);
  check('invalid PQ enrollment',kind(await open(s,unsigned).current(targets[0])),'invalid');
  const eccBad=clone(data);eccBad.enrollments[ops[0]].body.ecc_sigs[1]='00'.repeat(64);
  check('invalid ECC enrollment',kind(await open(s,eccBad).current(targets[0])),'invalid');
  const wrongRoot=clone(data);wrongRoot.enrollments[ops[0]]=data.enrollments[ops[1]];
  check('cross-outpoint substitution',kind(await open(s,wrongRoot).current(targets[0])),'invalid');
  const wrongNet=clone(data);(wrongNet.enrollments[ops[0]].body.claim as any).network='mainnet';
  check('cross-network substitution',kind(await open(s,wrongNet).current(targets[0])),'invalid');
  const duplicate=clone(data);duplicate.enrollments[ops[0]].body.claim.members[1]=duplicate.enrollments[ops[0]].body.claim.members[0];
  check('duplicate participant',kind(await open(s,duplicate).current(targets[0])),'invalid');
  const incomplete=clone(data);incomplete.alternatives[ops[0]]=[{...(stamped[3] as Stamped<Enrollment>),ots:''}];
  check('unavailable rival fails closed',kind(await open(s,incomplete).current(targets[0])),'missing');

  // Actual mixed-input continuation: 190k standing plus explicit 50k zero,
  // pay 5k fee, outputs 120k+115k, second output carries 70k standing.
  const t=makeTx([{op:targets[0],seq:0xfffffffd},{op:zeroOp,seq:0xfffffffd}],
    [{value:120000,script:p2wpkh(members[0].ecc)},{value:115000,script:p2wpkh(members[1].ecc)}]);
  signP2WPKH(t,0,190000,0);signP2WPKH(t,1,50000,0);
  check('mixed continuation accepted by Core',(await rpc<{allowed:boolean}>('test',t.toHex())).allowed,true);
  await rpc('send',t.toHex());await mine(2);
  const s2=await scan(),tid=t.getId(),bindings=[recipient(tid,0,120000,0),recipient(tid,1,115000,1)];
  const m=open(s2).derive(tid,bindings);
  check('mixed allocation',m.outputs.map(o=>o.standing),[120000,70000]);check('fee',m.fee,5000);check('standing burn',m.burn,0);
  check('predecessor proof ID',m.inputs[0].proof,a.proof);
  const link:Link={manifest:m,bindings,auth:[{key:members[0].pq,signature:pq(0,m,CUSTODY)}]};data.links[tid]=link;
  const ct=performance.now(),fact=accepted(await open(s2).current(at(tid,1)),70000),custodyMs=performance.now()-ct;
  check('partial standing on second output',fact.value,115000);
  check('exchange partial threshold accepts',(await open(s2).deposit(at(tid,1),p2wpkh(members[1].ecc),70000)).decision,'accept');
  check('exchange full standing threshold declines',(await open(s2).deposit(at(tid,1),p2wpkh(members[1].ecc),115000)).decision,'decline');
  check('exchange spent deposit declines',(await open(s2).deposit(targets[0],p2wpkh(members[0].ecc),190000)).decision,'decline');
  check('historical spent settlement remains verifiable',((await open(s2).current(targets[0])) as any).spent,true);
  const omitted=clone(data);delete omitted.zeros[zeroOp];
  check('omitted zero remains missing',kind(await open(s2,omitted).current(at(tid,1))),'missing');
  const noAuth=clone(data);noAuth.links[tid].auth=[];
  check('missing custody signer',kind(await open(s2,noAuth).current(at(tid,1))),'invalid');
  const changedAmount=clone(data);changedAmount.links[tid].manifest.outputs[1].standing++;
  check('amount mutation',kind(await open(s2,changedAmount).current(at(tid,1))),'invalid');
  const noBind=clone(data);noBind.links[tid].bindings[1]=null;
  check('missing recipient binding',kind(await open(s2,noBind).current(at(tid,1))),'missing');
  const wrongBind=clone(data);wrongBind.links[tid].bindings.reverse();
  check('swapped recipient',kind(await open(s2,wrongBind).current(at(tid,1))),'invalid');
  // A second continuation consumes both outputs. All positive owners sign.
  const u=makeTx([{op:at(tid,0),seq:0xfffffffd},{op:at(tid,1),seq:0xfffffffd}],[{value:185000,script:p2wpkh(members[0].ecc)}]);
  signP2WPKH(u,0,120000,0);signP2WPKH(u,1,115000,1);
  check('merged continuation Core',(await rpc<{allowed:boolean}>('test',u.toHex())).allowed,true);
  await rpc('send',u.toHex());const ublocks=await mine(2),s3=await scan(),uid=u.getId();
  const ub=[recipient(uid,0,185000,0)],um=open(s3).derive(uid,ub);
  check('unprotected pays fees first',um.burn,5000);check('merged fee',um.fee,50000);
  data.links[uid]={manifest:um,bindings:ub,auth:[0,1].map(k=>({key:members[k].pq,signature:pq(k,um,CUSTODY)}))};
  accepted(await open(s3).current(at(uid)),185000);
  const oneSigner=clone(data);oneSigner.links[uid].auth.pop();
  check('joint signer omission',kind(await open(s3,oneSigner).current(at(uid))),'invalid');
  // Valid rival recipient shadow key with same ECC script, fully reauthorized.
  const old=members[0],statement2=bindingStatement(uid,0,185000,p2wpkh(old.ecc),{ecc:old.ecc,pq:members[2].pq});
  const es=ecc(0,statement2,'RECIPIENT-ECC'),alternativeBinding={statement:statement2,ecc_sig:es,pq_sig:pq(2,{statement:statement2,ecc_sig:es},RECIPIENT)};
  const altM=open(s3).derive(uid,[alternativeBinding]);
  const altL:Link={manifest:altM,bindings:[alternativeBinding],auth:[0,1].map(k=>({key:members[k].pq,signature:pq(k,altM,CUSTODY)}))};
  check('locally retained authorized custody rival',kind(await open(s3,data,p,{}, {[uid]:[altL]}).current(at(uid))),'conflicting');
  // Orphan last confirming block: new view loses required depth; old view
  // refuses current even though its historical result remains reproducible.
  const oldView=open(s3);
  await rpc('invalidate',ublocks[1]);const shallow=await scan();
  check('old tip refused',kind(await oldView.current(at(uid))),'missing');
  check('depth loss',kind(await open(shallow).current(at(uid))),'missing');
  accepted(oldView.historical(at(uid)),185000);
  await rpc('reconsider',ublocks[1]);accepted(await open(await scan()).current(at(uid)),185000);
  // Invalidate common enrollment anchor; descendant spends leave active chain.
  await rpc('invalidate',anchorBlocks[0]);const noAnchor=await scan();
  check('anchor reorg',kind(await open(noAnchor).current(targets[0])),'missing');
  await rpc('reconsider',anchorBlocks[0]);const restored=await scan();accepted(await open(restored).current(at(uid)),185000);
  check('network isolated',(await rpc<{version:number;peers:number}>('network')).peers,0);
  const sizes:number[]=[];for(const tx of [normal[0].t,dispute[1].t,unauthorized.t,t,u])sizes.push(await rpc<number>('vsize',tx.toHex()));
  return {status:'QPB01_NATIVE_OVERLAY_PASS',checks:Object.keys(checks).length,control_names:Object.keys(checks),
    core_version:(await rpc<{version:number}>('network')).version,upstream:'a87198d203ce30a7cd6c1361e1fa200554266688',
    setup_ms:setupMs,normal_verification_ms:normalMs,custody_verification_ms:custodyMs,normal_work:normalWork,
    funding_vb:funding.vsize,anchor_vb:anchor.vsize,contracts:3,stamped_records:5,anchor_height:height,
    dedicated_enrollment_txs_per_contract:0,shared_anchor_transactions:1,shared_anchor_vb_per_contract:anchor.vsize/3,
    normal_vb:sizes[0],dispute_vb:sizes[1],unauthorized_vb:sizes[2],mixed_vb:sizes[3],merge_vb:sizes[4],
    baseline_normal_graph_vb:sizes[0],baseline_dispute_graph_vb:sizes[1],overlay_added_graph_vb:0,
    enrollment_json_bytes:roots.map(rawB),ots_proof_bytes:stamped.map(s=>Buffer.from(s.ots,'base64').length),
    raw_setup_pq_bytes_per_contract:2*17088,raw_setup_ecc_bytes_per_contract:2*64,
    continuation_json_bytes:[rawB(link),rawB(data.links[uid])],standing:{normal:190000,dispute:185000,unauthorized:0,mixed:[120000,70000],merge:185000},
    accounting:[m,um].map(x=>({inputs:x.inputs.map(y=>y.value),standing:x.inputs.map(y=>y.standing),outputs:x.outputs.map(y=>y.value),allocated:x.outputs.map(y=>y.standing),fee:x.fee,burn:x.burn})),
    evidence_bytes:rawB(data),native_fraud_predicate:'synthetic hash preimage comparator',full_bitvm_bridge:false,
    real_ots_parser:true,upstream_type_b_c_compatible:false,consensus_pq_payout:false,private_material_retained:false};
}
try{const result=await main();child.stdin.end();assert.equal((await closed)[0],0);console.log(JSON.stringify(result,null,2));}
finally{for(const a of [...sk,...qk,...secrets])a.fill(0);child.stdin.end();}
