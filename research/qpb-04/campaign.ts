import assert from 'node:assert/strict';
import * as bitcoin from 'bitcoinjs-lib';
import {randomBytes} from 'node:crypto';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {canonical,publicKeyOf,shadowIdentity,shadowSign,signCompact} from './src/index';
import {NS,UPSTREAM,GENESIS,SINK_SCRIPT,claim,enrollmentID,normalized,payout,rolePolicy,reconstruct,classify,E,hex,
 type Body,type Funding,type Member,type Enrollment} from './qpb04-edge';
import {DOMAIN,type Certificate} from './qpb-dynamic';
import {batch,stamp,stampDigest} from './qpb04-timestamp';
import type {Scan} from './qpb-standing';
function processRPC(bin:string,args:string[],prefix='',cwd?:string){
 const proc=spawn(bin,args,{stdio:['pipe','pipe','inherit'],cwd});
 const done=once(proc,'close'),lines=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
 return {async call<T>(x:unknown):Promise<T>{
   proc.stdin.write(JSON.stringify(x)+'\n');
   for(;;){const l=await lines.next();assert(!l.done,'local subprocess stopped');if(l.value.startsWith(prefix))return JSON.parse(l.value.slice(prefix.length));}
 },async close(){proc.stdin.end();const [code]=await done;assert.equal(code,0);},kill(){proc.kill();}};
}
const cache=mkdtempSync(join(tmpdir(),'qpb04-connector-'));
const driver=processRPC('python3',[process.env.QPB_DRIVER!]),builder=processRPC(process.env.QPB_BUILDER!,[],'QPB04:',cache);
const call=<T>(...args:unknown[])=>driver.call<T>(args),scan=()=>call<Scan>('scan'),mine=(n:number)=>call<string[]>('mine',n),live=(d:string)=>call<boolean>('current',d);
const ecc=Array.from({length:3},()=>randomBytes(32)),pq=Array.from({length:3},()=>randomBytes(32));
const members:Member[]=ecc.map((s,i)=>({role:i===0?'operator':'verifier',ecc:hex(publicKeyOf(s)),pq:shadowIdentity(pq[i]).public_key}));
type Spec={address:string;value:number;script:string;leaf:string;path:'tapleaf'|'fraudleaf'};
type Setup={stage:string;upstream:string;members:string[];assertion_leaves:number;commitment_keys:number;inputs:Spec[];fee:number;reward:string;sink:string};
type Template={stage:string;stripped:string;prevout_scripts:string[]};
type Built={raw:string;stripped:string;txid:string;vsize:number;weight:number;paths:number[]};
type Build={stage:string;disprove:Built;selected_leaf:number;fraud_script_bytes:number;valid_proof_verified:boolean;invalid_proof_rejected:boolean;one_time_keys_signed_once:boolean};
type Admission={allowed:boolean;'reject-reason'?:string};
const checks:string[]=[];
function check(name:string,a:unknown,b:unknown){assert.deepEqual(a,b,name);checks.push(name);}
async function main(){
 const a=await builder.call<Setup>({network:'regtest',ecc:ecc.map(hex)});
 check('actual upstream builder',a.upstream,UPSTREAM);check('participant roster',a.members,members.map(m=>m.ecc));
 check('source sink',a.sink,SINK_SCRIPT);check('source reward',a.reward,payout(members[1].ecc));
 check('actual assertion tree',a.assertion_leaves,364);check('actual intermediate roster',a.commitment_keys,378);
 const facts:Funding[]=[];let fundingVb=0;
 for(const sp of a.inputs){
   const f=await call<{txid:string;hex:string;vsize:number}>('fund',{[sp.address]:sp.value/1e8});
   fundingVb+=f.vsize;const t=bitcoin.Transaction.fromHex(f.hex);
   const i=t.outs.findIndex(o=>hex(o.script)===sp.script&&Number(o.value)===sp.value);assert(i>=0);
   facts.push({outpoint:f.txid+':'+i,value:sp.value,standing:sp.value,script:sp.script,leaf:sp.leaf,path:sp.path});
 }
 await mine(1);
 const template=await builder.call<Template>({inputs:facts});
 check('presigned setup template',template.stage,'template');check('actual prevout scripts',template.prevout_scripts,facts.map(f=>f.script));
 const tt=bitcoin.Transaction.fromHex(template.stripped);check('reward script unassigned at setup',tt.outs[1].script.length,0);
 const body:Body={format:'qpb-terminal-regtest-v4',network:'regtest',genesis:GENESIS,upstream:UPSTREAM,salt:hex(randomBytes(32)),
  edge:'disprove',members,funding:facts,template:template.stripped,sink_index:0,fee:a.fee,reward_role:'verifier'};
 const c=claim(body),ecc_sigs=ecc.map(s=>hex(signCompact(E(c),s))),pq_sigs=pq.map(k=>shadowSign(k,{claim:c,ecc_sigs},NS+'/ENROLL'));
 const e:Enrollment={claim:c,ecc_sigs,pq_sigs},pin=enrollmentID(e),tree=batch([stampDigest(e)]);
 const anchor=await call<{txid:string;vsize:number}>('fund',{data:hex(tree.root)});await mine(2);
 const initial=await scan(),cutoff=new Map(initial.records).get(anchor.txid)!.height,receipt=stamp(e,0,tree,initial,anchor.txid);
 // Enrollment is now settled. Generate the real proof-specific witness.
 const start=performance.now();
 const b=await builder.call<Build>({stage:'execute'});const witnessMs=performance.now()-start;await builder.close();
 check('actual disprove built',b.stage,'transactions');check('Arkworks valid proof',b.valid_proof_verified,true);
 check('Arkworks altered proof rejected',b.invalid_proof_rejected,true);check('single message per WOTS key',b.one_time_keys_signed_once,true);
 assert(b.selected_leaf>=0&&b.selected_leaf<a.assertion_leaves&&b.fraud_script_bytes>0);
 const tx=bitcoin.Transaction.fromHex(b.disprove.raw);
 check('actual final txid',tx.getId(),b.disprove.txid);
 check('exact normalized template',normalized(tx,'disprove'),template.stripped);
 check('reward completed after setup',hex(tx.outs[1].script),a.reward);
 check('actual fraud script bytes',tx.ins[1].witness.at(-2)!.length,b.fraud_script_bytes);
 check('Core vsize',await call<number>('vsize',b.disprove.raw),b.disprove.vsize);
 const baseline=await call<Admission>('test',b.disprove.raw);
 // Dropped fraud witness is an invalid same-txid candidate. Check native
 // consensus on a disposable node even if policy rejects large transactions.
 const incomplete=tx.clone();incomplete.setWitness(1,tx.ins[1].witness.slice(-2));
 check('incomplete witness retains txid',incomplete.getId(),tx.getId());
 check('incomplete native admission',(await call<Admission>('test',incomplete.toHex())).allowed,false);
 check('incomplete native block rejected',(await call<{accepted:boolean}>('mine_raw',incomplete.toHex())).accepted,false);
 let mode:string,block:string;
 if(baseline.allowed){
   check('native relay accepts',await call('send',b.disprove.raw),tx.getId());block=(await mine(1))[0];mode='mempool';
 }else{
   const mined=await call<{accepted:boolean;block?:string}>('mine_raw',b.disprove.raw);
   check('native consensus accepts explicit isolated block',mined.accepted,true);assert(mined.block);block=mined.block;mode='explicit_consensus_block';
 }
 const extension=await mine(1),s=await scan();
 check('exact confirmed raw bytes',new Map(s.records).get(tx.getId())?.hex,b.disprove.raw);
 check('canonical native block',new Map(s.records).get(tx.getId())?.blockhash,block);
 const expected=reconstruct(s,pin,receipt,cutoff,2,tx.getId());assert(expected.statement);
 const {openings}=rolePolicy(e),st=expected.statement;
 const cert:Certificate={statement:st,signatures:openings.map((o,i)=>({...o,signature:shadowSign(pq[i+1],st,DOMAIN)}))};
 const result=await classify(s,pin,receipt,cutoff,2,tx.getId(),cert,live);
 check('actual fraud plus scoped PQ reward',result.kind,'authorized');assert(result.kind==='authorized');
 check('source sink receives zero standing',result.output[0].standing,0);check('sink amount',result.sinkBurn,1_000_000);
 check('reward standing',result.standing,1_000_000);check('fee destruction',result.feeBurn,a.fee);
 check('missing reward entitlement',(await classify(s,pin,receipt,cutoff,2,tx.getId(),undefined,live)).kind,'missing');
 const wrong=structuredClone(cert);wrong.statement.raw_digest='00'.repeat(48);
 check('raw witness digest bound',(await classify(s,pin,receipt,cutoff,2,tx.getId(),wrong,live)).kind,'invalid');
 const bad=structuredClone(cert);bad.statement.outputs[1].script='51';
 check('reward script bound',(await classify(s,pin,receipt,cutoff,2,tx.getId(),bad,live)).kind,'invalid');
 const missing=structuredClone(cert);missing.signatures.pop();
 check('incomplete verifier quorum',(await classify(s,pin,receipt,cutoff,2,tx.getId(),missing,live)).kind,'missing');
 check('wrong historical cutoff',(await classify(s,pin,receipt,cutoff-1,2,tx.getId(),cert,live)).kind,'missing');
 // Demonstrate that a peer cannot supply a fresh leaf before registration
 // or replace the independent historical enrollment pin.
 const changed=structuredClone(receipt);changed.body.claim.funding[1].script='5120'+'aa'.repeat(32);
 check('changed assertion connector pin',(await classify(s,pin,changed,cutoff,2,tx.getId(),cert,live)).kind,'invalid');
 await call('invalidate',extension[0]);const shallow=await scan();
 check('stale selected view',(await classify(s,pin,receipt,cutoff,2,tx.getId(),cert,live)).kind,'missing');
 check('insufficient confirmation',(await classify(shallow,pin,receipt,cutoff,2,tx.getId(),cert,live)).kind,'missing');
 await call('reconsider',extension[0]);check('restored actual fraud grant',(await classify(await scan(),pin,receipt,cutoff,2,tx.getId(),cert,live)).kind,'authorized');
 check('no external peers',(await call<{peers:number}>('network')).peers,0);
 return {status:'QPB04_NATIVE_DISPROVE_PASS',checks:checks.length,check_names:checks,upstream:UPSTREAM,
 core_version:(await call<{version:number}>('network')).version,assertion_leaves:a.assertion_leaves,commitment_keys:a.commitment_keys,
 selected_leaf:b.selected_leaf,fraud_script_bytes:b.fraud_script_bytes,raw_tx_bytes:b.disprove.raw.length/2,
 witness_items:b.disprove.paths,vsize:b.disprove.vsize,weight:b.disprove.weight,relay_admitted:baseline.allowed,
 relay_reason:baseline['reject-reason']??null,mining_mode:mode,witness_generation_ms:witnessMs,
 funding_vb:fundingVb,shared_anchor_vb:anchor.vsize,setup_json_bytes:Buffer.byteLength(canonical(e)),grant_json_bytes:Buffer.byteLength(canonical(cert)),
 ots_bytes:Buffer.from(receipt.ots,'base64').length,standing:{input:facts.reduce((s,f)=>s+f.standing,0),sink:result.sinkBurn,reward:result.standing,fee:result.feeBurn},
 real_disprove:true,full_assertion_publication:false,full_graph:false,permissionless_reward_entitlement:false,native_pq_settlement:false,keys_retained:false};
}
try{const r=await main();await driver.close();console.log(JSON.stringify(r,null,2));}
finally{for(const k of [...ecc,...pq])k.fill(0);driver.kill();builder.kill();rmSync(cache,{recursive:true,force:true});}
