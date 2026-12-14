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
import {NS,UPSTREAM,GENESIS,SINK_SCRIPT,claim,enrollmentID,normalized,payout,rolePolicy,verifyEnrollment,classify,E,hex,
 type Body,type Funding,type Member,type Enrollment} from './qpb04-edge';
import {DOMAIN,policyID,verifyGrant,type Certificate,type Statement} from './qpb-dynamic';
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
const driver=processRPC('python3',[process.env.QPB_DRIVER!]),builder=processRPC(process.env.QPB_BUILDER!,[],'QPB04P:',cache);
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
 const anchor=await call<{txid:string;vsize:number}>('fund',{data:hex(tree.root)});const anchorBlocks=await mine(2);
 const initial=await scan(),cutoff=new Map(initial.records).get(anchor.txid)!.height,receipt=stamp(e,0,tree,initial,anchor.txid);

 // The source adapter intentionally terminates after setup. Verify the
 // anchored receipt independently, with no native settlement claim.
 await builder.close();
 const verified=verifyEnrollment(initial,pin,receipt,cutoff,2);
 check('actual enrollment matches pin',enrollmentID(receipt.body),pin);
 check('actual anchor verified',verified.anchor,cutoff);
 check('actual funding count',verified.c.funding.length,2);
 check('template exactly reconstructed',verified.t.toHex(),template.stripped);
 check('no terminal output exists',new Map(initial.records).has(tt.getId()),false);
 check('unspent enrolled funding',facts.every(f=>!new Map(initial.spent).has(f.outpoint)),true);
 const target=tt.getId();
 const decision=async(s:Scan,r=receipt,p=pin,co=cutoff,cert?:Certificate)=>classify(s,p,r,co,2,target,cert,live);
 check('settlement absent remains missing',(await decision(initial)).kind,'missing');
 check('withheld enrollment remains missing',(await classify(initial,pin,undefined,cutoff,2,target,undefined,live)).kind,'missing');
 check('cutoff excludes current anchor',(await decision(initial,receipt,pin,cutoff-1)).kind,'missing');
 const altered=structuredClone(receipt);altered.body.claim.funding[0].standing--;
 check('modified signed enrollment rejected',(await decision(initial,altered)).kind,'invalid');
 const wrong=structuredClone(receipt);wrong.body.ecc_sigs[0]='00'.repeat(64);
 check('invalid ECC even with matching digest pin',(await decision(initial,wrong,enrollmentID(wrong.body))).kind,'invalid');
 const badpq=structuredClone(receipt);badpq.body.pq_sigs[0]='A'.repeat(22784);
 check('invalid SLH even with matching digest pin',(await decision(initial,badpq,enrollmentID(badpq.body))).kind,'invalid');
 const wrongStamp=structuredClone(receipt);wrongStamp.ots='';
 check('missing timestamp remains unavailable',(await decision(initial,wrongStamp)).kind,'missing');
 // A structurally and cryptographically valid grant for synthetic public
 // values cannot replace actual canonical settlement evidence. The native
 // receiver must still require confirmation and reconstruct the outcome.
 const {policy,openings}=rolePolicy(e);
 const statement:Statement={format:'qpb-dynamic-grant-regtest-v1',network:'regtest',genesis:GENESIS,
 contract:c.contract_id,enrollment:pin,edge:'disprove',policy_id:policyID(policy),txid:target,
 raw_digest:'11'.repeat(48),outcome_digest:'22'.repeat(48),inputs:facts.map(f=>({outpoint:f.outpoint,value:f.value,script:f.script,prior:'33'.repeat(48)})),
 outputs:tt.outs.map((o,i)=>({value:Number(o.value),script:i===0?hex(o.script):a.reward,shadow_key_id:null})),fee:a.fee};
 const cert:Certificate={statement,signatures:openings.map((o,i)=>({...o,signature:shadowSign(pq[i+1],statement,DOMAIN)}))};
 check('separate signature subrelation accepts synthetic grant',verifyGrant(policy,statement,cert).kind,'authorized');
 check('signed grant cannot replace settlement evidence',(await decision(initial,receipt,pin,cutoff,cert)).kind,'missing');
 // Reorg only the depth-confirming block. No native settlement spend is
 // ever constructed, broadcast or mined by this setup-only qualification.
 await call('invalidate',anchorBlocks[1]);const shallow=await scan();
 check('stale original view',(await decision(initial)).kind,'missing');
 check('anchor depth lost',(await decision(shallow)).kind,'missing');
 await call('reconsider',anchorBlocks[1]);const restored=await scan();
 check('restored independently verified anchor',verifyEnrollment(restored,pin,receipt,cutoff,2).anchor,cutoff);
 check('restored anchor still lacks settlement',(await decision(restored,receipt,pin,cutoff,cert)).kind,'missing');
 check('no external peers',(await call<{peers:number}>('network')).peers,0);
 return {status:'QPB04_ENROLLMENT_PREFLIGHT_PASS',checks:checks.length,check_names:checks,upstream:UPSTREAM,
 core_version:(await call<{version:number}>('network')).version,assertion_leaves:a.assertion_leaves,commitment_keys:a.commitment_keys,
 funding_vb:fundingVb,shared_anchor_vb:anchor.vsize,setup_json_bytes:Buffer.byteLength(canonical(e)),ots_bytes:Buffer.from(receipt.ots,'base64').length,
 native_settlement_constructed:false,real_disprove:false,settlement_authorized:false,previous_witness_failure_preserved:true,
 valid_signature_subrelation_is_not_native_authority:true,keys_retained:false};
}
try{const r=await main();console.log(JSON.stringify(r,null,2));}
finally{
 for(const k of [...ecc,...pq])k.fill(0);
 // Let the Python context manager stop the isolated node before exiting.
 await driver.close();builder.kill();rmSync(cache,{recursive:true,force:true});
}
