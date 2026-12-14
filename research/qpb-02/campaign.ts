import assert from 'node:assert/strict';
import * as bitcoin from 'bitcoinjs-lib';
import {randomBytes} from 'node:crypto';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {canonical,publicKeyOf,shadowIdentity,shadowSign,signCompact} from './src/index';
import {NS,UPSTREAM,GENESIS,claim,enrollmentID,normalized,payout,rolePolicy,reconstruct,classify,E,hex,
 type Body,type Edge,type Funding,type Member,type Enrollment,type Stamped} from './qpb02-edge';
import {DOMAIN,type Certificate} from './qpb-dynamic';
import {batch,stamp,stampDigest} from './qpb02-timestamp';
import type {Scan} from './qpb-standing';
function processRPC(bin:string,args:string[],prefix=''){
 const proc=spawn(bin,args,{stdio:['pipe','pipe','inherit']});
 const done=once(proc,'close'),lines=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
 return {async call<T>(x:unknown):Promise<T>{
   proc.stdin.write(JSON.stringify(x)+'\n');
   for(;;){const l=await lines.next();assert(!l.done,'local subprocess stopped');if(l.value.startsWith(prefix))return JSON.parse(l.value.slice(prefix.length));}
 }, async close(){proc.stdin.end();const [code]=await done;assert.equal(code,0);},kill(){proc.kill();}};
}
const driver=processRPC('python3',[process.env.QPB_DRIVER!]);
const builder=processRPC(process.env.QPB_BUILDER!,[],'QPB02:');
const call=<T>(...x:unknown[])=>driver.call<T>(x);
const live=(d:string)=>call<boolean>('current',d);
const scan=()=>call<Scan>('scan'),mine=(n:number)=>call<string[]>('mine',n);
const ecc=Array.from({length:3},()=>randomBytes(32)),pq=Array.from({length:3},()=>randomBytes(32));
const members:Member[]=ecc.map((s,i)=>({role:i===0?'operator':'verifier',ecc:hex(publicKeyOf(s)),pq:shadowIdentity(pq[i]).public_key}));
type Spec={address:string;value:number;script:string;leaf:string;path:'tapleaf'|'p2wsh'};
type Setup={stage:string;upstream:string;network:string;members:string[];take1:{inputs:Spec[];fee:number;payout:string};
 timeout:{inputs:Spec[];fee:number;reward:string;sink:string};max_csv:number};
type Built={raw:string;stripped:string;txid:string;vsize:number;paths:number[]};
type Build={stage:string;take1:Built;timeout:Built;take1_prevout_scripts:string[];timeout_prevout_scripts:string[]};
const checks:string[]=[];
function check(n:string,x:unknown,y:unknown){assert.deepEqual(x,y,n);checks.push(n);}
async function main(){
 const setup=await builder.call<Setup>({network:'regtest',ecc:ecc.map(hex)});
 check('actual source builder',setup.upstream,UPSTREAM);check('actual participant keys',setup.members,members.map(m=>m.ecc));
 check('upstream payout derivation',setup.take1.payout,payout(members[0].ecc));
 check('upstream reward derivation',setup.timeout.reward,payout(members[1].ecc));
 assert(setup.max_csv>=1&&setup.max_csv<=16);
 const specs=[...setup.take1.inputs,...setup.timeout.inputs];
 assert.equal(new Set(specs.map(s=>s.address)).size,5);
 const funding=await call<{txid:string;hex:string;vsize:number}>('fund',Object.fromEntries(specs.map(s=>[s.address,s.value/1e8])));
 await mine(1);
 const f=bitcoin.Transaction.fromHex(funding.hex);
 const facts:Funding[]=specs.map(s=>{
   const i=f.outs.findIndex(o=>hex(o.script)===s.script&&Number(o.value)===s.value);assert(i>=0);
   return {outpoint:funding.txid+':'+i,value:s.value,standing:s.value,script:s.script,leaf:s.leaf,path:s.path};
 });
 const b=await builder.call<Build>({take1:facts.slice(0,4),timeout:facts.slice(4)});
 check('constructed transactions',b.stage,'transactions');await builder.close();
 check('upstream exact Take1 prevouts',b.take1_prevout_scripts,facts.slice(0,4).map(x=>x.script));
 check('upstream exact timeout prevout',b.timeout_prevout_scripts,facts.slice(4).map(x=>x.script));
 check('actual Take1 witness shapes',b.take1.paths,[3,3,2,3]);check('actual timeout witness shape',b.timeout.paths,[3]);
 check('Take1 txid',bitcoin.Transaction.fromHex(b.take1.raw).getId(),b.take1.txid);
 check('timeout txid',bitcoin.Transaction.fromHex(b.timeout.raw).getId(),b.timeout.txid);
 check('immature Take1',(await call<{allowed:boolean}>('test',b.take1.raw)).allowed,false);
 check('immature timeout',(await call<{allowed:boolean}>('test',b.timeout.raw)).allowed,false);
 function make(edge:Edge,tx:Built,inputs:Funding[],fee:number):Enrollment{
   const body:Body={format:'qpb-terminal-regtest-v2',network:'regtest',genesis:GENESIS,upstream:UPSTREAM,salt:hex(randomBytes(32)),
      edge,members,funding:inputs,template:normalized(bitcoin.Transaction.fromHex(tx.raw),edge),
      sink_index:edge==='take1'?null:0,fee,reward_role:edge==='take1'?'operator':'verifier'};
   const c=claim(body),ecc_sigs=ecc.map(s=>hex(signCompact(E(c),s))),pq_sigs=pq.map(k=>shadowSign(k,{claim:c,ecc_sigs},NS+'/ENROLL'));
   return {claim:c,ecc_sigs,pq_sigs};
 }
 const e=[make('take1',b.take1,facts.slice(0,4),setup.take1.fee),make('kick_off_timeout',b.timeout,facts.slice(4),setup.timeout.fee)];
 const p=e.map(enrollmentID),tree=batch(e.map(stampDigest));
 const anchor=await call<{txid:string;vsize:number}>('fund',{data:hex(tree.root)}),blocks=await mine(Math.max(2,setup.max_csv));
 const initial=await scan(),cutoff=new Map(initial.records).get(anchor.txid)!.height;
 const receipts=e.map((x,i)=>stamp(x,i,tree,initial,anchor.txid));
 for(const tx of [b.take1,b.timeout]){
   check('mature '+tx.txid.slice(0,8),(await call<{allowed:boolean}>('test',tx.raw)).allowed,true);
   check('broadcast '+tx.txid.slice(0,8),await call('send',tx.raw),tx.txid);
 }
 const settleBlocks=await mine(2),s=await scan();
 const fixed=await classify(s,p[0],receipts[0],cutoff,2,b.take1.txid,undefined,live);
 check('Take1 no online PQ grant',fixed.kind,'authorized');assert(fixed.kind==='authorized'&&'standing' in fixed);
 check('Take1 standing',fixed.standing,400000-setup.take1.fee);
 const expected=reconstruct(s,p[1],receipts[1],cutoff,2,b.timeout.txid);
 const {policy,openings}=rolePolicy(e[1]);assert(expected.statement);const st=expected.statement;
 const cert:Certificate={statement:st,signatures:openings.map((o,i)=>({...o,signature:shadowSign(pq[i+1],st,DOMAIN)}))};
 const result=await classify(s,p[1],receipts[1],cutoff,2,b.timeout.txid,cert,live);
 check('native timeout and role grant',result.kind,'authorized');assert(result.kind==='authorized'&&'standing' in result);
 const tv=200000-setup.timeout.fee,sink=Math.floor(tv*95/100),reward=tv-sink;
 check('actual upstream burn script',result.output[0].script,setup.timeout.sink);
 check('policy sink destroyed',result.output[0].standing,0);
 check('policy sink burn',result.sinkBurn,sink);check('reward standing',result.standing,reward);
 check('fee burn',result.feeBurn,setup.timeout.fee);
 check('missing dynamic authorization',(await classify(s,p[1],receipts[1],cutoff,2,b.timeout.txid,undefined,live)).kind,'missing');
 const bad=structuredClone(cert);bad.statement.outputs[1].script='51';
 check('altered grant output',(await classify(s,p[1],receipts[1],cutoff,2,b.timeout.txid,bad,live)).kind,'invalid');
 const partial=structuredClone(cert);partial.signatures.pop();
 check('missing existing role signer',(await classify(s,p[1],receipts[1],cutoff,2,b.timeout.txid,partial,live)).kind,'missing');
 check('wrong enrolled edge',(await classify(s,p[0],receipts[0],cutoff,2,b.timeout.txid,undefined,live)).kind,'unauthorized');
 check('withheld setup',(await classify(s,p[0],undefined,cutoff,2,b.take1.txid,undefined,live)).kind,'missing');
 check('wrong historical cutoff',(await classify(s,p[0],receipts[0],cutoff-1,2,b.take1.txid,undefined,live)).kind,'missing');
 const altered=structuredClone(receipts[0]);altered.body.claim.funding[0].standing--;
 check('changed standing pin',(await classify(s,p[0],altered,cutoff,2,b.take1.txid,undefined,live)).kind,'invalid');
 // Recheck a fresh selected view after a real depth loss. Historical grant
 // identity is stable; no new PQ approval is needed on reconsideration.
 await call('invalidate',settleBlocks[1]);const shallow=await scan();
 check('stale old view',(await classify(s,p[1],receipts[1],cutoff,2,b.timeout.txid,cert,live)).kind,'missing');
 check('confirmation depth loss',(await classify(shallow,p[1],receipts[1],cutoff,2,b.timeout.txid,cert,live)).kind,'missing');
 await call('reconsider',settleBlocks[1]);check('restored exact grant',(await classify(await scan(),p[1],receipts[1],cutoff,2,b.timeout.txid,cert,live)).kind,'authorized');
 check('isolated peers',(await call<{peers:number}>('network')).peers,0);
 const measured={take1:await call<number>('vsize',b.take1.raw),timeout:await call<number>('vsize',b.timeout.raw)};
 check('Core Take1 vsize',measured.take1,b.take1.vsize);check('Core timeout vsize',measured.timeout,b.timeout.vsize);
 return {status:'QPB02_UPSTREAM_TERMINAL_EDGES_PASS',checks:checks.length,check_names:checks.map(s=>s.replace(/[0-9a-f]{8}$/,'[fixture]')),
  upstream:UPSTREAM,core_version:(await call<{version:number}>('network')).version,
  native_edges:['Take1','KickOffTimeout'],constructed_by_upstream_rust:true,full_graph:false,real_disprove:false,real_take2:false,
  graph_added_vbytes:0,funding_vb:funding.vsize,shared_anchor_vb:anchor.vsize,anchor_records:2,
  vbytes:measured,setup_json_bytes:e.map(x=>Buffer.byteLength(canonical(x))),grant_json_bytes:Buffer.byteLength(canonical(cert)),
  ots_bytes:receipts.map(x=>Buffer.from(x.ots,'base64').length),
  standing:{take1:fixed.standing,timeout:result.standing,sink:result.sinkBurn,feeBurn:result.feeBurn},
  native_pq_settlement:false,permissionless_reward_entitlement:false,keys_retained:false};
}
try{const r=await main();await driver.close();console.log(JSON.stringify(r,null,2));}
finally{for(const k of [...ecc,...pq])k.fill(0);driver.kill();builder.kill();}
