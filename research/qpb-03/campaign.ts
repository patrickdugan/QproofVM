import assert from 'node:assert/strict';
import * as bitcoin from 'bitcoinjs-lib';
import {randomBytes} from 'node:crypto';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {canonical,publicKeyOf,keyId,shadowIdentity,shadowSign,signCompact} from './src/index';
import {NS,UPSTREAM,GENESIS,SINK_SCRIPT,claim,enrollmentID,normalized,payout,rolePolicy,reconstruct,classify,E,hex,
 type Body,type Edge,type Funding,type Member,type Enrollment,type Stamped} from './qpb03-edge';
import {DOMAIN,type Certificate} from './qpb-dynamic';
import {batch,stamp,stampDigest} from './qpb03-timestamp';
import type {Scan} from './qpb-standing';
import {Lineage,catalogDigest,recipient,signingDigest,RECIPIENT,CUSTODY,type Root,type Evidence,type LocalRivals,type Binding,type Link,type Manifest,type Verdict} from './qpb03-lineage';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
function processRPC(bin:string,args:string[],prefix='',cwd?:string){
 const proc=spawn(bin,args,{stdio:['pipe','pipe','inherit'],cwd});
 const done=once(proc,'close'),lines=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
 return {async call<T>(x:unknown):Promise<T>{
   proc.stdin.write(JSON.stringify(x)+'\n');
   for(;;){const l=await lines.next();assert(!l.done,'local subprocess stopped');if(l.value.startsWith(prefix))return JSON.parse(l.value.slice(prefix.length));}
 }, async close(){proc.stdin.end();const [code]=await done;assert.equal(code,0);},kill(){proc.kill();}};
}
const driver=processRPC('python3',[process.env.QPB_DRIVER!]);
const cacheDir=mkdtempSync(join(tmpdir(),'qpb03-connector-'));
const builder=processRPC(process.env.QPB_BUILDER!,[],'QPB03:',cacheDir);
const call=<T>(...x:unknown[])=>driver.call<T>(x);
const live=(d:string)=>call<boolean>('current',d);
const scan=()=>call<Scan>('scan'),mine=(n:number)=>call<string[]>('mine',n);
const ecc=Array.from({length:3},()=>randomBytes(32)),pq=Array.from({length:3},()=>randomBytes(32));
const members:Member[]=ecc.map((s,i)=>({role:i===0?'operator':'verifier',ecc:hex(publicKeyOf(s)),pq:shadowIdentity(pq[i]).public_key}));
type Spec={address:string;value:number;script:string;leaf:string;path:'tapleaf'|'p2wsh'|'tapkey'};
type Setup={stage:string;upstream:string;network:string;members:string[];take2:{inputs:Spec[];fee:number;payout:string};
 timeout:{inputs:Spec[];fee:number;reward:string;sink:string};max_csv:number;connector_c_assertion_leaves:number;connector_c_commitment_keys:number};
type Built={raw:string;stripped:string;txid:string;vsize:number;paths:number[]};
type Build={stage:string;take2:Built;timeout:Built;take2_prevout_scripts:string[];timeout_prevout_scripts:string[]};
const checks:string[]=[];
function check(n:string,x:unknown,y:unknown){assert.deepEqual(x,y,n);checks.push(n);}
async function main(){
 const setup=await builder.call<Setup>({network:'regtest',ecc:ecc.map(hex)});
 check('actual source builder',setup.upstream,UPSTREAM);check('actual participant keys',setup.members,members.map(m=>m.ecc));
 check('upstream payout derivation',setup.take2.payout,payout(members[0].ecc));
 check('upstream reward derivation',setup.timeout.reward,payout(members[1].ecc));
 assert(setup.max_csv>=1&&setup.max_csv<=16);
 assert(setup.connector_c_assertion_leaves>0&&setup.connector_c_commitment_keys>0);
 check('source sink commitment',setup.timeout.sink,SINK_SCRIPT);
 const specs=[...setup.take2.inputs,...setup.timeout.inputs];
 // Connector0 and Connector5 can share a script. Fund independently to
 // preserve distinct outpoints instead of dropping duplicate address keys.
 const facts:Funding[]=[];let fundingVb=0;
 for(const [j,sp] of specs.entries()){
   const f=await call<{txid:string;hex:string;vsize:number}>('fund',{[sp.address]:sp.value/1e8});
   fundingVb+=f.vsize;const t=bitcoin.Transaction.fromHex(f.hex);
   const i=t.outs.findIndex(o=>hex(o.script)===sp.script&&Number(o.value)===sp.value);assert(i>=0);
   facts.push({outpoint:f.txid+':'+i,value:sp.value,standing:j===4?100000:sp.value,script:sp.script,leaf:sp.leaf,path:sp.path});
 }
 await mine(1);
 check('distinct funded outpoints',new Set(facts.map(f=>f.outpoint)).size,5);
 const b=await builder.call<Build>({take2:facts.slice(0,4),timeout:facts.slice(4)});
 check('constructed transactions',b.stage,'transactions');await builder.close();
 check('upstream exact Take2 prevouts',b.take2_prevout_scripts,facts.slice(0,4).map(x=>x.script));
 check('upstream exact timeout prevout',b.timeout_prevout_scripts,facts.slice(4).map(x=>x.script));
 check('actual Take2 witness shapes',b.take2.paths,[3,2,3,1]);check('actual timeout witness shape',b.timeout.paths,[3]);
 check('Take2 txid',bitcoin.Transaction.fromHex(b.take2.raw).getId(),b.take2.txid);
 check('timeout txid',bitcoin.Transaction.fromHex(b.timeout.raw).getId(),b.timeout.txid);
 check('immature Take2',(await call<{allowed:boolean}>('test',b.take2.raw)).allowed,false);
 check('immature timeout',(await call<{allowed:boolean}>('test',b.timeout.raw)).allowed,false);
 function make(edge:Edge,tx:Built,inputs:Funding[],fee:number):Enrollment{
   const body:Body={format:'qpb-terminal-regtest-v3',network:'regtest',genesis:GENESIS,upstream:UPSTREAM,salt:hex(randomBytes(32)),
      edge,members,funding:inputs,template:normalized(bitcoin.Transaction.fromHex(tx.raw),edge),
      sink_index:edge==='take2'?null:0,fee,reward_role:edge==='take2'?'operator':'verifier'};
   const c=claim(body),ecc_sigs=ecc.map(s=>hex(signCompact(E(c),s))),pq_sigs=pq.map(k=>shadowSign(k,{claim:c,ecc_sigs},NS+'/ENROLL'));
   return {claim:c,ecc_sigs,pq_sigs};
 }
 const e=[make('take2',b.take2,facts.slice(0,4),setup.take2.fee),make('kick_off_timeout',b.timeout,facts.slice(4),setup.timeout.fee)];
 const p=e.map(enrollmentID),tree=batch(e.map(stampDigest));
 const anchor=await call<{txid:string;vsize:number}>('fund',{data:hex(tree.root)}),blocks=await mine(Math.max(2,setup.max_csv));
 const initial=await scan(),cutoff=new Map(initial.records).get(anchor.txid)!.height;
 const receipts=e.map((x,i)=>stamp(x,i,tree,initial,anchor.txid));
 for(const tx of [b.take2,b.timeout]){
   check('mature '+tx.txid.slice(0,8),(await call<{allowed:boolean}>('test',tx.raw)).allowed,true);
   check('broadcast '+tx.txid.slice(0,8),await call('send',tx.raw),tx.txid);
 }
 const settleBlocks=await mine(2),s=await scan();
 const fixed=await classify(s,p[0],receipts[0],cutoff,2,b.take2.txid,undefined,live);
 check('Take2 no online PQ grant',fixed.kind,'authorized');assert(fixed.kind==='authorized');
 check('Take2 standing',fixed.standing,400000-setup.take2.fee);
 const expected=reconstruct(s,p[1],receipts[1],cutoff,2,b.timeout.txid);
 const {policy,openings}=rolePolicy(e[1]);assert(expected.statement);const st=expected.statement;
 const cert:Certificate={statement:st,signatures:openings.map((o,i)=>({...o,signature:shadowSign(pq[i+1],st,DOMAIN)}))};
 const result=await classify(s,p[1],receipts[1],cutoff,2,b.timeout.txid,cert,live);
 check('native timeout and role grant',result.kind,'authorized');assert(result.kind==='authorized');
 const tv=200000-setup.timeout.fee,sink=Math.floor(tv*95/100),reward=tv-sink;
 check('actual upstream burn script',result.output[0].script,setup.timeout.sink);
 check('policy sink destroyed',result.output[0].standing,0);
 check('policy sink burn',result.sinkBurn,100000);check('partial input reward standing',result.standing,0);
 check('actual reward value',result.output[1].value,reward);
 check('fee burn',result.feeBurn,0);
 check('missing dynamic authorization',(await classify(s,p[1],receipts[1],cutoff,2,b.timeout.txid,undefined,live)).kind,'missing');
 const bad=structuredClone(cert);bad.statement.outputs[1].script='51';
 check('altered grant output',(await classify(s,p[1],receipts[1],cutoff,2,b.timeout.txid,bad,live)).kind,'invalid');
 const partial=structuredClone(cert);partial.signatures.pop();
 check('missing existing role signer',(await classify(s,p[1],receipts[1],cutoff,2,b.timeout.txid,partial,live)).kind,'missing');
 check('wrong enrolled edge',(await classify(s,p[0],receipts[0],cutoff,2,b.timeout.txid,undefined,live)).kind,'unauthorized');
 check('withheld setup',(await classify(s,p[0],undefined,cutoff,2,b.take2.txid,undefined,live)).kind,'missing');
 check('wrong historical cutoff',(await classify(s,p[0],receipts[0],cutoff-1,2,b.take2.txid,undefined,live)).kind,'missing');
 const altered=structuredClone(receipts[0]);altered.body.claim.funding[0].standing--;
 check('changed standing pin',(await classify(s,p[0],altered,cutoff,2,b.take2.txid,undefined,live)).kind,'invalid');
 // Recheck a fresh selected view after a real depth loss. Historical grant
 // identity is stable; no new PQ approval is needed on reconsideration.
 await call('invalidate',settleBlocks[1]);const shallow=await scan();
 check('stale old view',(await classify(s,p[1],receipts[1],cutoff,2,b.timeout.txid,cert,live)).kind,'missing');
 check('confirmation depth loss',(await classify(shallow,p[1],receipts[1],cutoff,2,b.timeout.txid,cert,live)).kind,'missing');
 await call('reconsider',settleBlocks[1]);const restored=await scan();
 check('restored exact grant',(await classify(restored,p[1],receipts[1],cutoff,2,b.timeout.txid,cert,live)).kind,'authorized');

 // Closed local issuance catalog: only the independently pinned original
 // funded roots can enter standing. A terminal result is replayed, not
 // imported as a host-asserted fact.
 const roots:Root[]=e.map((body,i)=>({pin:p[i],funding:body.claim.funding.map(f=>f.outpoint)}));
 const cat=catalogDigest(roots);
 const evidence:Evidence={terminals:{[p[0]]:{receipt:receipts[0]},[p[1]]:{receipt:receipts[1],cert}},links:{},terminalRivals:{},linkRivals:{}};
 const noRivals:LocalRivals={terminals:{},links:{}};
 const open=(ss:Scan,ev:Evidence=evidence,rr:Root[]=roots,cp=cat,lr:LocalRivals=noRivals)=>new Lineage(ss,rr,cp,cutoff,2,ev,lr,live);
 const fact=(v:Verdict,n:number)=>{assert(v.kind==='authorized',JSON.stringify(v));assert.equal(v.fact.standing,n);return v.fact;};
 const sinkOP=b.timeout.txid+':0',zeroOP=b.timeout.txid+':1',positiveOP=b.take2.txid+':0';
 const origin=open(restored);
 const sinkFact=fact(await origin.current(sinkOP),0);check('replayed terminal sink flag',sinkFact.sink,true);
 const zeroFact=fact(await origin.current(zeroOP),0);check('zero reward is spendable native output',zeroFact.value,reward);
 const positiveFact=fact(await origin.current(positiveOP),fixed.standing);
 check('derived fixed owner',positiveFact.owner,keyId(members[0].pq));
 const withheld=structuredClone(evidence);delete withheld.terminals[p[1]];
 check('withheld terminal remains unknown',(await open(restored,withheld).current(zeroOP)).kind,'missing');
 const badCat=[...roots,{pin:'ff'.repeat(48),funding:[sinkOP]}];
 check('sink cannot re-enroll in retained catalog',(await open(restored,evidence,badCat,catalogDigest(badCat)).current(sinkOP)).kind,'invalid');
 assert.throws(()=>open(restored,evidence,badCat,cat));checks.push('peer cannot replace local issuance pin');

 function nativeSpend(inps:{outpoint:string;value:number;member:number}[],outs:{value:number;script:string}[]){
   const t=new bitcoin.Transaction();t.version=2;
   for(const x of inps){const [id,i]=x.outpoint.split(':');t.addInput(Buffer.from(id,'hex').reverse(),Number(i),0xfffffffd);}
   for(const o of outs)t.addOutput(Buffer.from(o.script,'hex'),BigInt(o.value));
   for(const [i,x] of inps.entries()){
     const redeem=bitcoin.script.compile([Buffer.from(members[x.member].ecc,'hex'),bitcoin.opcodes.OP_CHECKSIG]);
     const sig=signCompact(t.hashForWitnessV0(i,redeem,BigInt(x.value),bitcoin.Transaction.SIGHASH_ALL),ecc[x.member]);
     t.setWitness(i,[bitcoin.script.signature.encode(sig,bitcoin.Transaction.SIGHASH_ALL),redeem]);
   }
   return t;
 }
 async function mined(t:bitcoin.Transaction,label:string){
   check(label+' Core admission',(await call<{allowed:boolean}>('test',t.toHex())).allowed,true);
   check(label+' exact broadcast',await call('send',t.toHex()),t.getId());
   const blocks=await mine(2);return {s:await scan(),blocks};
 }
 function binding(scope:string,txid:string,vout:number,value:number,k:number,pqIndex=k):Binding{
   const st=recipient(scope,txid,vout,value,members[k].ecc,members[pqIndex].pq);
   const es=hex(signCompact(signingDigest(st),ecc[k]));
   return {statement:st,ecc_sig:es,pq_sig:shadowSign(pq[pqIndex],{statement:st,ecc_sig:es},RECIPIENT)};
 }
 function signed(m:Manifest,bindings:(Binding|null)[],owners:number[]):Link{
   return {manifest:m,bindings,auth:owners.map(i=>({key:members[i].pq,signature:shadowSign(pq[i],m,CUSTODY)}))};
 }
 // The partially protected timeout's reward is a real zero-standing P2WSH
 // output; no need to spend the original upstream sink or recover its key.
 const ztx=nativeSpend([{outpoint:zeroOP,value:reward,member:1}],[{value:reward-500,script:payout(members[1].ecc)}]);
 const z=await mined(ztx,'zero-only continuation'),zid=ztx.getId(),zop=zid+':0';
 const zm=await open(z.s).expected(zid,[null]);evidence.links[zid]=signed(zm,[null],[]);
 check('zero-only allocation',zm.outputs[0].standing,0);
 fact(await open(z.s).current(zop),0);
 check('zero proof imported',zm.inputs[0].proof,zeroFact.proof);
 const renewed=[...roots,{pin:'ee'.repeat(48),funding:[zop]}];
 check('zero descendant cannot re-enroll',(await open(z.s,evidence,renewed,catalogDigest(renewed)).current(zop)).kind,'invalid');
 const zForged=structuredClone(evidence);zForged.links[zid].manifest.outputs[0].standing=1;
 check('zero-only cannot mint',(await open(z.s,zForged).current(zop)).kind,'invalid');

 const mixV=fixed.standing+reward-500-1000;
 const mix=nativeSpend([{outpoint:positiveOP,value:positiveFact.value,member:0},{outpoint:zop,value:reward-500,member:1}],
   [{value:10000,script:SINK_SCRIPT},{value:180000,script:payout(members[0].ecc)},{value:mixV-190000,script:payout(members[1].ecc)}]);
 const mixed=await mined(mix,'mixed lineage'),mid=mix.getId(),scope=open(mixed.s).scope;
 const mb=[null,binding(scope,mid,1,180000,0),binding(scope,mid,2,mixV-190000,1)];
 const mm=await open(mixed.s).expected(mid,mb);
 check('mixed input standings',mm.inputs.map(i=>i.standing),[fixed.standing,0]);
 check('mixed sink destruction',mm.sinkBurn,10000);
 check('mixed fee destruction',mm.feeBurn,0);
 check('mixed output standings',mm.outputs.map(o=>o.standing),[0,180000,fixed.standing-190000]);
 evidence.links[mid]=signed(mm,mb,[0]);
 const q=open(mixed.s);
 check('new actual sink zero',fact(await q.current(mid+':0'),0).sink,true);
 fact(await q.current(mid+':1'),180000);fact(await q.current(mid+':2'),fixed.standing-190000);
 const omitted=structuredClone(evidence);delete omitted.links[zid];
 check('omitted zero ancestry quarantines mixed output',(await open(mixed.s,omitted).current(mid+':2')).kind,'missing');
 const noSig=structuredClone(evidence);noSig.links[mid].auth=[];
 check('missing positive signer',(await open(mixed.s,noSig).current(mid+':1')).kind,'invalid');
 const reused=[...roots,{pin:'dd'.repeat(48),funding:[mid+':1']}];
 check('mixed descendant re-enrollment refused',(await open(mixed.s,evidence,reused,catalogDigest(reused)).current(mid+':1')).kind,'invalid');
 // A genuinely authorized alternate recipient binding is a conflict even
 // when the peer omits it and the same actual output script remains.
 const rb=[null,mb[1],binding(scope,mid,2,mixV-190000,1,2)];
 const rm=await open(mixed.s).expected(mid,rb),rl=signed(rm,rb,[0]);
 const lr={terminals:{},links:{[mid]:[rl]}};
 check('local valid custody rival veto',(await open(mixed.s,evidence,roots,cat,lr).current(mid+':2')).kind,'conflicting');
 check('hidden rival control', (await open(mixed.s).current(mid+':2')).kind,'authorized');

 const mergedValue=mixV-10000-10000;
 const merge=nativeSpend([{outpoint:mid+':1',value:180000,member:0},{outpoint:mid+':2',value:mixV-190000,member:1}],
     [{value:mergedValue,script:payout(members[0].ecc)}]);
 const merged=await mined(merge,'joint merge'),uid=merge.getId(),ub=[binding(scope,uid,0,mergedValue,0)];
 const um=await open(merged.s).expected(uid,ub);
 evidence.links[uid]=signed(um,ub,[0,1]);
 const finalStanding=Math.min(fixed.standing-10000,mergedValue);
 fact(await open(merged.s).current(uid+':0'),finalStanding);
 check('cumulative standing conservation',finalStanding+um.feeBurn+mm.sinkBurn,fixed.standing);
 const one=structuredClone(evidence);one.links[uid].auth.pop();
 check('both positive owners necessary',(await open(merged.s,one).current(uid+':0')).kind,'invalid');
 check('historical zero is spent',(await open(merged.s).current(zop) as any).spent,true);
 const historical=open(merged.s);
 await call('invalidate',merged.blocks[1]);const short=await scan();
 check('lineage stale view',(await historical.current(uid+':0')).kind,'missing');
 check('lineage depth loss',(await open(short).current(uid+':0')).kind,'missing');
 await call('reconsider',merged.blocks[1]);fact(await open(await scan()).current(uid+':0'),finalStanding);
 const continuation={zero:{value:reward-500,standing:0},mixed:mm.outputs.map(o=>({value:o.value,standing:o.standing,sink:o.sink})),
  merge:{value:mergedValue,standing:finalStanding,feeBurn:um.feeBurn},sinkBurn:mm.sinkBurn,
  vbytes:[await call<number>('vsize',ztx.toHex()),await call<number>('vsize',mix.toHex()),await call<number>('vsize',merge.toHex())],
  lineage_scope:'closed issuance catalog',native_original_sink_spent:false};
 check('isolated peers',(await call<{peers:number}>('network')).peers,0);
 const measured={take2:await call<number>('vsize',b.take2.raw),timeout:await call<number>('vsize',b.timeout.raw)};
 check('Core Take2 vsize',measured.take2,b.take2.vsize);check('Core timeout vsize',measured.timeout,b.timeout.vsize);
 return {status:'QPB03_TAKE2_LINEAGE_PASS',checks:checks.length,check_names:checks.map(s=>s.replace(/[0-9a-f]{8}$/,'[fixture]')),
  upstream:UPSTREAM,core_version:(await call<{version:number}>('network')).version,
  native_edges:['Take2','KickOffTimeout'],constructed_by_upstream_rust:true,full_graph:false,real_disprove:false,real_take2:true,
  connector_c_assertion_leaves:setup.connector_c_assertion_leaves,connector_c_commitment_keys:setup.connector_c_commitment_keys,continuation,
  graph_added_vbytes:0,funding_vb:fundingVb,shared_anchor_vb:anchor.vsize,anchor_records:2,
  vbytes:measured,setup_json_bytes:e.map(x=>Buffer.byteLength(canonical(x))),grant_json_bytes:Buffer.byteLength(canonical(cert)),
  ots_bytes:receipts.map(x=>Buffer.from(x.ots,'base64').length),
  standing:{take2:fixed.standing,timeout:result.standing,sink:result.sinkBurn,feeBurn:result.feeBurn},
  native_pq_settlement:false,permissionless_reward_entitlement:false,keys_retained:false};
}
try{const r=await main();await driver.close();console.log(JSON.stringify(r,null,2));}
finally{for(const k of [...ecc,...pq])k.fill(0);driver.kill();builder.kill();rmSync(cacheDir,{recursive:true,force:true});}
