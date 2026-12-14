import assert from 'node:assert/strict';
import * as bitcoin from 'bitcoinjs-lib';
import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {canonical,publicKeyOf,shadowIdentity,shadowSign,signCompact,keyId} from './src/index';
import {plan,eccDigest,pqContext,anchorDigest,type Scope,type Member,type Certificate} from './qpb05-batch';
import {GENESIS,policyID,emptyHead,extend,type Policy,type Admission,type Reviewed} from './qpb06-catalog';
import {batch,stamp} from './qpb06-timestamp';
import {CONTEXT,descriptorEntry,rootID,outputID,expectedManifest,audit,type Descriptor,type Event,type Manifest,type Link,type State,type Result} from './qpb07-custody';
import type {Scan} from './qpb-standing';
const hash=(a:string,x:string)=>createHash(a).update(x).digest('hex');
const seed=(s:string,i:number)=>Buffer.from(hash('sha256','QPB07 PUBLIC TEST ONLY/'+s+'/'+i),'hex');
const ecc=[0,1,2].map(i=>seed('ecc',i)),pq=[0,1,2].map(i=>seed('slh',i));
const members:Member[]=ecc.map((k,i)=>({role:i?'verifier':'operator',ecc:Buffer.from(publicKeyOf(k)).toString('hex'),pq:shadowIdentity(pq[i]).public_key}));
const owners=members.map(m=>keyId(m.pq));
const p:Policy={format:'qpb-issuance-regtest-v1',network:'regtest',genesis:GENESIS,namespace:hash('sha256','QPB07 namespace'),cutoff:105,depth:2};
const scope=(i:number):Scope=>({format:'qpb-batch-setup-regtest-v1',network:'regtest',genesis:GENESIS,policy:policyID(p),salt:hash('sha256','QPB07 salt '+i),members});
const checks:string[]=[];const eq=(s:string,a:unknown,b:unknown)=>{assert.deepEqual(a,b,s);checks.push(s);};
const clone=<T>(x:T)=>structuredClone(x);
function ok(r:Result){assert(r.kind==='authorized',JSON.stringify(r));return r;}
function signed(h:ReturnType<typeof plan>['header']):Certificate{
 const ecc_sigs=ecc.map(k=>Buffer.from(signCompact(eccDigest(h),k)).toString('hex'));
 return {header:h,ecc_sigs,pq_sigs:pq.map(k=>shadowSign(k,{header:h,ecc_sigs},pqContext))};
}
const child=spawn('python3',[process.env.QPB_DRIVER!],{stdio:['pipe','pipe','inherit']});
const done=once(child,'close'),lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
async function rpc<T>(...args:unknown[]):Promise<T>{
 child.stdin.write(JSON.stringify(args)+'\n');const l=await lines.next();assert(!l.done,'isolated node exited');return JSON.parse(l.value);
}
const scan=()=>rpc<Scan>('scan'),live=(d:string)=>rpc<boolean>('current',d),mine=(n:number)=>rpc<string[]>('mine',n);
const net=bitcoin.networks.regtest;
const address=(i:number)=>bitcoin.payments.p2wpkh({pubkey:Buffer.from(members[i].ecc,'hex'),network:net}).address!;
async function anchor(r:Reviewed){
 const b=plan(r.scope,r.entries),certificate=signed(b.header),tree=batch([Buffer.from(anchorDigest(certificate),'hex')]);
 const f=await rpc<{txid:string;vsize:number}>('fund',{data:tree.root.toString('hex')});
 const blocks=await mine(2),s=await scan(),proof=stamp(certificate,0,tree,s,f.txid);
 const a:Admission={entries:r.entries,certificate,openings:b.openings,ots:proof.ots};
 return {a,blocks,s,vsize:f.vsize};
}
function event(n:number,inputs:string[],outputs:Event['outputs']):Event{
 return {format:'qpb-fixture-event-v1',nonce:hash('sha384','QPB07 abstract event '+n),inputs,outputs};
}
const build=(s:State,e:Event,ks:number[]):Link=>{
 const manifest=expectedManifest(s.scope,e,s.facts,s.consumed);
 return {manifest,auth:ks.map(i=>({key:members[i].pq,signature:shadowSign(pq[i],manifest,CONTEXT)}))};
};
const fact=(s:State,id:string)=>{const f=s.facts.find(x=>x.id===id);assert(f);return f;};
async function main(){
 // Real isolated funding and timestamps, followed only by abstract accounting
 // events. No Bitcoin settlement or spending of these three outputs.
 const f=await rpc<{txid:string;hex:string;vsize:number}>('fund',{[address(0)]:.001,[address(1)]:.002,[address(2)]:.003});
 await mine(1);const t=bitcoin.Transaction.fromHex(f.hex);
 const ds:Descriptor[]=members.map((m,i)=>{
   const script=bitcoin.address.toOutputScript(address(i),net),value=(i+1)*100000;
   const vout=t.outs.findIndex(o=>Buffer.from(o.script).equals(Buffer.from(script))&&o.value===BigInt(value));assert(vout>=0);
   return {format:'qpb-fixture-issuance-v1',contract_id:hash('sha384','QPB07 reviewed descriptor '+i),funding:f.txid+':'+vout,
     value,standing:[100000,0,150000][i],ecc:m.ecc,pq:m.pq};
 });
 const entries=ds.map(descriptorEntry),a={scope:scope(0),entries:entries.slice(0,2)},b={scope:scope(1),entries:entries.slice(2)};
 const first=await anchor(a),ad1=await extend(p,first.s,emptyHead(p),[],a,first.a,live);assert(ad1.kind==='authorized');
 const h1=[first.a],s1=ok(await audit(p,first.s,ad1.head,h1,ds.slice(0,2),[],[],live));
 const r0=rootID(ds[0].funding),r1=rootID(ds[1].funding),r2=rootID(ds[2].funding);
 // Fully standing root plus a separately admitted explicit zero root.
 // The sink consumes the first 10,000 standing; remaining value is mixed.
 const e1=event(1,[r0,r1],[{value:10000,sink:true,owner:null},{value:140000,sink:false,owner:owners[0]},
   {value:145000,sink:false,owner:null}]);
 const l1=build(s1,e1,[0]),raw1=canonical(l1),old=ok(await audit(p,first.s,ad1.head,h1,ds.slice(0,2),[e1],[l1],live));
 eq('first retained standing',fact(old,outputID(e1,1)).standing,90000);
 eq('first sink destruction',l1.manifest.sinkBurn,10000);eq('first fee destruction',l1.manifest.feeBurn,0);
 eq('explicit zero retained',fact(old,outputID(e1,2)).standing,0);
 eq('root proof ID unchanged by event',fact(old,r0).proof,fact(s1,r0).proof);
 const second=await anchor(b),ad2=await extend(p,second.s,ad1.head,h1,b,second.a,live);assert(ad2.kind==='authorized');
 const hs=[first.a,second.a],run=(es:Event[],ls:Link[],desc=ds,head=ad2.head,history=hs,s=second.s)=>audit(p,s,head,history,desc,es,ls,live);
 const after=ok(await run([e1],[l1]));
 eq('same old signature bytes',canonical(l1),raw1);
 eq('stable scope',after.scope,old.scope);eq('different retained head',after.head===old.head,false);
 for(const id of [r0,r1,outputID(e1,0),outputID(e1,1),outputID(e1,2)])
   eq('stable prior fact '+(id[0]==='r'?'root':'output')+' '+old.facts.findIndex(f=>f.id===id),fact(after,id),fact(old,id));
 eq('old receipt still verifies',after.custody_slh_checks,1);
 eq('new root verified',fact(after,r2).standing,150000);
 // Combine an old positive, old zero, and a newly admitted partially protected
 // root. Model total 585k value, 240k standing; allocate a 20k sink then
 // positive output 220k and explicit zero output 340k.
 const e2=event(2,[outputID(e1,1),outputID(e1,2),r2],[{value:20000,sink:true,owner:null},
   {value:220000,sink:false,owner:owners[2]},{value:340000,sink:false,owner:null}]);
 const l2=build(after,e2,[0,2]),merged=ok(await run([e1,e2],[l1,l2]));
 eq('combined standing',fact(merged,outputID(e2,1)).standing,220000);
 eq('second sink destruction',l2.manifest.sinkBurn,20000);eq('second fee destruction',l2.manifest.feeBurn,0);
 eq('both signatures required',merged.custody_slh_checks,3);
 const e3=event(3,[outputID(e2,2)],[{value:339000,sink:false,owner:null}]),l3=build(merged,e3,[]);
 const final=ok(await run([e1,e2,e3],[l1,l2,l3]));
 eq('zero-only continuation',fact(final,outputID(e3,0)).standing,0);
 eq('no signature from zero owner',l3.auth.length,0);
 eq('all historical issuance conserved',ds.reduce((a,d)=>a+d.standing,0),
   final.facts.filter(f=>!final.consumed.includes(f.id)).reduce((a,f)=>a+f.standing,0)+[l1,l2,l3].reduce((a,l)=>a+l.manifest.sinkBurn+l.manifest.feeBurn,0));
 eq('missing earlier link',(await run([e1,e2],[l2])).kind,'missing');
 eq('missing descriptor',(await run([e1],[l1],ds.slice(0,2))).kind,'missing');
 const changed=clone(ds);changed[0].standing--;
 eq('changed initial standing',(await run([e1],[l1],changed)).kind,'invalid');
 eq('omitted retained prefix',(await run([e1],[l1],ds,ad2.head,[second.a])).kind,'invalid');
 eq('old head cannot select new history',(await run([e1],[l1],ds,ad1.head)).kind,'invalid');
 const altered=clone(l1);altered.manifest.outputs[1].standing++;
 eq('altered allocation',(await run([e1],[altered])).kind,'invalid');
 const badsig=clone(l1);badsig.auth[0].signature='A'.repeat(22784);
 eq('invalid SLH',(await run([e1],[badsig])).kind,'invalid');
 const missingSigner=clone(l2);missingSigner.auth.pop();
 eq('missing positive owner',(await run([e1,e2],[l1,missingSigner])).kind,'invalid');
 const duplicate=clone(l2);duplicate.auth[1]=clone(duplicate.auth[0]);
 eq('duplicate positive owner',(await run([e1,e2],[l1,duplicate])).kind,'invalid');
 const wrongScope=clone(l1);wrongScope.manifest.scope=hash('sha384','old v3 scope');
 eq('cross-scope receipt refused',(await run([e1],[wrongScope])).kind,'invalid');
 const changedEvent=clone(e1);changedEvent.outputs[1].owner=owners[1];
 eq('different local event refuses old receipt',(await run([changedEvent],[l1])).kind,'invalid');
 eq('duplicate event cannot consume root twice',(await run([e1,e1],[l1,l1])).kind,'invalid');
 const inflated=clone(e1);inflated.outputs[2].value+=10000;
 eq('value inflation refused',(await run([inflated],[l1])).kind,'invalid');
 const missingInput=clone(e1);missingInput.inputs[0]='r:'+'aa'.repeat(32)+':0';
 eq('unknown input not treated as zero',(await run([missingInput],[l1])).kind,'missing');
 eq('stale pre-append view',(await audit(p,first.s,ad1.head,h1,ds.slice(0,2),[e1],[l1],live)).kind,'missing');
 await rpc('invalidate',second.blocks[1]);const shallow=await scan();
 eq('current head depth loss',(await run([e1],[l1],ds,ad2.head,hs,shallow)).kind,'missing');
 eq('explicit historical prefix still eligible',(await audit(p,shallow,ad1.head,h1,ds.slice(0,2),[e1],[l1],live)).kind,'authorized');
 await rpc('reconsider',second.blocks[1]);const restored=await scan();
 const rr=ok(await run([e1,e2,e3],[l1,l2,l3],ds,ad2.head,hs,restored));
 eq('restored stable proof IDs',rr.facts,final.facts);
 eq('isolated network',(await rpc<{peers:number}>('network')).peers,0);
 return {status:'QPB07_STABLE_LINEAGE_SUBRELATION_PASS',checks:checks.length,check_names:checks,
   core_version:(await rpc<{version:number}>('network')).version,
   actual_batch_consent:true,actual_ots:true,abstract_events:3,native_settlement:false,
   prior_signature_reused:true,stable_prior_facts:5,epochs:2,catalog_roots:3,
   old_scope_unchanged:true,first_standing:90000,merged_standing:220000,zero_standing:0,
   sink_destruction:30000,fee_destruction:0,
   signature_checks_before:[old.catalog_slh_checks,old.custody_slh_checks],
   signature_checks_after:[final.catalog_slh_checks,final.custody_slh_checks],
   raw_custody_signature_bytes:3*17088,canonical_link_bytes:[l1,l2,l3].map(l=>Buffer.byteLength(canonical(l))),
   old_v3_migrated:false,full_native_graph:false,locally_selected_abstract_event_inventory:true,keys_retained:false};
}
try{const r=await main();child.stdin.end();assert.equal((await done)[0],0);console.log(JSON.stringify(r,null,2));}
finally{for(const k of [...ecc,...pq])k.fill(0);child.stdin.end();if(child.exitCode===null)child.kill();}
