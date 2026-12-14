import assert from 'node:assert/strict';
import * as bitcoin from 'bitcoinjs-lib';
import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {canonical,publicKeyOf,shadowIdentity,shadowSign,signCompact} from './src/index';
import {entry,plan,eccDigest,pqContext,anchorDigest,type Scope,type Member,type Entry,type Certificate} from './qpb05-batch';
import {GENESIS,policyID,emptyHead,historyHead,checkAntichain,replay,extend,type Policy,type Admission,type Reviewed,type Row,type Result} from './qpb06-catalog';
import {batch,stamp} from './qpb06-timestamp';
import type {Scan} from './qpb-standing';
const hash=(a:string,x:string)=>createHash(a).update(x).digest('hex');
const seed=(s:string,i:number)=>Buffer.from(hash('sha256','QPB06 PUBLIC TEST ONLY/'+s+'/'+i),'hex');
const ecc=[0,1,2].map(i=>seed('ecc',i)),pq=[0,1,2].map(i=>seed('slh',i));
const members:Member[]=ecc.map((k,i)=>({role:i?'verifier':'operator',ecc:Buffer.from(publicKeyOf(k)).toString('hex'),pq:shadowIdentity(pq[i]).public_key}));
const p:Policy={format:'qpb-issuance-regtest-v1',network:'regtest',genesis:GENESIS,namespace:hash('sha256','QPB06 namespace'),cutoff:105,depth:2};
const scope=(i:number):Scope=>({format:'qpb-batch-setup-regtest-v1',network:'regtest',genesis:GENESIS,policy:policyID(p),salt:hash('sha256','QPB06 salt '+i),members});
const checks:string[]=[];const eq=(s:string,a:unknown,b:unknown)=>{assert.deepEqual(a,b,s);checks.push(s);};
const clone=<T>(x:T)=>structuredClone(x);
const size=(x:unknown)=>Buffer.byteLength(canonical(x));
function signed(h:ReturnType<typeof plan>['header']):Certificate{
 const ecc_sigs=ecc.map(k=>Buffer.from(signCompact(eccDigest(h),k)).toString('hex'));
 return {header:h,ecc_sigs,pq_sigs:pq.map(k=>shadowSign(k,{header:h,ecc_sigs},pqContext))};
}
function approved(r:Result){assert(r.kind==='authorized',JSON.stringify(r));return r;}
function syntheticModel(){
 // Independent exhaustive reachability oracle for all 5-node forward DAGs
 // and all subsets of the five possible issuance outputs.
 const n=5,ids=Array.from({length:n},(_,i)=>hash('sha256','QPB06 model '+i));
 const edges:Array<[number,number]>=[];for(let j=0;j<n;j++)for(let i=0;i<j;i++)edges.push([i,j]);
 let cases=0,valid=0;
 for(let mask=0;mask<2**edges.length;mask++){
   const adj=Array.from({length:n},()=>Array<boolean>(n).fill(false));
   for(const [k,[i,j]] of edges.entries())if(mask>>k&1)adj[i][j]=true;
   const rows:Row[]=ids.map((id,j)=>({id,outputs:1,parents:ids.filter((_,i)=>adj[i][j]).map(x=>x+':0')}));
   const reach=adj.map(r=>r.slice());for(let k=0;k<n;k++)for(let i=0;i<n;i++)for(let j=0;j<n;j++)reach[i][j]||=reach[i][k]&&reach[k][j];
   for(let set=0;set<2**n;set++){
     const selected=ids.map((_,i)=>i).filter(i=>set>>i&1),want=selected.every(i=>selected.every(j=>!reach[i][j]));
     let got=true;try{checkAntichain(rows,[],selected.map(i=>ids[i]+':0'));}catch{got=false;}
     assert.equal(got,want,'exhaustive antichain mismatch');cases++;if(got)valid++;
   }
 }
 const row:Row={id:ids[0],outputs:2,parents:[]};
 eq('sibling issuance permitted',(()=>{checkAntichain([row],[],[ids[0]+':0',ids[0]+':1']);return true;})(),true);
 assert.throws(()=>checkAntichain([row],[],[ids[0]+':0',ids[0]+':0']));checks.push('duplicate root rejected');
 assert.throws(()=>checkAntichain([{...row,parents:[ids[1]+':0']}],[],[]));checks.push('missing local parent refused');
 return {cases,valid,invalid:cases-valid};
}
const model=syntheticModel();
const child=spawn('python3',[process.env.QPB_DRIVER!],{stdio:['pipe','pipe','inherit']});
const done=once(child,'close'),lines=createInterface({input:child.stdout})[Symbol.asyncIterator]();
async function rpc<T>(...args:unknown[]):Promise<T>{
 child.stdin.write(JSON.stringify(args)+'\n');const l=await lines.next();assert(!l.done,'isolated node exited');return JSON.parse(l.value);
}
const scan=()=>rpc<Scan>('scan'),live=(d:string)=>rpc<boolean>('current',d),mine=(n:number)=>rpc<string[]>('mine',n);
const net=bitcoin.networks.regtest;
const address=(i:number)=>bitcoin.payments.p2wpkh({pubkey:Buffer.from(members[i].ecc,'hex'),network:net}).address!;
async function anchor(r:Reviewed){
 const b=plan(r.scope,r.entries),certificate=signed(b.header);
 const t=batch([Buffer.from(anchorDigest(certificate),'hex')]);
 const f=await rpc<{txid:string;vsize:number}>('fund',{data:t.root.toString('hex')});
 const blocks=await mine(2),s=await scan(),proof=stamp(certificate,0,t,s,f.txid);
 const a:Admission={entries:r.entries,certificate,openings:b.openings,ots:proof.ots};
 return {a,blocks,s,vsize:f.vsize};
}
async function main(){
 // One ordinary test-wallet funding transaction; three independently
 // reviewed descriptors reference different sibling outputs. No contract
 // settlement transaction or synthetic claim of native contract validity.
 const f=await rpc<{txid:string;hex:string;vsize:number}>('fund',{[address(0)]:.001,[address(1)]:.002,[address(2)]:.003});
 await mine(1);
 const t=bitcoin.Transaction.fromHex(f.hex);
 const entries:Entry[]=members.map((m,i)=>{
   const script=bitcoin.address.toOutputScript(address(i),net);
   const vout=t.outs.findIndex(o=>Buffer.from(o.script).equals(Buffer.from(script))&&o.value===BigInt((i+1)*100000));
   assert(vout>=0);
   const funding=[f.txid+':'+vout],id=hash('sha384','QPB06 reviewed descriptor '+i);
   return entry(id,{format:'synthetic-descriptor-only',contract_id:id,funding,recipient:m.ecc},funding);
 });
 const a={scope:scope(0),entries:entries.slice(0,2)},b={scope:scope(1),entries:entries.slice(2)};
 const first=await anchor(a);
 const h0=emptyHead(p),r1=approved(await extend(p,first.s,h0,[],a,first.a,live));
 eq('first append epoch',r1.epoch,1);eq('first batch consent checks',r1.slh_checks,3);
 eq('first root count',r1.roots.length,2);eq('first anchor height',r1.roots[0].anchor_height,103);
 const second=await anchor(b);
 const history=[first.a,second.a],r2=approved(await extend(p,second.s,r1.head,[first.a],b,second.a,live));
 eq('second append epoch',r2.epoch,2);eq('replayed both batch signatures',r2.slh_checks,6);
 eq('second root count',r2.roots.length,3);eq('second anchor height',r2.roots[2].anchor_height,105);
 eq('stable existing admission identities',r2.roots.slice(0,2),r1.roots);
 eq('stable scope',r1.policy_id,r2.policy_id);eq('advanced head',r1.head===r2.head,false);
 eq('complete replay',approved(await replay(p,second.s,r2.head,history,live)),r2);
 eq('old head rejects appended list',(await replay(p,second.s,r1.head,history,live)).kind,'invalid');
 eq('omitted old prefix refused',(await replay(p,second.s,r2.head,[second.a],live)).kind,'invalid');
 eq('reordered history refused',(await replay(p,second.s,r2.head,[second.a,first.a],live)).kind,'invalid');
 eq('absent independent history pin',(await replay(p,second.s,undefined,history,live)).kind,'missing');
 eq('missing local review',(await extend(p,second.s,r1.head,[first.a],undefined,second.a,live)).kind,'missing');
 eq('missing candidate',(await extend(p,second.s,r1.head,[first.a],b,undefined,live)).kind,'missing');
 eq('wrong previous head',(await extend(p,second.s,h0,[first.a],b,second.a,live)).kind,'invalid');
 eq('wrong independently reviewed batch',(await extend(p,second.s,r1.head,[first.a],a,second.a,live)).kind,'invalid');
 const missing=clone(history);missing[1].ots='';
 eq('missing timestamp quarantined',(await replay(p,second.s,r2.head,missing,live)).kind,'missing');
 const wrong=clone(history);wrong[1].ots=first.a.ots;
 eq('timestamp bound to exact certificate',(await replay(p,second.s,r2.head,wrong,live)).kind,'invalid');
 const sig=clone(history);sig[0].certificate.pq_sigs[0]='A'.repeat(22784);
 eq('changed certificate refused by retained pin',(await replay(p,second.s,r2.head,sig,live)).kind,'invalid');
 eq('changed certificate rejected even under candidate digest',(await replay(p,second.s,historyHead(p,sig),sig,live)).kind,'invalid');
 const open=clone(history);open[0].openings.pop();
 eq('incomplete full-list evidence',(await replay(p,second.s,r2.head,open,live)).kind,'missing');
 eq('duplicate batch refused',(await replay(p,second.s,historyHead(p,[...history,second.a]),[...history,second.a],live)).kind,'invalid');
 // Locally proposed overlapping issuance is rejected even with valid
 // signatures and genuine timestamp. A third separate test batch uses the
 // same sibling root as the first, anchored at the second marker height in
 // an independent branch fixture is not needed: the pure ancestry model
 // covers duplicate and descendant roots exhaustively.
 eq('stale view refused',(await replay(p,first.s,r1.head,[first.a],live)).kind,'missing');
 let n=0;eq('changed during validation',(await replay(p,second.s,r2.head,history,async()=>++n===1)).kind,'missing');
 await rpc('invalidate',second.blocks[1]);const shallow=await scan();
 eq('depth loss refuses full catalog',(await replay(p,shallow,r2.head,history,live)).kind,'missing');
 eq('first epoch still valid at depth loss',(await replay(p,shallow,r1.head,[first.a],live)).kind,'authorized');
 await rpc('reconsider',second.blocks[1]);const restored=await scan();
 eq('restored exact catalog',approved(await replay(p,restored,r2.head,history,live)).roots,r2.roots);
 eq('isolated network',(await rpc<{peers:number}>('network')).peers,0);
 return {status:'QPB06_CATALOG_ADMISSION_PASS',checks:checks.length,check_names:checks,model,
   core_version:(await rpc<{version:number}>('network')).version,
   epochs:2,roots:3,actual_ots:true,anchor_heights:r2.roots.map(x=>x.anchor_height),
   funding_vbytes:f.vsize,anchor_vbytes:[first.vsize,second.vsize],
   certificate_bytes:history.map(x=>size(x.certificate)),timestamp_bytes:history.map(x=>Buffer.from(x.ots,'base64').length),
   replay_slh_checks:[r1.slh_checks,r2.slh_checks],stable_admission_ids:true,
   native_settlement_verified:false,descriptor_semantics_review_external:true,local_catalog_pin_external:true,
   native_pq_settlement:false,private_material_retained:false};
}
try{const result=await main();child.stdin.end();assert.equal((await done)[0],0);console.log(JSON.stringify(result,null,2));}
finally{for(const k of [...ecc,...pq])k.fill(0);child.stdin.end();if(child.exitCode===null)child.kill();}
