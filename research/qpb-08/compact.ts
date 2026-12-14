import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {roundtrip} from './qpb07-hybrid';
import {canonical,keyId,shadowVerify} from './src/index';
import {audit,expectedManifest,outputID,CONTEXT,DOMAIN,type Link,type State} from './qpb07-custody';

type Args=Parameters<typeof audit>;
type View=[Args[0],Args[1],Args[2],Args[3],Args[4],Args[5],Args[7]];
const magic=Buffer.from('QPB08A01');
const digest=(x:unknown)=>createHash('sha256').update(magic).update(canonical(x)).digest();
const raw=(sig:string)=>Buffer.from(sig,'base64url');
const requireState=(s:Awaited<ReturnType<typeof audit>>):State=>{
 if(s.kind!=='authorized') throw Error(s.kind);
 return s;
};
// Deterministic order is event then ascending owner ID. All owner public
// keys in this fixture are already available from the retained rosters.
export function encode(view:View,links:Link[]){
 const [policy,scan,head,history,descriptors,events]=view;
 const id=digest({policy,chain:scan.digest,head,history,descriptors,events,links});
 return Buffer.concat([magic,id,...links.flatMap(l=>l.auth.map(a=>raw(a.signature)))]);
}
function statement(id:Buffer,links:Link[]){
 const layout=[[2,3],[3,3],[1,1]];
 assert.deepEqual(links.map(({manifest:m})=>[m.inputs.length,m.outputs.length]),layout);
 const words:number[]=[];
 for(const {manifest:m} of links){
   for(const f of m.inputs) words.push(f.value,f.standing);
   for(const o of m.outputs) words.push(o.value,o.standing,Number(o.sink));
   words.push(m.fee,m.feeBurn,m.sinkBurn);
 }
 const b=Buffer.alloc(words.length*3);
 words.forEach((n,i)=>{assert(Number.isInteger(n)&&n>=0&&n<2**20);b.writeUIntLE(n,i*3,3);});
 return Buffer.concat([id,b]);
}
export async function receive(view:View,packet:Buffer){
 const [p,s,h,hs,ds,es,live]=view;
 assert(packet.subarray(0,8).equals(magic));
 assert.equal(packet.length,40+3*17088);
 const roots=requireState(await audit(p,s,h,hs,ds,[],[],live));
 const keys=new Map(hs.flatMap(a=>a.certificate.header.scope.members.map(m=>[keyId(m.pq),m.pq] as const)));
 const links:Link[]=[],facts=roots.facts.slice(),spent:string[]=[];
 let pos=40;
 for(const e of es){
   const manifest=expectedManifest(roots.scope,e,facts,spent);
   const owners=[...new Set(manifest.inputs.filter(f=>f.standing>0).map(f=>f.owner!))].sort();
   const auth=owners.map(owner=>{
     const key=keys.get(owner);assert(key);
     const signature=packet.subarray(pos,pos+17088).toString('base64url');pos+=17088;
     return {key,signature};
   });
   links.push({manifest,auth});spent.push(...e.inputs);
   manifest.outputs.forEach((o,index)=>{
     const proof=createHash('sha384').update(DOMAIN+'/OUTPUT\0'+canonical({manifest,index})).digest('hex');
     facts.push({id:outputID(e,index),...o,proof});
   });
 }
 assert.equal(pos,packet.length);
 assert(encode(view,links).equals(packet));
 const state=requireState(await audit(p,s,h,hs,ds,es,links,live));
 return {state,publicBytes:statement(packet.subarray(8,40),links)};
}

export async function campaign(view:View,original:Link[],expected:State){
 const [p,s,h,hs,ds,es,live]=view;
 const links=structuredClone(original);
 for(const l of links) l.auth.sort((a,b)=>keyId(a.key)<keyId(b.key)?-1:1);
 const start=performance.now(),packet=encode(view,links),pack_ms=performance.now()-start;
 if(process.env.QPB_LOCAL_BINARY)await roundtrip(view,packet,expected);
 const explicit_ms=[],receive_ms=[];
 for(let i=0;i<4;i++){
   let t=performance.now();
   const direct=requireState(await audit(p,s,h,hs,ds,es,original,live));
   explicit_ms.push(performance.now()-t);assert.deepEqual(direct,expected);
   t=performance.now();
   const result=await receive(view,packet);receive_ms.push(performance.now()-t);
   assert.deepEqual(result.state,expected);
   if(!i)writeFileSync('statement.bin',result.publicBytes);
 }
 for(const i of [0,8,40,packet.length-1]){
   const wrong=Buffer.from(packet);wrong[i]^=1;await assert.rejects(receive(view,wrong));
 }
 await assert.rejects(receive(view,packet.subarray(1)));
 await assert.rejects(receive(view,Buffer.concat([packet,Buffer.alloc(1)])));
 const forged=structuredClone(links);
 forged[0].auth[0].signature=links[1].auth[0].signature;
 await assert.rejects(receive(view,encode(view,forged)),/invalid/);
 await assert.rejects(receive([p,s,h,hs.slice(0,1),ds,es,live],packet));
 await assert.rejects(receive([p,s,h,hs,ds,es.slice(1),live],packet));
 await assert.rejects(receive([p,s,h,hs,ds,es,async()=>false],packet),/missing/);
 const tasks=links.flatMap(l=>l.auth.map(a=>()=>shadowVerify(l.manifest,a.signature,a.key,CONTEXT)));
 const batches=[1,2,4,8,16,32].map(n=>{
   const samples=[];
   for(let r=0;r<3;r++){
     const t=performance.now();
     for(let i=0;i<n;i++)assert(tasks[i%tasks.length]());
     samples.push(performance.now()-t);
   }
   return {n,serial_slh_ms:samples};
 });
 writeFileSync('compact.json',JSON.stringify({version:magic.toString(),negative_cases:10,
   canonical_bytes:original.reduce((n,l)=>n+Buffer.byteLength(canonical(l)),0),
   packet_bytes:packet.length,pack_ms,explicit_ms,receive_ms,batches,
   statement_sha256:createHash('sha256').update(statement(packet.subarray(8,40),links)).digest('hex'),
   maxRSS_KiB:process.resourceUsage().maxRSS},null,2)+'\n');
}
