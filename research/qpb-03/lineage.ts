/** Fixed-epoch standing continuation from QPB-03 terminal evidence.
 * The entire noncoinbase active-chain inventory and the immutable issuance
 * catalog pin are trusted LOCAL inputs. Peers supply proof objects only.
 * Missing historical facts do not become zero. Research regtest only.
 */
import * as bitcoin from 'bitcoinjs-lib';
import {createHash} from 'node:crypto';
import {canonical,hasExactKeys,keyAlgorithm,keyId,verifyCompact,shadowVerify} from './src/index';
import {NS,GENESIS,SINK_SCRIPT,H,hex,payout,confirmed,classify,verifyEnrollment,enrollmentID,
 Invalid,Missing,Denied,type Stamped} from './qpb03-edge';
import {sinkAllocation} from './qpb02-sink.mjs';
import type {Certificate} from './qpb-dynamic';
import type {Scan} from './qpb-standing';
export const RECIPIENT=NS+'/LINEAGE/RECIPIENT';
export const CUSTODY=NS+'/LINEAGE/MANIFEST';
const MAX=2100000000000000,CAP=4*1024*1024;
class Conflict extends Error{}
function need(x:unknown,why:string):asserts x{if(!x)throw new Invalid(why);}
function avail(x:unknown,why:string):asserts x{if(!x)throw new Missing(why);}
const ishex=(x:string,n:number)=>typeof x==='string'&&x.length===2*n&&/^[0-9a-f]+$/.test(x);
function money(n:number){need(Number.isSafeInteger(n)&&n>=0&&n<=MAX,'money');return n;}
function op(s:string):[string,number]{need(typeof s==='string'&&/^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$/.test(s),'outpoint');const [id,i]=s.split(':');const n=Number(i);need(n<=0xffffffff,'vout');return [id,n];}
const at=(id:string,i:number)=>id+':'+i;
const inputOps=(t:bitcoin.Transaction)=>t.ins.map(i=>at(hex(Buffer.from(i.hash).reverse()),i.index));
function fields(o:unknown,keys:string[]){need(hasExactKeys(o,keys),'unexpected fields');}
export const signingDigest=(x:unknown)=>createHash('sha256').update(RECIPIENT+'/ECC\0'+canonical(x)).digest();
export type Root={pin:string;funding:string[]};
export type Terminal={receipt:Stamped;cert?:Certificate};
export type Fact={outpoint:string;value:number;script:string;standing:number;owner:string|null;sink:boolean;proof:string};
export type Recipient={format:'qpb-lineage-recipient-v3';network:'regtest';genesis:string;scope:string;
 txid:string;vout:number;value:number;script:string;ecc:string;pq:string};
export type Binding={statement:Recipient;ecc_sig:string;pq_sig:string};
type Grant={value:number;script:string;standing:number;owner:string|null;sink:boolean;binding:string|null};
export type Manifest={format:'qpb-lineage-v3';network:'regtest';genesis:string;scope:string;txid:string;
 inputs:Fact[];outputs:Grant[];fee:number;feeBurn:number;sinkBurn:number};
export type Link={manifest:Manifest;bindings:(Binding|null)[];auth:{key:string;signature:string}[]};
export type Evidence={terminals:Record<string,Terminal>;links:Record<string,Link>;
 terminalRivals:Record<string,Stamped[]>;linkRivals:Record<string,Link[]>};
export type LocalRivals={terminals:Record<string,Stamped[]>;links:Record<string,Link[]>};
export type Verdict={kind:'authorized';fact:Fact;spent:boolean;tip:string}|
 {kind:'missing'|'invalid'|'unauthorized'|'conflicting'|'internal_error';reason:string};
export function catalogDigest(catalog:Root[]){
 return H('ISSUANCE-CATALOG',{roots:[...catalog].sort((a,b)=>a.pin.localeCompare(b.pin)),rule:'root-antichain/closed-v3'});
}
export function recipient(scope:string,txid:string,vout:number,value:number,ecc:string,pq:string):Recipient{
 return {format:'qpb-lineage-recipient-v3',network:'regtest',genesis:GENESIS,scope,txid,vout,value,script:payout(ecc),ecc,pq};
}
export class Lineage {
 readonly scope:string;
 private readonly s:Scan;
 private readonly catalog:Root[];
 private readonly e:Evidence;
 private readonly local:LocalRivals;
 private readonly byRoot=new Map<string,Root>();
 private readonly txs=new Map<string,bitcoin.Transaction>();
 private readonly memo=new Map<string,Fact>();
 private readonly visiting=new Set<string>();
 private readonly spent:Map<string,string>;
 private work=0;
 private busy=false;
 private checked=false;
 constructor(s:Scan,roots:Root[],expectedCatalog:string,private readonly cutoff:number,private readonly depth:number,
     e:Evidence,local:LocalRivals,private readonly live:(digest:string)=>Promise<boolean>){
   need(s.network==='regtest'&&s.genesis===GENESIS&&ishex(s.digest,48)&&ishex(s.tip,32)&&Number.isSafeInteger(s.height)&&s.height>=0&&s.height<256,'local snapshot');
   need(Number.isSafeInteger(cutoff)&&cutoff>=0&&Number.isSafeInteger(depth)&&depth>=1&&depth<=144,'local policy');
   need(Array.isArray(roots)&&roots.length>=1&&roots.length<=32&&ishex(expectedCatalog,48)&&catalogDigest(roots)===expectedCatalog,'local catalog commitment');
   need(s.records.length<=2048&&s.spent.length<=8192&&s.roots.length<=256,'snapshot cap');
   need(Buffer.byteLength(canonical(e))<=CAP&&Buffer.byteLength(canonical(local))<=CAP,'evidence cap');
   this.s=structuredClone(s);this.catalog=structuredClone(roots);this.e=structuredClone(e);this.local=structuredClone(local);
   this.spent=new Map(this.s.spent);
   need(this.spent.size===s.spent.length&&new Set(s.records.map(([id])=>id)).size===s.records.length,'local index uniqueness');
   const pins=new Set<string>();
   for(const root of this.catalog){
      fields(root,['pin','funding']);need(ishex(root.pin,48)&&!pins.has(root.pin),'duplicate/bad root pin');pins.add(root.pin);
      need(Array.isArray(root.funding)&&root.funding.length>=1&&root.funding.length<=64,'funding width');
      for(const x of root.funding){op(x);need(!this.byRoot.has(x),'overlapping issuance');this.byRoot.set(x,root);}
   }
   need(this.byRoot.size<=128,'catalog root cap');
   this.scope=H('LINEAGE-SCOPE',{catalog:expectedCatalog,cutoff,sink:SINK_SCRIPT,rule:'greedy-then-sink-v3'});
 }
 metrics(){return {work:this.work,memoized:this.memo.size};}
 private charge(){if(++this.work>2048)throw new Missing('lineage work cap');}
 private txAny(id:string){
   const old=this.txs.get(id);if(old)return old;
   const r=this.s.records.find(([k])=>k===id)?.[1];
   if(!r)return undefined; // local complete noncoinbase inventory omits coinbases
   need(typeof r.hex==='string'&&r.hex.length<=800000,'local raw size');
   const t=bitcoin.Transaction.fromHex(r.hex);need(t.getId()===id&&t.toHex()===r.hex,'local raw identity');
   this.txs.set(id,t);return t;
 }
 /** Conservative transaction ancestry: every output depends on every input.
  * Root declarations form an antichain. In particular, an enrolled sink,
  * any zero descendant, or mixed descendant cannot become a fresh issuance
  * root within the SAME independently retained catalog/epoch. */
 private prepare(){
   if(this.checked)return;
   const visited=new Map<string,boolean>(),inPath=new Set<string>();
   let work=0;
   const reaches=(x:string):boolean=>{
     if(this.byRoot.has(x))return true;
     const [id,i]=op(x),t=this.txAny(id);
     if(!t)return false; // trusted local scan contract, never a peer absence proof
     need(i<t.outs.length,'ancestry output');
     const old=visited.get(id);if(old!==undefined)return old;
     need(!inPath.has(id)&&++work<=2048,'ancestry bounds/cycle');inPath.add(id);
     const yes=inputOps(t).some(reaches);inPath.delete(id);visited.set(id,yes);return yes;
   };
   for(const x of this.byRoot.keys()){
     const [id,i]=op(x),t=this.txAny(id);avail(t&&i<t.outs.length,'catalog root unavailable');
     need(!inputOps(t).some(reaches),'descendant re-enrollment forbidden');
   }
   this.checked=true;
 }
 private async serial<T>(fn:()=>Promise<T>):Promise<T>{
   if(this.busy)throw new Missing('overlapping replay');
   this.busy=true;this.work=0;this.memo.clear();this.visiting.clear();
   try{
     avail(await this.live(this.s.digest),'stale local view');this.prepare();
     const v=await fn();avail(await this.live(this.s.digest),'view changed');return v;
   }finally{this.busy=false;}
 }
 private async terminal(root:Root,id:string){
   const e=this.e.terminals[root.pin];avail(e,'terminal enrollment withheld');
   need(canonical(e.receipt.body.claim.funding.map(f=>f.outpoint))===canonical(root.funding),'enrollment/catalog mismatch');
   const result=await classify(this.s,root.pin,e.receipt,this.cutoff,this.depth,id,e.cert,this.live);
   if(result.kind==='missing')throw new Missing(result.reason);
   if(result.kind==='invalid')throw new Invalid(result.reason);
   if(result.kind==='unauthorized')throw new Denied(result.reason);
   if(result.kind==='internal_error')throw Error(result.reason);
   need(result.kind==='authorized','terminal outcome');
   const rivals=[...(this.e.terminalRivals[root.pin]??[]),...(this.local.terminals[root.pin]??[])];
   need(rivals.length<=8,'terminal alternative cap');
   for(const rival of rivals){
     this.charge();const pin=enrollmentID(rival.body);if(pin===root.pin)continue;
     if(!rival.body.claim.funding.some(f=>root.funding.includes(f.outpoint)))continue;
     let valid=false;try{verifyEnrollment(this.s,pin,rival,this.cutoff,this.depth);valid=true;}
     catch(err){if(!(err instanceof Invalid))throw err;}
     if(valid)throw new Conflict('observed overlapping eligible enrollment');
   }
   for(const x of result.output){
     const {spent,...f}=x;this.memo.set(f.outpoint,f);
   }
 }
 private async resolve(x:string,level:number):Promise<Fact>{
   this.charge();avail(level<=16,'lineage depth');
   const cached=this.memo.get(x);if(cached)return cached;
   need(!this.visiting.has(x),'lineage cycle');this.visiting.add(x);
   try{
     const [id,i]=op(x);const {t}=confirmed(this.s,id,this.depth);
     need(i<t.outs.length,'output index');
     avail(!this.byRoot.has(x),'registered root requires a terminal settlement');
     const ops=inputOps(t);
     const roots=ops.map(o=>this.byRoot.get(o)).filter((r):r is Root=>r!==undefined);
     if(roots.length){
       need(roots.every(r=>r.pin===roots[0].pin)&&canonical(ops)===canonical(roots[0].funding),'mixed or incomplete terminal inputs');
       await this.terminal(roots[0],id);
     }else{
       const l=this.e.links[id];avail(l,'custody link withheld');
       const m=await this.derive(id,l.bindings,level);
       this.verifyLink(l,m);
       const alternatives=[...(this.e.linkRivals[id]??[]),...(this.local.links[id]??[])];
       need(alternatives.length<=8,'link alternative cap');
       for(const a of alternatives){
         this.charge();
         if(canonical(a.manifest)===canonical(m))continue;
         if(a.manifest.scope!==this.scope||a.manifest.txid!==id)continue;
         let valid=false;
         try{this.verifyLink(a,await this.derive(id,a.bindings,level));valid=true;}
         catch(err){if(!(err instanceof Invalid))throw err;}
         if(valid)throw new Conflict('observed fully authorized custody rival');
       }
       for(const [j,o] of m.outputs.entries()){
         const fact:Fact={outpoint:at(id,j),value:o.value,script:o.script,standing:o.standing,
           owner:o.owner,sink:o.sink,proof:H('LINEAGE-OUTPUT',{manifest:m,vout:j})};
         this.memo.set(fact.outpoint,fact);
       }
     }
     const fact=this.memo.get(x);need(fact,'output omitted by verified relation');return fact;
   }finally{this.visiting.delete(x);}
 }
 private pq(key:string,ctx:string,value:unknown,sig:string){
   this.charge();
   need(keyAlgorithm(key)==='SLH-DSA-SHA2-128f'&&typeof sig==='string'&&sig.length===22784&&/^[A-Za-z0-9_-]+$/.test(sig)&&shadowVerify(value,sig,key,ctx),'PQ authorization');
 }
 private async derive(id:string,bindings:(Binding|null)[],level:number):Promise<Manifest>{
   this.charge();const {t,r}=confirmed(this.s,id,this.depth),ops=inputOps(t);
   need(ops.length>=1&&ops.length<=64&&t.outs.length>=1&&t.outs.length<=64&&new Set(ops).size===ops.length,'transaction shape');
   need(!ops.some(o=>this.byRoot.has(o)),'terminal requires edge-specific authorization');
   need(Array.isArray(bindings)&&bindings.length===t.outs.length,'recipient count');
   const inputs:Fact[]=[];
   for(const o of ops){
     need(this.spent.get(o)===id,'canonical spender');
     const [p]=op(o),pr=confirmed(this.s,p,this.depth).r;
     need(pr.height<r.height||(pr.height===r.height&&pr.pos<r.pos),'noncausal predecessor');
     inputs.push(await this.resolve(o,level+1));
   }
   const a=sinkAllocation(inputs.map(f=>f.value),inputs.map(f=>f.standing),t.outs.map(o=>({value:money(Number(o.value)),sink:hex(o.script)===SINK_SCRIPT})));
   const outputs=t.outs.map((o,i):Grant=>{
     const value=money(Number(o.value)),script=hex(o.script),{standing,sink}=a.shares[i],b=bindings[i];
     if(!standing){need(b===null,'zero output binding');return {value,script,standing,sink,owner:null,binding:null};}
     avail(b,'positive recipient binding withheld');
     fields(b,['statement','ecc_sig','pq_sig']);
     const st=b.statement;
     need(ishex(st.ecc,33)&&keyAlgorithm(st.pq)==='SLH-DSA-SHA2-128f','recipient keys');
     const want=recipient(this.scope,id,i,value,st.ecc,st.pq);
     need(script===want.script&&canonical(want)===canonical(st),'recipient script/scope');
     this.charge();
     need(ishex(b.ecc_sig,64)&&verifyCompact(signingDigest(want),Buffer.from(st.ecc,'hex'),Buffer.from(b.ecc_sig,'hex')),'recipient ECC');
     this.pq(st.pq,RECIPIENT,{statement:want,ecc_sig:b.ecc_sig},b.pq_sig);
     return {value,script,standing,sink,owner:keyId(st.pq),binding:H('LINEAGE-BINDING',b)};
   });
   return {format:'qpb-lineage-v3',network:'regtest',genesis:GENESIS,scope:this.scope,txid:id,inputs,outputs,fee:a.fee,feeBurn:a.feeBurn,sinkBurn:a.sinkBurn};
 }
 private verifyLink(l:Link,m:Manifest){
   fields(l,['manifest','bindings','auth']);need(canonical(l.manifest)===canonical(m),'manifest mismatch');
   const owners=[...new Set(m.inputs.filter(i=>i.standing>0).map(i=>i.owner))].sort();
   need(owners.every(o=>typeof o==='string')&&Array.isArray(l.auth)&&l.auth.length===owners.length,'signer coverage');
   const ids=l.auth.map(a=>keyId(a.key)).sort();
   need(canonical(ids)===canonical(owners),'signer membership');
   for(const a of l.auth){fields(a,['key','signature']);this.pq(a.key,CUSTODY,m,a.signature);}
 }
 async expected(id:string,bindings:(Binding|null)[]){
   return this.serial(()=>this.derive(id,structuredClone(bindings),0));
 }
 async current(x:string):Promise<Verdict>{
   try{return await this.serial(async()=>({kind:'authorized' as const,fact:structuredClone(await this.resolve(x,0)),spent:this.spent.has(x),tip:this.s.tip}));}
   catch(err){return {kind:err instanceof Missing?'missing':err instanceof Conflict?'conflicting':err instanceof Denied?'unauthorized':err instanceof Invalid?'invalid':'internal_error',reason:err instanceof Error?err.message:'unexpected failure'};}
 }
}
