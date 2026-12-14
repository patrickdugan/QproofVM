/** QPB-06: receiver-pinned append-only issuance admission.
 * Local validated Core inventory and reviewed descriptor list are premises.
 * This code checks real batch consent and OTS proofs, not native settlement.
 * No key recovery, spend construction, or external service.
 */
import * as bitcoin from 'bitcoinjs-lib';
import {createHash} from 'node:crypto';
import {canonical,hasExactKeys,bitcoinAttestations} from './src/index';
import {plan,verifyBatch,batchID,anchorDigest,type Scope,type Entry,type Opening,type Certificate} from './qpb05-batch';
import type {Scan} from './qpb-standing';
export const DOMAIN='QPB/REGTEST/ISSUANCE/v1';
export const GENESIS='0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206';
const H=(tag:string,x:unknown)=>createHash('sha384').update(DOMAIN+'/'+tag+'\0'+canonical(x)).digest('hex');
const hex=(x:Uint8Array)=>Buffer.from(x).toString('hex');
const digest=(x:string,n:number)=>typeof x==='string'&&x.length===2*n&&/^[0-9a-f]+$/.test(x);
const CAP=8*1024*1024;
class Invalid extends Error{}
class Missing extends Error{}
function need(x:unknown,s:string):asserts x{if(!x)throw new Invalid(s);}
function available(x:unknown,s:string):asserts x{if(!x)throw new Missing(s);}
function fields(x:unknown,k:string[]){need(hasExactKeys(x,k),'unexpected fields');}
function outpoint(x:string):[string,number]{
 need(typeof x==='string'&&/^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$/.test(x),'outpoint');
 const [id,i]=x.split(':');const n=Number(i);need(n<=0xffffffff,'vout');return [id,n];
}
export type Policy={format:'qpb-issuance-regtest-v1';network:'regtest';genesis:string;namespace:string;cutoff:number;depth:number};
export type Admission={entries:Entry[];certificate:Certificate;openings:Opening[];ots:string};
export type Reviewed={scope:Scope;entries:Entry[]};
export type Row={id:string;outputs:number;parents:string[]};
type RootFact={batch_id:string;contract_id:string;claim_digest:string;funding:string[];admission_id:string;anchor_height:number};
type Approved={kind:'authorized';policy_id:string;head:string;epoch:number;roots:RootFact[];tip:string;ecc_checks:number;slh_checks:number};
type Failure={kind:'missing'|'invalid'|'internal_error';reason:string};
export type Result=Approved|Failure;
function checkPolicy(p:Policy){
 fields(p,['format','network','genesis','namespace','cutoff','depth']);
 need(p.format==='qpb-issuance-regtest-v1'&&p.network==='regtest'&&p.genesis===GENESIS&&digest(p.namespace,32),'policy scope');
 need(Number.isSafeInteger(p.cutoff)&&p.cutoff>=0&&p.cutoff<256&&Number.isSafeInteger(p.depth)&&p.depth>=1&&p.depth<=144,'policy limits');
}
export function policyID(p:Policy){checkPolicy(p);return H('POLICY',p);}
export function emptyHead(p:Policy){return H('EMPTY',{policy:policyID(p)});}
function nextHead(p:Policy,prev:string,a:Admission){
 return H('APPEND',{policy:policyID(p),previous:prev,batch:batchID(a.certificate.header),certificate:anchorDigest(a.certificate),entries:a.entries});
}
/** Digest calculation alone is not admission. The receiver independently
 * retains the accepted previous head; do not accept a peer-selected head. */
export function historyHead(p:Policy,history:Admission[]){
 need(Array.isArray(history)&&history.length<=16,'history count');
 return history.reduce((h,a)=>nextHead(p,h,a),emptyHead(p));
}
/** Conservative ancestry relation: each output depends on every input.
 * Rows must be in causal order; boundary inputs have been independently
 * identified by the local source (coinbase parents in this regtest adapter).
 * Do not derive absence or the boundary from peer evidence. */
export function checkAntichain(rows:Row[],boundary:string[],roots:string[]){
 need(rows.length<=2048&&boundary.length<=8192&&roots.length<=128,'ancestry cap');
 const rootSet=new Set(roots),base=new Set(boundary),index=new Map<string,{outputs:number;descends:boolean}>();
 need(rootSet.size===roots.length&&base.size===boundary.length,'duplicate roots/boundary');
 for(const x of [...roots,...boundary])outpoint(x);
 const ids=new Set(rows.map(r=>r.id));
 need(ids.size===rows.length&&boundary.every(x=>!ids.has(outpoint(x)[0])),'local row/boundary identity');
 for(const r of rows){
   need(digest(r.id,32)&&Number.isSafeInteger(r.outputs)&&r.outputs>=1&&r.outputs<=4096&&Array.isArray(r.parents)&&r.parents.length<=4096,'ancestry row');
   let descends=false;
   for(const x of r.parents){
     const [id,i]=outpoint(x),p=index.get(id);
     if(p){need(i<p.outputs,'parent output');}
     else need(base.has(x),'missing/noncausal local parent');
     descends ||= rootSet.has(x)||!!p?.descends;
   }
   index.set(r.id,{outputs:r.outputs,descends});
 }
 for(const x of roots){
   const [id,i]=outpoint(x),r=index.get(id);available(r&&i<r.outputs,'root unavailable');
   need(!r.descends,'issuance roots must be an ancestry antichain');
 }
}
/** Independent Core scan is a complete local noncoinbase inventory, never
 * accepted from the claimant. Consensus and witness validation are external. */
function localGraph(s:Scan){
 need(s.network==='regtest'&&s.genesis===GENESIS&&digest(s.digest,48)&&digest(s.tip,32)&&Number.isSafeInteger(s.height)&&s.height>=0&&s.height<256,'local view');
 need(s.records.length<=2048&&s.roots.length<=256&&s.spent.length<=8192,'scan cap');
 const records=new Map(s.records),roots=new Map(s.roots);
 need(records.size===s.records.length&&roots.size===s.roots.length,'duplicate local index');
 const sorted=[...s.records].sort((a,b)=>a[1].height-b[1].height||a[1].pos-b[1].pos);
 const rows:Row[]=[],base=new Set<string>(),positions=new Set<string>();
 for(const [id,r] of sorted){
   need(digest(id,32)&&Number.isSafeInteger(r.height)&&r.height>=0&&r.height<=s.height&&Number.isSafeInteger(r.pos)&&r.pos>=0&&r.hex.length<=800000,'local record');
   const pos=r.height+':'+r.pos;need(!positions.has(pos),'duplicate local position');positions.add(pos);
   const t=bitcoin.Transaction.fromHex(r.hex);need(t.toHex()===r.hex&&t.getId()===id,'local raw identity');
   const parents=t.ins.map(i=>hex(Buffer.from(i.hash).reverse())+':'+i.index);
   for(const x of parents)if(!records.has(outpoint(x)[0]))base.add(x);
   rows.push({id,parents,outputs:t.outs.length});
 }
 return {records,roots,rows,boundary:[...base]};
}
function verify(p:Policy,s:Scan,expectedHead:string,history:Admission[]):Approved{
 checkPolicy(p);need(digest(expectedHead,48),'independent history head');
 need(Array.isArray(history)&&history.length<=16&&Buffer.byteLength(canonical(history))<=CAP,'history cap');
 need(historyHead(p,history)===expectedHead,'history pin mismatch');
 const pid=policyID(p),g=localGraph(s);
 const roots:string[]=[],contracts=new Set<string>(),batches=new Set<string>(),facts:RootFact[]=[];
 let ecc_checks=0,slh_checks=0,lastAnchor=0;
 for(const a of history){
   fields(a,['entries','certificate','openings','ots']);
   const h=a.certificate.header;
   need(h.scope.policy===pid,'stable policy');
   const expected=plan(h.scope,a.entries).header; // full ordered list, not a selective proof
   const v=verifyBatch(expected,a.certificate,a.entries.map((expected,i)=>({expected,opening:a.openings[i]})));
   if(v.kind==='missing')throw new Missing(v.reason);
   if(v.kind==='invalid')throw new Invalid(v.reason);
   if(v.kind!=='authorized')throw Error(v.reason);
   need(a.openings.length===a.entries.length,'complete openings');
   need(!batches.has(v.batch_id),'duplicate batch');batches.add(v.batch_id);
   ecc_checks+=v.ecc_checks;slh_checks+=v.slh_checks;
   let latest=0;
   for(const e of a.entries){
     need(!contracts.has(e.contract_id),'duplicate contract across batches');contracts.add(e.contract_id);
     for(const f of e.funding){
       const [id,i]=outpoint(f),r=g.records.get(id);
       available(r&&s.height-r.height+1>=p.depth,'funding unavailable/unsettled');
       const row=g.rows.find(x=>x.id===id);need(row&&i<row.outputs,'funding output index');
       latest=Math.max(latest,r.height);roots.push(f);
     }
   }
   available(typeof a.ots==='string'&&a.ots.length>0,'timestamp unavailable');
   need(a.ots.length<=90000,'timestamp cap');
   const b=Buffer.from(a.ots,'base64');need(b.toString('base64')===a.ots,'timestamp encoding');
   let attest;try{attest=bitcoinAttestations(b,Buffer.from(anchorDigest(a.certificate),'hex'));}
   catch{throw new Invalid('detached timestamp');}
   const heights=attest.filter(x=>x.height>latest&&x.height>=lastAnchor&&x.height<=p.cutoff&&s.height-x.height+1>=p.depth&&hex(x.message)===g.roots.get(x.height)).map(x=>x.height);
   available(heights.length,'eligible anchor absent in selected chain');
   const anchor=Math.min(...heights);lastAnchor=anchor;
   for(const e of a.entries)facts.push({...structuredClone(e),batch_id:v.batch_id,
     admission_id:H('ROOT-ID',{policy:pid,batch:v.batch_id,entry:e}),anchor_height:anchor});
 }
 checkAntichain(g.rows,g.boundary,roots);
 return {kind:'authorized',policy_id:pid,head:expectedHead,epoch:history.length,roots:facts,tip:s.tip,ecc_checks,slh_checks};
}
function failure(e:unknown):Failure{return {kind:e instanceof Missing?'missing':e instanceof Invalid?'invalid':'internal_error',reason:e instanceof Error?e.message:'unexpected failure'};}
/** Reverify every previous receipt and inclusion. No persistent cached validity.
 * The caller owns independent pin selection and durable atomic storage. */
export async function replay(p:Policy,s:Scan,pin:string|undefined,history:Admission[],live:(d:string)=>Promise<boolean>):Promise<Result>{
 try{
   available(pin,'retained history head unavailable');
   const view=structuredClone(s),pol=structuredClone(p),hs=structuredClone(history);
   available(await live(view.digest),'stale local view');
   const v=verify(pol,view,pin,hs);
   available(await live(view.digest),'changed local view');return v;
 }catch(e){return failure(e);}
}
/** Append requires exact locally reviewed new descriptor list and roster.
 * Prior pin is an input, new head an output. Neither mutates the caller's
 * durable state. A storage layer must compare-and-swap the retained head. */
export async function extend(p:Policy,s:Scan,pin:string|undefined,history:Admission[],reviewed:Reviewed|undefined,
    candidate:Admission|undefined,live:(d:string)=>Promise<boolean>):Promise<Result>{
 try{
   available(pin&&reviewed&&candidate,'independent review or candidate unavailable');
   const view=structuredClone(s),pol=structuredClone(p),old=structuredClone(history),r=structuredClone(reviewed),a=structuredClone(candidate);
   available(await live(view.digest),'stale local view');
   need(historyHead(pol,old)===pin,'previous retained head mismatch');
   need(r.scope.policy===policyID(pol)&&canonical(r.entries)===canonical(a.entries)&&
     canonical(plan(r.scope,r.entries).header)===canonical(a.certificate.header),'new batch differs from independent review');
   const hs=[...old,a],head=historyHead(pol,hs),result=verify(pol,view,head,hs);
   available(await live(view.digest),'changed local view');return result;
 }catch(e){return failure(e);}
}
