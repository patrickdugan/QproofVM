/**
 * QPB-05: off-chain batch consent subrelation for independently reviewed
 * contract setup descriptors. Same participants and policy across batch.
 * No native transaction, spend signing or proof-of-outcome logic.
 * The receiver selects a header from its own checked setup catalog and
 * verifies the timestamp of the entire certificate separately.
 */
import {createHash} from 'node:crypto';
import {canonical,hasExactKeys,keyAlgorithm,keyId,verifyCompact,shadowVerify} from './src/index';

export const DOMAIN='QPB/REGTEST/BATCH-SETUP/v1';
const GENESIS='0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206';
const H96=/^[0-9a-f]{96}$/;
const H64=/^[0-9a-f]{64}$/;
const H66=/^(02|03)[0-9a-f]{64}$/;
const CAP=4*1024*1024;
const MAX=64;
const SHA384=(tag:string,x:unknown)=>createHash('sha384').update(DOMAIN+'/'+tag+'\0'+canonical(x)).digest('hex');
class Invalid extends Error{}
class Missing extends Error{}
function need(b:unknown,s:string):asserts b{if(!b)throw new Invalid(s);}
function available(b:unknown,s:string):asserts b{if(!b)throw new Missing(s);}
function fields(x:unknown,k:string[]){need(hasExactKeys(x,k),'unexpected fields');}
export type Member={role:'operator'|'verifier';ecc:string;pq:string};
export type Scope={format:'qpb-batch-setup-regtest-v1';network:'regtest';genesis:string;policy:string;salt:string;members:Member[]};
export type Entry={contract_id:string;claim_digest:string;funding:string[]};
export type Header={scope:Scope;count:number;root:string};
export type Opening={index:number;entry:Entry;path:string[]};
export type Certificate={header:Header;ecc_sigs:string[];pq_sigs:string[]};
export type Request={expected:Entry;opening:Opening|undefined};
export type Result={kind:'authorized';batch_id:string;contracts:string[];ecc_checks:number;slh_checks:number}|
 {kind:'invalid'|'missing'|'internal_error';reason:string};
function outpoint(x:string){
 need(typeof x==='string'&&/^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$/.test(x),'funding outpoint');
 need(Number(x.split(':')[1])<=0xffffffff,'funding index');
}
function validateScope(s:Scope){
 fields(s,['format','network','genesis','policy','salt','members']);
 need(s.format==='qpb-batch-setup-regtest-v1'&&s.network==='regtest'&&s.genesis===GENESIS&&H96.test(s.policy)&&H64.test(s.salt),'setup scope');
 need(Array.isArray(s.members)&&s.members.length>=2&&s.members.length<=16,'roster width');
 for(const [i,m] of s.members.entries()){
   fields(m,['role','ecc','pq']);
   need(m.role===(i===0?'operator':'verifier')&&H66.test(m.ecc)&&typeof m.pq==='string'&&m.pq.length===67&&keyAlgorithm(m.pq)==='SLH-DSA-SHA2-128f','participant key/role');
 }
 need(new Set(s.members.map(m=>m.ecc)).size===s.members.length,'duplicate ECC key');
 need(new Set(s.members.map(m=>keyId(m.pq))).size===s.members.length,'duplicate shadow key');
}
function validateEntry(e:Entry){
 fields(e,['contract_id','claim_digest','funding']);
 need(H96.test(e.contract_id)&&H96.test(e.claim_digest),'descriptor identity');
 need(Array.isArray(e.funding)&&e.funding.length>=1&&e.funding.length<=64,'funding count');
 for(const f of e.funding)outpoint(f);
 need(new Set(e.funding).size===e.funding.length,'duplicate funding');
}
export function entry(contract_id:string,descriptor:unknown,funding:string[]):Entry{
 const e={contract_id,claim_digest:SHA384('EXACT-DESCRIPTOR',descriptor),funding:[...funding]};
 validateEntry(e);return e;
}
function width(n:number){return Math.ceil(Math.log2(n));}
const scopeID=(s:Scope)=>SHA384('SCOPE',s);
const leaf=(id:string,n:number,i:number,e:Entry)=>SHA384('LEAF',{scope:id,count:n,index:i,entry:e});
const empty=(id:string,n:number,i:number)=>SHA384('PAD',{scope:id,count:n,index:i});
const parent=(left:string,right:string)=>SHA384('NODE',{left,right});
export const batchID=(h:Header)=>SHA384('BATCH-ID',h);
export const eccDigest=(h:Header)=>createHash('sha256').update(DOMAIN+'/ECC\0'+canonical(h)).digest();
export const pqContext=DOMAIN+'/CONSENT';
export const anchorDigest=(c:Certificate)=>createHash('sha256').update(DOMAIN+'/ANCHOR\0'+canonical(c)).digest('hex');
function validateHeader(h:Header){
 fields(h,['scope','count','root']);validateScope(h.scope);
 need(Number.isInteger(h.count)&&h.count>=1&&h.count<=MAX&&H96.test(h.root),'batch dimensions');
}
/** Local setup admission checks the entire ordered list, including non-overlap.
 * It assumes every descriptor's native semantics and initial standing have
 * already been independently reviewed. The output header can then be pinned.
 */
export function plan(scope:Scope,entries:Entry[]):{header:Header;openings:Opening[]}{
 validateScope(scope);
 need(Array.isArray(entries)&&entries.length>=1&&entries.length<=MAX,'batch count');
 const ids=new Set<string>(),funding=new Set<string>();
 for(const e of entries){
   validateEntry(e);need(!ids.has(e.contract_id),'duplicate contract');ids.add(e.contract_id);
   for(const f of e.funding){need(!funding.has(f),'overlapping funding in batch');funding.add(f);}
 }
 const n=entries.length,id=scopeID(scope);
 const layers=[Array.from({length:2**width(n)},(_,i)=>i<n?leaf(id,n,i,entries[i]):empty(id,n,i))];
 while(layers.at(-1)!.length>1){
   const a=layers.at(-1)!,b:string[]=[];for(let i=0;i<a.length;i+=2)b.push(parent(a[i],a[i+1]));layers.push(b);
 }
 return {header:{scope:structuredClone(scope),count:n,root:layers.at(-1)![0]},openings:entries.map((e,index)=>{
   let p=index;const path:string[]=[];
   for(const row of layers.slice(0,-1)){path.push(row[p^1]);p>>=1;}
   return {index,entry:structuredClone(e),path};
 })};
}
function open(h:Header,p:Opening,e:Entry){
 fields(p,['index','entry','path']);validateEntry(p.entry);validateEntry(e);
 need(Number.isInteger(p.index)&&p.index>=0&&p.index<h.count,'opening index');
 need(canonical(p.entry)===canonical(e),'expected contract descriptor');
 need(Array.isArray(p.path)&&p.path.length===width(h.count)&&p.path.every(x=>H96.test(x)),'opening path');
 let a=leaf(scopeID(h.scope),h.count,p.index,p.entry),i=p.index;
 for(const b of p.path){a=i&1?parent(b,a):parent(a,b);i>>=1;}
 need(a===h.root,'batch opening');
}
/** Local pinned header is mandatory. It derives from plan over a checked full
 * catalog (or an equivalent independent authenticated setup record).
 * Selective openings alone do not establish non-overlap across all entries.
 * Call with multiple requests to amortize actual ECC/SLH verification.
 * No peer-supplied cached-validity bit or timestamp height is accepted.
 */
export function verifyBatch(expected:Header|undefined,cert:Certificate|undefined,requests:Request[]):Result{
 try{
   available(expected&&cert,'local batch pin or certificate unavailable');
   validateHeader(expected);fields(cert,['header','ecc_sigs','pq_sigs']);
   need(Buffer.byteLength(canonical(cert))<=CAP,'certificate cap');
   validateHeader(cert.header);need(canonical(cert.header)===canonical(expected),'wrong independently selected batch');
   const ms=expected.scope.members,n=ms.length;
   need(Array.isArray(cert.ecc_sigs)&&Array.isArray(cert.pq_sigs)&&cert.ecc_sigs.length===n&&cert.pq_sigs.length===n,'all-member setup approval');
   need(Array.isArray(requests)&&requests.length>=1&&requests.length<=expected.count,'request count');
   need(Buffer.byteLength(canonical(requests.filter(r=>r.opening!==undefined)))<=CAP,'opening cap');
   const seen=new Set<number>(),ids=new Set<string>();
   for(const r of requests){
     available(r.opening,'opening unavailable');
     open(expected,r.opening,r.expected);
     need(!seen.has(r.opening.index)&&!ids.has(r.expected.contract_id),'duplicate opening');
     seen.add(r.opening.index);ids.add(r.expected.contract_id);
   }
   const digest=eccDigest(expected);
   for(const [i,m] of ms.entries()){
     const es=cert.ecc_sigs[i],ps=cert.pq_sigs[i];
     need(typeof es==='string'&&/^[0-9a-f]{128}$/.test(es)&&verifyCompact(digest,Buffer.from(m.ecc,'hex'),Buffer.from(es,'hex')),'ECC consent');
     need(typeof ps==='string'&&ps.length===22784&&/^[A-Za-z0-9_-]+$/.test(ps)&&shadowVerify({header:expected,ecc_sigs:cert.ecc_sigs},ps,m.pq,pqContext),'SLH consent');
   }
   return {kind:'authorized',batch_id:batchID(expected),contracts:requests.map(r=>r.expected.contract_id),ecc_checks:n,slh_checks:n};
 }catch(e){return {kind:e instanceof Missing?'missing':e instanceof Invalid?'invalid':'internal_error',reason:e instanceof Error?e.message:'unexpected error'};}
}
