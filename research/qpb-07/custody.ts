/** QPB-07: prospective stable-scope custody SUBRELATION.
 * Actual QPB-06 enrollment replay; deliberately abstract, locally selected
 * accounting events. An event is not a Bitcoin transaction or terminal proof.
 * Never use this fixture namespace for exchange credit or native settlement.
 */
import * as bitcoin from 'bitcoinjs-lib';
import {createHash} from 'node:crypto';
import {canonical,hasExactKeys,keyAlgorithm,keyId,shadowVerify} from './src/index';
import {entry,type Entry} from './qpb05-batch';
import {GENESIS,replay,type Policy,type Admission} from './qpb06-catalog';
import type {Scan} from './qpb-standing';
import {sinkAllocation} from './qpb02-sink.mjs';

export const DOMAIN='QPB/REGTEST/FIXTURE-CUSTODY/v1';
export const CONTEXT=DOMAIN+'/AUTHORIZE';
const MAX=2100000000000000;
const CAP=4*1024*1024;
const H96=/^[0-9a-f]{96}$/;
const KEY=/^key_[0-9a-f]{96}$/;
const H=(tag:string,x:unknown)=>createHash('sha384').update(DOMAIN+'/'+tag+'\0'+canonical(x)).digest('hex');
class Invalid extends Error{}
class Missing extends Error{}
function need(x:unknown,s:string):asserts x{if(!x)throw new Invalid(s);}
function available(x:unknown,s:string):asserts x{if(!x)throw new Missing(s);}
function fields(x:unknown,k:string[]){need(hasExactKeys(x,k),'unexpected fields');}
function money(x:number){need(Number.isSafeInteger(x)&&x>=0&&x<=MAX,'money');return x;}
function outpoint(x:string):[string,number]{
 need(typeof x==='string'&&/^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$/.test(x),'outpoint');
 const [id,i]=x.split(':');const n=Number(i);need(n<=0xffffffff,'vout');return [id,n];
}
function checkKey(x:string){
 need(typeof x==='string'&&x.length===67&&keyAlgorithm(x)==='SLH-DSA-SHA2-128f','shadow key');
 return keyId(x);
}
export type Descriptor={format:'qpb-fixture-issuance-v1';contract_id:string;funding:string;value:number;standing:number;ecc:string;pq:string};
export type Fact={id:string;value:number;standing:number;owner:string|null;sink:boolean;proof:string};
export type Output={value:number;owner:string|null;sink:boolean};
export type Event={format:'qpb-fixture-event-v1';nonce:string;inputs:string[];outputs:Output[]};
export type Manifest={format:'qpb-fixture-custody-v1';scope:string;event_id:string;inputs:Fact[];
 outputs:OutputStanding[];fee:number;feeBurn:number;sinkBurn:number};
type OutputStanding=Output&{standing:number};
export type Link={manifest:Manifest;auth:{key:string;signature:string}[]};
export type State={kind:'authorized';scope:string;head:string;tip:string;facts:Fact[];consumed:string[];catalog_slh_checks:number;custody_slh_checks:number};
export type Result=State|{kind:'missing'|'invalid'|'internal_error';reason:string};
export const rootID=(outpoint:string)=>'r:'+outpoint;
export const outputID=(event:Event,i:number)=>'e:'+eventID(event)+':'+i;
export function descriptorEntry(d:Descriptor):Entry{
 fields(d,['format','contract_id','funding','value','standing','ecc','pq']);
 need(d.format==='qpb-fixture-issuance-v1'&&H96.test(d.contract_id)&&/^(02|03)[0-9a-f]{64}$/.test(d.ecc),'descriptor');
 outpoint(d.funding);need(money(d.standing)<=money(d.value),'root standing');checkKey(d.pq);
 return entry(d.contract_id,d,[d.funding]);
}
export const stableScope=(policy:string)=>H('SCOPE',{policy,relation:'ordered-allocation-then-sink/fixture-v1'});
export const eventID=(e:Event)=>H('EVENT',e);
function checkedFact(f:Fact){
 need(typeof f.id==='string'&&H96.test(f.proof)&&money(f.standing)<=money(f.value),'input fact');
 need(typeof f.sink==='boolean'&&(!f.sink||f.standing===0),'sink fact');
 need(f.standing===0?f.owner===null:typeof f.owner==='string'&&KEY.test(f.owner),'fact owner');
}
export function expectedManifest(scope:string,e:Event,facts:Fact[],consumed:string[]):Manifest{
 need(H96.test(scope),'scope');
 fields(e,['format','nonce','inputs','outputs']);
 need(e.format==='qpb-fixture-event-v1'&&H96.test(e.nonce),'event scope');
 need(Array.isArray(e.inputs)&&e.inputs.length>=1&&e.inputs.length<=64&&new Set(e.inputs).size===e.inputs.length,'input set');
 need(Array.isArray(e.outputs)&&e.outputs.length>=1&&e.outputs.length<=64,'output set');
 const map=new Map(facts.map(f=>[f.id,f])),spent=new Set(consumed);
 need(map.size===facts.length,'duplicate fact');
 const inputs=e.inputs.map(id=>{
   need(typeof id==='string'&&id.length<=128&&!spent.has(id),'input already consumed or malformed');
   const f=map.get(id);available(f,'input evidence unavailable');checkedFact(f);return f;
 });
 for(const o of e.outputs){fields(o,['value','owner','sink']);money(o.value);need(typeof o.sink==='boolean','sink designation');}
 let a:ReturnType<typeof sinkAllocation>;
 try{a=sinkAllocation(inputs.map(f=>f.value),inputs.map(f=>f.standing),e.outputs);}
 catch{throw new Invalid('value conservation');}
 const outputs=e.outputs.map((o,i)=>{
   const standing=a.shares[i].standing;
   need(standing===0?o.owner===null:typeof o.owner==='string'&&KEY.test(o.owner),'output owner for allocated standing');
   return {...o,standing};
 });
 return {format:'qpb-fixture-custody-v1',scope,event_id:eventID(e),inputs:structuredClone(inputs),outputs,fee:a.fee,feeBurn:a.feeBurn,sinkBurn:a.sinkBurn};
}
/** The full selected catalog is replayed for every call, including when
 * verifying a previously signed event. No claimed cached validity bit.
 * Only the receiver supplies policy, retained head, chain view, complete
 * descriptors and abstract expected event sequence. Links are evidence.
 */
export async function audit(policy:Policy,scan:Scan,head:string|undefined,history:Admission[],
   descriptors:Descriptor[],events:Event[],links:Link[],live:(d:string)=>Promise<boolean>):Promise<Result>{
 try{
   available(head,'retained head unavailable');
   need(Array.isArray(events)&&events.length<=16&&Array.isArray(links)&&links.length<=16&&
        Array.isArray(descriptors)&&descriptors.length<=64,'fixture limits');
   need(Buffer.byteLength(canonical({descriptors,events,links}))<=CAP,'fixture evidence cap');
   const p=structuredClone(policy),s=structuredClone(scan),hs=structuredClone(history),
     ds=structuredClone(descriptors),es=structuredClone(events),ls=structuredClone(links);
   const admission=await replay(p,s,head,hs,live);
   if(admission.kind==='missing')throw new Missing(admission.reason);
   if(admission.kind==='invalid')throw new Invalid(admission.reason);
   if(admission.kind!=='authorized')throw Error(admission.reason);
   const scope=stableScope(admission.policy_id),byContract=new Map(ds.map(d=>[d.contract_id,d]));
   need(byContract.size===ds.length,'duplicate descriptor');
   need(ds.length<=admission.roots.length,'unadmitted descriptor');
   // Map each approved contract to its actual batch roster. QPB-06 already
   // rejects duplicate contract IDs across all accepted batches.
   const roster=new Map(hs.flatMap(a=>a.entries.map(e=>[e.contract_id,a.certificate.header.scope.members] as const)));
   const records=new Map(s.records),facts:Fact[]=[],consumed:string[]=[];
   for(const a of admission.roots){
     const d=byContract.get(a.contract_id);available(d,'reviewed descriptor withheld');
     const e=descriptorEntry(d);
     need(e.claim_digest===a.claim_digest&&canonical(e.funding)===canonical(a.funding),'descriptor binding');
     need(roster.get(a.contract_id)?.some(m=>m.ecc===d.ecc&&m.pq===d.pq),'root owner not in consenting roster');
     const [txid,vout]=outpoint(d.funding),r=records.get(txid);
     available(r&&s.height-r.height+1>=p.depth,'funding unavailable');
     const t=bitcoin.Transaction.fromHex(r.hex);
     need(t.getId()===txid&&t.toHex()===r.hex&&vout<t.outs.length,'funding identity');
     const o=t.outs[vout],script=bitcoin.payments.p2wpkh({pubkey:Buffer.from(d.ecc,'hex')}).output!;
     need(o.value===BigInt(d.value)&&Buffer.from(o.script).equals(Buffer.from(script)),'reviewed funding value or script');
     const f={id:rootID(d.funding),value:d.value,standing:d.standing,owner:d.standing?checkKey(d.pq):null,sink:false};
     // Root identity excludes evolving history head and anchor path/height.
     // Eligibility and chain view are checked separately above.
     facts.push({...f,proof:H('ROOT',{scope,admission_id:a.admission_id,fact:f})});
   }
   available(ls.length>=es.length,'custody link withheld');need(ls.length===es.length,'unexpected link');
   const used=new Set(facts.map(f=>f.id));need(used.size===facts.length,'duplicate root fact');
   let checks=0;
   for(const [i,e] of es.entries()){
     const m=expectedManifest(scope,e,facts,consumed),l=ls[i];
     fields(l,['manifest','auth']);need(canonical(l.manifest)===canonical(m),'exact expected manifest');
     const owners=[...new Set(m.inputs.filter(f=>f.standing>0).map(f=>f.owner))].sort();
     need(Array.isArray(l.auth)&&l.auth.length===owners.length,'all positive owners');
     const ids=l.auth.map(x=>checkKey(x.key)).sort();
     need(canonical(ids)===canonical(owners),'owner membership');
     for(const a of l.auth){
       fields(a,['key','signature']);
       need(typeof a.signature==='string'&&a.signature.length===22784&&/^[A-Za-z0-9_-]+$/.test(a.signature)&&shadowVerify(m,a.signature,a.key,CONTEXT),'SLH authorization');
       checks++;
     }
     consumed.push(...e.inputs);
     for(const [j,o] of m.outputs.entries()){
       const id=outputID(e,j);need(!used.has(id),'output identity already issued');used.add(id);
       facts.push({id,...o,proof:H('OUTPUT',{manifest:m,index:j})});
     }
   }
   available(await live(s.digest),'chain view changed');
   return {kind:'authorized',scope,head:admission.head,tip:admission.tip,facts,consumed,catalog_slh_checks:admission.slh_checks,custody_slh_checks:checks};
 }catch(e){return {kind:e instanceof Missing?'missing':e instanceof Invalid?'invalid':'internal_error',reason:e instanceof Error?e.message:'unexpected failure'};}
}
