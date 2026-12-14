/** QPB-03 receiver-side terminal-edge adapter, only isolated regtest.
 * Inputs: local validating Core scan, locally selected authenticated setup pin,
 * independent historical cutoff. No peer-supplied native validity boolean.
 * Supported edges: actual upstream Take2 and KickOffTimeout constructors.
 */
import * as bitcoin from 'bitcoinjs-lib';
import { createHash } from 'node:crypto';
import { canonical, keyAlgorithm, keyId, shadowVerify, verifyCompact, bitcoinAttestations } from './src/index';
import { enrollPolicy, verifyGrant, policyID, statementID, type Statement, type Policy, type Opening, type Certificate } from './qpb-dynamic';
import type { Scan } from './qpb-standing';
import { stampDigest } from './qpb03-timestamp';
import { sinkAllocation } from './qpb02-sink.mjs';
export const NS='QPB/REGTEST/EDGE/v3';
export const UPSTREAM='c620dbfaacebdf778e765a6681985350389973b1';
export const SINK_SCRIPT='00205fd7370835e2e8fdbf7b0ed32ddfebe40491c22876c901f127275711d29ea953';
export const GENESIS='0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206';
export const H=(tag:string,x:unknown)=>createHash('sha384').update(NS+'/'+tag+'\0'+canonical(x)).digest('hex');
export const E=(x:unknown)=>createHash('sha256').update(NS+'/SETUP-ECC\0'+canonical(x)).digest();
export const hex=(x:Uint8Array)=>Buffer.from(x).toString('hex');
const buf=(s:string)=>Buffer.from(s,'hex');
const MAX=2100000000000000;
export class Invalid extends Error{}
export class Missing extends Error{}
export class Denied extends Error{}
function need(x:unknown,msg:string):asserts x {if(!x)throw new Invalid(msg);}
function available(x:unknown,msg:string):asserts x {if(!x)throw new Missing(msg);}
const ishex=(s:string,n?:number)=>typeof s==='string'&&/^(?:[0-9a-f]{2})*$/.test(s)&&(n===undefined||s.length===2*n);
const money=(x:number)=>{need(Number.isSafeInteger(x)&&x>=0&&x<=MAX,'money');return x;};
const sum=(xs:number[])=>money(xs.reduce((a,b)=>a+money(b),0));
const at=(id:string,i:number)=>id+':'+i;
const inputs=(t:bitcoin.Transaction)=>t.ins.map(i=>at(hex(Buffer.from(i.hash).reverse()),i.index));
export type Member={role:'operator'|'verifier';ecc:string;pq:string};
export type Edge='take2'|'kick_off_timeout';
export type Funding={outpoint:string;value:number;standing:number;script:string;leaf:string;path:'tapleaf'|'p2wsh'|'tapkey'};
export type Body={format:'qpb-terminal-regtest-v3';network:'regtest';genesis:string;upstream:string;
  salt:string;edge:Edge;members:Member[];funding:Funding[];template:string;sink_index:number|null;
  fee:number;reward_role:'operator'|'verifier'};
export type Claim=Body&{contract_id:string};
export type Enrollment={claim:Claim;ecc_sigs:string[];pq_sigs:string[]};
export type Stamped={body:Enrollment;ots:string};
export const claim=(b:Body):Claim=>({...b,contract_id:H('CONTRACT',b)});
export const enrollmentID=(e:Enrollment)=>H('ENROLLMENT',e);
export const payout=(ecc:string)=>hex(bitcoin.payments.p2wsh({redeem:{output:bitcoin.script.compile([buf(ecc),bitcoin.opcodes.OP_CHECKSIG])}}).output!);
export function normalized(t:bitcoin.Transaction,edge:Edge){
  const c=t.clone();
  for(let i=0;i<c.ins.length;i++)c.setWitness(i,[]);
  if(edge==='kick_off_timeout'){need(c.outs.length===2,'timeout outputs');c.outs[1].script=new Uint8Array(0);}
  return c.toHex();
}
function parse(s:string){
  need(ishex(s)&&s.length>0&&s.length<=800000,'transaction encoding');
  let t;try{t=bitcoin.Transaction.fromHex(s);}catch{throw new Invalid('transaction encoding');}
  need(t.toHex()===s,'transaction canonical form');return t;
}
function validateBody(c:Claim){
  const {contract_id,...b}=c;
  need(c.format==='qpb-terminal-regtest-v3'&&c.network==='regtest'&&c.genesis===GENESIS&&c.upstream===UPSTREAM&&ishex(c.salt,32)&&contract_id===H('CONTRACT',b),'claim scope');
  need(c.edge==='take2'||c.edge==='kick_off_timeout','edge');
  need(Array.isArray(c.members)&&c.members.length===3&&c.members[0].role==='operator'&&c.members.slice(1).every(m=>m.role==='verifier'),'participant roles');
  for(const m of c.members)need(ishex(m.ecc,33)&&keyAlgorithm(m.pq)==='SLH-DSA-SHA2-128f','member keys');
  need(new Set(c.members.map(m=>m.ecc)).size===3&&new Set(c.members.map(m=>keyId(m.pq))).size===3,'duplicate members');
  need(Array.isArray(c.funding)&&c.funding.length===(c.edge==='take2'?4:1),'funding count');
  const t=parse(c.template);need(!t.hasWitnesses()&&t.version===2&&t.locktime===0&&inputs(t).length===c.funding.length,'template');
  need(c.funding.every((f,i)=>f.outpoint===inputs(t)[i]&&/^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$/.test(f.outpoint)&&money(f.standing)<=money(f.value)&&ishex(f.leaf)&&ishex(f.script)),'funding scope');
  need(new Set(inputs(t)).size===t.ins.length&&t.ins.every(i=>i.script.length===0),'input uniqueness');
  for(const [i,f] of c.funding.entries()){
    const path=c.edge==='take2'?(i===1?'p2wsh':i===3?'tapkey':'tapleaf'):'tapleaf';
    need(f.path===path,'path type');
    if(path==='p2wsh')need(f.script==='0020'+hex(createHash('sha256').update(buf(f.leaf)).digest()),'p2wsh commitment');
    else {need(/^5120[0-9a-f]{64}$/.test(f.script),'taproot commitment');if(path==='tapkey')need(f.leaf==='','key path has no leaf');}
  }
  need(sum(c.funding.map(f=>f.value))-sum(t.outs.map(o=>money(Number(o.value))))===money(c.fee),'fee');
  if(c.edge==='take2'){
    need(c.reward_role==='operator'&&c.sink_index===null&&t.outs.length===1&&hex(t.outs[0].script)===payout(c.members[0].ecc),'fixed payout');
  }else{
    need(c.reward_role==='verifier'&&c.sink_index===0&&t.outs.length===2&&t.outs[1].script.length===0,'dynamic template');
    need(hex(t.outs[0].script)===SINK_SCRIPT,'pinned upstream sink script');
    const value=sum(t.outs.map(o=>Number(o.value)));
    need(t.outs[0].value===BigInt(value)*95n/100n,'timeout split');
  }
  return t;
}
export function confirmed(s:Scan,id:string,depth:number){
  need(s.network==='regtest'&&s.genesis===GENESIS&&ishex(s.digest,48)&&ishex(s.tip,32)&&Number.isSafeInteger(s.height)&&s.height<256,'local scan');
  const r=new Map(s.records).get(id);available(r&&s.height-r.height+1>=depth,'local confirmation');
  const t=parse(r.hex);need(t.getId()===id,'txid');
  const stripped=t.clone();for(let i=0;i<t.ins.length;i++)stripped.setWitness(i,[]);
  need(stripped.toHex()===r.stripped,'local stripped bytes');
  return {t,r};
}
export function verifyEnrollment(s:Scan,pin:string,x:Stamped|undefined,cutoff:number,depth:number){
  available(x,'enrollment withheld');need(Number.isSafeInteger(cutoff)&&cutoff>=0&&Number.isSafeInteger(depth)&&depth>=1&&depth<=144,'policy');
  need(ishex(pin,48)&&Buffer.byteLength(canonical(x))<=1024*1024,'enrollment bound');
  const e=x.body,c=e.claim,t=validateBody(c);
  need(enrollmentID(e)===pin,'enrollment pin');
  need(e.ecc_sigs.length===3&&e.pq_sigs.length===3,'approval count');
  for(let i=0;i<3;i++){
    const m=c.members[i];need(ishex(e.ecc_sigs[i],64)&&verifyCompact(E(c),buf(m.ecc),buf(e.ecc_sigs[i])),'ECC setup');
    need(e.pq_sigs[i].length===22784&&shadowVerify({claim:c,ecc_sigs:e.ecc_sigs},e.pq_sigs[i],m.pq,NS+'/ENROLL'),'PQ setup');
  }
  let latest=0;
  for(const f of c.funding){
    const [id,v]=f.outpoint.split(':'),i=Number(v),{t,r}=confirmed(s,id,depth);
    need(Number.isSafeInteger(i)&&i>=0&&i<t.outs.length&&Number(t.outs[i].value)===f.value&&hex(t.outs[i].script)===f.script,'actual funding');
    latest=Math.max(latest,r.height);
  }
  available(typeof x.ots==='string'&&x.ots.length>0,'timestamp withheld');need(x.ots.length<=90000,'timestamp bound');
  const proof=Buffer.from(x.ots,'base64');need(proof.toString('base64')===x.ots,'timestamp encoding');
  let a;try{a=bitcoinAttestations(proof,stampDigest(e));}catch{throw new Invalid('timestamp proof');}
  const roots=new Map(s.roots);const heights=a.filter(a=>a.height>latest&&a.height<=cutoff&&s.height-a.height+1>=depth&&hex(a.message)===roots.get(a.height)).map(a=>a.height);
  available(heights.length,'eligible settled timestamp absent');return {c,t,anchor:Math.min(...heights)};
}
export function rolePolicy(e:Enrollment):{policy:Policy;openings:Opening[]} {
  need(e.claim.edge==='kick_off_timeout','dynamic edge');
  return enrollPolicy({format:'qpb-dynamic-policy-regtest-v1',network:'regtest',genesis:GENESIS,
    contract:e.claim.contract_id,enrollment:enrollmentID(e),edge:'kick_off_timeout',role:'existing_verifiers',count:2,threshold:2},
    e.claim.members.slice(1).map(m=>m.pq));
}
export function reconstruct(s:Scan,pin:string,x:Stamped|undefined,cutoff:number,depth:number,id:string){
  const {c,anchor}=verifyEnrollment(s,pin,x,cutoff,depth);
  const {t,r}=confirmed(s,id,depth);
  available(r.height>anchor,'settlement must follow anchor');
  if(normalized(t,c.edge)!==c.template)throw new Denied('confirmed transaction outside enrolled edge');
  need(inputs(t).length===c.funding.length&&c.funding.every((f,i)=>f.outpoint===inputs(t)[i]),'input mapping');
  const spent=new Map(s.spent);
  for(const [i,f] of c.funding.entries()){
    need(spent.get(f.outpoint)===id,'canonical spender');
    const w=t.ins[i].witness;
    if(f.path==='tapleaf')need(w.length===3&&hex(w[1])===f.leaf&&w[2].length>=33&&(w[2].length-33)%32===0,'selected tapscript path');
    else if(f.path==='tapkey')need(w.length===1&&(w[0].length===64||w[0].length===65),'selected taproot key path');
    else need(w.length===2&&hex(w[1])===f.leaf,'selected p2wsh path');
  }
  const rid=c.edge==='take2'?0:c.members.findIndex((m,i)=>i>0&&payout(m.ecc)===hex(t.outs[1].script));
  if(rid<0)throw new Denied('recipient outside enrolled reward role');
  const result=sinkAllocation(c.funding.map(f=>f.value),c.funding.map(f=>f.standing),
    t.outs.map((o,i)=>({value:Number(o.value),sink:c.sink_index===i})));
  const owner=keyId(c.members[rid].pq);
  const out=t.outs.map((o,i)=>({value:Number(o.value),script:hex(o.script),standing:result.shares[i].standing,
    sink:result.shares[i].sink,owner:result.shares[i].standing>0?owner:null}));
  if(c.edge==='take2')return {out,result,statement:undefined,policy:undefined};
  const {policy}=rolePolicy(x!.body);
  const statement:Statement={format:'qpb-dynamic-grant-regtest-v1',network:'regtest',genesis:GENESIS,
    contract:c.contract_id,enrollment:pin,edge:'kick_off_timeout',policy_id:policyID(policy),txid:id,
    raw_digest:H('RAW',r.hex),outcome_digest:H('NATIVE-TIMEOUT',{template:c.template,raw:r.hex,edge:c.edge}),
    inputs:c.funding.map(f=>({outpoint:f.outpoint,value:f.value,script:f.script,prior:H('ROOT',{enrollment:pin,outpoint:f.outpoint,standing:f.standing})})),
    outputs:out.map(o=>({value:o.value,script:o.script,shadow_key_id:o.owner})),fee:result.fee};
  return {out,result,statement,policy};
}
export async function classify(s:Scan,pin:string,x:Stamped|undefined,cutoff:number,depth:number,id:string,
  cert:Certificate|undefined,live:(d:string)=>Promise<boolean>){
  try{
    available(await live(s.digest),'stale selected view');
    const derived=reconstruct(s,pin,x,cutoff,depth,id);
    if(derived.statement){
      const v=verifyGrant(derived.policy,derived.statement,cert);
      if(v.kind==='missing')throw new Missing(v.reason);
      if(v.kind==='invalid')throw new Invalid(v.reason);
      if(v.kind==='internal_error')throw Error(v.reason);
    }
    available(await live(s.digest),'changed selected view');
    const output=derived.out.map((o,i)=>({...o,outpoint:at(id,i),spent:new Map(s.spent).has(at(id,i)),
      proof:H('TERMINAL-OUTPUT',{enrollment:pin,txid:id,vout:i,statement:derived.statement?statementID(derived.statement):null,output:o})}));
    return {kind:'authorized' as const,output,fee:derived.result.fee,feeBurn:derived.result.feeBurn,sinkBurn:derived.result.sinkBurn,
      standing:derived.result.totalStanding,tip:s.tip};
  }catch(e){const kind:'missing'|'unauthorized'|'invalid'|'internal_error'=e instanceof Missing?'missing':e instanceof Denied?'unauthorized':e instanceof Invalid?'invalid':'internal_error';return {kind,reason:e instanceof Error?e.message:'unexpected error'};}
}
