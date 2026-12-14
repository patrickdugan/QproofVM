/**
 * QPB dynamic-edge authorization SUBRELATION, regtest only.
 *
 * Expected policy and statement MUST be derived by a separate receiver-selected
 * graph/chain/outcome adapter. This module authenticates exact bytes and
 * threshold membership. It neither validates Bitcoin nor establishes a
 * permissionless reward entitlement or globally complete evidence.
 */
import { createHash } from 'node:crypto';
import { canonical, hasExactKeys, keyAlgorithm, keyId, shadowVerify } from './src/index';
export const DOMAIN='QPB/REGTEST/DYNAMIC/v1';
const GENESIS='0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206';
const H64=/^[0-9a-f]{64}$/;
const H96=/^[0-9a-f]{96}$/;
const KID=/^key_[0-9a-f]{96}$/;
const MAX=21_000_000*100_000_000;
const MAX_MEMBERS=32;
export const CAP=2*1024*1024;
export type Edge='challenge'|'disprove'|'disprove_chain'|'start_time_timeout'|'kick_off_timeout';
export type Scope={format:'qpb-dynamic-policy-regtest-v1';network:'regtest';genesis:string;
  contract:string;enrollment:string;edge:Edge;role:string;threshold:number;count:number};
export type Policy=Scope&{root:string};
export type Opening={index:number;key:string;branch:string[]};
export type Input={outpoint:string;value:number;script:string;prior:string};
export type Output={value:number;script:string;shadow_key_id:string|null};
export type Statement={format:'qpb-dynamic-grant-regtest-v1';network:'regtest';genesis:string;
  contract:string;enrollment:string;edge:Edge;policy_id:string;txid:string;
  raw_digest:string;outcome_digest:string;inputs:Input[];outputs:Output[];fee:number};
export type Signature=Opening&{signature:string};
export type Certificate={statement:Statement;signatures:Signature[]};
export type Result={kind:'authorized';signers:number;policy_id:string;statement_id:string}|
  {kind:'invalid'|'missing'|'internal_error';reason:string};
class Invalid extends Error{}
class Missing extends Error{}
function need(b:unknown,msg:string):asserts b{if(!b)throw new Invalid(msg);}
function available(b:unknown,msg:string):asserts b{if(!b)throw new Missing(msg);}
function fields(x:unknown,ks:string[]){need(hasExactKeys(x,ks),'fields');}
function uint(x:number,max:number){need(Number.isSafeInteger(x)&&x>=0&&x<=max,'integer');return x;}
function sum(a:number[]){return uint(a.reduce((s,x)=>s+uint(x,MAX),0),MAX);}
function script(s:string){need(typeof s==='string'&&s.length<=20000&&/^(?:[0-9a-f]{2})*$/.test(s),'script');}
function outpoint(s:string){need(typeof s==='string'&&/^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$/.test(s),'outpoint');uint(Number(s.split(':')[1]),0xffffffff);}
function digest(tag:string,x:unknown):string{return createHash('sha384').update(DOMAIN+'/'+tag+'\0'+canonical(x)).digest('hex');}
export function policyID(p:Policy){return digest('POLICY',p);}
export function statementID(s:Statement){return digest('STATEMENT',s);}
const depth=(n:number)=>Math.ceil(Math.log2(n));
const leaf=(s:Scope,i:number,key:string)=>digest('MEMBER',{scope:s,index:i,key});
const padding=(s:Scope,i:number)=>digest('PAD',{scope:s,index:i});
const parent=(left:string,right:string)=>digest('NODE',{left,right});
function validateScope(s:Scope){
  fields(s,['format','network','genesis','contract','enrollment','edge','role','threshold','count']);
  need(s.format==='qpb-dynamic-policy-regtest-v1'&&s.network==='regtest'&&s.genesis===GENESIS,'scope');
  need(H96.test(s.contract)&&H96.test(s.enrollment),'contract/enrollment id');
  need(['challenge','disprove','disprove_chain','start_time_timeout','kick_off_timeout'].includes(s.edge),'edge');
  need(typeof s.role==='string'&&/^[a-z_]{1,40}$/.test(s.role),'role');
  need(uint(s.count,MAX_MEMBERS)>0&&uint(s.threshold,s.count)>0,'threshold');
}
function validateKey(k:string){need(typeof k==='string'&&k.length===67&&keyAlgorithm(k)==='SLH-DSA-SHA2-128f','key');return keyId(k);}
function split(p:Policy):Scope{const {root,...s}=p;validateScope(s);need(H96.test(root),'root');return s;}
/** Local setup helper. Actual authority of the roster still comes from the
 * previously authenticated enrollment; a peer's new roster is never trusted. */
export function enrollPolicy(scope:Scope,keys:string[]):{policy:Policy;openings:Opening[]}{
  validateScope(scope);need(Array.isArray(keys)&&keys.length===scope.count,'roster count');
  need(new Set(keys.map(validateKey)).size===keys.length,'duplicate roster keys');
  const layers=[Array.from({length:2**depth(scope.count)},(_,i)=>i<keys.length?leaf(scope,i,keys[i]):padding(scope,i))];
  while(layers.at(-1)!.length>1){const row=layers.at(-1)!,next:string[]=[];
    for(let i=0;i<row.length;i+=2)next.push(parent(row[i],row[i+1]));layers.push(next);}
  return {policy:{...scope,root:layers.at(-1)![0]},openings:keys.map((key,index)=>{
    let pos=index;const branch:string[]=[];
    for(const row of layers.slice(0,-1)){branch.push(row[pos^1]);pos>>=1;}
    return {index,key,branch};
  })};
}
function openMember(p:Policy,s:Scope,o:Opening):string{
  uint(o.index,s.count-1);const id=validateKey(o.key);
  need(Array.isArray(o.branch)&&o.branch.length===depth(s.count)&&o.branch.every(x=>H96.test(x)),'branch');
  let node=leaf(s,o.index,o.key),pos=o.index;
  for(const x of o.branch){node=pos&1?parent(x,node):parent(node,x);pos>>=1;}
  need(node===p.root,'membership');return id;
}
function validateStatement(p:Policy,s:Statement){
  fields(s,['format','network','genesis','contract','enrollment','edge','policy_id','txid','raw_digest','outcome_digest','inputs','outputs','fee']);
  need(s.format==='qpb-dynamic-grant-regtest-v1'&&s.network===p.network&&s.genesis===p.genesis&&
    s.contract===p.contract&&s.enrollment===p.enrollment&&s.edge===p.edge&&s.policy_id===policyID(p),'statement scope');
  need(H64.test(s.txid)&&H96.test(s.raw_digest)&&H96.test(s.outcome_digest),'statement digest');
  need(Array.isArray(s.inputs)&&s.inputs.length>=1&&s.inputs.length<=64&&Array.isArray(s.outputs)&&s.outputs.length>=1&&s.outputs.length<=64,'transaction shape');
  for(const i of s.inputs){fields(i,['outpoint','value','script','prior']);outpoint(i.outpoint);uint(i.value,MAX);script(i.script);need(H96.test(i.prior),'prior proof');}
  need(new Set(s.inputs.map(i=>i.outpoint)).size===s.inputs.length,'duplicate input');
  for(const o of s.outputs){fields(o,['value','script','shadow_key_id']);uint(o.value,MAX);script(o.script);need(o.shadow_key_id===null||KID.test(o.shadow_key_id),'recipient key');}
  const vin=sum(s.inputs.map(i=>i.value)),vout=sum(s.outputs.map(o=>o.value));need(vout<=vin&&uint(s.fee,MAX)===vin-vout,'value/fee');
}
/** Receiver-selected expected statement is mandatory. No wildcard grant and
 * no fallback to a proof-supplied policy or native validity flag.
 *
 * This API takes admitted JSON objects, not a hardened untrusted transport
 * parser. Local caller must bound transport bytes before parsing.
 */
export function verifyGrant(p:Policy|undefined,expected:Statement|undefined,c:Certificate|undefined):Result{
  try{
    available(p&&expected,'independent dynamic policy/outcome unavailable');
    const scope=split(p);
    validateStatement(p,expected);
    available(c,'authorization withheld');
    fields(c,['statement','signatures']);
    need(Buffer.byteLength(canonical(c))<=CAP,'certificate cap');
    validateStatement(p,c.statement);
    need(canonical(c.statement)===canonical(expected),'wrong expected settlement');
    need(Array.isArray(c.signatures)&&c.signatures.length<=scope.count,'signature count');
    available(c.signatures.length>=scope.threshold,'insufficient signers');
    const indices=new Set<number>(),ids=new Set<string>();
    for(const o of c.signatures){
      fields(o,['index','key','branch','signature']);
      const id=openMember(p,scope,o);
      need(!indices.has(o.index)&&!ids.has(id),'duplicate signer');indices.add(o.index);ids.add(id);
      need(typeof o.signature==='string'&&o.signature.length===22784&&/^[A-Za-z0-9_-]+$/.test(o.signature),'signature encoding');
      need(shadowVerify(expected,o.signature,o.key,DOMAIN),'shadow signature');
    }
    return {kind:'authorized',signers:ids.size,policy_id:policyID(p),statement_id:statementID(expected)};
  }catch(e){return {kind:e instanceof Missing?'missing':e instanceof Invalid?'invalid':'internal_error',reason:e instanceof Error?e.message:'unexpected failure'};}
}
