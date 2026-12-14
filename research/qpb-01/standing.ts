/**
 * QPB/REGTEST/v1: client-side standing overlay, restricted fixed P2WSH graph.
 * Trust input: local independently validated Core scan (Q07 scanner).
 * This is not upstream Type B/C wire compatibility or a complete BitVM.
 */
import * as bitcoin from 'bitcoinjs-lib';
import { createHash } from 'node:crypto';
import { canonical, hasExactKeys, keyAlgorithm, keyId, verifyCompact,
  shadowVerify, bitcoinAttestations } from './src/index';
export const NS='QPB/REGTEST/v1/';
export const ENROLL=NS+'ENROLL', ZERO=NS+'ZERO', RECIPIENT=NS+'RECIPIENT', CUSTODY=NS+'CUSTODY';
export const GENESIS='0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206';
export const NET=bitcoin.networks.regtest;
const MAX=21_000_000*100_000_000;
const CAP=4*1024*1024;
const HEX64=/^[0-9a-f]{64}$/;
const HEX96=/^[0-9a-f]{96}$/;
export const hex=(b:Uint8Array)=>Buffer.from(b).toString('hex');
export const sha=(b:Uint8Array)=>createHash('sha256').update(b).digest();
export const H=(tag:string,x:unknown)=>createHash('sha384').update(NS+tag+'\0'+canonical(x)).digest('hex');
export const signingDigest=(tag:string,x:unknown)=>sha(Buffer.from(NS+tag+'\0'+canonical(x)));
export const at=(txid:string,vout=0)=>txid+':'+vout;
export class Invalid extends Error{}
export class Missing extends Error{}
export class Conflict extends Error{}
export class Unauthorized extends Error{}
export function need(v:unknown,s:string):asserts v{if(!v)throw new Invalid(s);}
function available(v:unknown,s:string):asserts v{if(!v)throw new Missing(s);}
function fields(v:unknown,k:string[]){need(hasExactKeys(v,k),'unexpected fields');}
function bytes(s:string,n?:number){need(typeof s==='string'&&s.length<=800000&&/^(?:[0-9a-f]{2})+$/.test(s)&&(n===undefined||s.length===2*n),'hex');return Buffer.from(s,'hex');}
function money(x:number){need(Number.isSafeInteger(x)&&x>=0&&x<=MAX,'money');return x;}
function sum(a:number[]){return money(a.reduce((s,x)=>s+money(x),0));}
function outpoint(s:string):[string,number]{
  need(typeof s==='string'&&/^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$/.test(s),'outpoint');
  const [id,i]=s.split(':');const v=Number(i);need(v<=0xffffffff,'vout');return [id,v];
}
function txInputs(t:bitcoin.Transaction){return t.ins.map(i=>at(hex(Buffer.from(i.hash).reverse()),i.index));}
function txParse(s:string){try{const t=bitcoin.Transaction.fromHex(s);need(t.toHex()===s,'noncanonical transaction');return t;}catch(e){if(e instanceof Invalid)throw e;throw new Invalid('transaction encoding');}}
export function p2wpkh(ecc:string){return hex(bitcoin.payments.p2wpkh({pubkey:bytes(ecc,33),network:NET}).output!);}
export type Member={ecc:string;pq:string};
export type Role='normal'|'dispute';
export type Branch={role:Role;template:string;grants:number[]};
export type ClaimBody={format:'qpb-contract-regtest-v1';network:'regtest';genesis:string;salt:string;
  funding:{outpoint:string;value:number;script:string};witness_script:string;challenge:string;
  members:Member[];threshold:number;graph:Branch[]};
export type Claim=ClaimBody&{contract_id:string};
export type Enrollment={claim:Claim;ecc_sigs:string[];pq_sigs:string[]};
export type Stamped<T>={body:T;ots:string};
export type ZeroBody={statement:{format:'qpb-zero-regtest-v1';network:'regtest';genesis:string;
  outpoint:string;value:number;script:string;salt:string;authority:string};signature:string};
export type BindingStatement={format:'qpb-recipient-regtest-v1';network:'regtest';genesis:string;
  txid:string;vout:number;value:number;script:string;ecc:string;pq:string};
export type Binding={statement:BindingStatement;ecc_sig:string;pq_sig:string};
export type Fact={outpoint:string;value:number;standing:number;owner:string|null;proof:string};
export type Manifest={format:'qpb-custody-regtest-v1';network:'regtest';genesis:string;
  txid:string;inputs:Fact[];outputs:{value:number;standing:number;script:string;owner:string|null;binding:string|null}[];
  fee:number;burn:number};
export type Link={manifest:Manifest;bindings:(Binding|null)[];auth:{key:string;signature:string}[]};
export type RecordData={hex:string;stripped:string;height:number;pos:number;branch:string[];blockhash:string};
export type Scan={network:'regtest';genesis:string;tip:string;height:number;digest:string;
  roots:[number,string][];records:[string,RecordData][];spent:[string,string][]};
export type Policy={cutoff:number;depth:number;enrollmentPins:Record<string,string>;zeroPins:Record<string,string>;zeroAuthority:string};
export type Evidence={enrollments:Record<string,Stamped<Enrollment>>;zeros:Record<string,Stamped<ZeroBody>>;
  links:Record<string,Link>;alternatives:Record<string,Stamped<Enrollment>[]>;linkAlternatives:Record<string,Link[]>};
export type Verdict={kind:'authorized';fact:Fact;spent:boolean;tip:string}|
  {kind:'missing'|'invalid'|'conflicting'|'unauthorized'|'internal_error';reason:string};

export function scriptFor(m:Member[],challenge:string){
  need(m.length===2,'two participants in v1');
  const o=bitcoin.opcodes;
  return hex(bitcoin.script.compile([o.OP_IF,o.OP_2,o.OP_CHECKSEQUENCEVERIFY,o.OP_DROP,
    o.OP_ELSE,o.OP_SHA256,bytes(challenge,32),o.OP_EQUALVERIFY,o.OP_ENDIF,
    o.OP_2,bytes(m[0].ecc,33),bytes(m[1].ecc,33),o.OP_2,o.OP_CHECKMULTISIG]));
}
export function vaultScript(w:string){return hex(bitcoin.payments.p2wsh({redeem:{output:bytes(w)},network:NET}).output!);}
export function contractClaim(b:ClaimBody):Claim{return {...b,contract_id:H('CONTRACT',b)};}
export function enrollmentID(e:Enrollment){return H('ENROLLMENT',e);}
export function zeroID(e:ZeroBody){return H('ZERO-PROOF',e);}
export function stampDigest(e:Enrollment|ZeroBody){return signingDigest('STAMP',e);}
export function allocation(s:number,values:number[]){
  money(s);sum(values);let left=s;
  const shares=values.map(v=>{const n=Math.min(left,v);left-=n;return n;});
  return {shares,burn:left};
}
export function bindingStatement(id:string,i:number,v:number,script:string,m:Member):BindingStatement{
  return {format:'qpb-recipient-regtest-v1',network:'regtest',genesis:GENESIS,txid:id,vout:i,value:v,script,ecc:m.ecc,pq:m.pq};
}
export class Exchange{
  private policy:Policy;private evidence:Evidence;private roots:Map<number,string>;private records:Map<string,RecordData>;
  private spent:Map<string,string>;private tip:string;private height:number;private digest:string;
  private localRivals:Record<string,Stamped<Enrollment>[]>;private localLinks:Record<string,Link[]>;
  private work={resolve:0,ecc:0,slh:0,ots:0,alternative:0};
  constructor(scan:Scan,p:Policy,e:Evidence,localRivals:Record<string,Stamped<Enrollment>[]>,
    localLinks:Record<string,Link[]>,private live:(digest:string)=>Promise<boolean>){
    // scan and policy are local inputs, never supplied by the deposit peer.
    need(scan.network==='regtest'&&scan.genesis===GENESIS&&HEX64.test(scan.tip)&&HEX96.test(scan.digest),'local chain scope');
    need(Number.isSafeInteger(scan.height)&&scan.height>=0&&scan.height<256,'local height');
    need(Number.isSafeInteger(p.cutoff)&&p.cutoff>=0&&Number.isSafeInteger(p.depth)&&p.depth>=1&&p.depth<=144,'policy');
    need(scan.records.length<=2048&&scan.roots.length<=256&&scan.spent.length<=8192,'local scan cap');
    need(Buffer.byteLength(canonical(e))<=CAP&&Buffer.byteLength(canonical(localRivals))<=CAP&&Buffer.byteLength(canonical(localLinks))<=CAP,'evidence cap');
    for(const x of [p.enrollmentPins,p.zeroPins])for(const [k,v] of Object.entries(x)){outpoint(k);need(HEX96.test(v),'pin format');}
    need(Object.keys(p.enrollmentPins).every(k=>!(k in p.zeroPins)),'overlapping pins');
    this.policy=structuredClone(p);this.evidence=structuredClone(e);this.localRivals=structuredClone(localRivals);this.localLinks=structuredClone(localLinks);
    this.roots=new Map(structuredClone(scan.roots));this.records=new Map(structuredClone(scan.records));this.spent=new Map(structuredClone(scan.spent));
    need(this.records.size===scan.records.length&&this.roots.size===scan.roots.length,'duplicate local record');
    this.tip=scan.tip;this.height=scan.height;this.digest=scan.digest;
  }
  metrics(){return {...this.work};}
  private charge(k:keyof Exchange['work']){if(++this.work[k]>512||Object.values(this.work).reduce((a,b)=>a+b,0)>2048)throw new Missing('work budget');}
  private ecc(pub:string,tag:string,x:unknown,sig:string){
    this.charge('ecc');need(verifyCompact(signingDigest(tag,x),bytes(pub,33),bytes(sig,64)),'ECC proof');
  }
  private pq(key:string,tag:string,x:unknown,sig:string){
    this.charge('slh');need(keyAlgorithm(key)==='SLH-DSA-SHA2-128f','PQ algorithm');
    need(typeof sig==='string'&&sig.length===22784&&shadowVerify(x,sig,key,tag),'PQ signature');
  }
  private record(id:string){
    need(HEX64.test(id),'txid');const r=this.records.get(id);
    available(r&&this.height-r.height+1>=this.policy.depth,'confirmed transaction unavailable');
    const t=txParse(r.hex);need(t.getId()===id,'local transaction mismatch');return {r,t};
  }
  private output(op:string){const [id,i]=outpoint(op);const {r,t}=this.record(id);need(i<t.outs.length,'output index');
    return {r,t,value:money(Number(t.outs[i].value)),script:hex(t.outs[i].script),i};}
  private stamp<T extends Enrollment|ZeroBody>(s:Stamped<T>,fundHeight:number){
    this.charge('ots');fields(s,['body','ots']);
    available(typeof s.ots==='string'&&s.ots.length>0,'timestamp missing');
    need(s.ots.length<=90000,'timestamp cap');
    const raw=Buffer.from(s.ots,'base64');need(raw.toString('base64')===s.ots,'timestamp encoding');
    let a;try{a=bitcoinAttestations(raw,stampDigest(s.body));}catch{throw new Invalid('timestamp proof');}
    let unavailable=false;let eligible=false;
    for(const att of a){
      if(att.height<=fundHeight||att.height>this.policy.cutoff)continue;
      if(this.height-att.height+1<this.policy.depth){unavailable=true;continue;}
      const root=this.roots.get(att.height);if(root===undefined){unavailable=true;continue;}
      if(hex(att.message)===root)eligible=true;
    }
    if(!eligible&&unavailable)throw new Missing('timestamp unsettled or unavailable');
    need(eligible,'timestamp cutoff or chain mismatch');
  }
  private enrollment(op:string,s:Stamped<Enrollment>){
    const {body:e}=s,c=e.claim;
    fields(e,['claim','ecc_sigs','pq_sigs']);fields(c,['format','network','genesis','salt','funding','witness_script','challenge','members','threshold','graph','contract_id']);
    fields(c.funding,['outpoint','value','script']);
    need(c.format==='qpb-contract-regtest-v1'&&c.network==='regtest'&&c.genesis===GENESIS&&HEX64.test(c.salt),'enrollment namespace');
    const {contract_id,...b}=c;need(contract_id===H('CONTRACT',b),'contract id');
    need(c.funding.outpoint===op,'funding outpoint');
    const f=this.output(op);need(f.value===c.funding.value&&f.script===c.funding.script,'funding value/script');
    need(Array.isArray(c.members)&&c.members.length===2&&c.threshold===2,'v1 setup policy');
    for(const m of c.members){fields(m,['ecc','pq']);bytes(m.ecc,33);need(keyAlgorithm(m.pq)==='SLH-DSA-SHA2-128f','member PQ algorithm');}
    need(new Set(c.members.map(m=>m.ecc)).size===2&&new Set(c.members.map(m=>keyId(m.pq))).size===2,'duplicate member');
    need(c.witness_script===scriptFor(c.members,c.challenge)&&f.script===vaultScript(c.witness_script),'script policy');
    need(Array.isArray(c.graph)&&c.graph.length===2&&c.graph[0].role==='normal'&&c.graph[1].role==='dispute','graph shape');
    for(const g of c.graph){
      fields(g,['role','template','grants']);const t=txParse(g.template);
      need(!t.hasWitnesses()&&t.version===2&&t.locktime===0&&t.ins.length===1&&txInputs(t)[0]===op&&t.ins[0].script.length===0,'graph input');
      need(t.ins[0].sequence===(g.role==='normal'?2:0xfffffffd),'graph sequence');
      need(t.outs.length>0&&t.outs.length<=8&&g.grants.length===t.outs.length,'graph outputs');
      need(sum(t.outs.map(o=>Number(o.value)))<=f.value,'graph value');
      for(let i=0;i<t.outs.length;i++){const j=g.grants[i];need(Number.isInteger(j)&&j>=0&&j<2&&hex(t.outs[i].script)===p2wpkh(c.members[j].ecc),'graph recipient');}
    }
    need(c.graph[0].template!==c.graph[1].template,'identical templates');
    need(e.ecc_sigs.length===2&&e.pq_sigs.length===2,'setup signatures');
    for(let i=0;i<2;i++){this.ecc(c.members[i].ecc,'SETUP-ECC',c,e.ecc_sigs[i]);this.pq(c.members[i].pq,ENROLL,{claim:c,ecc_sigs:e.ecc_sigs},e.pq_sigs[i]);}
    this.stamp(s,f.r.height);
    return {claim:c,id:enrollmentID(e)};
  }
  private pinnedEnrollment(op:string){
    const pin=this.policy.enrollmentPins[op];available(pin,'root policy absent');
    const s=this.evidence.enrollments[op];available(s,'enrollment withheld');
    const v=this.enrollment(op,s);need(v.id===pin,'enrollment pin mismatch');
    const rivals=[...(this.evidence.alternatives[op]??[]),...(this.localRivals[op]??[])];
    need(rivals.length<=8,'rival cap');
    for(const r of rivals){
      this.charge('alternative');
      if(enrollmentID(r.body)===v.id)continue;
      let valid=false;
      try{this.enrollment(op,r);valid=true;}catch(e){if(!(e instanceof Invalid))throw e;}
      if(valid)throw new Conflict('observed distinct eligible enrollment');
    }
    return v;
  }
  private settle(root:string,op:string):Fact{
    const v=this.pinnedEnrollment(root),c=v.claim;
    const {r,t,i,value,script}=this.output(op);
    need(txInputs(t).includes(root),'settlement not spending enrolled root');
    const g=c.graph.find(g=>g.template===r.stripped);
    if(!g)throw new Unauthorized('confirmed spend outside fixed authorized graph');
    const w=t.ins[0].witness;
    need(t.ins.length===1&&w.length===(g.role==='normal'?5:6)&&w[0].length===0&&hex(w[w.length-1])===c.witness_script,'native witness shape');
    if(g.role==='normal')need(hex(w[3])==='01'&&t.ins[0].sequence===2,'native timeout branch');
    else need(w[4].length===0&&hex(sha(w[3]))===c.challenge,'native dispute predicate');
    const shares=allocation(c.funding.value,t.outs.map(o=>Number(o.value))).shares;
    const standing=shares[i],owner=standing?c.members[g.grants[i]].pq:null;
    // Core already validated the native script and actual witness. No claim
    // that the toy hash predicate establishes arbitrary computation fraud.
    need(script===p2wpkh(c.members[g.grants[i]].ecc),'settlement script');
    return {outpoint:op,value,standing,owner,proof:H('SETTLEMENT',{enrollment:v.id,txid:t.getId(),role:g.role,vout:i})};
  }
  private zero(op:string):Fact{
    const s=this.evidence.zeros[op];available(s,'zero attestation withheld');
    const {body:z}=s,b=z.statement;fields(z,['statement','signature']);
    fields(b,['format','network','genesis','outpoint','value','script','salt','authority']);
    const f=this.output(op);
    need(b.format==='qpb-zero-regtest-v1'&&b.network==='regtest'&&b.genesis===GENESIS&&b.outpoint===op&&b.value===f.value&&b.script===f.script&&HEX64.test(b.salt),'zero statement');
    need(b.authority===this.policy.zeroAuthority&&zeroID(z)===this.policy.zeroPins[op],'zero pin');
    this.pq(b.authority,ZERO,b,z.signature);this.stamp(s,f.r.height);
    return {outpoint:op,value:f.value,standing:0,owner:null,proof:zeroID(z)};
  }
  private resolve(op:string,depth:number):Fact{
    this.charge('resolve');need(depth<=16,'depth');const {t,i,value}=this.output(op);
    if(op in this.policy.zeroPins)return this.zero(op);
    if(op in this.policy.enrollmentPins)throw new Missing('contract root requires terminal settlement');
    const roots=txInputs(t).filter(x=>x in this.policy.enrollmentPins);
    if(roots.length){need(roots.length===1,'multi-contract settlement unsupported in v1');return this.settle(roots[0],op);}
    const id=t.getId(),link=this.evidence.links[id];available(link,'custody link withheld');
    const expected=this.derive(id,link.bindings,depth+1);
    this.authorize(link,expected);
    const rivals=[...(this.evidence.linkAlternatives[id]??[]),...(this.localLinks[id]??[])];
    need(rivals.length<=8,'link rival cap');
    for(const rival of rivals){
      this.charge('alternative');if(canonical(rival.manifest)===canonical(expected))continue;
      let valid=false;try{this.authorize(rival,this.derive(id,rival.bindings,depth+1));valid=true;}catch(e){if(!(e instanceof Invalid))throw e;}
      if(valid)throw new Conflict('observed fully authorized custody rival');
    }
    const o=expected.outputs[i];return {outpoint:op,value,standing:o.standing,owner:o.owner,proof:H('CUSTODY-OUTPUT',{manifest:expected,vout:i})};
  }
  private authorize(l:Link,m:Manifest){
    fields(l,['manifest','bindings','auth']);need(canonical(l.manifest)===canonical(m),'manifest mismatch');
    const owners=[...new Set(m.inputs.filter(x=>x.standing>0).map(x=>x.owner!))].sort();
    need(Array.isArray(l.auth)&&l.auth.length===owners.length,'signer coverage');
    const keys=l.auth.map(a=>a.key).sort();need(canonical(keys)===canonical(owners),'signer keys');
    for(const a of l.auth){fields(a,['key','signature']);this.pq(a.key,CUSTODY,m,a.signature);}
  }
  derive(id:string,bindings:(Binding|null)[],depth=0):Manifest{
    const {t}=this.record(id),ops=txInputs(t);
    need(ops.length>0&&ops.length<=64&&new Set(ops).size===ops.length&&t.outs.length<=64&&bindings.length===t.outs.length,'custody shape');
    const inputs=ops.map(x=>this.resolve(x,depth+1));
    const values=t.outs.map(o=>money(Number(o.value))),vin=sum(inputs.map(i=>i.value)),vout=sum(values),sin=sum(inputs.map(i=>i.standing));
    need(vout<=vin,'value conservation');const {shares,burn}=allocation(sin,values);
    const outputs=values.map((value,i)=>{
      const script=hex(t.outs[i].script),standing=shares[i],binding=bindings[i];
      if(!standing){need(binding===null,'zero recipient');return {value,standing,script,owner:null,binding:null};}
      available(binding,'recipient binding withheld');fields(binding,['statement','ecc_sig','pq_sig']);
      const b=binding.statement,expected=bindingStatement(id,i,value,script,{ecc:b.ecc,pq:b.pq});
      need(canonical(b)===canonical(expected)&&script===p2wpkh(b.ecc),'recipient scope/script');
      this.ecc(b.ecc,'RECIPIENT-ECC',b,binding.ecc_sig);this.pq(b.pq,RECIPIENT,{statement:b,ecc_sig:binding.ecc_sig},binding.pq_sig);
      return {value,standing,script,owner:b.pq,binding:H('RECIPIENT-PROOF',binding)};
    });
    return {format:'qpb-custody-regtest-v1',network:'regtest',genesis:GENESIS,txid:id,inputs,outputs,fee:vin-vout,burn};
  }
  historical(op:string):Verdict{
    this.work={resolve:0,ecc:0,slh:0,ots:0,alternative:0};
    try{const fact=this.resolve(op,0);return {kind:'authorized',fact,spent:this.spent.has(op),tip:this.tip};}
    catch(e){return {kind:e instanceof Missing?'missing':e instanceof Invalid?'invalid':e instanceof Conflict?'conflicting':e instanceof Unauthorized?'unauthorized':'internal_error',reason:e instanceof Error?e.message:'unexpected failure'};}
  }
  async current(op:string):Promise<Verdict>{
    try{
      if(!await this.live(this.digest))return {kind:'missing',reason:'stale local scan'};
      const result=this.historical(op);
      if(!await this.live(this.digest))return {kind:'missing',reason:'chain changed during replay'};
      return result;
    }catch{return {kind:'internal_error',reason:'local view check failed'};}
  }
  // A deposit decision, separate from historical standing. The caller supplies
  // its own script and minimum amount of standing. No money movement, replay
  // ledger or atomicity with exchange crediting is implemented.
  async deposit(op:string,expectedScript:string,minStanding:number):Promise<{decision:'accept'|'decline'|'quarantine';reason:string;standing?:number;value?:number;tip?:string}>{
    try{
      bytes(expectedScript);money(minStanding);need(minStanding>0,'positive deposit minimum');
      const result=await this.current(op);
      if(result.kind!=='authorized')return {decision:result.kind==='unauthorized'||result.kind==='invalid'?'decline':'quarantine',reason:result.kind};
      const f=result.fact;
      if(result.spent)return {decision:'decline',reason:'already spent'};
      if(this.output(op).script!==expectedScript)return {decision:'decline',reason:'recipient script'};
      if(f.standing<minStanding)return {decision:'decline',reason:'insufficient standing',standing:f.standing,value:f.value};
      return {decision:'accept',reason:'verified local standing',standing:f.standing,value:f.value,tip:result.tip};
    }catch{return {decision:'quarantine',reason:'invalid request or internal failure'};}
  }
}
