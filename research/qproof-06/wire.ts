/** Bounded, canonical JSON transport for the v2 synthetic custody prototype.
 * Decoding authenticates no local policy, pin, chain or conflict-completeness fact.
 * Callers supply those separately. Input must be a byte buffer, not a stream.
 */
import { canonical, hasExactKeys } from './src/index';
import { CONTEXT, ZERO_CONTEXT, MAX_ALTERNATIVES, MAX_ROOT_CANDIDATES, type Bundle } from './qproofvm-bounded';
export const MAX_BUNDLE_BYTES=4*1024*1024;
const VERSION='qproofvm-bundle-v2';
const MAX=21_000_000*100_000_000;
const H64=/^[0-9a-f]{64}$/;
const H96=/^[0-9a-f]{96}$/;
const K=/^key_[0-9a-f]{96}$/;
const B64URL=/^[A-Za-z0-9_-]+$/;
const B64=/^[A-Za-z0-9+/]+={0,2}$/;
function need(v:unknown,why:string):asserts v {if(!v)throw new Error('wire: '+why);}
function obj(x:unknown,keys:string[]):Record<string,unknown>{
  need(hasExactKeys(x,keys),'object fields');return x;
}
function list(x:unknown,max:number,min=0):unknown[]{need(Array.isArray(x)&&x.length>=min&&x.length<=max,'array bounds');return x;}
function str(x:unknown,max:number,re?:RegExp):string{need(typeof x==='string'&&x.length>0&&x.length<=max&&(!re||re.test(x)),'string bounds/encoding');return x;}
function n(x:unknown,max=MAX):number{need(typeof x==='number'&&Number.isSafeInteger(x)&&x>=0&&x<=max,'integer bounds');return x;}
function op(x:unknown):string{
  const s=str(x,75,/^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$/);
  n(Number(s.split(':')[1]),0xffffffff);return s;
}
function optionalKey(x:unknown){if(x!==null)str(x,100,K);}
function optionalDigest(x:unknown){if(x!==null)str(x,96,H96);}
function key(x:unknown){str(x,3000,B64URL);}
function sig(x:unknown){str(x,24000,B64URL);}
function rawHex(x:unknown,max:number,empty=false){need(typeof x==='string'&&x.length<=max&&(empty||x.length>0)&&/^(?:[0-9a-f]{2})*$/.test(x),'hex bytes');}
function receipt(x:unknown) {
  need(x!==null&&typeof x==='object','receipt object');
  const r=obj(x,Object.prototype.hasOwnProperty.call(x,'anchor')?['claim','bitcoin_signature','qproof_signature','anchor']:['claim','bitcoin_signature','qproof_signature']);
  const c=obj(r.claim,['format','network','txid','vout','address','value_sats','qproof_key','issued_at','salt']);
  need(c.format==='qproof-output-v5'&&c.network==='mainnet','synthetic v5 receipt format/network');
  str(c.txid,64,H64);n(c.vout,0xffff);str(c.address,100);need(n(c.value_sats)>0,'receipt value');
  key(c.qproof_key);str(c.issued_at,32);str(c.salt,64,H64);
  str(r.bitcoin_signature,256);sig(r.qproof_signature);
  if('anchor' in r){
    need(r.anchor!==null&&typeof r.anchor==='object','anchor object');
    const a=obj(r.anchor,Object.prototype.hasOwnProperty.call(r.anchor,'bitcoin_block_height')?['type','digest','proof','bitcoin_block_height']:['type','digest','proof']);
    need(a.type==='opentimestamps','anchor type');str(a.digest,64,H64);str(a.proof,90000,B64);
    if('bitcoin_block_height' in a)n(a.bitcoin_block_height,0xffffffff);
  }
}
function root(x:unknown):string{
  need(x!==null&&typeof x==='object'&&'kind' in x,'root type');
  if(x.kind==='zero'){
    const r=obj(x,['outpoint','kind','statement','signature']),z=obj(r.statement,['domain','scope','outpoint','value','reason','authority']);
    const id=op(r.outpoint);need(z.domain===ZERO_CONTEXT&&op(z.outpoint)===id,'zero domain/outpoint');
    str(z.scope,96,H96);n(z.value);str(z.reason,256);key(z.authority);sig(r.signature);return id;
  }
  need(x.kind==='receipt','root kind');
  const r=obj(x,['outpoint','kind','receipt','candidates']);receipt(r.receipt);list(r.candidates,MAX_ROOT_CANDIDATES).forEach(receipt);return op(r.outpoint);
}
function record(x:unknown){
  need(x!==null&&typeof x==='object','record object');
  const r=obj(x,Object.prototype.hasOwnProperty.call(x,'inclusion')?['hex','inclusion']:['hex']);
  rawHex(r.hex,800000);
  if('inclusion' in r){
    const i=obj(r.inclusion,['height','pos','branch']);n(i.height,0xffffffff);n(i.pos,0xffffffff);
    list(i.branch,32).forEach(h=>str(h,64,H64));
  }
}
function link(x:unknown){
  const l=obj(x,['manifest','bindings','auth']),m=obj(l.manifest,['domain','scope','txid','inputs','outputs','fee','burn']);
  need(m.domain===CONTEXT,'manifest context');str(m.scope,96,H96);str(m.txid,64,H64);
  for(const a of list(m.inputs,64,1)){const i=obj(a,['outpoint','value','standing','key','proof']);op(i.outpoint);n(i.value);n(i.standing);optionalKey(i.key);str(i.proof,96,H96);}
  for(const a of list(m.outputs,256,1)){const o=obj(a,['vout','value','standing','key','script','binding']);n(o.vout,255);n(o.value);n(o.standing);optionalKey(o.key);rawHex(o.script,20000,true);optionalDigest(o.binding);}
  n(m.fee);n(m.burn);
  list(l.bindings,256).forEach(b=>{if(b!==null)receipt(b);});
  for(const a of list(l.auth,64)){const s=obj(a,['key','signature']);key(s.key);sig(s.signature);}
}
function index(x:unknown,check:(v:unknown)=>void){
  const ids=new Set<string>();
  for(const a of list(x,256)){
    const p=list(a,2,2),id=str(p[0],64,H64);need(!ids.has(id),'duplicate index key');ids.add(id);check(p[1]);
  }
}
export function decodeBundle(bytes:Uint8Array):Bundle{
  need(bytes instanceof Uint8Array&&bytes.byteLength>0&&bytes.byteLength<=MAX_BUNDLE_BYTES,'bundle byte limit');
  const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
  const parsed:unknown=JSON.parse(text);
  const b=obj(parsed,['version','roots','records','links','alternatives']);need(b.version===VERSION,'version');
  const roots=new Set<string>();
  for(const r of list(b.roots,256)){const id=root(r);need(!roots.has(id),'duplicate root');roots.add(id);}
  index(b.records,record);index(b.links,link);index(b.alternatives,a=>list(a,MAX_ALTERNATIVES).forEach(link));
  // Equality with canonical UTF-8 JSON rejects repeated object keys, alternate
  // encodings, noncanonical whitespace, negative zero and surplus nesting.
  need(canonical(parsed)===text,'noncanonical JSON');
  return {roots:b.roots,records:b.records,links:b.links,alternatives:b.alternatives} as Bundle;
}
export function encodeBundle(bundle:Bundle):Buffer{
  const bytes=Buffer.from(canonical({version:VERSION,...bundle}),'utf8');
  decodeBundle(bytes);return bytes;
}
