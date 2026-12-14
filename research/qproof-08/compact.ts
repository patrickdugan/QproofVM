// Lossless transport for QPROOF-07's admitted canonical JSON. Signatures and
// semantics are unchanged; no signing, proof system, or chain authority here.
import { canonical } from './src/canonical';
import { InvalidEvidence } from './regtest';
import type { Bundle } from './custody';
import { encodeBundle, decodeBundle, MAX_BUNDLE_BYTES } from './transport';

const MAGIC=Buffer.from('QPVMBIN1','ascii');
const HEADER=16;
export const SIGNATURE_BYTES=17088;
const TEXT_BYTES=22784;
const MAX_TABLE=Math.floor(MAX_BUNDLE_BYTES/TEXT_BYTES);
type Json=null|boolean|number|string|Json[]|{[k:string]:Json};
function need(v:unknown,reason:string):asserts v {
  if(!v)throw new InvalidEvidence('compact: '+reason);
}
const slot=(k:string)=>k==='pq'||k==='signature';
function parseCanonical(bytes:Buffer):Json{
  const text=bytes.toString('utf8');
  need(Buffer.from(text).equals(bytes),'UTF-8');
  let value:unknown;
  try{value=JSON.parse(text);}catch(e){
    if(e instanceof SyntaxError)throw new InvalidEvidence('compact: JSON syntax');
    throw e;
  }
  let round:string;
  try{round=canonical(value);}catch(e){
    // Pinned canonical() rejects malformed/deep/noncanonical JSON with Error.
    // This adapter's boundary is decoded peer data, not cryptographic callbacks.
    if(e instanceof Error)throw new InvalidEvidence('compact: canonical shape');
    throw e;
  }
  need(round===text,'noncanonical JSON');
  return value as Json;
}
function walk(value:Json, transform:(value:Json)=>Json):Json{
  if(value===null||typeof value!=='object')return value;
  if(Array.isArray(value))return value.map(v=>walk(v,transform));
  // Same key traversal for both directions; array order never changes.
  return Object.fromEntries(Object.keys(value).sort().map(k=>
    [k,slot(k)?transform(value[k]):walk(value[k],transform)]));
}
function signature(s:Json):Buffer|null{
  if(typeof s!=='string'||s.length!==TEXT_BYTES||!/^[A-Za-z0-9_-]+$/.test(s))return null;
  const raw=Buffer.from(s,'base64url');
  return raw.length===SIGNATURE_BYTES&&raw.toString('base64url')===s?raw:null;
}
function pack(skeleton:Buffer, table:Buffer[]):Buffer{
  need(skeleton.length>0&&table.length<=MAX_TABLE,'table dimensions');
  need(table.every(v=>v.length===SIGNATURE_BYTES),'signature size');
  need(HEADER+skeleton.length+table.length*SIGNATURE_BYTES<=MAX_BUNDLE_BYTES,'encoded byte limit');
  const head=Buffer.alloc(HEADER);MAGIC.copy(head);
  head.writeUInt32BE(skeleton.length,8);head.writeUInt32BE(table.length,12);
  return Buffer.concat([head,skeleton,...table]);
}
export function encodeCompact(bundle:Bundle):Buffer{
  // Full schema and original byte admission remain authoritative.
  const wire=encodeBundle(bundle);
  const value=parseCanonical(wire);
  const table:Buffer[]=[],ids=new Map<string,number>();
  const skeleton=walk(value,s=>{
    const raw=signature(s);
    if(!raw)return s; // preserve other admitted strings byte for byte
    const key=s as string;
    const old=ids.get(key);if(old!==undefined)return old;
    const i=table.length;
    ids.set(key,i);table.push(raw);
    return i;
  });
  return pack(Buffer.from(canonical(skeleton),'utf8'),table);
}
export function layout(bytes:Uint8Array){
  need(bytes instanceof Uint8Array&&bytes.length>=HEADER&&bytes.length<=MAX_BUNDLE_BYTES,'buffer limit');
  const b=Buffer.from(bytes);
  need(b.subarray(0,8).equals(MAGIC),'magic');
  const length=b.readUInt32BE(8),count=b.readUInt32BE(12),offset=HEADER+length;
  need(length>0&&count<=MAX_TABLE&&offset+count*SIGNATURE_BYTES===b.length,'length/count');
  return {b,length,count,offset};
}
export function decodeCompact(bytes:Uint8Array):Bundle{
  const {b,length,count,offset}=layout(bytes);
  const skeleton=parseCanonical(b.subarray(HEADER,offset));
  const table=Array.from({length:count},(_,i)=>
    b.subarray(offset+i*SIGNATURE_BYTES,offset+(i+1)*SIGNATURE_BYTES).toString('base64url'));
  let expanded=length;
  const value=walk(skeleton,s=>{
    if(typeof s==='string')return s;
    need(typeof s==='number'&&Number.isSafeInteger(s)&&s>=0&&s<count,'signature reference');
    // Replace decimal integer token with quoted base64url. Check before
    // materializing the expanded JSON; references cannot amplify beyond cap.
    expanded+=TEXT_BYTES+2-String(s).length;
    need(expanded<=MAX_BUNDLE_BYTES,'expanded byte limit');
    return table[s];
  });
  const text=Buffer.from(canonical(value),'utf8');
  need(text.length===expanded&&text.length<=MAX_BUNDLE_BYTES,'expanded size');
  const bundle=decodeBundle(text);
  // Enforce first-occurrence indexing, uniqueness, no unused records, no
  // literal full-size signatures, and one canonical compact representation.
  need(encodeCompact(bundle).equals(b),'noncanonical signature table');
  return bundle;
}
