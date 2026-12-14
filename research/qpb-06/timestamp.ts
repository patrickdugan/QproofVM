import assert from 'node:assert/strict';
import * as bitcoin from 'bitcoinjs-lib';
import {createHash} from 'node:crypto';
import {writeDetached,bitcoinAttestations,type ProofNode} from './src/index';
import {anchorDigest,type Certificate} from './qpb05-batch';
import type {Scan} from './qpb-standing';
const sha=(b:Uint8Array)=>createHash('sha256').update(b).digest();
const buf=(x:string)=>Buffer.from(x,'hex');
const hex=(x:Uint8Array)=>Buffer.from(x).toString('hex');
const concat=(...x:Uint8Array[])=>Buffer.concat(x);
export const stampDigest=(body:Certificate)=>Buffer.from(anchorDigest(body),'hex');
type Op={op:'sha256'|'append'|'prepend';arg?:Uint8Array};
export function batch(digests:Buffer[]){
  const layers:Buffer[][]=[digests.map(d=>sha(concat(Uint8Array.of(0),d)))];
  while(layers.at(-1)!.length>1){const a=layers.at(-1)!,b:Buffer[]=[];
    for(let i=0;i<a.length;i+=2)b.push(sha(concat(Uint8Array.of(1),a[i],a[i+1]??a[i])));layers.push(b);}
  return {root:layers.at(-1)![0],path:(index:number):Op[]=>{
    const ops:Op[]=[{op:'prepend',arg:Uint8Array.of(0)},{op:'sha256'}];
    for(const a of layers.slice(0,-1)){
      const other=a[index^1]??a[index];
      if(index&1)ops.push({op:'prepend',arg:concat(Uint8Array.of(1),other)});
      else ops.push({op:'prepend',arg:Uint8Array.of(1)},{op:'append',arg:other});
      ops.push({op:'sha256'});index>>=1;
    }return ops;
  }};
}
export function stamp<T extends Certificate>(body:T,index:number,b:ReturnType<typeof batch>,s:Scan,id:string):{body:T;ots:string}{
  const r=new Map(s.records).get(id)!;const raw=buf(r.stripped),pos=raw.indexOf(b.root);
  assert(pos>=0&&raw.indexOf(b.root,pos+1)<0);
  assert.equal(hex(bitcoin.Transaction.fromHex(r.hex).outs[0].script),'6a20'+hex(b.root));
  const ops=b.path(index);
  ops.push({op:'prepend',arg:raw.subarray(0,pos)},{op:'append',arg:raw.subarray(pos+32)},{op:'sha256'},{op:'sha256'});
  let p=r.pos;for(const h of r.branch){ops.push({op:p&1?'prepend':'append',arg:buf(h).reverse()},{op:'sha256'},{op:'sha256'});p>>=1;}
  let node:ProofNode={attest:[{bitcoin:r.height}]};
  for(const op of ops.reverse())node={ops:[{...op,next:node}]};
  const ots=writeDetached(stampDigest(body),node);
  const a=bitcoinAttestations(ots,stampDigest(body));
  assert.equal(a.length,1);assert.equal(a[0].height,r.height);assert.equal(hex(a[0].message),new Map(s.roots).get(r.height));
  return {body,ots:Buffer.from(ots).toString('base64')};
}
