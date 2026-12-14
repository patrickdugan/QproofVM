import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { canonical } from './src/canonical';
import { InvalidEvidence } from './regtest';
import type { Bundle } from './custody';
import { encodeBundle, MAX_BUNDLE_BYTES } from './transport';
import { decodeCompact, encodeCompact, layout, SIGNATURE_BYTES } from './compact';

type Replay=(b:Bundle)=>Promise<{verdict:unknown;work:number}>;
const median=(xs:number[])=>[...xs].sort((a,b)=>a-b)[Math.floor(xs.length/2)];
function timed<T>(f:()=>T):[T,number]{
  const start=process.hrtime.bigint(),v=f();
  return [v,Number(process.hrtime.bigint()-start)/1e6];
}
function sigCount(v:unknown):number{
  if(!v||typeof v!=='object')return 0;
  if(Array.isArray(v))return v.reduce((s,x)=>s+sigCount(x),0);
  return Object.entries(v).reduce((s,[k,x])=>s+
    ((k==='signature'||k==='pq')&&typeof x==='string'&&x.length===22784?1:sigCount(x)),0);
}
function makeFrame(skeleton:Buffer,table:Buffer[]){
  const h=Buffer.alloc(16);h.write('QPVMBIN1',0,'ascii');
  h.writeUInt32BE(skeleton.length,8);h.writeUInt32BE(table.length,12);
  return Buffer.concat([h,skeleton,...table]);
}
export async function studyCompact(baseline:Bundle,adversarial:Bundle,replay:Replay){
  const profiles=[];
  for(const [label,bundle] of [['baseline',baseline],['adversarial',adversarial]] as const){
    const json=encodeBundle(bundle),compact=encodeCompact(bundle),info=layout(compact);
    const decoded=decodeCompact(compact);
    assert.deepEqual(decoded,bundle);
    assert(encodeBundle(decoded).equals(json));
    const j=await replay(bundle),c=await replay(decoded);
    assert.deepEqual(c,j);
    assert.equal((c.verdict as any).standing?.standing,190000);
    const encode_ms:number[]=[],decode_ms:number[]=[];
    for(let i=0;i<7;i++){
      encode_ms.push(timed(()=>encodeCompact(bundle))[1]);
      decode_ms.push(timed(()=>decodeCompact(compact))[1]);
    }
    const signatures=sigCount(bundle);
    profiles.push({label,json_bytes:json.length,compact_bytes:compact.length,
      gzip_json_bytes:gzipSync(json,{level:9}).length,gzip_compact_bytes:gzipSync(compact,{level:9}).length,
      signature_occurrences:signatures,unique_signatures:info.count,skeleton_bytes:info.length,
      saving_bytes:json.length-compact.length,work:c.work,standing:190000,
      median_encode_ms:median(encode_ms),median_decode_ms:median(decode_ms)});
  }
  assert.equal(profiles[0].signature_occurrences,14);
  assert.equal(profiles[0].unique_signatures,14);
  assert.equal(profiles[1].signature_occurrences,25); // duplicate 4 + partial 3 + bad 4
  assert(profiles[1].unique_signatures<profiles[1].signature_occurrences);
  const bytes=encodeCompact(baseline),info=layout(bytes);
  const skeleton=info.b.subarray(16,info.offset);
  const entries=Array.from({length:info.count},(_,i)=>info.b.subarray(info.offset+i*SIGNATURE_BYTES,info.offset+(i+1)*SIGNATURE_BYTES));
  const rejections:string[]=[];
  function reject(name:string,input:Uint8Array,reason?:RegExp){
    assert.throws(()=>decodeCompact(input),e=>e instanceof InvalidEvidence&&(!reason||reason.test(e.message)));
    rejections.push(name);
  }
  reject('empty',Buffer.alloc(0));
  reject('oversize',Buffer.alloc(MAX_BUNDLE_BYTES+1));
  const magic=Buffer.from(bytes);magic[0]^=1;reject('magic',magic);
  reject('truncation',bytes.subarray(0,-1));reject('trailing',Buffer.concat([bytes,Buffer.from([0])]));
  const count=Buffer.from(bytes);count.writeUInt32BE(0xffffffff,12);reject('table count',count);
  const length=Buffer.from(bytes);length.writeUInt32BE(0xffffffff,8);reject('skeleton length',length);
  reject('UTF-8',makeFrame(Buffer.from([0xff]),[]));
  reject('whitespace',makeFrame(Buffer.concat([Buffer.from(' '),skeleton]),entries));
  reject('duplicate object key',makeFrame(Buffer.from('{"x":1,"x":1}'),[]));
  reject('unused record',makeFrame(skeleton,[...entries,Buffer.alloc(SIGNATURE_BYTES,0x31)]),/noncanonical signature table/);
  reject('duplicate record',makeFrame(skeleton,[...entries,entries[0]]),/noncanonical signature table/);
  reject('literal full signatures',makeFrame(encodeBundle(baseline),[]),/noncanonical signature table/);
  reject('invalid reference',makeFrame(Buffer.from(canonical({signature:info.count})),entries),/signature reference/);
  reject('negative reference',makeFrame(Buffer.from(canonical({signature:-1})),entries),/signature reference/);
  const expansion=Buffer.from(canonical({list:Array.from({length:256},()=>({signature:0}))}));
  reject('reference amplification',makeFrame(expansion,[entries[0]]),/expanded byte limit/);

  // Transport is intentionally unauthenticated. A full-size corrupted
  // signature may decode but MUST be rejected by the unchanged custody VM.
  const auth=Buffer.from(baseline.links[0][1].auth[0].signature,'base64url');
  const index=entries.findIndex(e=>e.equals(auth));
  assert(index>=0);
  const changed=Buffer.from(bytes);changed[info.offset+index*SIGNATURE_BYTES]^=1;
  const changedResult=await replay(decodeCompact(changed));
  assert.equal((changedResult.verdict as any).kind,'InvalidEvidence');
  // Keep invalid but structurally admitted short strings losslessly.
  const short=structuredClone(baseline);short.links[0][1].auth[0].signature='AA';
  assert.deepEqual(decodeCompact(encodeCompact(short)),short);
  assert.equal(((await replay(decodeCompact(encodeCompact(short)))).verdict as any).kind,'InvalidEvidence');
  return {status:'QPROOF08_COMPACT_TRANSPORT_PASS',profiles,transport_rejections:rejections,
    corrupted_signature_rejected:true,short_signature_preserved:true,proof_backend:false,
    signed_bytes_unchanged:true,original_admission_cap:MAX_BUNDLE_BYTES};
}
