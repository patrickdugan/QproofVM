// Fixture keys are deterministically derived from public test labels. NEVER use
// these labels/keys outside this synthetic test. No secret key is written.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdirSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {canonical} from './src/canonical';
import {shadowIdentity,shadowSign,shadowVerify} from './src/shadow-key';
import {slh_dsa_sha2_128f as slh} from '@noble/post-quantum/slh-dsa.js';
const out=process.argv[2];assert(out);mkdirSync(out,{recursive:true});
const seed=(i:number)=>createHash('sha256').update('QPROOF-10 PUBLIC SYNTHETIC TEST SEED '+i).digest();
const a=shadowIdentity(seed(0)),b=shadowIdentity(seed(1));
const NS='QPROOFVM/REGTEST-ONLY/v1/';
const manifest={domain:NS+'DAG/v2',scope:'12'.repeat(48),txid:'34'.repeat(32),
  inputs:[{outpoint:'56'.repeat(32)+':0',value:100000,standing:100000,key:a.key_id,proof:'78'.repeat(48)}],
  outputs:[{vout:0,value:99000,standing:99000,key:b.key_id,script:'76a914'+'ab'.repeat(20)+'88ac',binding:'9a'.repeat(48)}],
  fee:1000,burn:1000};
const zero={domain:NS+'ZERO/v2',scope:manifest.scope,outpoint:'ab'.repeat(32)+':0',value:50000,
  reason:'synthetic local exclusion',authority:a.public_key};
const binding={claim:{domain:NS+'BIND',scope:manifest.scope,role:'recipient',outpoint:manifest.txid+':0',
  value:99000,script:manifest.outputs[0].script,blockhash:'cd'.repeat(32),rawDigest:'ef'.repeat(48),key:a.public_key},
  pub:'02'+'ac'.repeat(32),sig:'42'.repeat(64)};
const entries=[
  {name:'dag',value:manifest,context:NS+'DAG/v2',key:0},
  {name:'zero',value:zero,context:NS+'ZERO/v2',key:0},
  {name:'bind',value:binding,context:NS+'BIND',key:1},
  {name:'empty-context',value:{x:'abc'},context:'',key:1},
  {name:'max-context',value:{x:'z'.repeat(257)},context:'c'.repeat(255),key:0},
  {name:'unicode',value:{z:'測試',a:'🧪'},context:NS+'DAG/v2',key:1},
];
const metrics=[];
for(const f of entries){
  const sk=seed(f.key),id=shadowIdentity(sk),ctx=Buffer.from(f.context),msg=Buffer.from(canonical(f.value));
  const signature=shadowSign(sk,f.value,f.context);sk.fill(0);
  assert(shadowVerify(f.value,signature,id.public_key,f.context));
  const sig=Buffer.from(signature,'base64url'),der=Buffer.from(id.public_key,'base64url');
  assert.equal(sig.length,17088);assert.equal(der.length,50);
  const verify=(s:Buffer,m:Buffer,c:Buffer,p=der)=>slh.verify(s,m,p.subarray(18),{context:c});
  assert(verify(sig,msg,ctx));
  const controls=[Buffer.from(sig),Buffer.from(sig),Buffer.from(sig)];
  controls[0][0]^=1;controls[1][16+33*7*16]^=1;controls[2][sig.length-1]^=1;
  for(const c of controls)assert(!verify(c,msg,ctx));
  assert(!verify(sig,Buffer.concat([msg,Buffer.from('!')]),ctx));
  const altered=Buffer.from(ctx.length===255?ctx.subarray(0,254):Buffer.concat([ctx,Buffer.from('!')]));
  assert(!verify(sig,msg,altered));
  assert(!verify(sig,msg,ctx,Buffer.from((f.key===0?b:a).public_key,'base64url')));
  const head=Buffer.alloc(13);head.write('QPVMSIG1',0,'ascii');head[8]=ctx.length;head.writeUInt32BE(msg.length,9);
  const wire=Buffer.concat([head,der,ctx,msg,sig]);
  writeFileSync(join(out,f.name+'.bin'),wire);
  metrics.push({name:f.name,bytes:wire.length,message_bytes:msg.length,context_bytes:ctx.length,
    sha256:createHash('sha256').update(wire).digest('hex'),noble_negative_controls:6});
}
console.log(JSON.stringify({status:'QPROOF10_NOBLE_FIXTURES_PASS',upstream:'415fe22f85de662fc7afa2a175ae870996ee83dc',synthetic:true,fixtures:metrics}));
