import assert from 'node:assert/strict';
import test from 'node:test';
import * as bitcoin from 'bitcoinjs-lib';
import { FakeChain, fund, makeReceiptV5, publishAndStamp, seed, shadow, TEST_ALG, policy } from './test/fixtures';
import { bitcoinParams, publicKeyOf, shadowSign, receiptDigest, canonical, type Receipt } from './src/index';
import { Dag, Snapshot, catalogDigest, conflictDigest, policyScope, CONTEXT, ZERO_CONTEXT, type ZeroStatement, type RootEntry, type Link, type Verdict, type LocalEvidence, type TxRecord, type Bundle } from './qproofvm-bounded';
import { encodeBundle, decodeBundle, MAX_BUNDLE_BYTES } from './qproofvm-wire';
const net = 'mainnet' as const;
const clone = <T>(v:T):T=>JSON.parse(JSON.stringify(v));
const op = (id:string,i=0)=>id+':'+i;
const confirmed = (v:Verdict,standing:number,depth:number) => {
  assert.equal(v.kind,standing?'positive':'zero');
  if (v.kind==='positive'||v.kind==='zero') { assert.equal(v.standing,standing); assert.equal(v.depth,depth); }
};
function spend(chain:FakeChain, inputs:{txid:string;vout:number}[], outs:{value:number;keyByte:number;shadowByte:number|null}[]) {
  const tx=new bitcoin.Transaction();
  for(const i of inputs) tx.addInput(Buffer.from(i.txid,'hex').reverse(),i.vout);
  const outputs=outs.map(o=>{
    const priv=seed(o.keyByte),pubkey=publicKeyOf(priv),payment=bitcoin.payments.p2wpkh({pubkey,network:bitcoinParams(net)});
    tx.addOutput(payment.output!,BigInt(o.value));return {priv,pubkey,payment};
  });
  const txid=chain.addTx(tx),hex=tx.toHex();
  const bindings=outs.map((o,vout)=>o.shadowByte===null?null:makeReceiptV5({txid,vout,value:o.value,hex,...outputs[vout]},o.shadowByte,net));
  return {txid,bindings,tx};
}
function signed(manifest:Link['manifest'],bindings:(Receipt|null)[],owners:number[]):Link {
  return {manifest,bindings,auth:owners.map(n=>({key:shadow(n).public_key,signature:shadowSign(seed(n),manifest,CONTEXT,TEST_ALG)}))};
}
test('pinned Type B receipts, real recipient bindings and joint DAG authorization',async()=>{
  assert.equal(TEST_ALG,'SLH-DSA-SHA2-128f');
  const chain=new FakeChain();
  const a=fund(chain,11,100,net,1),b=fund(chain,12,100,net,2),z=fund(chain,13,50,net,3),u=fund(chain,14,80,net,4);
  chain.mine(2);
  const ra=await publishAndStamp(chain,makeReceiptV5(a,21,net),2);
  const rb=await publishAndStamp(chain,makeReceiptV5(b,22,net),2);
  const ru=await publishAndStamp(chain,makeReceiptV5(u,23,net),2);
  const cutoff=chain.tip;
  const p={...policy(cutoff,net),minConfirmations:2,minAnchorDepth:2,maxDepth:16};
  const authorities=[shadow(61).key_id];
  function zero(outpoint:string,value:number,reason:string,authority=61):RootEntry {
    const statement:ZeroStatement={domain:ZERO_CONTEXT,scope:policyScope(p),outpoint,value,reason,authority:shadow(authority).public_key};
    return {outpoint,kind:'zero',statement,signature:shadowSign(seed(authority),statement,ZERO_CONTEXT,TEST_ALG)};
  }
  const cat:RootEntry[]=[{outpoint:op(a.txid),kind:'receipt',receipt:ra,candidates:[]},
    {outpoint:op(b.txid),kind:'receipt',receipt:rb,candidates:[]},
    zero(op(z.txid),50,'explicit synthetic local policy exclusion')];
  const pin=catalogDigest(cat);
  const snap=()=>new Snapshot(chain.tip,chain.roots);
  const links=new Map<string,Link>();
  const open=(opts:{roots?:RootEntry[];pin?:string;headers?:Snapshot;links?:Map<string,Link>;records?:typeof chain.txs;policy?:typeof p;authorities?:string[];alternatives?:Map<string,Link[]>;local?:LocalEvidence}={})=>
    new Dag(opts.headers??snap(),opts.policy??p,opts.roots??cat,opts.pin??pin,opts.records??chain.txs,opts.links??links,opts.authorities??authorities,{peerAlternatives:opts.alternatives,local:opts.local});
  const base=open();
  confirmed(await base.resolve(op(a.txid)),100,0);
  confirmed(await base.resolve(op(b.txid)),100,0);
  confirmed(await base.resolve(op(z.txid)),0,0);
  const exposed=await base.resolve(op(a.txid));
  if(exposed.kind==='positive')exposed.standing=0;
  confirmed(await base.resolve(op(a.txid)),100,0);
  assert.equal((await base.resolve(op('ff'.repeat(32)))).kind,'unknown');
  assert.throws(()=>open({roots:cat.slice(0,2)}),/catalog commitment/);
  const badRoot=clone(cat);
  if(badRoot[0].kind==='receipt') badRoot[0].receipt.qproof_signature='AA';
  assert.equal((await open({roots:badRoot,pin:catalogDigest(badRoot)}).resolve(op(a.txid))).kind,'invalid');
  const late=await publishAndStamp(chain,makeReceiptV5(a,29,net),2);
  const competing=clone(cat);
  if(competing[0].kind==='receipt')competing[0].candidates=[late];
  confirmed(await open({roots:competing,pin:catalogDigest(competing)}).resolve(op(a.txid)),100,0);
  const unanchored=clone(cat);
  if(unanchored[0].kind==='receipt')delete unanchored[0].receipt.anchor;
  assert.equal((await open({roots:unanchored,pin:catalogDigest(unanchored)}).resolve(op(a.txid))).kind,'unknown');
  const wrong=clone(competing);
  if(wrong[0].kind==='receipt'){wrong[0].receipt=late;wrong[0].candidates=[ra];}
  assert.equal((await open({roots:wrong,pin:catalogDigest(wrong)}).resolve(op(a.txid))).kind,'invalid');

  const t1=spend(chain,[a,b,z],[{value:100,keyByte:31,shadowByte:41},{value:100,keyByte:32,shadowByte:42},{value:40,keyByte:33,shadowByte:null}]);
  chain.mine(2);
  const prep=open();const m1=(await prep.expected(t1.txid,t1.bindings)).manifest;
  assert.equal(m1.scope,base.scope);assert.deepEqual(m1.outputs.map(o=>o.standing),[100,100,0]);assert.equal(m1.fee,10);assert.equal(m1.burn,0);
  links.set(t1.txid,signed(m1,t1.bindings,[21,22]));
  const first=open();confirmed(await first.resolve(op(t1.txid)),100,1);confirmed(await first.resolve(op(t1.txid,1)),100,1);confirmed(await first.resolve(op(t1.txid,2)),0,1);

  const t2=spend(chain,[{txid:t1.txid,vout:0},{txid:t1.txid,vout:1},{txid:t1.txid,vout:2}],
    [{value:195,keyByte:34,shadowByte:43},{value:40,keyByte:35,shadowByte:44}]);
  chain.mine(2);
  const m2=(await open().expected(t2.txid,t2.bindings)).manifest;
  assert.deepEqual(m2.outputs.map(o=>o.standing),[195,5]);assert.equal(m2.burn,0);
  links.set(t2.txid,signed(m2,t2.bindings,[41,42]));
  const view2=open();confirmed(await view2.resolve(op(t2.txid)),195,2);confirmed(await view2.resolve(op(t2.txid,1)),5,2);
  assert.notEqual(view2.view,first.view);assert.equal(view2.scope,first.scope);

  const t3=spend(chain,[{txid:t2.txid,vout:0},{txid:t2.txid,vout:1}],[{value:190,keyByte:36,shadowByte:45}]);
  chain.mine(2);
  const m3=(await open().expected(t3.txid,t3.bindings)).manifest;
  assert.equal(m3.fee,45);assert.equal(m3.burn,10);
  links.set(t3.txid,signed(m3,t3.bindings,[43,44]));
  const good=open();confirmed(await good.resolve(op(t3.txid)),190,3);
  assert.deepEqual(good.metrics(),{verifiedLinks:3,memoizedOutpoints:9});
  confirmed(await good.resolve(op(t1.txid,1)),100,1);
  confirmed(await good.resolve(op(t2.txid,1)),5,2);
  assert.deepEqual(good.metrics(),{verifiedLinks:3,memoizedOutpoints:9});

  const omitted=new Map(links);omitted.delete(t1.txid);
  assert.equal((await open({links:omitted}).resolve(op(t3.txid))).kind,'unknown');
  const dropZero=cat.filter(e=>e.outpoint!==op(z.txid));
  assert.equal((await open({roots:dropZero,pin:catalogDigest(dropZero)}).resolve(op(t1.txid))).kind,'unknown');
  const noSign=new Map(links);noSign.set(t1.txid,{...clone(links.get(t1.txid)!),auth:links.get(t1.txid)!.auth.slice(0,1)});
  assert.equal((await open({links:noSign}).resolve(op(t3.txid))).kind,'invalid');
  const wrongBinding=new Map(links);const lb=clone(links.get(t1.txid)!);lb.bindings[0]=lb.bindings[1];wrongBinding.set(t1.txid,lb);
  assert.equal((await open({links:wrongBinding}).resolve(op(t1.txid))).kind,'invalid');
  const noBinding=new Map(links);const nb=clone(links.get(t1.txid)!);nb.bindings[0]=null;noBinding.set(t1.txid,nb);
  assert.equal((await open({links:noBinding}).resolve(op(t1.txid))).kind,'unknown');
  const badSig=new Map(links);const bs=clone(links.get(t1.txid)!);bs.auth[0].signature='AA';badSig.set(t1.txid,bs);
  assert.equal((await open({links:badSig}).resolve(op(t1.txid))).kind,'invalid');
  const altered=new Map(links);const al=clone(links.get(t2.txid)!);al.manifest.inputs[0].proof='ff'.repeat(32);altered.set(t2.txid,al);
  assert.equal((await open({links:altered}).resolve(op(t2.txid))).kind,'invalid');
  assert.equal((await open({policy:{...p,maxDepth:1}}).resolve(op(t3.txid))).kind,'invalid');
  const overlap=[...cat,zero(op(t1.txid),100,'synthetic conflict')];
  assert.equal((await open({roots:overlap,pin:catalogDigest(overlap)}).resolve(op(t1.txid))).kind,'invalid');
  const fork=new Map(chain.roots);fork.set(chain.txs.get(t2.txid)!.inclusion!.height,new Uint8Array(32).fill(222));
  const reorg=open({headers:new Snapshot(chain.tip,fork)});
  assert.notEqual(reorg.view,good.view);assert.equal(reorg.scope,good.scope);
  assert.equal((await reorg.resolve(op(t3.txid))).kind,'unknown');
  confirmed(await good.resolve(op(t3.txid)),190,3);
  const stale=new Map(chain.txs);const badTx=clone(stale.get(t1.txid)!);badTx.hex=t2.tx.toHex();stale.set(t1.txid,badTx);
  assert.equal((await open({records:stale}).resolve(op(t3.txid))).kind,'invalid');
  const proofMutation=new Map(chain.txs);const pr=clone(proofMutation.get(t1.txid)!);pr.inclusion!.pos=1;proofMutation.set(t1.txid,pr);
  assert.equal((await open({records:proofMutation}).resolve(op(t3.txid))).kind,'unknown');
  chain.mine(2);const extended=open();assert.equal(extended.scope,good.scope);assert.notEqual(extended.view,good.view);
  confirmed(await extended.resolve(op(t3.txid)),190,3);
  // QPROOF-05: unrelated independently accepted root and custody branch.
  const extraRoot:RootEntry={outpoint:op(u.txid),kind:'receipt',receipt:ru,candidates:[]};
  const expanded=[...cat,extraRoot];
  const expandedPin=catalogDigest(expanded);
  const other=spend(chain,[u],[{value:75,keyByte:52,shadowByte:53}]);chain.mine(2);
  const expandedLinks=new Map(links);
  const otherManifest=(await open({roots:expanded,pin:expandedPin,links:expandedLinks}).expected(other.txid,other.bindings)).manifest;
  expandedLinks.set(other.txid,signed(otherManifest,other.bindings,[23]));
  const full=open({roots:expanded,pin:expandedPin,links:expandedLinks});
  confirmed(await full.resolve(op(other.txid)),75,1);
  const fullTarget=await full.resolve(op(t3.txid)),oldTarget=await good.resolve(op(t3.txid));
  assert.deepEqual(fullTarget,oldTarget);
  assert.equal(full.scope,good.scope);assert.notEqual(full.view,good.view);
  assert.notEqual(catalogDigest(expanded),pin);
  assert.throws(()=>open({roots:expanded,pin}),/catalog commitment/);
  const sparse=await full.project(op(t3.txid));
  assert.equal(sparse.roots.length,3);assert.equal(sparse.records.length,6);assert.equal(sparse.links.length,3);
  assert.equal(catalogDigest(sparse.roots),pin);
  // Pin chosen by receiver independently. Never adopt the peer's claimed pin.
  const receiver=open({roots:sparse.roots,pin,records:new Map(sparse.records),links:new Map(sparse.links)});
  assert.deepEqual(await receiver.resolve(op(t3.txid)),fullTarget);
  assert.equal(receiver.scope,full.scope);assert.notEqual(receiver.view,full.view);
  const largerBounds=open({roots:sparse.roots,pin,records:new Map(sparse.records),links:new Map(sparse.links),policy:{...p,maxDepth:32,maxWork:8192}});
  assert.equal(largerBounds.scope,receiver.scope);
  assert.deepEqual(await largerBounds.resolve(op(t3.txid)),fullTarget);
  const reordered=open({roots:[...expanded].reverse(),pin:expandedPin,links:expandedLinks});
  assert.deepEqual(await reordered.resolve(op(t3.txid)),fullTarget);
  // Relevant candidates are replayed, but a later losing candidate does not change the accepted signed receipt ID.
  assert.deepEqual(await open({roots:competing,pin:catalogDigest(competing)}).resolve(op(t3.txid)),fullTarget);
  const anchorHint=clone(cat);
  if(anchorHint[0].kind==='receipt')anchorHint[0].receipt.anchor!.bitcoin_block_height=999;
  assert.deepEqual(await open({roots:anchorHint,pin:catalogDigest(anchorHint)}).resolve(op(t3.txid)),fullTarget);
  // Same receipt bytes are insufficient if timestamp or confirmation becomes unavailable.
  assert.equal((await open({roots:unanchored,pin:catalogDigest(unanchored)}).resolve(op(t3.txid))).kind,'unknown');
  assert.equal((await open({roots:wrong,pin:catalogDigest(wrong)}).resolve(op(t3.txid))).kind,'invalid');
  const zeroChanged=cat.map(e=>e.outpoint===op(z.txid)?zero(op(z.txid),50,'different explicit local statement'):e);
  confirmed(await open({roots:zeroChanged,pin:catalogDigest(zeroChanged)}).resolve(op(z.txid)),0,0);
  assert.equal((await open({roots:zeroChanged,pin:catalogDigest(zeroChanged)}).resolve(op(t3.txid))).kind,'invalid');
  const untrusted=cat.map(e=>e.outpoint===op(z.txid)?zero(op(z.txid),50,'explicit synthetic local policy exclusion',62):e);
  assert.equal((await open({roots:untrusted,pin:catalogDigest(untrusted)}).resolve(op(z.txid))).kind,'invalid');
  const alternate=open({roots:untrusted,pin:catalogDigest(untrusted),authorities:[...authorities,shadow(62).key_id]});
  confirmed(await alternate.resolve(op(z.txid)),0,0);
  assert.equal((await alternate.resolve(op(t3.txid))).kind,'invalid');
  const mutatedZero=clone(cat);
  if(mutatedZero[2].kind==='zero')mutatedZero[2].statement.reason='unsigned alteration';
  assert.equal((await open({roots:mutatedZero,pin:catalogDigest(mutatedZero)}).resolve(op(z.txid))).kind,'invalid');
  const missingProjected=new Map(sparse.records);missingProjected.delete(b.txid);
  assert.equal((await open({roots:sparse.roots,pin,records:missingProjected,links:new Map(sparse.links)}).resolve(op(t3.txid))).kind,'unknown');
  const badScope=open({roots:sparse.roots,pin,records:new Map(sparse.records),links:new Map(sparse.links),policy:{...p,minAnchorDepth:1}});
  assert.notEqual(badScope.scope,receiver.scope);
  assert.equal((await badScope.resolve(op(t3.txid))).kind,'invalid');
  const bytes=(x:unknown)=>Buffer.byteLength(canonical(x),'utf8');
  const fullBytes=bytes({roots:expanded,records:[...chain.txs],links:[...expandedLinks],alternatives:[]});
  const sparseBytes=bytes(sparse);
  assert.ok(sparseBytes<fullBytes);
  const measurement={full:{roots:expanded.length,records:chain.txs.size,links:expandedLinks.size,bytes:fullBytes},
    sparse:{roots:sparse.roots.length,records:sparse.records.length,links:sparse.links.length,bytes:sparseBytes},
    reduction_bytes:fullBytes-sparseBytes,proof_id_chars:receiver.scope.length};
  // QPROOF-06: a rival joint manifest genuinely signed by both input owners,
  // with a different valid recipient binding for the identical Bitcoin output.
  const priv=seed(31),pubkey=publicKeyOf(priv),payment=bitcoin.payments.p2wpkh({pubkey,network:bitcoinParams(net)});
  const alternativeBinding=makeReceiptV5({txid:t1.txid,vout:0,value:100,hex:t1.tx.toHex(),priv,pubkey,payment},46,net);
  const altBindings=[alternativeBinding,t1.bindings[1],null];
  const altManifest=(await open().expected(t1.txid,altBindings)).manifest;
  const alt=signed(altManifest,altBindings,[21,22]);
  const primary=links.get(t1.txid)!;
  assert.notEqual(canonical(alt.manifest),canonical(primary.manifest));
  const rivalOnly=new Map(links);rivalOnly.set(t1.txid,alt);
  const solo=await open({links:rivalOnly}).resolve(op(t1.txid));
  confirmed(solo,100,1);
  if(solo.kind==='positive')assert.equal(solo.key,shadow(46).key_id);
  const observed=new Map([[t1.txid,[alt]]]);
  const local=(records:Map<string,TxRecord>,alternatives:Map<string,Link[]>):LocalEvidence=>
    ({records,alternatives,pin:conflictDigest(records,alternatives)});
  const both=open({alternatives:observed});
  const conflict=await both.resolve(op(t1.txid));assert.equal(conflict.kind,'invalid');
  if(conflict.kind==='invalid')assert.match(conflict.reason,/equivocation/);
  assert.equal((await both.resolve(op(t3.txid))).kind,'invalid');
  assert.equal((await open({links:rivalOnly,alternatives:new Map([[t1.txid,[primary]]])}).resolve(op(t1.txid))).kind,'invalid');
  assert.equal((await open({local:local(new Map(),observed)}).resolve(op(t3.txid))).kind,'invalid');
  const localPin=local(new Map(),observed);
  assert.throws(()=>open({local:{...localPin,pin:'0'.repeat(96)}}),/commitment mismatch/);
  // Duplicate statement and a partial / invalid alternative cannot establish
  // fully authorized equivocation; their checks still consume work.
  const partial={...clone(alt),auth:alt.auth.slice(0,1)};
  const invalidAlt=clone(alt);invalidAlt.auth[1].signature='AA';
  const junk=new Map([[t1.txid,[primary,partial,invalidAlt]]]);
  const withJunk=open({alternatives:junk});
  confirmed(await withJunk.resolve(op(t3.txid)),190,3);
  assert.equal(withJunk.workMetrics().counts.alternative,3);
  assert.throws(()=>open({alternatives:new Map([[t1.txid,Array(9).fill(alt)]])}),/alternative count/);

  const measured=open();
  confirmed(await measured.resolve(op(t3.txid)),190,3);
  const work=measured.workMetrics();
  const exact=open({policy:{...p,maxWork:work.used}});
  confirmed(await exact.resolve(op(t3.txid)),190,3);
  assert.equal(exact.workMetrics().remaining,0);
  const low=open({policy:{...p,maxWork:work.used-1}});
  const limited=await low.resolve(op(t3.txid));assert.equal(limited.kind,'unknown');
  if(limited.kind==='unknown')assert.match(limited.reason,/budget/);
  assert.equal(low.workMetrics().exhausted,true);
  assert.equal((await low.resolve(op(t1.txid))).kind,'unknown');
  assert.ok(low.workMetrics().used<=work.used-1);
  const candidateWork=withJunk.workMetrics();
  const lowRival=open({alternatives:junk,policy:{...p,maxWork:candidateWork.used-1}});
  assert.equal((await lowRival.resolve(op(t3.txid))).kind,'unknown');
  assert.equal(lowRival.workMetrics().exhausted,true);
  const concurrent=open();
  const [one,two]=await Promise.all([concurrent.resolve(op(t3.txid)),concurrent.resolve(op(t3.txid))]);
  confirmed(one,190,3);assert.equal(two.kind,'unknown');
  const moreCandidates=open({roots:competing,pin:catalogDigest(competing)});
  confirmed(await moreCandidates.resolve(op(t3.txid)),190,3);
  assert.equal(moreCandidates.workMetrics().counts.receipt,work.counts.receipt+1);
  assert.equal(moreCandidates.workMetrics().counts.anchor,work.counts.anchor+1);

  // Canonical transport and independently supplied conflict evidence.
  const wire=encodeBundle(sparse),decoded=decodeBundle(wire);
  assert.equal(canonical(decoded),canonical(sparse));
  const fromWire=(bundle:Bundle,evidence?:LocalEvidence)=>open({roots:bundle.roots,pin,
    records:new Map(bundle.records),links:new Map(bundle.links),alternatives:new Map(bundle.alternatives),local:evidence});
  confirmed(await fromWire(decoded).resolve(op(t3.txid)),190,3);
  assert.equal((await fromWire(decoded,local(new Map(),observed)).resolve(op(t3.txid))).kind,'invalid');
  const withRival:Bundle={...decoded,alternatives:[[t1.txid,[alt]]]};
  const rivalRoundtrip=decodeBundle(encodeBundle(withRival));
  assert.equal((await fromWire(rivalRoundtrip).resolve(op(t3.txid))).kind,'invalid');
  const raw=(x:unknown)=>Buffer.from(canonical(x),'utf8');
  const object={version:'qproofvm-bundle-v2',...sparse};
  let transportRejections=0;
  const rejected=(b:Uint8Array)=>{assert.throws(()=>decodeBundle(b));transportRejections++;};
  rejected(new Uint8Array(MAX_BUNDLE_BYTES+1));
  rejected(Uint8Array.of(0xff,0xfe));
  rejected(Buffer.concat([Buffer.from(' '),wire]));
  rejected(Buffer.from('{"version":"qproofvm-bundle-v2",'+wire.toString().slice(1)));
  rejected(raw({...object,version:'unknown'}));
  rejected(raw({...object,extra:true}));
  rejected(raw({...object,roots:[...sparse.roots,sparse.roots[0]]}));
  rejected(raw({...object,records:[...sparse.records,sparse.records[0]]}));
  rejected(raw({...object,links:[...sparse.links,sparse.links[0]]}));
  rejected(raw({...object,alternatives:[[t1.txid,[alt]],[t1.txid,[primary]]]}));
  rejected(raw({...object,alternatives:[[t1.txid,Array(9).fill(alt)]]}));
  rejected(raw({...object,links:[[t1.txid,{...primary,auth:[{key:7,signature:'AA'}]}]]}));
  const malformedWire=clone(object);(malformedWire.links[0][1].manifest.outputs[0] as any).standing='100';
  rejected(raw(malformedWire));
  rejected(raw({...object,records:[[t1.txid,{hex:'00',inclusion:{height:-1,pos:0,branch:[]}}]]}));
  const tamperedWire=clone(sparse);tamperedWire.links[0][1].auth[0].signature='AA';
  assert.equal((await fromWire(decodeBundle(encodeBundle(tamperedWire))).resolve(op(t3.txid))).kind,'invalid');
  // The fake chain can include inconsistent spends; our local preflight flags
  // observed conflicts. This is not an alternative to full Bitcoin validation.
  const double=spend(chain,[a],[{value:90,keyByte:50,shadowByte:51}]);chain.mine(2);
  assert.equal((await open().resolve(op(t1.txid))).kind,'invalid');
  assert.equal((await open().resolve(op(double.txid))).kind,'invalid');
  // Negative control: local omission of the inconsistent fake-chain spend hides the conflict.
  // Portability requires independent consensus validation / agreement on relevant conflicts.
  const hiddenConflict=open({roots:sparse.roots,pin,records:new Map(sparse.records),links:new Map(sparse.links)});
  confirmed(await hiddenConflict.resolve(op(t3.txid)),190,3);
  const localSpend=local(new Map([[double.txid,chain.txs.get(double.txid)!]]),new Map());
  assert.equal((await fromWire(decoded,localSpend).resolve(op(t3.txid))).kind,'invalid');
  console.log(JSON.stringify({status:'PASS_BOUNDED_EVIDENCE',algorithm:TEST_ALG,root_format:ra.claim.format,
    first_standing:[100,100,0],second_standing:[195,5],third_standing:[190],burn:10,
    receipt_fingerprint_chars:receiptDigest(ra).length,link_depth:3,cache:good.metrics(),projection:measurement,work,candidateWork,wire_bytes:wire.length,transportRejections,observed_equivocation_rejected:true,local_conflict_preserved:true,real_bitcoin_consensus:false}));
});
