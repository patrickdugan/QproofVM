#!/usr/bin/env python3
"""Instrument disposable Q07 sources. Historical repo files stay byte-identical."""
import pathlib,sys
root=pathlib.Path(sys.argv[1])
core=pathlib.Path(sys.argv[2])
def edit(name,changes):
    src=(root/'research/qproof-07'/name).read_text()
    for a,b in changes:
        if src.count(a)!=1:raise ValueError('missing exact anchor: '+a[:90])
        src=src.replace(a,b)
    (core/name).write_text(src)
edit('regtest.ts',[
("import { canonical } from './src/canonical';","import { canonical } from './src/canonical';\nimport { slhVerify, ownerVerify, nativeHash } from './primitive-profile';"),
("""export const hash = (tag: string, x: unknown) =>
  createHash('sha384')
    .update(NS + tag + '\\0' + canonical(x))
    .digest('hex');
const sha = (b: Uint8Array) => createHash('sha256').update(b).digest();""",
"""export const hash = (tag: string, x: unknown) => {
  const text=NS+tag+'\\0'+canonical(x);nativeHash('sha384',Buffer.byteLength(text));
  return createHash('sha384').update(text).digest('hex');
};
const sha = (b: Uint8Array) => {nativeHash('sha256',b.length);return createHash('sha256').update(b).digest();};"""),
("export const keyId = (k: string) => 'key_' + createHash('sha384').update(derKey(k)).digest('hex');",
 "export const keyId = (k: string) => {const der=derKey(k);nativeHash('sha384',der.length);return 'key_'+createHash('sha384').update(der).digest('hex');};"),
("const valid = slh.verify(sig, Buffer.from(canonical(value)), raw, { context: Buffer.from(context) });",
 "const valid = slhVerify(()=>slh.verify(sig, Buffer.from(canonical(value)), raw, { context: Buffer.from(context) }));"),
("const pkh = createHash('ripemd160').update(sha(pub)).digest('hex');",
 "nativeHash('ripemd160',32);const pkh = createHash('ripemd160').update(sha(pub)).digest('hex');"),
("const valid = verify('sha256', sha(payload), { key, dsaEncoding: 'ieee-p1363' }, sig);",
 "const valid = ownerVerify(()=>verify('sha256', sha(payload), { key, dsaEncoding: 'ieee-p1363' }, sig));")
])
edit('campaign.ts',[
("import { decodeBundle, encodeBundle, MAX_BUNDLE_BYTES } from './transport';",
 "import { decodeBundle, encodeBundle, MAX_BUNDLE_BYTES } from './transport';\nimport { install, start, finish } from './primitive-profile';"),
("  const costs = [];",
 """  await install();
  const primitiveProfiles=[];
  for(const [label,data] of [['baseline',bundle],['adversarial',junk]] as const){
    const encoded=encodeBundle(data);
    start();
    const receiver=open(decodeBundle(encoded),{chain:new Chain(A.s,A.pin,live)});
    const verdict=await receiver.current(target);
    const profile=finish();
    assert('standing' in verdict&&verdict.standing.proof===proof);
    const work=receiver.metrics();
    assert.equal(profile.slh_calls,work.counts.receipt+work.counts.shadow);
    assert.equal(profile.owner_ecdsa_calls,work.counts.receipt);
    assert(profile.slh_sha256_blocks>profile.slh_calls*1000);
    primitiveProfiles.push({label,profile,work:work.used,standing:verdict.standing.standing});
  }
  const costs = [];"""),
("    sparse_bytes: encodeBundle(sparse).length,","    sparse_bytes: encodeBundle(sparse).length,\n    primitiveProfiles,")
])
(core/'primitive-profile.ts').write_bytes((root/'research/qproof-09/primitive-profile.ts').read_bytes())
