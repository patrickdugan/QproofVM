#!/usr/bin/env python3
"""Instrument a disposable copy of the pinned QPROOF-07 campaign."""
import pathlib,sys
base=pathlib.Path(sys.argv[1])
core=pathlib.Path(sys.argv[2])
src=(base/'research/qproof-07/campaign.ts').read_text()
def replace(a,b):
    global src
    if src.count(a)!=1: raise ValueError('baseline anchor mismatch: '+a[:70])
    src=src.replace(a,b)
replace("import { decodeBundle, encodeBundle, MAX_BUNDLE_BYTES } from './transport';",
        "import { decodeBundle, encodeBundle, MAX_BUNDLE_BYTES } from './transport';\nimport { studyCompact } from './compact-study';")
replace("  const costs = [];",
        """  const compactStudy = await studyCompact(bundle,junk,async data=>{
    const receiver=open(data,{chain:new Chain(A.s,A.pin,live)});
    return {verdict:await receiver.current(target),work:receiver.metrics().used};
  });
  const costs = [];""")
replace("    sparse_bytes: encodeBundle(sparse).length,",
        "    sparse_bytes: encodeBundle(sparse).length,\n    compactStudy,")
(core/'campaign-compact.ts').write_text(src)
for name in ['compact.ts','compact-study.ts']:
    (core/name).write_bytes((base/'research/qproof-08'/name).read_bytes())
