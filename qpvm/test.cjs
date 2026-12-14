"use strict";

function loadPinnedBundle(source,Encoder=TextEncoder,Decoder=TextDecoder) {
  // Research harness only. These names are tied to the exact pinned upstream bundle.
  // The production adapter accepts the stable TypeScript exports from core/src/index.ts.
  const end=source.lastIndexOf("export{");if(end<0)throw Error("missing bundle export");
  const b=new Function("TextEncoder","TextDecoder",source.slice(0,end)+"\nreturn {Sf,fy,Sn,ct,Ye,Q,rr,xo,Re,gt,Mr,sl,Cy,By,kr,Xr,Mo,Me,Di,xl,Pn,yl,If,Buffer:vn.Buffer};")(Encoder,Decoder);
  return {...b,api:{sha256:b.Q,shadowVerify:b.xo,keyAlgorithm:b.If,verifyReceiptSignatures:b.Xr,verifyAnchor:b.Di,rootStanding:b.xl,defaultPolicy:b.Pn,confirmations:b.yl}};
}

async function run(b,createProtocol,createEnrollmentAdapter) {
  const p=createProtocol(b.Q,b.xo),ad=createEnrollmentAdapter(b.api);
  let checks=0;const groups={};
  let group="setup";
  function ok(c,msg){if(!c)throw Error(group+": "+msg);checks++;groups[group]=(groups[group]||0)+1}
  const throws=(fn)=>{try{fn();return false}catch{return true}};
  const hex=x=>b.Buffer.from(x).toString("hex");
  const b64=x=>b.Buffer.from(x).toString("base64");
  const clone=x=>JSON.parse(JSON.stringify(x));
  const a=b.Sf["SLH-DSA-SHA2-128f"];
  // Public synthetic fixture derivation, never a production wallet or secret.
  function signer(n) {
    const k=a.keygen(Uint8Array.from({length:32},(_,i)=>(n+i)&255));
    const pk=b.fy(Uint8Array.of(...a.prefix,...k.publicKey));
    return {pk,keyid:b.rr(pk),sign:(v,c)=>b.fy(a.sign(b.Ye(b.ct(v)),k.secretKey,b.Ye(c))),close:()=>k.secretKey.fill(0)};
  }
  const owner=signer(1),other=signer(91);
  try{
    group="upstream_signatures";
    const pub=b.Me("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    const payment=b.gt.p2wpkh({pubkey:pub,network:b.Mr("signet")});
    const funding=new b.Re();funding.addInput(new Uint8Array(32).fill(42),0);funding.addOutput(payment.output,100000n);
    const fundingHex=funding.toHex(),out={txid:funding.getId(),vout:0};
    // Deliberately public test scalar and nonce equal to 1, only to construct the
    // synthetic BIP-137 receipt. Never use this for actual wallet signatures.
    function receiptFor(w,salt){
      const claim={format:"qproof-output-v5",network:"signet",txid:out.txid,vout:0,address:payment.address,value_sats:100000,qproof_key:w.pk,issued_at:"2026-12-14T00:00:00Z",salt:salt.repeat(32)};
      const z=BigInt("0x"+hex(b.Cy(b.sl(claim)))),n=BigInt("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"),r=BigInt("0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
      let s=(z+r)%n,rec=0;if(s>n/2n){s=n-s;rec=1}
      const bitcoin_signature=b64(Uint8Array.of(39+rec,...b.Me(r.toString(16).padStart(64,"0")),...b.Me(s.toString(16).padStart(64,"0"))));
      const val={claim,bitcoin_signature};return {...val,qproof_signature:w.sign(val,b.By(claim))};
    }
    const receipt=receiptFor(owner,"12"),competitor=receiptFor(other,"34");
    const rs=b.Xr(receipt,fundingHex,"signet");
    ok(rs.ok,"v5 receipt signatures");ok(b.Xr(competitor,fundingHex,"signet").ok,"second receipt");
    ok(b.Sn(owner.pk).length===50,"SPKI DER");ok(b.Sn(receipt.qproof_signature).length===17088,"SLH size");
    ok(b.xo({claim:receipt.claim,bitcoin_signature:receipt.bitcoin_signature},receipt.qproof_signature,owner.pk,b.By(receipt.claim)),"receipt context");
    ok(!b.xo({claim:receipt.claim,bitcoin_signature:receipt.bitcoin_signature},receipt.qproof_signature,owner.pk,p.C.transition),"context separation");
    ok(!b.Xr(receipt,fundingHex,"testnet4").ok,"network separation");
    for(const field of ["value_sats","address","salt","txid","qproof_key","issued_at"]){
      const x=clone(receipt);x.claim[field]=({value_sats:99999,address:"tb1wrong",salt:"00".repeat(32),txid:"00".repeat(32),qproof_key:other.pk,issued_at:"2026-12-13T00:00:00Z"})[field];ok(!b.Xr(x,fundingHex,"signet").ok,"mutated claim "+field);
    }
    const badSig=receipt.qproof_signature[0]==="A"?"B":"A";
    ok(!b.Xr({...receipt,qproof_signature:badSig+receipt.qproof_signature.slice(1)},fundingHex,"signet").ok,"altered SLH");
    group="timestamp_standing";
    const headerMagic=b.Me("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294");
    const attTag=b.Me("0588960d73d71901");
    const anchorRoots=new Map(),fundingRoots=new Map([[90,Uint8Array.from(b.Me(out.txid)).reverse()]]);
    const headers=(roots,tip=130)=>({kind:"trusted",merkleRootAt:async h=>roots.get(h)??null,tipHeight:async()=>tip});
    const fh=headers(fundingRoots),ah=headers(anchorRoots);
    const finc={height:90,pos:0,branch:[]};
    function anchored(r,h){
      // Real detached OTS encoding and hash evaluation against synthetic roots.
      // The fixture does not claim any mined block or proof of work.
      const digest=b.Mo(b.kr(r));const d=b.Me(digest);
      if(h>=128)throw Error("fixture height");
      const proof=Uint8Array.of(...headerMagic,1,8,...d,8,0,...attTag,1,h);
      anchorRoots.set(h,b.Q(d));return {...r,anchor:{type:"opentimestamps",digest,proof:b64(proof),bitcoin_block_height:1}};
    }
    const root=anchored(receipt,100),earlier=anchored(competitor,99),later=anchored(competitor,102);
    ok(await b.yl(fundingHex,out.txid,finc,fh)===41,"funding Merkle inclusion");
    ok(await b.yl(fundingHex,out.txid,{...finc,height:91},fh)===0,"missing funding root");
    const ts=await b.Di(root,ah,6);ok(ts.ok&&ts.height===100,"OTS timestamp; ignores display hint "+JSON.stringify(ts));
    ok(!(await b.Di(root,headers(anchorRoots,103),6)).ok,"shallow timestamp");
    ok(!(await b.Di({...root,anchor:{...root.anchor,digest:"00".repeat(32)}},ah,6)).ok,"wrong digest");
    const sealScript="0020"+hex(b.Q(Uint8Array.of(0x51))); // synthetic OP_TRUE witness script, not collateral
    const manifest={version:1,network:"signet",chain_id:"ab".repeat(32),nonce:"01".repeat(32),enrollment:{outpoint:out,receipt_digest:rs.digest,public_key:owner.pk,key_id:owner.keyid,cutoff_height:110,anchor_cutoff_height:110,min_depth:6},genesis_seal:{txid:"33".repeat(32),vout:1},initial_state_root:p.stateRoot(13),seal_script:sealScript,program:[{op:"add",arg:250},{op:"xor",arg:17},{op:"add",arg:3}]};
    const none={receipts:[],complete:false};
    const standing=await ad.evaluate(manifest,root,fundingHex,finc,none,fh,ah);ok(standing.status==="standing","pinned enrollment "+JSON.stringify(standing));
    ok((await ad.evaluate(manifest,root,fundingHex,finc,{receipts:[earlier],complete:true},fh,ah)).status==="rejected","earlier competitor");
    ok((await ad.evaluate(manifest,root,fundingHex,finc,{receipts:[later],complete:true},fh,ah)).status==="standing","later competitor");
    ok((await ad.evaluate(manifest,root,fundingHex,finc,{receipts:[later,earlier],complete:true},fh,ah)).status==="rejected","conflict order A");
    ok((await ad.evaluate(manifest,root,fundingHex,finc,{receipts:[earlier,later],complete:true},fh,ah)).status==="rejected","conflict order B");
    ok((await ad.evaluate(manifest,receipt,fundingHex,finc,none,fh,ah)).status==="rejected","unanchored pinned receipt");
    ok((await ad.evaluate(manifest,root,fundingHex,finc,none,headers(fundingRoots,93),ah)).status==="rejected","shallow funding");
    ok((await ad.evaluate({...manifest,enrollment:{...manifest.enrollment,anchor_cutoff_height:99}},root,fundingHex,finc,none,fh,ah)).status==="rejected","anchor cutoff");
    ok((await ad.evaluate({...manifest,enrollment:{...manifest.enrollment,cutoff_height:89}},root,fundingHex,finc,none,fh,ah)).status==="rejected","funding cutoff");
    ok((await ad.evaluate({...manifest,enrollment:{...manifest.enrollment,receipt_digest:"00".repeat(64)}},root,fundingHex,finc,none,fh,ah)).status==="rejected","receipt pin");
    const otherManifest={...manifest,enrollment:{...manifest.enrollment,receipt_digest:b.kr(later),public_key:other.pk,key_id:other.keyid}};
    ok((await ad.evaluate(otherManifest,later,fundingHex,finc,none,fh,ah)).status==="standing","incomplete source admits competing key");
    ok((await ad.evaluate(otherManifest,later,fundingHex,finc,{receipts:[root],complete:true},fh,ah)).status==="rejected","honest earlier receipt prevents takeover");
    group="canonical_wire";
    ok(p.canonical(manifest)===b.ct(manifest),"canonical manifest matches upstream");
    const badArray=Array(1);badArray.extra=0;ok(throws(()=>p.canonical(badArray)),"decorated sparse array");
    ok(throws(()=>p.canonical({a:-0})),"negative zero");ok(throws(()=>p.canonical({a:1.5})),"float");
    ok(throws(()=>p.manifestHash({...manifest,unused:1})),"unknown field");
    ok(p.manifestHash(manifest)===p.manifestHash(Object.fromEntries(Object.entries(manifest).reverse())),"field order");
    const prior={epoch:0,seal:manifest.genesis_seal,state_root:manifest.initial_state_root};
    const manifestSig=owner.sign(manifest,p.C.manifest);
    const skeleton={version:2,inputs:[{...prior.seal,script:"",sequence:0xfffffffe}],outputs:[{value:90000,script:sealScript},{value:0,script:p.TAG+p.ZERO}],locktime:0};
    const blank=p.encodeTx(skeleton),t=p.parse(blank);
    const trace=p.traceFor(13,manifest.program),tr=p.tree(trace);
    const statement={version:1,network:manifest.network,chain_id:manifest.chain_id,manifest_hash:p.manifestHash(manifest),role:"operator",epoch:1,parent:prior.seal,previous_state_root:prior.state_root,next_state_root:p.stateRoot(trace.at(-1)),trace_root:tr.root,intent_hash:p.intent(t),successor_vout:0};
    ok(p.canonical(statement)===b.ct(statement),"canonical statement matches upstream");
    const sig=owner.sign(statement,p.C.transition),payload=p.anchor(statement,sig),raw=p.encodeTx(skeleton,payload),tx=p.parse(raw);
    ok(p.intent(tx)===statement.intent_hash,"normalized intent stable");
    ok(tx.txid===b.Re.fromHex(raw).getId(),"independent txid vs bitcoinjs");
    ok(raw===b.Re.fromHex(raw).toHex(),"independent wire bytes vs bitcoinjs");
    const witnessRaw=raw.slice(0,8)+"0001"+raw.slice(8,-8)+"010151"+raw.slice(-8);
    ok(p.parse(witnessRaw).txid===tx.txid&&b.Re.fromHex(witnessRaw).getId()===tx.txid,"SegWit txid stripping");
    ok(throws(()=>p.parse(raw+"00")),"trailing bytes");ok(throws(()=>p.parse(raw.slice(0,-2))),"truncation");
    ok(throws(()=>p.parse(raw.slice(0,8)+"fd0100"+raw.slice(10))),"nonminimal input count");
    ok(throws(()=>p.parse(raw.slice(0,8)+"0002"+raw.slice(10))),"unknown witness flag");
    const verify=(s=statement,sg=sig,r=raw,tt=trace,m=manifest,ms=manifestSig,st=standing,pr=prior)=>p.verifyEvidence(m,ms,st,s,sg,r,tt,pr);
    group="authorization";
    const valid=verify();ok(valid.status==="VALID_EVIDENCE","honest "+JSON.stringify(valid));
    ok(verify(statement,sig,witnessRaw).status==="VALID_EVIDENCE","witness excluded; evidence only");
    for(const [field,value] of Object.entries({version:2,network:"testnet4",chain_id:"ff".repeat(32),manifest_hash:"00".repeat(32),role:"challenger",epoch:2,parent:{txid:"aa".repeat(32),vout:0},previous_state_root:"00".repeat(32),next_state_root:"00".repeat(32),trace_root:"00".repeat(32),intent_hash:"00".repeat(32),successor_vout:1})){
      ok(verify({...statement,[field]:value}).status==="INVALID_EVIDENCE","statement "+field);
    }
    ok(verify(statement,manifestSig).status==="INVALID_EVIDENCE","manifest sig as transition");
    const wrongContext=owner.sign(statement,p.C.manifest);
    ok(verify(statement,wrongContext,p.encodeTx(skeleton,p.anchor(statement,wrongContext))).status==="INVALID_EVIDENCE","real wrong-context signature");
    ok(verify(statement,sig,raw,trace,{...manifest,nonce:"02".repeat(32)}).status==="INVALID_EVIDENCE","manifest mutation");
    ok(verify(statement,sig,raw,trace,manifest,manifestSig,{...standing,digest:"00".repeat(64)}).status==="INVALID_EVIDENCE","different standing");
    ok(verify(statement,sig,raw,trace,manifest,manifestSig,{...standing,cutoff_height:111}).status==="INVALID_EVIDENCE","changed policy");
    ok(verify(statement,sig,raw,trace,manifest,manifestSig,standing,{...prior,seal:{txid:"11".repeat(32),vout:1}}).status==="INVALID_EVIDENCE","different genesis seal");
    group="transaction_binding";
    const replacements=[
      {...skeleton,version:1},{...skeleton,locktime:1},{...skeleton,inputs:[{...skeleton.inputs[0],sequence:0xffffffff}]},
      {...skeleton,inputs:[{...skeleton.inputs[0],txid:"55".repeat(32)}]},{...skeleton,inputs:[{...skeleton.inputs[0],vout:2}]},
      {...skeleton,inputs:[{...skeleton.inputs[0],script:"51"}]},
      {...skeleton,outputs:[{...skeleton.outputs[0],value:89999},skeleton.outputs[1]]},
      {...skeleton,outputs:[{...skeleton.outputs[0],script:"0020"+"00".repeat(32)},skeleton.outputs[1]]}
    ];
    for(let i=0;i<replacements.length;i++)ok(verify(statement,sig,p.encodeTx(replacements[i],payload)).status==="INVALID_EVIDENCE","changed tx "+i);
    ok(verify(statement,sig,p.encodeTx(skeleton,"00".repeat(32))).status==="INVALID_EVIDENCE","changed anchor");
    group="trace_fraud";
    for(let len=1;len<=256;len++){
      const values=Array.from({length:len},(_,i)=>(i*19+len)&255),tree=p.tree(values);
      for(const i of new Set([0,Math.floor(len/2),len-1])){
        const o=tree.opening(i);ok(p.verifyOpening(tree.root,len,o),"opening "+len+":"+i);
        ok(!p.verifyOpening(tree.root,len,{...o,state:(o.state+1)&255}),"wrong state "+len+":"+i);
        if(o.branch.length){const wrong={...o,branch:o.branch.slice()};wrong.branch[0]="00".repeat(32);ok(!p.verifyOpening(tree.root,len,wrong),"wrong sibling");}
      }
    }
    for(let i=0;i<trace.length-1;i++)ok(!p.fraud(manifest.program,tr.root,tr.opening(i),tr.opening(i+1)),"honest adjacent");
    ok(!p.fraud(manifest.program,tr.root,tr.opening(0),tr.opening(2)),"nonadjacent");
    const corrupt=trace.slice();corrupt[1]=(corrupt[1]+1)&255;const ct=p.tree(corrupt);
    ok(p.fraud(manifest.program,ct.root,ct.opening(0),ct.opening(1)),"authenticated wrong step");
    ok(!p.fraud(manifest.program,ct.root,ct.opening(0),tr.opening(1)),"substituted opening");
    ok(p.endpointFraud(manifest.program,tr.root,tr.opening(0),p.stateRoot(14),"initial"),"endpoint fraud");
    ok(!p.endpointFraud(manifest.program,tr.root,tr.opening(1),p.stateRoot(14),"initial"),"wrong endpoint index");
    ok(!p.endpointFraud(manifest.program,tr.root,tr.opening(0),prior.state_root,"initial"),"honest endpoint");
    const corruptStatement={...statement,trace_root:ct.root},corruptSig=owner.sign(corruptStatement,p.C.transition),corruptRaw=p.encodeTx(skeleton,p.anchor(corruptStatement,corruptSig));
    ok(verify(corruptStatement,corruptSig,corruptRaw,corrupt).reason==="execution","signed and anchored invalid trace rejected");
    group="synthetic_confirmations";
    fundingRoots.set(120,Uint8Array.from(b.Me(tx.txid)).reverse());const inclusion={height:120,pos:0,branch:[]};
    ok((await ad.confirm(p,valid,raw,inclusion,fh,6)).status==="CONFIRMED_EVIDENCE","synthetic confirmed transition");
    ok((await ad.confirm(p,valid,raw,inclusion,headers(fundingRoots,123),6)).status==="UNKNOWN_CHAIN","shallow transition");
    ok((await ad.confirm(p,valid,raw,{...inclusion,height:121},fh,6)).status==="UNKNOWN_CHAIN","missing transition root");
    const replacedRoots=new Map(fundingRoots);replacedRoots.set(120,new Uint8Array(32));
    ok((await ad.confirm(p,valid,raw,inclusion,headers(replacedRoots),6)).status==="UNKNOWN_CHAIN","changed chain root");
    return {status:"PASS",checks,groups,upstream_commit:"415fe22f85de662fc7afa2a175ae870996ee83dc",upstream_bundle_blob:"e1f2b963f4f2497b9db97cd1c4bed5f394ed8434",receipt_digest:rs.digest,manifest_hash:p.manifestHash(manifest),transition_txid:tx.txid,signature_bytes:b.Sn(sig).length,transaction_stripped_bytes:raw.length/2,trace_openings_lengths:[1,256],limitations:["synthetic trusted headers, no proof of work or live network","no Bitcoin Core or Script execution","full replay, no optimistic payout enforcement","fixture uses pinned browser bundle internals"]};
  }finally{owner.close();other.close()}
}

module.exports={loadPinnedBundle,run};
if(require.main===module){
  const fs=require("node:fs"),crypto=require("node:crypto");
  const file=process.argv[2];if(!file)throw Error("usage: node qpvm/test.cjs /path/to/pinned/explorer/dist/receipt-verifier.js");
  const raw=fs.readFileSync(file),sha=crypto.createHash("sha1").update("blob "+raw.length+"\0").update(raw).digest("hex");
  if(sha!=="e1f2b963f4f2497b9db97cd1c4bed5f394ed8434")throw Error("wrong upstream bundle: "+sha);
  const p=require("./protocol.cjs"),a=require("./enrollment.cjs");
  run(loadPinnedBundle(raw.toString("utf8")),p.createProtocol,a.createEnrollmentAdapter).then(x=>console.log(JSON.stringify(x,null,2))).catch(e=>{console.error(e);process.exitCode=1});
}
