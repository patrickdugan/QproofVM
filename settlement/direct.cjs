"use strict";

async function directFixture(upstreamFile,funding,sealVout,chainId,kit,hash,sealScript,witness,redirectScript){
  const fs=require("node:fs"),crypto=require("node:crypto");
  const previous=require("../qpvm/test.cjs"),{createProtocol}=require("../qpvm/protocol.cjs"),{createEnrollmentAdapter}=require("../qpvm/enrollment.cjs");
  const raw=fs.readFileSync(upstreamFile),blob=crypto.createHash("sha1").update("blob "+raw.length+"\0").update(raw).digest("hex");
  if(blob!=="e1f2b963f4f2497b9db97cd1c4bed5f394ed8434")throw Error("wrong upstream fixture");
  const b=previous.loadPinnedBundle(raw.toString("utf8"));
  let captured;
  await previous.run(b,(h,v)=>{
    const p=createProtocol(h,v);
    return {...p,verifyEvidence(...args){const r=p.verifyEvidence(...args);if(!captured&&r.status==="VALID_EVIDENCE")captured={p,args};return r}};
  },createEnrollmentAdapter);
  if(!captured)throw Error("missing cryptographic fixture");
  const {p,args}=captured,[original,,standing,,, ,trace]=args;
  const scheme=b.Sf["SLH-DSA-SHA2-128f"],keys=scheme.keygen(Uint8Array.from({length:32},(_,i)=>i+1));
  try {
    if(b.fy(Uint8Array.of(...scheme.prefix,...keys.publicKey))!==original.enrollment.public_key)throw Error("wrong fixture key");
    const sign=(v,c)=>b.fy(scheme.sign(b.Ye(b.ct(v)),keys.secretKey,b.Ye(c)));
    // Explicit test-only split namespace: upstream enrollment remains synthetic signet;
    // the execution chain_id and genesis seal are real isolated regtest data.
    // A production chain/identity compatibility policy is still required.
    const manifest={...original,nonce:"42".repeat(32),chain_id:chainId,genesis_seal:{txid:funding,vout:sealVout},seal_script:sealScript};
    const prior={epoch:0,seal:manifest.genesis_seal,state_root:manifest.initial_state_root};
    const blank={version:2,inputs:[{...prior.seal,script:"",sequence:0xfffffffe}],outputs:[{value:90000,script:sealScript},{value:0,script:p.TAG+p.ZERO}],locktime:0};
    const statement={version:1,network:manifest.network,chain_id:chainId,manifest_hash:p.manifestHash(manifest),role:"operator",epoch:1,parent:prior.seal,previous_state_root:prior.state_root,next_state_root:p.stateRoot(trace.at(-1)),trace_root:p.tree(trace).root,intent_hash:p.intent(p.parse(p.encodeTx(blank))),successor_vout:0};
    const ms=sign(manifest,p.C.manifest),sig=sign(statement,p.C.transition);
    const anchored=p.parse(p.encodeTx(blank,p.anchor(statement,sig)));
    const t={...prior.seal,outputs:anchored.outputs,sequence:anchored.inputs[0].sequence,locktime:anchored.locktime,witness};
    const honest=kit.transaction(t),redirected=kit.transaction({...t,outputs:[{...t.outputs[0],script:redirectScript},t.outputs[1]]});
    const h=p.verifyEvidence(manifest,ms,standing,statement,sig,honest.hex,trace,prior);
    const r=p.verifyEvidence(manifest,ms,standing,statement,sig,redirected.hex,trace,prior);
    if(h.status!=="VALID_EVIDENCE"||r.status!=="INVALID_EVIDENCE")throw Error("overlay bridge did not distinguish payouts");
    const hp=p.parse(honest.hex),rp=p.parse(redirected.hex);
    if(JSON.stringify(hp.witness)!==JSON.stringify(rp.witness)||JSON.stringify(hp.inputs)!==JSON.stringify(rp.inputs)||hp.outputs[1].script!==rp.outputs[1].script||hp.outputs[0].value!==rp.outputs[0].value||hp.outputs[0].script===rp.outputs[0].script)throw Error("bridge pair differs beyond payout script");
    return {honest,redirected,manifest_hash:p.manifestHash(manifest),statement_hash:p.objectHash("QPVM/STATEMENT/v1",statement),overlay:{honest:h.status,redirected:r.status,reason:r.reason},enrollment_namespace:"synthetic signet",execution_chain:"isolated regtest",chain_id:chainId};
  } finally {keys.secretKey.fill(0)}
}

module.exports={directFixture};
