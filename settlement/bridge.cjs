"use strict";

async function runBridge(b,previous,createProtocol,createEnrollmentAdapter,kit) {
  let capture=null;
  const wrap=(hash,verify)=>{
    const p=createProtocol(hash,verify);
    return {...p,verifyEvidence(...args){
      const result=p.verifyEvidence(...args);
      if(!capture&&result.status==="VALID_EVIDENCE")capture={p,args};
      return result;
    }};
  };
  const priorResult=await previous.run(b,wrap,createEnrollmentAdapter);
  if(!capture)throw Error("missing honest fixture");
  const {p,args}=capture,[original,_,standing,oldStatement,_sig,oldRaw,trace,prior]=args;
  const a=b.Sf["SLH-DSA-SHA2-128f"],keys=a.keygen(Uint8Array.from({length:32},(_,i)=>i+1));
  const publicKey=b.fy(Uint8Array.of(...a.prefix,...keys.publicKey));
  if(publicKey!==original.enrollment.public_key)throw Error("fixture key mismatch");
  const sign=(v,c)=>b.fy(a.sign(b.Ye(b.ct(v)),keys.secretKey,b.Ye(c)));
  let checks=0;const ok=(v,msg)=>{if(!v)throw Error(msg);checks++};
  try {
    const pre=kit.bytes("11".repeat(32)),gate=kit.hashGate(b.Q(pre)),sealScript=kit.hex(kit.p2wsh(gate));
    const manifest={...original,nonce:"41".repeat(32),seal_script:sealScript};
    const manifestSig=sign(manifest,p.C.manifest);
    const old=p.parse(oldRaw),skeleton={...old,outputs:[{value:old.outputs[0].value,script:sealScript},old.outputs[1]]};
    const s={...oldStatement,manifest_hash:p.manifestHash(manifest),intent_hash:p.intent(p.parse(p.encodeTx(skeleton)))};
    const sig=sign(s,p.C.transition),payload=p.anchor(s,sig),anchored=p.parse(p.encodeTx(skeleton,payload));
    const spend={...prior.seal,outputs:anchored.outputs,sequence:anchored.inputs[0].sequence,locktime:anchored.locktime,witness:[pre,gate]};
    const honest=kit.transaction(spend),redirected=kit.transaction({...spend,outputs:[{...spend.outputs[0],script:kit.hex(kit.p2wsh(kit.bytes("51")))},spend.outputs[1]]});
    const verified=p.verifyEvidence(manifest,manifestSig,standing,s,sig,honest.hex,trace,prior);
    const rejected=p.verifyEvidence(manifest,manifestSig,standing,s,sig,redirected.hex,trace,prior);
    ok(verified.status==="VALID_EVIDENCE","honest PQ evidence");
    ok(rejected.status==="INVALID_EVIDENCE","redirected PQ evidence");
    ok(kit.checkP2WSH(kit.bytes(sealScript),spend.witness).ok,"shared P2WSH witness");
    ok(honest.txid!==redirected.txid,"different txids");
    ok(b.Re.fromHex(honest.hex).getId()===honest.txid,"honest bitcoinjs txid");
    ok(b.Re.fromHex(redirected.hex).getId()===redirected.txid,"redirected bitcoinjs txid");
    const h=p.parse(honest.hex),r=p.parse(redirected.hex);
    ok(JSON.stringify(h.witness)===JSON.stringify(r.witness),"identical serialized witness");
    ok(JSON.stringify(h.inputs)===JSON.stringify(r.inputs),"identical inputs");
    ok(h.outputs[1].script===r.outputs[1].script,"identical anchor");
    ok(h.outputs[0].value===r.outputs[0].value&&h.outputs[0].script!==r.outputs[0].script,"only payout script changed");
    ok(p.intent(h)===s.intent_hash&&p.intent(r)!==s.intent_hash,"explicit signed intent divergence");
    return {status:"PASS",checks,prior_fixture_checks:priorResult.checks,overlay:{honest:verified.status,redirected:rejected.status,reason:rejected.reason},reference_script:{honest:true,redirected:true},manifest_hash:p.manifestHash(manifest),honest,redirected,limitations:["real upstream SLH-DSA and Q-Proof fixture; synthetic chain/outpoint","P2WSH checked by restricted reference interpreter; no Core execution","two competing transactions, not simultaneous spends"]};
  } finally {keys.secretKey.fill(0)}
}

module.exports={runBridge};
if(require.main===module){
  const fs=require("node:fs"),crypto=require("node:crypto"),prev=require("../qpvm/test.cjs"),p=require("../qpvm/protocol.cjs"),a=require("../qpvm/enrollment.cjs"),s=require("./script.cjs");
  const file=process.argv[2];if(!file)throw Error("usage: node settlement/bridge.cjs /path/to/pinned/explorer/dist/receipt-verifier.js");
  const raw=fs.readFileSync(file),sha=crypto.createHash("sha1").update("blob "+raw.length+"\0").update(raw).digest("hex");
  if(sha!=="e1f2b963f4f2497b9db97cd1c4bed5f394ed8434")throw Error("wrong upstream bundle");
  const b=prev.loadPinnedBundle(raw.toString("utf8"));
  runBridge(b,prev,p.createProtocol,a.createEnrollmentAdapter,s.createScriptKit(b.Q)).then(x=>console.log(JSON.stringify(x,null,2))).catch(e=>{console.error(e);process.exitCode=1});
}
