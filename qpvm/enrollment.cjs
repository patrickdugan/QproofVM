"use strict";

function createEnrollmentAdapter(upstream) {
  // Local caller supplies a single immutable header snapshot per chain and candidate receipts.
  // Neither a peer's claimed standing verdict nor a peer's block-height hint is trusted.
  const uint=(v,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(v)&&!Object.is(v,-0)&&v>=0&&v<=max;
  const ishex=(s,n)=>typeof s==="string"&&s.length===n*2&&/^[0-9a-f]+$/.test(s);
  async function evaluate(m, receipt, fundingHex, fundingInclusion, candidates, fundingHeaders, anchorHeaders) {
    try {
      const e=m&&m.enrollment;
      if(!m||!["signet","testnet4"].includes(m.network)||!e||!e.outpoint||!ishex(e.outpoint.txid,32)||!uint(e.outpoint.vout,0xffffffff)||!ishex(e.receipt_digest,64)||typeof e.public_key!=="string"||!/^[A-Za-z0-9_-]{67}$/.test(e.public_key)||typeof e.key_id!=="string"||!/^key_[a-f0-9]{96}$/.test(e.key_id)||!uint(e.min_depth,10000)||e.min_depth<1||!uint(e.cutoff_height,10000000)||!uint(e.anchor_cutoff_height,10000000))throw Error("invalid enrollment policy");
      if(!receipt||!receipt.claim||receipt.claim.format!=="qproof-output-v5"||upstream.keyAlgorithm(receipt.claim.qproof_key)!=="SLH-DSA-SHA2-128f")throw Error("unsupported enrollment");
      const v=upstream.verifyReceiptSignatures(receipt,fundingHex,m.network);
      if(!v||!v.ok||v.digest!==e.receipt_digest||v.outpoint!==e.outpoint.txid+":"+e.outpoint.vout||v.key_id!==e.key_id||receipt.claim.qproof_key!==e.public_key)throw Error("receipt pin mismatch");
      if(!fundingInclusion||!uint(fundingInclusion.height,10000000))throw Error("funding inclusion");
      const conf=await upstream.confirmations(fundingHex,e.outpoint.txid,fundingInclusion,fundingHeaders);
      if(!uint(conf)||conf<e.min_depth)throw Error("funding inclusion");
      const anchor=await upstream.verifyAnchor(receipt,anchorHeaders,e.min_depth);
      if(!anchor||!anchor.ok||!uint(anchor.height,10000000)||anchor.height>e.anchor_cutoff_height||anchor.unchecked!==null)throw Error("pinned receipt timestamp");
      if(fundingInclusion.height>e.cutoff_height)throw Error("funding cutoff");
      const policy={...upstream.defaultPolicy(m.network,e.cutoff_height),anchorCutoffHeight:e.anchor_cutoff_height,minAnchorDepth:e.min_depth,minConfirmations:e.min_depth};
      const s=await upstream.rootStanding(receipt,fundingHex,fundingInclusion.height,candidates,anchorHeaders,policy);
      if(!s||s.status!=="standing"||s.key_id!==e.key_id)throw Error("root standing: "+(s&&s.status));
      return {status:"standing",digest:v.digest,key_id:v.key_id,public_key:e.public_key,network:m.network,outpoint:v.outpoint,cutoff_height:e.cutoff_height,anchor_cutoff_height:e.anchor_cutoff_height,min_depth:e.min_depth,anchor_height:anchor.height};
    }catch(e){return {status:"rejected",reason:String(e.message||e)}}
  }
  async function confirm(p,evidence,raw,inclusion,headers,depth){
    if(!evidence||evidence.status!=="VALID_EVIDENCE")return evidence||{status:"UNKNOWN_CHAIN",reason:"missing evidence"};
    if(!uint(depth,10000)||depth<1)return {status:"UNKNOWN_CHAIN",reason:"invalid depth"};
    try {
      const tx=p.parse(raw);
      if(tx.txid!==evidence.successor.seal.txid)return {status:"UNKNOWN_CHAIN",reason:"transition inclusion/depth"};
      const conf=await upstream.confirmations(raw,tx.txid,inclusion,headers);
      if(!uint(conf)||conf<depth)return {status:"UNKNOWN_CHAIN",reason:"transition inclusion/depth"};
      return {status:"CONFIRMED_EVIDENCE",successor:evidence.successor};
    }catch{return {status:"UNKNOWN_CHAIN",reason:"transition inclusion/depth"}}
  }
  return {evaluate,confirm};
}

module.exports={createEnrollmentAdapter};
