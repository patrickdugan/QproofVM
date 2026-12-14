"use strict";

function createEnrollmentAdapter(upstream) {
  // Local caller supplies a single immutable header snapshot per chain and candidate receipts.
  // Neither a peer's claimed standing verdict nor a peer's block-height hint is trusted.
  async function evaluate(m, receipt, fundingHex, fundingInclusion, candidates, fundingHeaders, anchorHeaders) {
    try {
      const e=m.enrollment;
      if(receipt.claim.format!=="qproof-output-v5"||upstream.keyAlgorithm(receipt.claim.qproof_key)!=="SLH-DSA-SHA2-128f")throw Error("unsupported enrollment");
      const v=upstream.verifyReceiptSignatures(receipt,fundingHex,m.network);
      if(!v.ok||v.digest!==e.receipt_digest||v.outpoint!==e.outpoint.txid+":"+e.outpoint.vout||v.key_id!==e.key_id||receipt.claim.qproof_key!==e.public_key)throw Error("receipt pin mismatch");
      if(!fundingInclusion||await upstream.confirmations(fundingHex,e.outpoint.txid,fundingInclusion,fundingHeaders)<e.min_depth)throw Error("funding inclusion");
      const anchor=await upstream.verifyAnchor(receipt,anchorHeaders,e.min_depth);
      if(!anchor.ok||anchor.height>e.anchor_cutoff_height||anchor.unchecked!==null)throw Error("pinned receipt timestamp");
      if(fundingInclusion.height>e.cutoff_height)throw Error("funding cutoff");
      const policy={...upstream.defaultPolicy(m.network,e.cutoff_height),anchorCutoffHeight:e.anchor_cutoff_height,minAnchorDepth:e.min_depth,minConfirmations:e.min_depth};
      const s=await upstream.rootStanding(receipt,fundingHex,fundingInclusion.height,candidates,anchorHeaders,policy);
      if(s.status!=="standing"||s.key_id!==e.key_id)throw Error("root standing: "+s.status);
      return {status:"standing",digest:v.digest,key_id:v.key_id,public_key:e.public_key,network:m.network,outpoint:v.outpoint,cutoff_height:e.cutoff_height,anchor_cutoff_height:e.anchor_cutoff_height,min_depth:e.min_depth,anchor_height:anchor.height};
    }catch(e){return {status:"rejected",reason:String(e.message||e)}}
  }
  async function confirm(p,evidence,raw,inclusion,headers,depth){
    if(evidence.status!=="VALID_EVIDENCE")return evidence;
    if(!Number.isSafeInteger(depth)||depth<1||depth>10000)return {status:"UNKNOWN_CHAIN",reason:"invalid depth"};
    try {
      const tx=p.parse(raw);
      if(tx.txid!==evidence.successor.seal.txid||await upstream.confirmations(raw,tx.txid,inclusion,headers)<depth)return {status:"UNKNOWN_CHAIN",reason:"transition inclusion/depth"};
      return {status:"CONFIRMED_EVIDENCE",successor:evidence.successor};
    }catch{return {status:"UNKNOWN_CHAIN",reason:"transition inclusion/depth"}}
  }
  return {evaluate,confirm};
}

module.exports={createEnrollmentAdapter};
