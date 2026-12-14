"use strict";
const AUTH_TAG="QPVM/EPOCH-CONTINUATION-ANCHOR-AUTHORIZATION/v1";

// The caller is the pinned local continuation store. The chain adapter
// supplies the exact child spend and preceding block/UTXO facts from the
// same verified tip as the independently replayed accepted ancestor.
function replayEpochAnchor(p,wire,ctx,header,retained,selectEvidence,config,loadAdoption,bindSelected,authTag=AUTH_TAG,checkScopedHeader=null){
 const need=(v,m)=>{if(!v)throw Error(m)},same=wire.same;
 const uint=n=>Number.isSafeInteger(n)&&n>=0&&n<=0xffffffff&&!Object.is(n,-0);
 const hex=x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
 try{
   // Keep learning adverse evidence even if the child anchor is orphaned.
   const sel=selectEvidence(ctx);
   if(sel.status!=="CONTINUATION_REGISTRATION_SELECTED")return sel;
   const z=config(),a=loadAdoption(z),g=z.s.permit,v=ctx.view,snap=ctx.child_snapshot;
   if(!snap)return {status:"UNKNOWN_CONTINUATION_ANCHOR_VIEW"};
   need(snap.tip_height===v.tip_height&&snap.tip_hash===v.tip_hash&&
     ctx.child.parent_unspent===false&&same(snap.parent,z.L.successor.seal)&&
     same(ctx.child_binding.prior,z.L.successor),"same verified tip and consumed exact child parent");
   const {anchor,before,funding_now}=snap;
   need(anchor&&hex(anchor.txid)&&hex(anchor.block_hash)&&uint(anchor.height)&&anchor.height>z.L.anchor_height&&
     anchor.height<=v.tip_height&&v.tip_height-anchor.height+1>=g.min_depth,"settled second canonical anchor");
   if(g.anchor_deadline!==undefined)need(uint(g.anchor_deadline)&&anchor.height<=g.anchor_deadline,"template anchor deadline");
   need(before&&uint(before.height)&&before.height===anchor.height-1&&hex(before.block_hash)&&
     before.parent_unspent===true&&before.no_accepted_successor===true&&a.adoption_height<=before.height,
     "historical unspent parent and adoption");
   const r=sel.selected,end=g.activation_height+g.window;
   need(sel.child_id===a.child_id&&sel.predecessor===z.L.record_id&&end+g.min_depth-1<=before.height&&
     uint(r.height)&&r.height>g.activation_height&&r.height<=end&&hex(r.txid)&&uint(r.vout),
     "settled registration before second anchor");
   if(header==null)return {status:"LMS_DATA_REQUIRED",digest:r.body};
   need(typeof anchor.raw==="string"&&anchor.raw===header.raw,"exact canonical child spending bytes");
   const historic={...ctx.child_binding,funding:before.funding};
   const bound=bindSelected(ctx,sel,header,historic);
   if(bound.status!=="CONTINUATION_PLAN_BOUND")return bound;
   need(bound.child_id===a.child_id&&bound.predecessor===z.L.record_id&&bound.digest===r.body,"typed child plan binding");
   const scoped=checkScopedHeader!==null;
   let tx;
   if(scoped){
     const r=checkScopedHeader(a,historic,header);
     if(r.status!=="SCOPED_HEADER_VALID")return r;
     tx={txid:r.txid};
   }else tx=ctx.q.checkClaimHeader({...historic,plan_pin:bound.pin},a.descriptor.scope,
     header.transition,header.transition_signature,header.raw);
   need(tx.txid===anchor.txid,"exact second anchor identity");
   const next={epoch:header.transition.epoch,seal:{txid:tx.txid,vout:header.transition.successor_vout},state_root:header.transition.next_state_root};
   need(retained===null||same(retained.record.successor,next),"different retained second successor");
   const f=before.funding,h=funding_now;
   need(f&&h&&f.confirmed===true&&h.confirmed===true&&f.txid===h.txid&&f.chain_id===h.chain_id&&
     Array.isArray(f.outputs)&&Array.isArray(h.outputs)&&Array.isArray(header.mapping)&&header.mapping.length>0,"historical/current child funding");
   let spent=0;
   for(const vout of header.mapping){
     const x=f.outputs.filter(o=>o.vout===vout),y=h.outputs.filter(o=>o.vout===vout);
     need(x.length===1&&y.length===1&&x[0].unspent===true&&typeof y[0].unspent==="boolean"&&
       x[0].script===y[0].script&&x[0].value===y[0].value,"mapped funding history");
     if(!y[0].unspent)spent++;
   }
   const evidence={version:scoped?3:g.template===undefined?1:2,...(g.template===undefined?{}:{template:g.template}),
     ...(scoped?{execution_auth:"scoped_lms_v1"}:{}),predecessor:z.L.record_id,predecessor_authorization:z.L.authorization_id,
     predecessor_authority:z.L.authority_id,lineage_hash:g.lineage_hash,permit:z.s.pin,link:z.s.link_id,
     choice:a.record.body,child_id:a.child_id,link_publication:a.publication,
     registration:{height:r.height,txid:r.txid,vout:r.vout},signed_body:bound.digest,plan_pin:bound.pin,
     anchor_txid:tx.txid,anchor_block:anchor.block_hash,anchor_height:anchor.height,pre_anchor_block:before.block_hash,
     raw_hash:p.H("QPVM/DELEGATED-ANCHOR-RAW/v1",p.bytes(header.raw)),
     transition_hash:p.objectHash("QPVM/DYNAMIC/TRANSITION/v1",header.transition)};
   return {status:"CONTINUATION_ANCHOR_AUTHORIZATION_REPLAYED",evidence_id:p.objectHash(authTag,evidence),evidence,
     funding_state:spent?"SOME_SPENT":"ALL_UNSPENT",spent_outputs:spent,computation:"NOT_VERIFIED"};
 }catch(e){return {status:"UNKNOWN_CONTINUATION_ANCHOR_REPLAY",reason:e.message}}
}
module.exports={AUTH_TAG,replayEpochAnchor};
