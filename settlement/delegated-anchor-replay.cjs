"use strict";

// The independently verified LOCAL chain/history adapter establishes the
// snapshot, ancestry, exact parent spend, historic UTXOs and accepted states.
// This relation is authorization replay only. It cannot adopt a successor.
function replayDelegatedAnchor(p,wire,local,view,bindingLocal,header,snapshot,q,selectEvidence,loadAdoption,bindSelected){
 const need=(v,m)=>{if(!v)throw Error(m)},same=wire.same;
 const uint=n=>Number.isSafeInteger(n)&&n>=0&&n<=0xffffffff&&!Object.is(n,-0);
 const hex=x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
 try{
   need(local&&view&&snapshot&&uint(view.tip_height)&&local.tip_height===view.tip_height&&
     snapshot.tip_height===view.tip_height&&hex(view.tip_hash)&&snapshot.tip_hash===view.tip_hash,
     "single verified live chain snapshot");
   // Learn late evidence even after consumption; terminal archive status wins.
   const selected=selectEvidence();
   if(selected.status!=="DELEGATED_REGISTRATION_SELECTED")return selected;
   need(local.parent_unspent===false,"post-anchor replay requires consumed parent");
   const {parent,anchor,before,funding_now,accepted_successor,min_anchor_depth}=snapshot;
   need(typeof local.no_accepted_successor==="boolean"&&local.no_accepted_successor===(accepted_successor===null),"live accepted-state consistency");
   need(bindingLocal?.prior?.seal&&same(parent,bindingLocal.prior.seal),"historical parent scope");
   need(anchor&&hex(anchor.txid)&&hex(anchor.block_hash)&&uint(anchor.height)&&anchor.height>0&&
     anchor.height<=view.tip_height&&uint(min_anchor_depth)&&min_anchor_depth>=1&&min_anchor_depth<=144&&
     view.tip_height-anchor.height+1>=min_anchor_depth,"settled canonical parent spend");
   need(before&&uint(before.height)&&before.height===anchor.height-1&&hex(before.block_hash)&&
     before.parent_unspent===true&&before.no_accepted_successor===true,"verified pre-anchor recovery state");
   const saved=loadAdoption();
   need(saved&&selected.successor_id===saved.adoption.successor_id&&
     saved.adoption.adoption_height<=before.height,"adoption must predate anchor");
   const depth=saved.descriptor.policy.min_depth,r=selected.selected;
   need(uint(selected.end)&&uint(depth)&&depth>=1&&selected.end+depth-1<=before.height&&
     uint(r.height)&&r.height<=selected.end&&hex(r.txid)&&uint(r.vout),"registration must settle before anchor");
   if(header==null)return {status:"LMS_DATA_REQUIRED",digest:r.body};
   need(typeof anchor.raw==="string"&&anchor.raw===header.raw,"exact canonical spending transaction");
   const historic={...bindingLocal,funding:before.funding};
   const bound=bindSelected(selected,historic,header,q);
   if(bound.status!=="DELEGATED_PLAN_BOUND")return bound;
   need(bound.successor_id===selected.successor_id&&bound.digest===r.body,"typed binding result");
   const tx=q.checkClaimHeader({...historic,plan_pin:bound.pin},saved.descriptor.scope,
     header.transition,header.transition_signature,header.raw);
   need(tx.txid===anchor.txid,"canonical anchor identity");
   const expected={epoch:header.transition.epoch,seal:{txid:tx.txid,vout:header.transition.successor_vout},
     state_root:header.transition.next_state_root};
   need(accepted_successor===null||same(accepted_successor,expected),"different locally accepted successor");
   const f=before.funding,g=funding_now;
   need(f&&g&&f.confirmed===true&&g.confirmed===true&&f.txid===g.txid&&f.chain_id===g.chain_id&&
     Array.isArray(f.outputs)&&Array.isArray(g.outputs)&&Array.isArray(header.mapping)&&header.mapping.length>0,
     "historical and current funding identity");
   let spent=0;
   for(const vout of header.mapping){
     const a=f.outputs.filter(x=>x.vout===vout),b=g.outputs.filter(x=>x.vout===vout);
     need(a.length===1&&b.length===1&&a[0].unspent===true&&typeof b[0].unspent==="boolean"&&
       a[0].script===b[0].script&&a[0].value===b[0].value,"exact funding output history");
     if(!b[0].unspent)spent++;
   }
   const evidence={version:1,grant:saved.adoption.grant,choice:saved.adoption.choice_id,
     successor_id:bound.successor_id,registration:{height:r.height,txid:r.txid,vout:r.vout},
     signed_body:bound.digest,plan_pin:bound.pin,anchor_txid:tx.txid,
     anchor_block:anchor.block_hash,anchor_height:anchor.height,pre_anchor_block:before.block_hash,
     raw_hash:p.H("QPVM/DELEGATED-ANCHOR-RAW/v1",p.bytes(header.raw)),
     transition_hash:p.objectHash("QPVM/DYNAMIC/TRANSITION/v1",header.transition)};
   return {status:"DELEGATED_ANCHOR_AUTHORIZATION_REPLAYED",
     evidence_id:p.objectHash("QPVM/DELEGATED-ANCHOR-AUTHORIZATION/v1",evidence),evidence,
     funding_state:spent?"SOME_SPENT":"ALL_UNSPENT",spent_outputs:spent,
     computation:"NOT_VERIFIED",accepted_successor:accepted_successor===null?"NOT_RECORDED":"MATCHED_LOCAL_RECORD"};
 }catch(e){return {status:"UNKNOWN_ANCHOR_REPLAY",reason:e.message}}
}
module.exports={replayDelegatedAnchor};
