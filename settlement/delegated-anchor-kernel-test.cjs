"use strict";
const {replayDelegatedAnchor}=require("./delegated-anchor-replay.cjs");
// Isolated smoke: symbolic hash, signature/claim and chain dependencies.
function runSmoke(){
 const h=n=>n.toString(16).padStart(64,"0"),same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
 const p={H:()=>h(30),bytes:x=>x,objectHash:()=>h(31)},wire={same};
 const local={tip_height:12,parent_unspent:false,no_accepted_successor:true},view={tip_height:12,tip_hash:h(1)},parent={txid:h(2),vout:0},binding={prior:{seal:parent}},fund={txid:h(3),chain_id:h(4),confirmed:true,outputs:[{vout:0,script:"00",value:1,unspent:true}]};
 const header={raw:"abcd",mapping:[0],transition:{epoch:1,successor_vout:0,next_state_root:h(5)},transition_signature:"s"};
 const snapshot={tip_height:12,tip_hash:h(1),parent,anchor:{txid:h(6),block_hash:h(7),height:11,raw:header.raw},before:{height:10,block_hash:h(8),parent_unspent:true,no_accepted_successor:true,funding:fund},funding_now:fund,accepted_successor:null,min_anchor_depth:2};
 const selected={status:"DELEGATED_REGISTRATION_SELECTED",successor_id:h(9),end:9,selected:{height:8,txid:h(10),vout:0,body:h(11)}};
 const saved={adoption:{successor_id:h(9),grant:h(12),choice_id:h(13),adoption_height:5},descriptor:{policy:{min_depth:2},scope:{parent}}};
 const q={checkClaimHeader:()=>({txid:h(6)})},bound={status:"DELEGATED_PLAN_BOUND",successor_id:h(9),digest:h(11),pin:h(14)};
 const run=(s=snapshot,sel=selected,l=local,hh=header)=>replayDelegatedAnchor(p,wire,l,view,binding,hh,s,q,()=>sel,()=>saved,()=>bound);
 const good="DELEGATED_ANCHOR_AUTHORIZATION_REPLAYED",bad="UNKNOWN_ANCHOR_REPLAY";
 const accepted={epoch:1,seal:{txid:h(6),vout:0},state_root:h(5)};
 const checks=[
 run().status===good,run().computation==="NOT_VERIFIED",
 run({...snapshot,tip_hash:h(0)}).status===bad,
 run(snapshot,{status:"LIFECYCLE_GRANT_REVOKED"}).status==="LIFECYCLE_GRANT_REVOKED",
 run(snapshot,selected,{...local,parent_unspent:true}).status===bad,
 run({...snapshot,before:{...snapshot.before,parent_unspent:false}}).status===bad,
 run({...snapshot,anchor:{...snapshot.anchor,height:10},before:{...snapshot.before,height:9}}).status===bad,
 run({...snapshot,funding_now:{...fund,outputs:[{...fund.outputs[0],unspent:false}]}}).funding_state==="SOME_SPENT",
 run(snapshot,selected,local,null).status==="LMS_DATA_REQUIRED",
 run({...snapshot,accepted_successor:accepted},selected,{...local,no_accepted_successor:false}).accepted_successor==="MATCHED_LOCAL_RECORD",
 run({...snapshot,accepted_successor:accepted}).status===bad,
 run({...snapshot,accepted_successor:{...accepted,state_root:h(99)}},selected,{...local,no_accepted_successor:false}).status===bad
 ];
 if(!checks.every(Boolean))throw Error("smoke failed "+JSON.stringify(checks));
 return {status:"PASS",checks:checks.length,limitations:["symbolic hash, selection, plan/claim and chain dependencies; not native or storage qualification"]};
}
module.exports={runSmoke};
if(require.main===module)console.log(JSON.stringify(runSmoke(),null,2));
