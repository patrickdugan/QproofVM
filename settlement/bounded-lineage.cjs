"use strict";
// One already qualified base journal followed by at most seven identical
// continuation relations. Absolute epoch numbering; the limit is local
// and fixed, not supplied by a relay. All layers receive one shared view.
const MAX_CONTINUATIONS=7;
function createBoundedLineage(kit,baseEpoch,rootLineage,first,ioFor){
 const need=(v,m)=>{if(!v)throw Error(m)};
 need(Number.isSafeInteger(baseEpoch)&&baseEpoch>=1&&baseEpoch<=0xffffffff,"base epoch");
 const lo=baseEpoch+1,hi=Math.min(0xffffffff,baseEpoch+MAX_CONTINUATIONS),layers=new Map([[lo,first]]);
 function valid(e){need(Number.isSafeInteger(e)&&e>=lo&&e<=hi,"continuation epoch bound")}
 function atContext(ctx,e){
   valid(e);need(ctx&&ctx.view&&Array.isArray(ctx.epochs)&&ctx.epochs.length<=hi-lo+1&&ctx.epochs.length>=e-lo+1,"complete bounded prefix context");
   for(let i=0;i<ctx.epochs.length;i++){
     const r=ctx.epochs[i];
     need(r&&r.epoch===lo+i&&r.child&&r.child_binding&&r.child.tip_height===ctx.view.tip_height&&r.child.tip_hash===ctx.view.tip_hash,
       "ordered unique epochs and one verified tip");
   }
   const r=ctx.epochs[e-lo];
   return {...ctx,child:r.child,child_binding:r.child_binding,child_snapshot:r.child_snapshot??null};
 }
 function layer(e){
   valid(e);
   if(!layers.has(e)){
     const prev=layer(e-1);
     const next=kit.attach(()=>prev.lineage(),ctx=>{
       const r=prev.replayAccepted(atContext(ctx,e-1));
       return r.status==="CONTINUATION_SUCCESSOR_CURRENT"?{...r,status:"ACCEPTED_SUCCESSOR_CURRENT"}:r;
     },ioFor(e));
     layers.set(e,next);
   }
   return layers.get(e);
 }
 function predecessor(e){valid(e);return e===lo?rootLineage():layer(e-1).lineage()}
 function at(e){
   const s=layer(e);
   const call=(method,ctx,...args)=>{
     try{return s[method](atContext(ctx,e),...args)}catch(err){return {status:"UNKNOWN_BOUNDED_LINEAGE",reason:err.message}}
   };
   return Object.freeze({pin:(c,...a)=>call("pin",c,...a),adopt:(c,...a)=>call("adopt",c,...a),
     select:c=>call("select",c),bind:(c,...a)=>call("bind",c,...a),
     acceptAnchor:(c,...a)=>call("acceptAnchor",c,...a),replayAccepted:c=>call("replayAccepted",c),
     observePermit:s.observePermit,observeRevocation:s.observeRevocation,observeLMS:s.observeLMS,accepted:s.accepted,
     adoption:s.adoption,lineage:s.lineage});
 }
 return Object.freeze({at,predecessor,first_epoch:lo,max_epoch:hi});
}
module.exports={MAX_CONTINUATIONS,createBoundedLineage};
