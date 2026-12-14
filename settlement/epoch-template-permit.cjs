"use strict";

// Explicit root authorization of a finite family of future scopes.
// A derived permit carries a template reference, never a fabricated signature.
const C="QPVM/EPOCH-TEMPLATE-PERMIT/v1",R="QPVM/EPOCH-TEMPLATE-REVOKE/v1";
function createTemplatePermitKit(p,wire,shadowVerify,execution=false){
 const rootDomain=execution?"QPVM/EPOCH-EXECUTION-TEMPLATE":"QPVM/EPOCH-TEMPLATE";
 const C=rootDomain+"-PERMIT/v1",R=rootDomain+"-REVOKE/v1",frame=execution?"51585231":"51545231";
 const need=(v,m)=>{if(!v)throw Error(m)},same=wire.same,cp=x=>JSON.parse(p.canonical(x));
 const uint=(n,max=0xffffffff)=>Number.isSafeInteger(n)&&n>=0&&n<=max&&!Object.is(n,-0);
 const hex=(x,n=32)=>typeof x==="string"&&x.length===2*n&&/^[0-9a-f]+$/.test(x);
 const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(k=>Object.hasOwn(o,k));
 const fields=["count","delay","publication_blocks","activation_delay","window","min_depth","anchor_grace","expiry_height"];
 const A="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
 function raw(s){
   need(typeof s==="string"&&s.length===22784&&/^[A-Za-z0-9_-]+$/.test(s),"SLH signature encoding");
   const a=new Uint8Array(17088);
   for(let i=0,j=0;i<s.length;i+=4){const n=A.indexOf(s[i])*262144+A.indexOf(s[i+1])*4096+A.indexOf(s[i+2])*64+A.indexOf(s[i+3]);a[j++]=n>>>16;a[j++]=n>>>8;a[j++]=n}
   return a;
 }
 function encode(a){
   need(a.length===17088,"SLH signature length");let s="";
   for(let i=0;i<a.length;i+=3){const n=a[i]*65536+a[i+1]*256+a[i+2];s+=A[n>>>18]+A[n>>>12&63]+A[n>>>6&63]+A[n&63]}
   return s;
 }
 const id=t=>p.objectHash(rootDomain+"-ROOT-ID/v1",t);
 const contract=L=>Object.fromEntries(["version","manifest_hash","network","chain_id","role"].map(k=>[k,L.previous_scope[k]]));
 const settled=L=>L.anchor_height+L.anchor_depth-1;
 function schedule(L,t){
   const f=settled(L)+t.delay,e=f+t.publication_blocks,a=e+t.activation_delay,end=a+t.window;
   const deadline=Math.min(t.expiry_height,end+t.min_depth-1+t.anchor_grace);
   need(uint(f)&&uint(e)&&uint(a)&&uint(end)&&uint(deadline)&&deadline>=end+t.min_depth,"template window cannot settle before anchor deadline");
   return {options:{publication_from:f,publication_end:e,activation_height:a,window:t.window,min_depth:t.min_depth},deadline};
 }
 function prepare(base,o){
   need(base&&hex(base.record_id)&&hex(base.authorization_id)&&hex(base.authority_id)&&uint(base.successor.epoch,0xfffffffe)&&
     base.successor.epoch===base.previous_scope.epoch&&uint(base.anchor_height)&&uint(base.anchor_depth,144)&&base.anchor_depth>0&&
     uint(settled(base))&&Array.isArray(base.historical_keys)&&base.historical_keys.includes(base.registration_key)&&
     typeof base.public_key==="string"&&base.public_key.length===67,"exact accepted template base");
   need(exact(o,fields)&&uint(o.count,7)&&o.count>=1&&uint(base.successor.epoch+o.count)&&uint(o.delay,144)&&
     uint(o.publication_blocks,144)&&o.publication_blocks>=1&&uint(o.activation_delay,144)&&
     uint(o.min_depth,144)&&o.min_depth>=1&&o.activation_delay>=o.min_depth-1&&
     uint(o.window,144)&&o.window>=1&&uint(o.anchor_grace,144)&&o.anchor_grace>=1&&uint(o.expiry_height),"bounded template policy");
   const first=schedule(base,o),earliest=first.options.activation_height+o.window+o.min_depth;
   const period=o.min_depth-1+o.delay+o.publication_blocks+o.activation_delay+o.window+o.min_depth;
   need(uint(earliest+(o.count-1)*period)&&earliest+(o.count-1)*period<=o.expiry_height,"template expiry precludes signed depth");
   return {version:execution?2:1,...(execution?{execution_auth:"scoped_lms_v1"}:{}),base_record:base.record_id,base_authorization:base.authorization_id,base_authority:base.authority_id,
     base_lineage_hash:p.objectHash("QPVM/EPOCH-CONTINUATION-LINEAGE/v1",base),base_epoch:base.successor.epoch,contract:contract(base),...o};
 }
 function open(base,t,signature){
   base=cp(base);t=cp(t);
   const expect=prepare(base,Object.fromEntries(fields.map(k=>[k,t[k]])));
   raw(signature);need(same(expect,t)&&shadowVerify(expect,signature,base.public_key,C)===true,"root template signature");
   const pin=id(t),first=t.base_epoch+1,last=t.base_epoch+t.count;
   function target(epoch){need(uint(epoch)&&epoch>=first&&epoch<=last,"template epoch range");return epoch}
   function next(L){
     need(L&&L.public_key===base.public_key&&same(contract(L),t.contract)&&uint(L.successor.epoch,0xfffffffe)&&
       L.successor.epoch===L.previous_scope.epoch,"same template contract and lineage");
     const epoch=target(L.successor.epoch+1),offset=epoch-first;
     need(offset!==0||same(L,base),"exact initial lineage");
     need(Array.isArray(L.historical_keys)&&L.historical_keys.length===base.historical_keys.length+offset&&
       base.historical_keys.every((k,i)=>k===L.historical_keys[i])&&L.historical_keys.includes(L.registration_key)&&
       uint(L.anchor_height)&&uint(L.anchor_depth,144)&&L.anchor_depth>0&&(offset===0||L.anchor_height>base.anchor_height),"cumulative retained lineage");
     return {...schedule(L,t),epoch};
   }
   function derive(L,e){
     const n=next(L),o=n.options;
     need(e.version===1&&e.scope.epoch===n.epoch&&Object.keys(o).every(k=>e[k]===o[k]),"exact deterministic derived policy");
     return {...e,version:execution?3:2,...(execution?{execution_auth:"scoped_lms_v1"}:{}),template:pin,anchor_deadline:n.deadline};
   }
   const revocation=epoch=>({version:1,template:pin,epoch:target(epoch),action:"revoke"});
   function verifyRevocation(epoch,sig){try{raw(sig);return shadowVerify(revocation(epoch),sig,base.public_key,R)===true}catch{return false}}
   function payload(epoch,sig){need(verifyRevocation(epoch,sig),"invalid template revocation");return p.cat(p.bytes(frame),p.bytes(pin),Uint8Array.of(epoch&255,epoch>>>8&255,epoch>>>16&255,epoch>>>24),raw(sig))}
   const script=(epoch,sig)=>wire.push(payload(epoch,sig));
   function decode(s){
     try{
       const a=wire.unpush(s,17128);
       need(a.length===17128&&p.hex(a.slice(0,4))===frame&&p.hex(a.slice(4,36))===pin,"template revocation frame");
       const epoch=a[36]+256*a[37]+65536*a[38]+16777216*a[39],signature=encode(a.slice(40));
       need(verifyRevocation(epoch,signature)&&script(epoch,signature)===s,"canonical template revocation");
       return {epoch,signature};
     }catch{return null}
   }
   return Object.freeze({template:cp(t),pin,first_epoch:first,last_epoch:last,next,derive,revocation,verifyRevocation,payload,script,decode});
 }
 // All I/O, chain facts and rootReplay are trusted local dependencies.
 // Mode is pinned once; a root signature is retained only in the root file.
 function attach(rootLineage,rootReplay,io,canPin=()=>true){
   const get=io.get,put=io.put,has=()=>get("template")!==null;
   let cached=null;
   function config(){
     const c=get("template");if(c===null)return null;
     const base=rootLineage();need(base,"template base missing");
     need(exact(c,["template","signature","pinned_height"])&&uint(c.pinned_height),"template record schema");
     // Cache only an already verified exact local record and base. Each
     // use rereads both; changes trigger full root verification.
     const ck=p.canonical(c),bk=p.canonical(base);
     if(cached&&cached.ck===ck&&cached.bk===bk)return cached.z;
     const s=open(base,c.template,c.signature);
     need(c.pinned_height>=settled(base)&&c.pinned_height<=s.next(base).options.publication_from,"template pin timing");
     const z={c,base,s};cached={ck,bk,z};return z;
   }
   function pin(ctx,t,signature){
     try{
       if(has())return {status:"TEMPLATE_RETAINED"};
       need(canPin(),"exact continuation mode already pinned");
       const base=rootLineage(),s=open(base,t,signature),a=rootReplay(ctx),v=ctx.view,x=ctx.child;
       need(a.status==="ACCEPTED_SUCCESSOR_CURRENT"&&a.record_id===base.record_id&&a.authorization_id===base.authorization_id&&same(a.successor,base.successor),"current template base");
       need(v&&uint(v.tip_height)&&hex(v.tip_hash)&&x&&x.tip_height===v.tip_height&&x.tip_hash===v.tip_hash&&
         same(x.parent,base.successor.seal)&&same(ctx.child_binding.prior,base.successor)&&
         x.parent_unspent===true&&x.no_accepted_successor===true&&ctx.approved_template===s.pin&&
         v.tip_height>=settled(base)&&v.tip_height<=s.next(base).options.publication_from,"local template approval and timing");
       put("template",{template:t,signature,pinned_height:v.tip_height});return {status:"TEMPLATE_PINNED",template_id:s.pin};
     }catch(e){return {status:"UNKNOWN_TEMPLATE",reason:e.message}}
   }
   function observeTemplate(t,sig){
     try{const z=config();if(!z)return {status:"TEMPLATE_REQUIRED"};
       const a=open(z.base,t,sig);if(a.pin===z.s.pin)return {status:"TEMPLATE_SAME"};
       const old=get("conflict");if(old)need(open(z.base,old.template,old.signature).pin!==z.s.pin,"corrupt template conflict");
       else put("conflict",{template:t,signature:sig});return {status:"TEMPLATE_CONFLICT"};
     }catch(e){return {status:"INVALID_TEMPLATE",reason:e.message}}
   }
   function retain(z,epoch,signature){
     need(z.s.verifyRevocation(epoch,signature),"invalid epoch revocation");
     const name="revoke-"+epoch,old=get(name);
     if(old)need(exact(old,["epoch","signature"])&&old.epoch===epoch&&z.s.verifyRevocation(epoch,old.signature),"corrupt epoch revocation");
     else put(name,{epoch,signature});
   }
   function observeRevocation(epoch,signature){
     try{const z=config();if(!z)return {status:"TEMPLATE_REQUIRED"};
       if(!z.s.verifyRevocation(epoch,signature))return {status:"INVALID_TEMPLATE_REVOCATION"};
       retain(z,epoch,signature);return {status:"TEMPLATE_EPOCH_REVOKED",epoch};
     }catch(e){return {status:"UNKNOWN_TEMPLATE",reason:e.message}}
   }
   function scan(view){
     try{
       const z=config();if(!z)return {status:"TEMPLATE_REQUIRED"};
       need(view&&uint(view.tip_height)&&hex(view.tip_hash)&&uint(view.complete_from)&&view.complete_from<=z.base.anchor_height&&
         view.complete_through===view.tip_height&&Array.isArray(view.events),"complete template scan from base anchor");
       let attempts=0;const seen=new Set();
       for(const e of view.events){
         need(e&&uint(e.height)&&e.height>=view.complete_from&&e.height<=view.tip_height&&uint(e.tx_index)&&uint(e.vout)&&hex(e.txid)&&typeof e.script==="string","template event");
         if(!/^6a4d[0-9a-f]{4}/.test(e.script)||e.script.slice(8,16)!==frame||seen.has(e.script))continue;
         seen.add(e.script);if(++attempts>128)return {status:"TEMPLATE_REVOCATION_BUDGET"};
         const r=z.s.decode(e.script);if(r)retain(z,r.epoch,r.signature);
       }
       const conflict=get("conflict");
       if(conflict){need(exact(conflict,["template","signature"])&&open(z.base,conflict.template,conflict.signature).pin!==z.s.pin,"corrupt template conflict");return {status:"TEMPLATE_CONFLICT"}}
       const revoked=[];
       for(let e=z.s.first_epoch;e<=z.s.last_epoch;e++){
         const r=get("revoke-"+e);
         if(r){need(exact(r,["epoch","signature"])&&r.epoch===e&&z.s.verifyRevocation(e,r.signature),"corrupt epoch revocation");revoked.push(e)}
       }
       return {status:"TEMPLATE_CURRENT",template_id:z.s.pin,revoked};
     }catch(e){return {status:"UNKNOWN_TEMPLATE",reason:e.message}}
   }
   const mode=Object.freeze({template:true,execution,
     derive(L,e){const z=config();need(z,"template required");return z.s.derive(L,e)},
     authorize(L,permit,ref){const z=config();return !!z&&ref===z.s.pin&&permit.template===z.s.pin&&z.s.next(L).epoch===permit.scope.epoch},
     status(ctx,L){
       const r=scan(ctx.view);if(r.status!=="TEMPLATE_CURRENT")return r;
       const z=config(),n=z.s.next(L);need(ctx.approved_template===z.s.pin,"current local template approval");
       const e=r.revoked.find(e=>e<=n.epoch);return e===undefined?null:{status:"TEMPLATE_EPOCH_REVOKED",epoch:e};
     }
   });
   function session(L,kit){const z=config();need(z,"template required");const permit=kit.prepare(L,z.s.next(L).options);return {permit,reference:z.s.pin,session:kit.open(L,permit,z.s.pin)}}
   config();return Object.freeze({has,pin,observeTemplate,observeRevocation,scan,mode,session});
 }
 return Object.freeze({C,R,id,prepare,open,attach});
}
module.exports={C,R,createTemplatePermitKit};
