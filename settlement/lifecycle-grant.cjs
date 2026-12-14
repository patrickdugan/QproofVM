"use strict";

function createLifecycleGrantKit(p,wire,reg,ret,rot,lms,shadowVerify){
  const C="QPVM/LIFECYCLE-GRANT/v1",R="QPVM/LIFECYCLE-GRANT-REVOKE/v1",ZERO="00".repeat(32);
  const need=(v,m)=>{if(!v)throw Error(m)},hex=(s,n)=>typeof s==="string"&&s.length===2*n&&/^[0-9a-f]+$/.test(s),uint=(n,max=0xffffffff)=>Number.isSafeInteger(n)&&n>=0&&n<=max&&!Object.is(n,-0);
  const exact=(o,ks)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===ks.length&&ks.every(k=>Object.hasOwn(o,k));
  const dense=(a,n)=>Array.isArray(a)&&a.length<=n&&Object.keys(a).length===a.length&&Array.from({length:a.length},(_,i)=>Object.hasOwn(a,i)).every(Boolean);
  const cp=x=>JSON.parse(p.canonical(x)),keyValid=x=>hex(x,56)&&x.startsWith("0000000500000004"),b=(...a)=>Uint8Array.of(...a),le=n=>b(n&255,n>>>8&255,n>>>16&255,n>>>24);
  const u32=(a,i)=>a[i]+256*a[i+1]+65536*a[i+2]+16777216*a[i+3],cat=p.cat,bytes=p.bytes;
  const id=g=>p.objectHash("QPVM/LIFECYCLE-GRANT-ID/v1",g);
  const alpha="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  function rawSig(s){
    need(typeof s==="string"&&s.length===22784&&/^[A-Za-z0-9_-]+$/.test(s),"root signature encoding");
    const v=new Uint8Array(17088);for(let i=0,j=0;i<s.length;i+=4){const n=alpha.indexOf(s[i])*262144+alpha.indexOf(s[i+1])*4096+alpha.indexOf(s[i+2])*64+alpha.indexOf(s[i+3]);v[j++]=n>>>16;v[j++]=n>>>8;v[j++]=n}return v;
  }
  function textSig(v){
    need(v.length===17088,"root signature length");let s="";
    for(let i=0;i<v.length;i+=3){const n=v[i]*65536+v[i+1]*256+v[i+2];s+=alpha[n>>>18]+alpha[n>>>12&63]+alpha[n>>>6&63]+alpha[n&63]}return s;
  }
  function prepare(trust,genesis,steps){
    const t=cp(trust),g=cp(genesis),xs=cp(steps);
    need(dense(xs,127),"one next generation");
    const history=rot.prepareHistory(t,g,xs),ctx=history.context(xs.length);
    const keys=[g.descriptor,...xs.map(s=>s.next.descriptor)].map(d=>d.lms_public_key);
    const fresh=k=>keyValid(k)&&keys.every(x=>x!==k&&x.slice(16,48)!==k.slice(16,48));
    const old=ctx.previous,from=old.policy.activation_height+old.policy.window+old.policy.min_depth-1;
    function descriptor(options,evidence){
      need(exact(options,["authority_key","publication_end","min_activation","max_activation","window","min_depth","reason"])&&fresh(options.authority_key),"dedicated fresh lifecycle key");
      const {authority_key,publication_end,min_activation,max_activation,window,min_depth,reason}=options;
      need(uint(from)&&uint(publication_end)&&publication_end>from&&publication_end-from<=144&&uint(window,144)&&window>0&&uint(min_depth,144)&&min_depth>0&&uint(min_activation)&&uint(max_activation)&&min_activation<=max_activation&&max_activation-min_activation<=144&&min_activation>=publication_end+min_depth-1&&uint(max_activation+window),"bounded publication and activation policy");
      need(reason==="reuse"?ret.validate(evidence,old.lms_public_key):reason==="voluntary"&&evidence===null,"exact recovery premise");
      return {version:1,scope:ctx.scope,initial_pin:t.initial_pin,prefix_id:ctx.prefix_id,generation:xs.length+1,previous:reg.id(old),authority_key,publication_from:from,publication_end,min_activation,max_activation,window,min_depth,reason,evidence_id:reason==="reuse"?ret.proofId(evidence):ZERO};
    }
    function open(grant,signature,pin,evidence){
      const opts=Object.fromEntries(["authority_key","publication_end","min_activation","max_activation","window","min_depth","reason"].map(k=>[k,grant[k]]));
      const q=descriptor(opts,evidence);
      need(wire.same(grant,q)&&pin===id(q)&&shadowVerify(q,signature,t.public_key,C),"independently pinned signed grant");
      const proof=cp(evidence),gid=id(q);
      const frozen=x=>{if(x&&typeof x==="object"){Object.values(x).forEach(frozen);Object.freeze(x)}return x};
      const message=(key,activation,grantId=gid)=>{
        need(hex(key,56)&&uint(activation)&&hex(grantId,32),"choice message");
        return bytes(p.H("QPVM/LIFECYCLE-CHOICE/v1",bytes(grantId),bytes(key),le(activation)));
      };
      function candidate(key,activation){
        need(fresh(key)&&key!==q.authority_key&&key.slice(16,48)!==q.authority_key.slice(16,48)&&uint(activation)&&activation>=q.min_activation&&activation<=q.max_activation,"candidate outside grant or historical key exclusion");
        const next=reg.descriptor(q.scope,{activation_height:activation,window:q.window,min_depth:q.min_depth},key),statement=rot.statement(q.generation,old,next,q.reason,proof);
        return {next,statement,choice_id:rot.id(statement)};
      }
      function payload(r){
        need(exact(r,["grant","key","activation","signature"])&&hex(r.grant,32)&&hex(r.key,56)&&uint(r.activation)&&hex(r.signature,1292),"choice wire");
        return cat(bytes("514c4334"),bytes(r.grant),bytes(r.key),le(r.activation),bytes(r.signature));
      }
      function decode(script){
        try{
          const v=wire.unpush(script,1388);need(v.length===1388&&p.hex(v.slice(0,4))==="514c4334","choice frame");
          const r={grant:p.hex(v.slice(4,36)),key:p.hex(v.slice(36,92)),activation:u32(v,92),signature:p.hex(v.slice(96))};
          need(wire.push(payload(r))===script,"noncanonical choice");return r;
        }catch{return null}
      }
      const recordId=r=>p.H("QPVM/LIFECYCLE-OBS/v1",payload(r));
      // Authentication precedes eligibility. A valid but disallowed choice
      // still exposes the OTS slot; foreign-grant records can prove same-key
      // reuse (the raw message includes their grant ID).
      function observe(r){
        try{
          payload(r);const sig=bytes(r.signature),slot=lms.slot(sig);
          need(uint(slot,31)&&lms.verify(bytes(q.authority_key),message(r.key,r.activation,r.grant),sig),"invalid LMS choice");
          let choice=null;
          if(r.grant===gid){try{choice=candidate(r.key,r.activation)}catch{}}
          return {record:cp(r),id:recordId(r),slot,choice};
        }catch{return null}
      }
      function conflict(a,z){
        const x=observe(a),y=observe(z);
        need(x&&y&&x.id!==y.id,"distinct authenticated observations required");
        const kind=x.slot===y.slot?"LIFECYCLE_KEY_RETIRED":x.choice&&y.choice&&x.choice.choice_id!==y.choice.choice_id?"DELEGATED_CHOICE_CONFLICT":null;
        need(kind,"no conflict");
        const pair=[x,y].sort((a,b)=>a.id<b.id?-1:1);
        return {version:1,grant:gid,kind,first:pair[0].record,second:pair[1].record};
      }
      function validProof(e){try{return wire.same(e,conflict(e.first,e.second))}catch{return false}}
      // Include full observations, including foreign grant IDs, to make
      // cross-grant same-slot reuse independently checkable.
      function proofPayload(e){
        need(validProof(e),"invalid delegated proof");
        return cat(bytes("514c4634"),bytes(gid),payload(e.first).slice(4),payload(e.second).slice(4));
      }
      function decodeProof(script){
        try{
          const v=wire.unpush(script,2804);need(v.length===2804&&p.hex(v.slice(0,4))==="514c4634"&&p.hex(v.slice(4,36))===gid,"proof frame");
          const parse=x=>decode(wire.push(cat(bytes("514c4334"),x)));
          const e=conflict(parse(v.slice(36,1420)),parse(v.slice(1420)));
          need(wire.push(proofPayload(e))===script,"noncanonical proof");return e;
        }catch{return null}
      }
      const proofId=e=>p.H("QPVM/LIFECYCLE-FORK/v1",proofPayload(e));
      const revocation=()=>({version:1,grant:gid,action:"revoke"});
      const verifyRevocation=s=>{try{rawSig(s);return shadowVerify(revocation(),s,t.public_key,R)}catch{return false}};
      function revokePayload(s){need(verifyRevocation(s),"invalid root revocation");return cat(bytes("514c5234"),bytes(gid),rawSig(s))}
      function decodeRevocation(script){
        try{
          const v=wire.unpush(script,17124);
          need(v.length===17124&&p.hex(v.slice(0,4))==="514c5234"&&p.hex(v.slice(4,36))===gid,"revocation frame");
          const s=textSig(v.slice(36));need(wire.push(revokePayload(s))===script,"invalid revocation");return s;
        }catch{return null}
      }
      function normalize(records){
        need(dense(records,33),"observation capacity");
        const m=new Map();
        for(const r of records){const v=observe(r);need(v,"invalid retained choice");m.set(v.id,v)}
        return [...m.values()].sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
      }
      function summarize(records,rev=null){
        const rows=normalize(records);
        if(rev!==null){need(verifyRevocation(rev),"invalid retained revocation");return {status:"LIFECYCLE_GRANT_REVOKED",observations:rows.length}}
        // Reuse is a conservative failure even if the statement is the same.
        // Distinct choices at different slots are authorization conflict.
        for(const sameSlot of [true,false])for(let i=0;i<rows.length;i++)for(let j=i+1;j<rows.length;j++){
          const a=rows[i],z=rows[j];
          if(sameSlot?a.slot===z.slot:a.choice&&z.choice&&a.choice.choice_id!==z.choice.choice_id){
            const e=conflict(a.record,z.record);return {status:e.kind,observations:rows.length,evidence:e,evidence_id:proofId(e)};
          }
        }
        const choices=rows.filter(x=>x.choice);
        return {status:choices.length?"ONE_DELEGATED_CHOICE":"NO_DELEGATED_CHOICE",observations:rows.length,choice:choices[0]?.choice??null};
      }
      function current(g2,x2){
        try{const a=rot.prepareHistory(t,g2,x2),c=a.context(a.length);return a.length===xs.length&&c.prefix_id===ctx.prefix_id&&reg.id(c.previous)===q.previous}catch{return false}
      }
      return Object.freeze({grant:frozen(cp(q)),pin:gid,message,candidate,payload,decode,script:r=>wire.push(payload(r)),recordId,observe,conflict,validProof,proofPayload,proofId,proofScript:e=>wire.push(proofPayload(e)),decodeProof,revocation,verifyRevocation,revokePayload,revokeScript:s=>wire.push(revokePayload(s)),decodeRevocation,normalize,summarize,current,previous_key:old.lms_public_key});
    }
    return {descriptor,open};
  }
  return {C,R,id,prepare,sizes:{choice:1388,proof:2804,revocation:17124}};
}

module.exports={createLifecycleGrantKit};
