"use strict";

// QPK3 is a conditional fork-witness codec. A receiver must locally verify
// a complete history containing one arm. A peer's prefix digest is not a
// checkpoint authority. This never selects or adopts an alternative.
function createKnownArmKit(p,wire,registration,retirement,rotation){
  const need=(v,m)=>{if(!v)throw Error(m)},U=Uint8Array,cat=p.cat,bytes=p.bytes,hex=p.hex;
  const MAGIC="51504b33",HEADER=70,ROW=34238,REUSE=2772,MAX=HEADER+ROW+REUSE;
  const b=(...v)=>U.of(...v),le4=n=>b(n&255,n>>>8&255,n>>>16&255,n>>>24);
  const alpha="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  function rawSig(s){
    need(typeof s==="string"&&s.length===22784&&/^[A-Za-z0-9_-]+$/.test(s),"SLH signature");
    const out=new U(17088);for(let i=0,j=0;i<s.length;i+=4){const v=alpha.indexOf(s[i])*262144+alpha.indexOf(s[i+1])*4096+alpha.indexOf(s[i+2])*64+alpha.indexOf(s[i+3]);out[j++]=v>>>16;out[j++]=v>>>8;out[j++]=v}return out;
  }
  function textSig(v){
    need(v.length===17088,"signature length");let s="";
    for(let i=0;i<v.length;i+=3){const x=v[i]*65536+v[i+1]*256+v[i+2];s+=alpha[x>>>18]+alpha[x>>>12&63]+alpha[x>>>6&63]+alpha[x&63]}return s;
  }
  const equal=(x,y)=>x.length===y.length&&x.every((v,i)=>v===y[i]);
  function open(trust,genesis,history){
    // Cache creation validates the locally available signed history in full.
    const prepared=rotation.prepareHistory(trust,genesis,history);
    function encodeChecked(c,other){
      need(c.known&&c.generation<128&&rotation.id(other.statement)!==c.known_id,"distinct known and other arms required");
      const d=other.next.descriptor,policy=d.policy;
      const shared=other.evidence!==null&&c.known.evidence!==null&&wire.same(other.evidence,c.known.evidence);
      const mode=other.evidence===null?0:shared?2:1;
      const proof=mode===1?retirement.proofPayload(other.evidence):new U();
      return cat(bytes(MAGIC),b(c.generation),bytes(c.prefix_id),bytes(c.known_id),b(mode),proof,bytes(d.lms_public_key),le4(policy.activation_height),b(policy.window,policy.min_depth),rawSig(other.next.signature),rawSig(other.signature));
    }
    function encode(i,other){
      const c=prepared.context(i),checked=prepared.verifyNext(i,other);
      return encodeChecked(c,checked);
    }
    function decode(data){
      try{
        need(data instanceof U&&(data.length===HEADER+ROW||data.length===MAX),"packet size");
        let at=0;const take=n=>{need(at+n<=data.length,"truncated");const v=data.slice(at,at+n);at+=n;return v};
        const u=()=>take(1)[0],u32=()=>{const v=take(4);return v[0]+256*v[1]+65536*v[2]+16777216*v[3]};
        need(hex(take(4))===MAGIC,"magic");
        const i=u(),pin=hex(take(32)),known=hex(take(32)),mode=u();
        need(i<128&&[0,1,2].includes(mode)&&data.length===HEADER+ROW+(mode===1?REUSE:0),"frame");
        const c=prepared.context(i);
        need(c.known&&c.prefix_id===pin&&c.known_id===known,"locally verified known arm unavailable");
        const evidence=mode===0?null:mode===2?c.known.evidence:retirement.decode(wire.push(take(REUSE)));
        need(mode===0||evidence!==null,"reuse evidence");
        const key=hex(take(56)),policy={activation_height:u32(),window:u(),min_depth:u()};
        const d=registration.descriptor(c.scope,policy,key),next={descriptor:d,signature:textSig(take(17088))},signature=textSig(take(17088));
        const other={next,statement:rotation.statement(i+1,c.previous,d,mode===0?"voluntary":"reuse",evidence),signature,evidence};
        const result=prepared.fullFork(i,other);
        need(at===data.length&&equal(encodeChecked(c,other),data),"noncanonical packet");
        return {status:"VERIFIED_KNOWN_ARM_FORK",...result};
      }catch{return null}
    }
    // The existing durable journal verifies the full reconstructed proof.
    // The conditional transport cannot erase an older freeze or bypass the
    // journal's trust/history checks. No mutable checkpoint is installed.
    function importProof(journal,data){
      const result=decode(data);if(!result)return {status:"INVALID_OR_UNAVAILABLE_KNOWN_ARM"};
      return journal.importProof(result.evidence);
    }
    return Object.freeze({length:prepared.length,context:prepared.context,encode,decode,importProof});
  }
  return {open,header_bytes:HEADER,row_bytes:ROW,max_bytes:MAX,base_bytes:HEADER+ROW};
}
module.exports={createKnownArmKit};
