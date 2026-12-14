"use strict";

function createCompactForkKit(p,wire,registration,retirement,rotation,fork){
  const need=(v,m)=>{if(!v)throw Error(m)},U=Uint8Array,cat=p.cat,bytes=p.bytes,hex=p.hex;
  const MAX=38+129*(34239+2772),b=(...v)=>U.of(...v),le4=n=>b(n&255,n>>>8&255,n>>>16&255,n>>>24);
  const alpha="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  function sigBytes(s){
    need(typeof s==="string"&&s.length===22784&&/^[A-Za-z0-9_-]+$/.test(s),"SLH signature encoding");
    const v=new U(17088);for(let i=0,j=0;i<s.length;i+=4){const x=alpha.indexOf(s[i])*262144+alpha.indexOf(s[i+1])*4096+alpha.indexOf(s[i+2])*64+alpha.indexOf(s[i+3]);v[j++]=x>>>16;v[j++]=x>>>8;v[j++]=x}return v;
  }
  function sigText(v){
    need(v.length===17088,"SLH signature size");let out="";
    for(let i=0;i<v.length;i+=3){const x=v[i]*65536+v[i+1]*256+v[i+2];out+=alpha[x>>>18]+alpha[x>>>12&63]+alpha[x>>>6&63]+alpha[x&63]}return out;
  }
  const equal=(x,y)=>x.length===y.length&&x.every((v,i)=>v===y[i]);
  // Exactly reconstruct QPVM-11 proof: no signatures removed. The pinned
  // scope/genesis are external; common fields are reconstructed.
  function encode(trust,genesis,e){
    need(fork.validate(trust,genesis,e),"invalid full fork proof");
    const steps=[...e.prefix,e.first,e.second],byId=new Map();
    for(const s of steps)if(s.evidence!==null){const id=retirement.proofId(s.evidence);byId.set(id,retirement.proofPayload(s.evidence))}
    const ids=[...byId.keys()].sort();need(ids.length<=129,"evidence pool");
    const rows=steps.map(s=>{
      const d=s.next.descriptor,policy=d.policy,ref=s.evidence===null?255:ids.indexOf(s.statement.evidence_id);
      need(ref===255&&s.statement.reason==="voluntary"||ref>=0&&ref<ids.length&&s.statement.reason==="reuse","evidence reference");
      return cat(bytes(d.lms_public_key),le4(policy.activation_height),b(policy.window,policy.min_depth,ref),sigBytes(s.next.signature),sigBytes(s.signature));
    });
    const data=cat(bytes("51504632"),bytes(trust.initial_pin),b(e.prefix.length,ids.length),...ids.map(id=>byId.get(id)),...rows);
    need(data.length<=MAX,"proof size");return data;
  }
  function decode(trust,genesis,data){
    try{
      need(data instanceof U&&data.length>=38+2*34239&&data.length<=MAX,"proof size");
      let at=0;const take=n=>{need(at+n<=data.length,"truncated");const v=data.slice(at,at+n);at+=n;return v};
      const u=()=>take(1)[0],u32=()=>{const v=take(4);return v[0]+256*v[1]+65536*v[2]+16777216*v[3]};
      need(hex(take(4))==="51504632"&&hex(take(32))===trust.initial_pin,"magic/root pin");
      const count=u(),poolCount=u();need(count<=127&&poolCount<=count+2&&data.length===38+poolCount*2772+(count+2)*34239,"exact frame");
      const pool=[],ids=[];
      for(let i=0;i<poolCount;i++){
        const e=retirement.decode(wire.push(take(2772)));need(e,"invalid pooled evidence");
        const id=retirement.proofId(e);need(!ids.length||ids.at(-1)<id,"pool ordering");ids.push(id);pool.push(e);
      }
      function step(previous,generation){
        const key=hex(take(56)),policy={activation_height:u32(),window:u(),min_depth:u()},ref=u();
        need(ref===255||ref<pool.length,"evidence index");
        const descriptor=registration.descriptor(trust.scope,policy,key),evidence=ref===255?null:pool[ref];
        const next={descriptor,signature:sigText(take(17088))},signature=sigText(take(17088));
        return {next,statement:rotation.statement(generation,previous,descriptor,evidence===null?"voluntary":"reuse",evidence),signature,evidence};
      }
      const prefix=[];let prev=genesis.descriptor;
      for(let i=0;i<count;i++){const s=step(prev,i+1);prefix.push(s);prev=s.next.descriptor}
      const e={version:1,initial_pin:trust.initial_pin,prefix,first:step(prev,count+1),second:step(prev,count+1)};
      need(at===data.length&&fork.validate(trust,genesis,e)&&equal(encode(trust,genesis,e),data),"invalid/noncanonical fork proof");
      return e;
    }catch{return null}
  }
  return {encode,decode,max_bytes:MAX,step_bytes:34239};
}

function createFragmentKit(p,wire,maxBytes){
  const need=(x,m)=>{if(!x)throw Error(m)},U=Uint8Array,hex=p.hex,bytes=p.bytes,cat=p.cat;
  const CHUNK=24000,b=(...v)=>U.of(...v),le2=n=>b(n&255,n>>>8),le4=n=>b(n&255,n>>>8&255,n>>>16&255,n>>>24);
  const h=(s,...a)=>p.H("QPVM/FORK/FRAGMENT/"+s+"/v1",...a);
  const leaf=(total,index,data)=>h("LEAF",le4(total),le2(index),data),pad=(total,index)=>h("PAD",le4(total),le2(index)),node=(a,b)=>h("NODE",bytes(a),bytes(b)),wrap=(total,top)=>h("ROOT",le4(total),bytes(top));
  function meta(total){
    need(Number.isSafeInteger(total)&&total>0&&total<=maxBytes,"total bytes");
    const count=Math.ceil(total/CHUNK),depth=Math.ceil(Math.log2(count));return {count,depth};
  }
  function pack(data){
    need(data instanceof U,"fragment input");const total=data.length,{count,depth}=meta(total),width=2**depth;
    const chunks=Array.from({length:count},(_,i)=>data.slice(i*CHUNK,(i+1)*CHUNK));
    const levels=[Array.from({length:width},(_,i)=>i<count?leaf(total,i,chunks[i]):pad(total,i))];
    while(levels.at(-1).length>1){const a=levels.at(-1);levels.push(Array.from({length:a.length/2},(_,i)=>node(a[2*i],a[2*i+1])))}
    const root=wrap(total,levels.at(-1)[0]);
    const payloads=chunks.map((data,index)=>{
      let i=index,branch=[];for(let j=0;j<depth;j++){branch.push(bytes(levels[j][i^1]));i>>=1}
      return cat(bytes("51504732"),bytes(root),le4(total),le2(index),...branch,data);
    });
    return {root,total,count,payloads,scripts:payloads.map(wire.push)};
  }
  function decode(expectedRoot,script){
    try{
      const v=wire.unpush(script,CHUNK+42+32*Math.ceil(Math.log2(Math.ceil(maxBytes/CHUNK))));
      need(v.length>=43&&hex(v.slice(0,4))==="51504732"&&hex(v.slice(4,36))===expectedRoot,"root/tag");
      const total=v[36]+256*v[37]+65536*v[38]+16777216*v[39],index=v[40]+256*v[41],{count,depth}=meta(total);
      need(index<count,"fragment index");
      const n=Math.min(CHUNK,total-index*CHUNK);need(v.length===42+32*depth+n,"fragment size");
      const data=v.slice(42+32*depth);let x=leaf(total,index,data),i=index;
      for(let j=0;j<depth;j++){const sibling=hex(v.slice(42+32*j,74+32*j));x=i&1?node(sibling,x):node(x,sibling);i>>=1}
      need(wrap(total,x)===expectedRoot&&wire.push(v)===script,"fragment path");
      return {total,index,count,data};
    }catch{return null}
  }
  function assemble(root,scripts){
    need(typeof root==="string"&&/^[a-f0-9]{64}$/.test(root)&&Array.isArray(scripts)&&scripts.length<=512,"fragment scan budget");
    const rows=new Map();let total=null,count=null,invalid=0;
    for(const s of scripts){
      const v=decode(root,s);if(!v){invalid++;continue}
      if(total===null){total=v.total;count=v.count}
      need(total===v.total&&count===v.count,"conflicting bound metadata");
      if(rows.has(v.index))need(hex(rows.get(v.index))===hex(v.data),"conflicting authenticated fragment");
      else rows.set(v.index,v.data);
    }
    if(count===null||rows.size!==count)return {status:"INCOMPLETE",received:rows.size,expected:count,invalid};
    const data=cat(...Array.from({length:count},(_,i)=>rows.get(i)));need(data.length===total,"assembled length");
    need(pack(data).root===root,"noncanonical fragment root/padding");
    return {status:"COMPLETE",received:count,expected:count,invalid,data};
  }
  return {pack,decode,assemble,chunk_bytes:CHUNK};
}

function createChoiceKit(p,wire,rotation){
  const need=(v,m)=>{if(!v)throw Error(m)},hex=x=>typeof x==="string"&&/^[a-f0-9]{64}$/.test(x),uint=x=>Number.isSafeInteger(x)&&x>=0&&x<=0xffffffff&&!Object.is(x,-0);
  const payload=id=>{need(hex(id),"rotation ID");return p.cat(p.bytes("51504332"),p.bytes(id))};
  function decode(script){try{const b=wire.unpush(script,36);need(b.length===36&&p.hex(b.slice(0,4))==="51504332"&&wire.push(b)===script,"marker");return p.hex(b.slice(4))}catch{return null}}
  // The exact root-signed candidate has been independently validated and
  // locally agreed before publication. Marker is a bearer relay receipt,
  // not authentication of a new choice, and never clears a fork/retirement.
  function select(trust,genesis,steps,step,approval,view){
    try{
      const old=rotation.replay(trust,genesis,steps),next=rotation.replay(trust,genesis,[...steps,step]),id=rotation.id(step.statement);
      need(approval===id,"local exact choice approval");
      const prior=old.head.descriptor.policy,policy=next.head.descriptor.policy,from=prior.activation_height+prior.window+prior.min_depth-1,end=policy.activation_height-policy.min_depth+1;
      if(end<=from)return {status:"NO_PUBLICATION_INTERVAL",from,end};
      need(view&&uint(view.tip_height)&&view.tip_height>=from&&view.complete_from===from&&view.complete_through===view.tip_height&&Array.isArray(view.events),"complete local view");
      const horizon=view.tip_height-policy.min_depth+1;
      if(view.tip_height>policy.activation_height)return {status:"CHOICE_ACTIVATION_PASSED",from,end,horizon};
      const events=view.events.map(e=>{need(e&&uint(e.height)&&e.height>=from&&e.height<=view.tip_height&&uint(e.tx_index)&&uint(e.vout)&&hex(e.txid)&&typeof e.script==="string","event");return e}).filter(e=>e.height>from&&e.height<=end&&e.height<=horizon).sort((a,b)=>a.height-b.height||a.tx_index-b.tx_index||a.vout-b.vout);
      const e=events.find(e=>decode(e.script)===id);
      return e?{status:"CHOICE_PUBLISHED",id,height:e.height,txid:e.txid,vout:e.vout,from,end,horizon}:{status:horizon>=end?"CHOICE_WINDOW_EXPIRED":"WAITING_CHOICE",from,end,horizon};
    }catch(e){return {status:"UNKNOWN_CHOICE",reason:e.message}}
  }
  function append(trust,history,guarded,step,local,view,newArchive,oldArchive){
    need(local&&view&&local.tip_height===view.tip_height,"same local tip");
    const {genesis,steps}=history.load(),r=select(trust,genesis,steps,step,local.approved_rotation,view);
    need(r.status==="CHOICE_PUBLISHED","agreed choice publication missing or unsettled");
    // Recheck the existing fork latch and the unspent-parent/local recovery
    // guards. No cached or remotely asserted choice result enters this path.
    return guarded.append(step,local,newArchive,oldArchive);
  }
  return {payload,script:id=>wire.push(payload(id)),decode,select,append};
}

module.exports={createCompactForkKit,createFragmentKit,createChoiceKit};
