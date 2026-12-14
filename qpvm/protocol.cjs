"use strict";

function createProtocol(hash, shadowVerify) {
  // hash(Uint8Array) -> 32 bytes; shadowVerify is a local cryptographic adapter.
  const U = Uint8Array, MAX_MONEY=2100000000000000, TAG="6a245150564d", ZERO="00".repeat(32);
  const C={manifest:"QPVM/MANIFEST/v1",transition:"QPVM/TRANSITION/v1"};
  const fail=(s)=>{throw Error(s)};
  const check=(x,s)=>{if(!x)fail(s)};
  const hex=(b)=>Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");
  const ishex=(s,n)=>typeof s==="string"&&s.length===n*2&&/^[0-9a-f]*$/.test(s);
  const bytes=(s)=>{check(typeof s==="string"&&s.length%2===0&&/^[0-9a-f]*$/.test(s),"hex");return U.from(s.match(/../g)||[],x=>parseInt(x,16))};
  const ascii=(s)=>{check(typeof s==="string"&&/^[\x00-\x7f]*$/.test(s),"ascii");return U.from(s,x=>x.charCodeAt(0))};
  const cat=(...a)=>{const b=new U(a.reduce((n,v)=>n+v.length,0));let i=0;for(const v of a){b.set(v,i);i+=v.length}return b};
  const uint=(v,max=0xffffffff)=>Number.isSafeInteger(v)&&!Object.is(v,-0)&&v>=0&&v<=max;
  const le=(n,k)=>{check(uint(n,Number.MAX_SAFE_INTEGER),"integer");let b=new U(k),x=BigInt(n);for(let i=0;i<k;i++){b[i]=Number(x&255n);x>>=8n}check(!x,"overflow");return b};
  const vi=(n)=>{check(uint(n,0xffffffff),"compact size");return n<253?U.of(n):n<=65535?cat(U.of(253),le(n,2)):cat(U.of(254),le(n,4))};
  const reverse=(b)=>U.from(b).reverse();
  const H=(tag,...a)=>hex(hash(cat(ascii(tag+"\0"),...a)));
  const exact=(o,keys)=>o&&typeof o==="object"&&!Array.isArray(o)&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===keys.length&&keys.every(k=>Object.prototype.hasOwnProperty.call(o,k));
  function canonical(o,d=0) {
    check(d<=12,"canonical depth");
    if(o===null||typeof o==="boolean")return JSON.stringify(o);
    if(typeof o==="string"){check(/^[\x20-\x7e]*$/.test(o)&&o.length<=65536,"canonical ascii");return JSON.stringify(o)}
    if(typeof o==="number"){check(uint(o,Number.MAX_SAFE_INTEGER),"canonical uint");return String(o)}
    if(Array.isArray(o)){check(o.length<=1024&&Object.keys(o).length===o.length&&Array.from({length:o.length},(_,i)=>Object.prototype.hasOwnProperty.call(o,i)).every(Boolean),"canonical array");return "["+o.map(x=>canonical(x,d+1)).join(",")+"]"}
    check(o&&typeof o==="object"&&Object.getPrototypeOf(o)===Object.prototype,"canonical object");
    const k=Object.keys(o).sort();check(k.length<=64&&k.every(x=>/^[a-z_][a-z_0-9]*$/.test(x)&&!["constructor","prototype","__proto__"].includes(x)),"canonical keys");
    return "{"+k.map(x=>JSON.stringify(x)+":"+canonical(o[x],d+1)).join(",")+"}";
  }
  const objectHash=(tag,o)=>H(tag,ascii(canonical(o)));
  const outpoint=(x)=>exact(x,["txid","vout"])&&ishex(x.txid,32)&&uint(x.vout);
  const eqOut=(a,b)=>a.txid===b.txid&&a.vout===b.vout;
  function validProgram(p) {
    return Array.isArray(p)&&p.length<=255&&Object.keys(p).length===p.length&&Array.from({length:p.length},(_,i)=>Object.prototype.hasOwnProperty.call(p,i)).every(Boolean)&&p.every(x=>exact(x,["op","arg"])&&["add","xor"].includes(x.op)&&uint(x.arg,255));
  }
  function step(s,x){check(uint(s,255)&&exact(x,["op","arg"])&&["add","xor"].includes(x.op)&&uint(x.arg,255),"step");return x.op==="add"?(s+x.arg)&255:s^x.arg}
  function stateRoot(s){check(uint(s,255),"state");return H("QPVM/STATE/v1",U.of(s))}
  function traceFor(initial,program){check(uint(initial,255)&&validProgram(program),"program");const t=[initial];for(const x of program)t.push(step(t.at(-1),x));return t}
  const leaf=(i,s)=>{check(uint(i,255)&&uint(s,255),"leaf");return H("QPVM/TRACE/LEAF/v1",le(i,4),U.of(s))};
  const pad=(i)=>H("QPVM/TRACE/PAD/v1",le(i,4));
  const node=(a,b)=>H("QPVM/TRACE/NODE/v1",bytes(a),bytes(b));
  const rootFor=(len,top)=>H("QPVM/TRACE/ROOT/v1",le(len,4),bytes(top));
  function tree(t){
    check(Array.isArray(t)&&t.length>=1&&t.length<=256&&Object.keys(t).length===t.length&&Array.from({length:t.length},(_,i)=>Object.prototype.hasOwnProperty.call(t,i)).every(Boolean)&&t.every(x=>uint(x,255)),"trace");
    const size=2**Math.ceil(Math.log2(t.length)),levels=[Array.from({length:size},(_,i)=>i<t.length?leaf(i,t[i]):pad(i))];
    while(levels.at(-1).length>1){const l=levels.at(-1);levels.push(Array.from({length:l.length/2},(_,i)=>node(l[2*i],l[2*i+1])))}
    return {root:rootFor(t.length,levels.at(-1)[0]),opening(i){check(uint(i,t.length-1),"opening index");let j=i;const branch=[];for(let d=0;d<levels.length-1;d++){branch.push(levels[d][j^1]);j>>=1}return {index:i,state:t[i],branch}}};
  }
  function verifyOpening(root,len,o){
    try{
      check(ishex(root,32)&&uint(len,256)&&len>=1&&exact(o,["index","state","branch"])&&uint(o.index,len-1)&&uint(o.state,255)&&Array.isArray(o.branch)&&o.branch.length===Math.ceil(Math.log2(len))&&o.branch.every(x=>ishex(x,32)),"opening");
      let x=leaf(o.index,o.state),j=o.index;for(const b of o.branch){x=j&1?node(b,x):node(x,b);j>>=1}return rootFor(len,x)===root;
    }catch{return false}
  }
  function fraud(program,root,a,b){
    return validProgram(program)&&verifyOpening(root,program.length+1,a)&&verifyOpening(root,program.length+1,b)&&a.index+1===b.index&&step(a.state,program[a.index])!==b.state;
  }
  function endpointFraud(program,root,opening,expectedStateRoot,side){
    return validProgram(program)&&verifyOpening(root,program.length+1,opening)&&ishex(expectedStateRoot,32)&&["initial","final"].includes(side)&&opening.index===(side==="initial"?0:program.length)&&stateRoot(opening.state)!==expectedStateRoot;
  }
  // Restricted Bitcoin transaction grammar. Does not execute scripts or validate UTXO availability.
  function stripped(t,anchorOverride){
    const outputs=t.outputs.map((o,i)=>{const script=bytes(i===1&&anchorOverride!==undefined?anchorOverride:o.script);return cat(le(o.value,8),vi(script.length),script)});
    const inputs=t.inputs.map(i=>{const script=bytes(i.script);return cat(reverse(bytes(i.txid)),le(i.vout,4),vi(script.length),script,le(i.sequence,4))});
    return cat(le(t.version,4),vi(inputs.length),...inputs,vi(outputs.length),...outputs,le(t.locktime,4));
  }
  function parse(raw){
    check(typeof raw==="string"&&raw.length<=200000,"transaction size");const b=bytes(raw);let i=0;
    function take(n){check(uint(n,100000)&&i+n<=b.length,"truncated");const x=b.slice(i,i+n);i+=n;return x}
    function read(n){let v=0n;const a=take(n);for(let j=n-1;j>=0;j--)v=(v<<8n)|BigInt(a[j]);check(v<=BigInt(Number.MAX_SAFE_INTEGER),"unsafe uint");return Number(v)}
    function cs(){const x=read(1);if(x<253)return x;const y=read(x===253?2:x===254?4:8);check(y>=(x===253?253:x===254?65536:4294967296),"nonminimal compact size");return y}
    const version=read(4);let count=cs(),segwit=false;if(count===0){check(read(1)===1,"witness flag");segwit=true;count=cs()}
    check(count===1,"one seal input required");
    const inputs=[];for(let j=0;j<count;j++){const txid=hex(reverse(take(32))),vout=read(4),script=hex(take(cs())),sequence=read(4);inputs.push({txid,vout,script,sequence})}
    const nout=cs();check(nout===2,"two outputs required");const outputs=[];let total=0;
    for(let j=0;j<nout;j++){const value=read(8),script=hex(take(cs()));total+=value;check(uint(value,MAX_MONEY)&&total<=MAX_MONEY,"money");outputs.push({value,script})}
    let witness=[];if(segwit){let n=cs();check(uint(n,1000)&&n>0,"superfluous/large witness");for(let j=0;j<n;j++)witness.push(hex(take(cs())))}
    const locktime=read(4);check(i===b.length,"trailing transaction bytes");
    const t={version,inputs,outputs,locktime,witness,segwit};t.txid=hex(reverse(hash(hash(stripped(t)))));return t;
  }
  function template(t,seal,script){
    check(t.version===2&&t.inputs.length===1&&t.inputs[0].script===""&&eqOut(t.inputs[0],seal),"seal input");
    check(t.outputs.length===2&&t.outputs[0].script===script&&uint(t.outputs[0].value,MAX_MONEY)&&t.outputs[0].value>0&&t.outputs[1].value===0&&t.outputs[1].script.startsWith(TAG)&&ishex(t.outputs[1].script,38),"outputs");
  }
  function intent(t){return H("QPVM/INTENT/v1",stripped(t,TAG+ZERO))}
  function encodeTx(t,payload=ZERO){
    check(ishex(payload,32),"anchor payload");
    return hex(stripped({...t,outputs:[t.outputs[0],{value:0,script:TAG+payload}]}));
  }
  function manifestHash(m){
    check(exact(m,["version","network","chain_id","nonce","enrollment","genesis_seal","initial_state_root","seal_script","program"])&&m.version===1&&["signet","testnet4"].includes(m.network)&&ishex(m.chain_id,32)&&ishex(m.nonce,32)&&outpoint(m.genesis_seal)&&ishex(m.initial_state_root,32)&&ishex(m.seal_script,34)&&m.seal_script.startsWith("0020")&&validProgram(m.program),"manifest");
    const e=m.enrollment;check(exact(e,["outpoint","receipt_digest","public_key","key_id","cutoff_height","anchor_cutoff_height","min_depth"])&&outpoint(e.outpoint)&&ishex(e.receipt_digest,64)&&typeof e.public_key==="string"&&/^[A-Za-z0-9_-]{67}$/.test(e.public_key)&&typeof e.key_id==="string"&&/^key_[a-f0-9]{96}$/.test(e.key_id)&&uint(e.cutoff_height,10000000)&&uint(e.anchor_cutoff_height,10000000)&&uint(e.min_depth,10000)&&e.min_depth>=1,"enrollment");
    return objectHash("QPVM/MANIFEST/HASH/v1",m);
  }
  function signatureBytes(s){
    check(typeof s==="string"&&s.length===22784&&/^[A-Za-z0-9_-]+$/.test(s),"SLH signature encoding");
    // 17088 is divisible by 3, so there are no noncanonical trailing bits.
    const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",b=new U(17088);let j=0;
    for(let i=0;i<s.length;i+=4){const v=(alphabet.indexOf(s[i])<<18)|(alphabet.indexOf(s[i+1])<<12)|(alphabet.indexOf(s[i+2])<<6)|alphabet.indexOf(s[i+3]);b[j++]=v>>16;b[j++]=v>>8;b[j++]=v}
    return b;
  }
  function anchor(s,sig){return H("QPVM/ANCHOR/v1",bytes(objectHash("QPVM/STATEMENT/v1",s)),hash(signatureBytes(sig)))}
  // The authorization closure is supplied by the trusted local protocol
  // implementation, never deserialized from a peer's evidence. The
  // existing SLH entry point retains its signature grammar and anchor.
  function verifyCore(m,manifestSig,standing,s,sig,raw,trace,prior,authorize,headerOnly=false){
    try{
      const id=manifestHash(m),e=m.enrollment;signatureBytes(manifestSig);
      check(standing&&standing.status==="standing"&&standing.digest===e.receipt_digest&&standing.key_id===e.key_id&&standing.public_key===e.public_key&&standing.network===m.network&&standing.outpoint===e.outpoint.txid+":"+e.outpoint.vout&&standing.cutoff_height===e.cutoff_height&&standing.anchor_cutoff_height===e.anchor_cutoff_height&&standing.min_depth===e.min_depth,"standing");
      check(shadowVerify(m,manifestSig,e.public_key,C.manifest),"manifest signature");
      check(exact(prior,["epoch","seal","state_root"])&&uint(prior.epoch)&&outpoint(prior.seal)&&ishex(prior.state_root,32),"prior");
      if(prior.epoch===0)check(eqOut(prior.seal,m.genesis_seal)&&prior.state_root===m.initial_state_root,"genesis");
      check(exact(s,["version","network","chain_id","manifest_hash","role","epoch","parent","previous_state_root","next_state_root","trace_root","intent_hash","successor_vout"])&&s.version===1&&s.network===m.network&&s.chain_id===m.chain_id&&s.manifest_hash===id&&s.role==="operator"&&uint(s.epoch)&&s.epoch===prior.epoch+1&&outpoint(s.parent)&&eqOut(s.parent,prior.seal)&&s.previous_state_root===prior.state_root&&ishex(s.next_state_root,32)&&ishex(s.trace_root,32)&&ishex(s.intent_hash,32)&&s.successor_vout===0,"statement scope");
      const commitment=authorize(s,sig,e.public_key);
      check(ishex(commitment,32),"authenticated transition commitment");
      const t=parse(raw);template(t,s.parent,m.seal_script);
      check(intent(t)===s.intent_hash&&t.outputs[1].script===TAG+commitment,"transaction binding");
      if(headerOnly)return {status:"VALID_SCOPED_HEADER",successor:{epoch:s.epoch,seal:{txid:t.txid,vout:0},state_root:s.next_state_root}};
      check(Array.isArray(trace)&&trace.length===m.program.length+1&&stateRoot(trace[0])===s.previous_state_root&&stateRoot(trace.at(-1))===s.next_state_root&&tree(trace).root===s.trace_root,"trace endpoints/root");
      check(m.program.every((x,i)=>step(trace[i],x)===trace[i+1]),"execution");
      return {status:"VALID_EVIDENCE",successor:{epoch:s.epoch,seal:{txid:t.txid,vout:0},state_root:s.next_state_root}};
    }catch(e){return {status:"INVALID_EVIDENCE",reason:String(e.message||e)}}
  }
  function verifyEvidence(m,ms,standing,s,sig,raw,trace,prior){
    return verifyCore(m,ms,standing,s,sig,raw,trace,prior,(statement,signature,key)=>{
      signatureBytes(signature);check(shadowVerify(statement,signature,key,C.transition),"transition signature");
      return anchor(statement,signature);
    });
  }
  function scopedAuth(authorize){
    return (statement,signature,key)=>{
      check(ishex(signature,1292)&&typeof authorize==="function","scoped LMS signature encoding");
      return authorize(statement,signature,key);
    };
  }
  function verifyScopedHeader(m,ms,standing,s,sig,raw,prior,authorize){
    return verifyCore(m,ms,standing,s,sig,raw,null,prior,scopedAuth(authorize),true);
  }
  function verifyScopedEvidence(m,ms,standing,s,sig,raw,trace,prior,authorize){
    return verifyCore(m,ms,standing,s,sig,raw,trace,prior,scopedAuth(authorize));
  }
  return {C,TAG,ZERO,canonical,hex,bytes,cat,hash,H,objectHash,stateRoot,traceFor,tree,verifyOpening,fraud,endpointFraud,parse,intent,encodeTx,manifestHash,anchor,verifyEvidence,verifyScopedHeader,verifyScopedEvidence};
}

module.exports={createProtocol};
