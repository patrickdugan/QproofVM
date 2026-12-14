"use strict";

function createLMS(hash){
  const U=Uint8Array,need=(v,m)=>{if(!v)throw Error(m)};
  const cat=(...a)=>{const b=new U(a.reduce((n,x)=>n+x.length,0));let i=0;for(const x of a){b.set(x,i);i+=x.length}return b};
  const b16=n=>U.of(n>>>8,n&255),b32=n=>U.of(n>>>24,n>>>16&255,n>>>8&255,n&255),u32=(b,i)=>b[i]*16777216+b[i+1]*65536+b[i+2]*256+b[i+3];
  const equal=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
  const bytes=(x,n)=>x instanceof U&&(n===undefined||x.length===n);
  const D_PBLC=b16(0x8080),D_MESG=b16(0x8181),D_LEAF=b16(0x8282),D_INTR=b16(0x8383);
  const OTS=4,LMS=5,H=5,P=34,N=32,SLOTS=1<<H,SIG=1292;
  function coefficients(I,q,C,message){
    const Q=hash(cat(I,b32(q),D_MESG,C,message));need(bytes(Q,N),"hash size");
    const sum=Q.reduce((s,x)=>s+255-x,0);
    return cat(Q,b16(sum));
  }
  function chain(I,q,i,x,from,to){
    for(let j=from;j<to;j++)x=hash(cat(I,b32(q),b16(i),U.of(j),x));
    return x;
  }
  const K=(I,q,ends)=>hash(cat(I,b32(q),D_PBLC,...ends));
  function verify(pub,message,sig){
    try{
      need(bytes(pub,56)&&bytes(message)&&bytes(sig,SIG),"wire length");
      need(u32(pub,0)===LMS&&u32(pub,4)===OTS&&u32(sig,4)===OTS&&u32(sig,1128)===LMS,"parameter types");
      const q=u32(sig,0);need(q<SLOTS,"leaf number");
      const I=pub.slice(8,24),C=sig.slice(8,40),a=coefficients(I,q,C,message);
      const ends=Array.from({length:P},(_,i)=>chain(I,q,i,sig.slice(40+32*i,72+32*i),a[i],255));
      let r=SLOTS+q,tmp=hash(cat(I,b32(r),D_LEAF,K(I,q,ends)));
      for(let j=0;j<H;j++){const sibling=sig.slice(1132+32*j,1164+32*j);tmp=hash(cat(I,b32(r>>>1),D_INTR,...(r&1?[sibling,tmp]:[tmp,sibling])));r>>>=1}
      return equal(tmp,pub.slice(24));
    }catch{return false}
  }
  // RFC 8554 Appendix A private elements. This fixture-only signer takes
  // public deterministic seeds for interoperability and isolated regtest.
  // A production signer requires protected entropy and nonrollback state.
  function fixture(I,seed){
    need(bytes(I,16)&&bytes(seed,32),"fixture seed");
    I=I.slice();seed=seed.slice();
    const x=(q,i)=>hash(cat(I,b32(q),b16(i),U.of(255),seed));
    const T=Array(2*SLOTS);
    for(let q=0;q<SLOTS;q++){const r=SLOTS+q;T[r]=hash(cat(I,b32(r),D_LEAF,K(I,q,Array.from({length:P},(_,i)=>chain(I,q,i,x(q,i),0,255)))))}
    for(let r=SLOTS-1;r>=1;r--)T[r]=hash(cat(I,b32(r),D_INTR,T[2*r],T[2*r+1]));
    const publicKey=cat(b32(LMS),b32(OTS),I,T[1]);
    let closed=false;
    const used=new Set();
    function sign(q,message,C){
      need(!closed&&Number.isInteger(q)&&q>=0&&q<SLOTS&&!used.has(q)&&bytes(message)&&bytes(C,32),"fixture slot reused/invalid");
      used.add(q);
      return unsafeTestSign(q,message,C);
    }
    // Explicitly counterfactual reuse for negative tests only.
    function unsafeTestSign(q,message,C){
      need(!closed&&Number.isInteger(q)&&q>=0&&q<SLOTS&&bytes(message)&&bytes(C,32),"fixture signing");
      const a=coefficients(I,q,C,message),ys=Array.from({length:P},(_,i)=>chain(I,q,i,x(q,i),0,a[i])),path=[];
      let r=SLOTS+q;for(let j=0;j<H;j++){path.push(T[r^1]);r>>>=1}
      return cat(b32(q),b32(OTS),C,...ys,b32(LMS),...path);
    }
    return {publicKey,sign,unsafeTestSign,close(){closed=true;seed.fill(0)}};
  }
  return {verify,fixture,slot:sig=>bytes(sig,SIG)?u32(sig,0):null,params:{lms:5,lmots:4,height:H,slots:SLOTS,public_key_bytes:56,signature_bytes:SIG}};
}

function vectorTests(lms,v,bytes){
  const pub=bytes(v.public_key),child=bytes(v.child_key),msg=bytes(v.message),top=bytes(v.top_signature),sig=bytes(v.child_signature);
  let checks=0;const ok=(x,m)=>{if(!x)throw Error(m);checks++};
  ok(lms.verify(pub,child,top),"RFC 8554 HSS top LMS signature");
  ok(lms.verify(child,msg,sig),"RFC 8554 HSS child LMS signature");
  for(const [key,message,s] of [[pub,child,top],[child,msg,sig]]){
    for(const i of [0,4,8,39,40,1119,1128,1132,1291]){const b=s.slice();b[i]^=1;ok(!lms.verify(key,message,b),"mutated vector signature "+i)}
    const m=message.slice();m[0]^=1;ok(!lms.verify(key,m,s),"wrong message");
    const k=key.slice();k[55]^=1;ok(!lms.verify(k,message,s),"wrong root");
    ok(!lms.verify(key,message,s.slice(0,-1)),"truncation");
  }
  return {status:"PASS",checks,external_lms_signatures:2,source_commit:v.source_commit,source_blob:v.source_blob,parameters:lms.params};
}

module.exports={createLMS,vectorTests};
