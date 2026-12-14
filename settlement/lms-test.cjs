"use strict";
const fs=require("node:fs"),crypto=require("node:crypto"),path=require("node:path"),{createLMS,vectorTests}=require("./lms.cjs");
const hash=x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest()),bytes=s=>Uint8Array.from(Buffer.from(s,"hex"));
const lms=createLMS(hash),v=JSON.parse(fs.readFileSync(path.join(__dirname,"../fixtures/rfc8554-test1.json"),"utf8"));
if(process.argv[2]==="vectors"){console.log(JSON.stringify(vectorTests(lms,v,bytes),null,2))}
else{
 let checks=0;const ok=(v,m)=>{if(!v)throw Error(m);checks++},reject=fn=>{try{fn();return false}catch{return true}};
 const s=lms.fixture(Uint8Array.from({length:16},(_,i)=>i+11),hash(Uint8Array.of(0x99,0x09)));
 const message=q=>hash(Uint8Array.of(9,q)),C=q=>hash(Uint8Array.of(10,q));
 for(let q=0;q<32;q++){
  const m=message(q),sig=s.sign(q,m,C(q));
  ok(sig.length===1292&&lms.slot(sig)===q,"wire");
  ok(lms.verify(s.publicKey,m,sig),"valid signature");
  ok(!lms.verify(s.publicKey,message(q^1),sig),"wrong message");
  ok(reject(()=>s.sign(q,m,C(q))),"slot reuse");
  const changed=sig.slice();changed[1132+q]^=1;ok(!lms.verify(s.publicKey,m,changed),"changed path");
 }
 ok(reject(()=>s.sign(32,message(32),C(32))),"exhaustion");
 s.close();ok(reject(()=>s.unsafeTestSign(0,message(0),C(0))),"closed fixture");
 console.log(JSON.stringify({status:"PASS",checks,slots:32,public_key_bytes:s.publicKey.length,signature_bytes:1292,limitations:["public deterministic fixture seed; no production signer","all 32 slots exercised; independent RFC vector suite is separate"]},null,2));
}
