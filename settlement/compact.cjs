"use strict";

function createCompactKit(k,d){
  const U=Uint8Array,O=k.O,cat=k.cat;
  const op=(...x)=>U.of(...x);
  const n=x=>{const b=k.num(x);if(!b.length)return op(0);if(b.length===1&&b[0]>=1&&b[0]<=16)return op(0x50+b[0]);return cat(op(b.length),b)};
  const need=(v,m)=>{if(!v)throw Error(m)};
  // Input: [..., nibble] already authenticated/range-checked by wordDigits.
  // Push table in reverse order so depth d selects f(d). Retain only f(d).
  function nibbleLookup(arg){
    need(Number.isInteger(arg)&&arg>=0&&arg<16,"nibble argument");
    return cat(...Array.from({length:16},(_,i)=>n((15-i)^arg)),n(16),
      op(O.PICK,O.PICK,O.TOALT,...Array(8).fill(O.TWODROP),O.DROP,O.FROMALT));
  }
  // Input [..., low, high], output [..., low XOR arg.low, high XOR arg.high].
  function xorDigits(arg){
    need(Number.isInteger(arg)&&arg>=0&&arg<256,"byte argument");
    return cat(nibbleLookup(arg>>4),op(O.TOALT),nibbleLookup(arg&15),op(O.FROMALT));
  }
  function fraudScript(arg,pa,pb){
    d.validateKeys([pa,pb]);need(pa.length===3&&pb.length===3,"checked keys");
    // The two decoded endpoints and both checksums are authenticated. Compare
    // the packed byte after transforming both nibbles of the first endpoint.
    return cat(d.word(pb),op(O.TOALT),d.wordDigits(pa),xorDigits(arg),d.pack(),op(O.FROMALT,O.NUMNOTEQUAL));
  }
  return {nibbleLookup,xorDigits,fraudScript};
}

function runCompactTests(k,d,c){
  let checks=0;const ok=(v,m)=>{if(!v)throw Error(m);checks++};
  const a=d.fixture("qpvm05-compact-a",true),b=d.fixture("qpvm05-compact-b",true);
  let maxBytes=0,maxOps=0,minOps=999,maxVsize=0;
  const cases=[];
  for(let arg=0;arg<256;arg++){
    const s=c.fraudScript(arg,a.pub,b.pub),meta=k.tokens(s);
    ok(meta.bytes<=3600&&meta.opcount<=201,"resource bound "+arg);
    maxBytes=Math.max(maxBytes,meta.bytes);maxOps=Math.max(maxOps,meta.opcount);minOps=Math.min(minOps,meta.opcount);
    const lookup=k.tokens(k.cat(c.xorDigits(arg),d.pack()));
    for(let x=0;x<256;x++){
      const st=k.execute(lookup,[k.num(x&15),k.num(x>>4)]);
      ok(st.length===1&&k.decodeNum(st[0])===(x^arg),"lookup "+x+":"+arg);
    }
  }
  for(const arg of [0,1,15,16,17,63,127,128,129,254,255]){
    const s=c.fraudScript(arg,a.pub,b.pub),t=k.tokens(s);
    for(let x=0;x<256;x++){
      const wa=d.open(a.secrets,x),y=x^arg;
      for(const mask of [0,1,16,255]){
        const wb=d.open(b.secrets,y^mask),st=k.execute(t,[...wa,...wb]);
        ok(st.length===1&&k.decodeNum(st[0])===(mask?1:0),"fraud "+arg+":"+x+":"+mask);
      }
    }
    const w=[...d.open(a.secrets,255),...d.open(b.secrets,(255^arg)^1),s];
    const tx=k.transaction({txid:"55".repeat(32),vout:0,outputs:[{value:90000,script:"0014"+"66".repeat(20)},{value:0,script:"6a245150564d"+"77".repeat(32)}],witness:w});
    maxVsize=Math.max(maxVsize,Math.ceil(tx.weight/4));cases.push({arg,bytes:t.bytes,opcount:t.opcount,fixture_vsize:Math.ceil(tx.weight/4)});
  }
  const s=c.fraudScript(60,a.pub,b.pub),wa=d.open(a.secrets,165),wb=d.open(b.secrets,152);
  ok(k.evaluate(s,[...wa,...wb]).ok,"wrong step");
  const bad=[...wa,...wb];bad[4]=d.open(a.secrets,0)[4];bad[5]=k.num(0);ok(!k.evaluate(s,bad).ok,"checksum mismatch");
  const corrupted=[...wa,...wb];corrupted[0]=new Uint8Array(32);ok(!k.evaluate(s,corrupted).ok,"wrong preimage");
  ok(!k.evaluate(s,[...wb,...wa]).ok,"wrong slot");
  return {status:"PASS",checks,arguments:256,lookup_cases:65536,full_predicate_cases:11*256*4,max_bytes:maxBytes,max_ops:maxOps,min_ops:minOps,max_sampled_fixture_vsize:maxVsize,cases};
}

module.exports={createCompactKit,runCompactTests};
if(require.main===module){
  const crypto=require("node:crypto"),{createScriptKit}=require("./script.cjs"),{createDynamicKit}=require("./dynamic.cjs");
  const hash=b=>Uint8Array.from(crypto.createHash("sha256").update(b).digest()),k=createScriptKit(hash),d=createDynamicKit(k,hash);
  console.log(JSON.stringify(runCompactTests(k,d,createCompactKit(k,d)),null,2));
}
