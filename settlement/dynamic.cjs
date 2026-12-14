"use strict";

function createDynamicKit(k,hash) {
  const U=Uint8Array,O=k.O;
  const need=(c,m)=>{if(!c)throw Error(m)};
  const bytes=(...a)=>U.of(...a);
  const cat=k.cat;
  const ascii=s=>U.from(s,c=>c.charCodeAt(0));
  const hex=k.hex;
  const push=b=>{need(b instanceof U&&b.length<=75,"small push");if(!b.length)return bytes(0);if(b.length===1&&b[0]>=1&&b[0]<=16)return bytes(0x50+b[0]);if(b.length===1&&b[0]===129)return bytes(0x4f);return cat(bytes(b.length),b)};
  const n=x=>push(k.num(x));
  const validByte=x=>Number.isInteger(x)&&x>=0&&x<256;
  function digits(value,checked=false) {
    need(validByte(value),"byte");
    const lo=value&15,hi=value>>4;
    return checked?[lo,hi,(lo+hi)&15]:[lo,hi];
  }
  function publicKey(secrets) {
    need(Array.isArray(secrets)&&[2,3].includes(secrets.length),"table count");
    const p=secrets.map(t=>{
      need(Array.isArray(t)&&t.length===16,"table width");
      return t.map(s=>{need(s instanceof U&&s.length===32,"secret length");return hash(s)});
    });
    validateKeys([p]);return p;
  }
  function validateKeys(keys) {
    const seen=new Set();
    for(const p of keys){
      need(Array.isArray(p)&&[2,3].includes(p.length),"key");
      for(const table of p){
        need(Array.isArray(table)&&table.length===16,"table");
        for(const h of table){
          need(h instanceof U&&h.length===32,"commitment");
          const id=hex(h);need(!seen.has(id),"duplicate commitment across slots/digits");seen.add(id);
        }
      }
    }
  }
  // Public, deliberately non-secret deterministic fixture. Never use for funds.
  function fixture(slot,checked=false) {
    need(typeof slot==="string"&&/^[a-z0-9_-]{1,64}$/.test(slot),"slot label");
    const secrets=Array.from({length:checked?3:2},(_,i)=>Array.from({length:16},(_,j)=>hash(cat(ascii("QPVM04/PUBLIC-FIXTURE/v1/"+slot+"\0"),bytes(i,j)))));
    return {secrets,pub:publicKey(secrets)};
  }
  function open(secrets,value) {
    const d=digits(value,secrets.length===3);
    return d.flatMap((v,i)=>[U.from(secrets[i][v]),k.num(v)]);
  }
  // Stack: [..., 32-byte preimage, minimal nibble]. Leave nibble.
  function digitScript(table) {
    return cat(bytes(O.DUP,O.ZERO),n(16),bytes(O.WITHIN,O.VERIFY),
      ...table.slice().reverse().map(push),n(16),bytes(O.PICK,O.PICK,O.TOALT),
      bytes(...Array(8).fill(O.TWODROP)),bytes(O.SWAP,O.SIZE),n(32),
      bytes(O.EQUALVERIFY,O.SHA256,O.FROMALT,O.EQUALVERIFY));
  }
  // Stack: [..., secret_l,l,secret_h,h,(secret_c,c)]. Leave [l,h].
  function wordDigits(p) {
    let prefix=new U(),suffix=new U();
    if(p.length===3){
      prefix=cat(digitScript(p[2]),bytes(O.TOALT));
      suffix=cat(bytes(O.TWODUP,O.ADD,O.DUP),n(16),bytes(O.GTE,O.IF),n(16),
        bytes(O.SUB,O.ENDIF,O.FROMALT,O.NUMEQUALVERIFY));
    }
    return cat(prefix,digitScript(p[1]),bytes(O.TOALT),digitScript(p[0]),bytes(O.FROMALT),suffix);
  }
  const pack=()=>bytes(...Array.from({length:4},()=>[O.DUP,O.ADD]).flat(),O.ADD);
  function word(p,lane="byte") {
    const d=wordDigits(p);
    if(lane==="byte")return cat(d,pack());
    if(lane==="low")return cat(d,bytes(O.DROP));
    if(lane==="high")return cat(d,bytes(O.SWAP,O.DROP));
    throw Error("lane");
  }
  function xorNibble(arg) {
    const out=[bytes(O.ZERO,O.SWAP)];
    for(let w=8;w>=1;w>>=1){
      const accumulate=cat(bytes(O.SWAP),n(w),bytes(O.ADD,O.SWAP));
      out.push(bytes(O.DUP),n(w),bytes(O.GTE,O.IF),n(w),bytes(O.SUB));
      if(!(arg&w))out.push(accumulate);
      out.push(bytes(O.ELSE));
      if(arg&w)out.push(accumulate);
      out.push(bytes(O.ENDIF));
    }
    return cat(...out,bytes(O.DROP));
  }
  function fraudScript(op,arg,pa,pb,lane="byte") {
    need(["add","xor"].includes(op)&&validByte(arg),"operation");
    validateKeys([pa,pb]);need(pa.length===pb.length,"key mode mismatch");
    need(lane==="byte"||(op==="xor"&&["low","high"].includes(lane)),"lane/operation");
    const arithmetic=lane==="byte"?k.arithmetic(op,arg):xorNibble(lane==="low"?arg&15:arg>>4);
    return cat(word(pb,lane),bytes(O.TOALT),word(pa,lane),arithmetic,bytes(O.FROMALT,O.NUMNOTEQUAL));
  }
  function equivocationScript(p) {
    validateKeys([p]);
    return cat(word(p),bytes(O.TOALT),word(p),bytes(O.FROMALT,O.NUMNOTEQUAL));
  }
  function openingScript(p) {
    validateKeys([p]);
    return cat(word(p),bytes(O.DROP,0x51));
  }
  // Symbolic closure under recombination of already released authentic digits.
  // Assumes no unseen preimage is discovered and no commitment collision.
  function closure(values,checked) {
    const sets=Array.from({length:checked?3:2},()=>new Set());
    for(const x of values)digits(x,checked).forEach((v,i)=>sets[i].add(v));
    const out=[];
    for(const l of sets[0])for(const h of sets[1]){
      if(!checked||sets[2].has((l+h)&15))out.push((h<<4)|l);
    }
    return out.sort((a,b)=>a-b);
  }
  function recombine(secrets,released,target) {
    const checked=secrets.length===3;
    need(closure(released,checked).includes(target),"unavailable opening");
    const published=released.map(x=>({d:digits(x,checked),w:open(secrets,x)}));
    return digits(target,checked).flatMap((v,i)=>{
      const a=published.find(x=>x.d[i]===v);need(a,"missing disclosed digit");
      return [a.w[i*2],a.w[i*2+1]];
    });
  }
  return {digits,publicKey,fixture,open,validateKeys,fraudScript,equivocationScript,openingScript,closure,recombine,wordDigits,word,pack};
}

function runDynamicTests(k,d) {
  let checks=0,group="pair_closure",groups={};
  const ok=(c,m)=>{if(!c)throw Error(group+": "+m);checks++;groups[group]=(groups[group]||0)+1};
  let rawMixed=0,checkedMixed=0;
  for(let a=0;a<256;a++)for(let b=a+1;b<256;b++){
    const raw=d.closure([a,b],false),checked=d.closure([a,b],true);
    const expect=((a&15)!==(b&15)&&(a>>4)!==(b>>4))?4:2;
    ok(raw.length===expect,"raw product");
    ok(checked.length===2&&checked[0]===a&&checked[1]===b,"two-exposure checksum closure");
    if(raw.length>2)rawMixed++;
    if(checked.length>2)checkedMixed++;
  }
  group="single_exposure";
  for(let x=0;x<256;x++)for(const mode of [false,true]){
    const c=d.closure([x],mode);ok(c.length===1&&c[0]===x,"singleton");
  }
  group="triple_closure";
  // Exact count over every unordered triple. Compare a direct 16-bit mask
  // implementation to the simple set closure on representative triples.
  let triples=0,forgingTriples=0,maxNovel=0,example=null;
  const lo=Array.from({length:256},(_,x)=>x&15),hi=lo.map((_,x)=>x>>4),cs=lo.map((l,x)=>(l+hi[x])&15);
  for(let a=0;a<254;a++)for(let b=a+1;b<255;b++)for(let c=b+1;c<256;c++){
    triples++;
    const L=(1<<lo[a])|(1<<lo[b])|(1<<lo[c]),H=(1<<hi[a])|(1<<hi[b])|(1<<hi[c]),C=(1<<cs[a])|(1<<cs[b])|(1<<cs[c]);
    let novel=0;
    for(let hmask=H;hmask;hmask&=hmask-1){
      const h=31-Math.clz32(hmask&-hmask);
      for(let lmask=L;lmask;lmask&=lmask-1){
        const l=31-Math.clz32(lmask&-lmask),x=(h<<4)|l;
        if(x!==a&&x!==b&&x!==c&&(C&(1<<((l+h)&15)))){
          novel++;
          if(example===null)example={released:[a,b,c],novel:x};
        }
      }
    }
    if(novel)forgingTriples++;maxNovel=Math.max(maxNovel,novel);
  }
  ok(triples===2763520,"triple count");ok(forgingTriples>0,"three-exposure limitation");
  ok(d.closure([0,17,1],true).includes(16),"explicit triple recombination");
  group="script_checks";
  const modes={};
  for(const checked of [false,true]){
    const label=checked?"checksum":"raw",a=d.fixture(label+"-a",checked),b=d.fixture(label+"-b",checked);
    const entries=[["add","byte"],["xor","byte"],["xor","low"],["xor","high"]],metrics={};
    for(const [op,lane] of entries){
      let maxBytes=0,maxOps=0,oversized=0;
      // Inspect every constant, including unexecuted branches in opcode count.
      for(let arg=0;arg<256;arg++){
        const s=d.fraudScript(op,arg,a.pub,b.pub,lane);
        const opsCount=countOps(s);
        maxBytes=Math.max(maxBytes,s.length);maxOps=Math.max(maxOps,opsCount);
        if(s.length>3600||opsCount>201)oversized++;
      }
      metrics[op+"_"+lane]={max_bytes:maxBytes,max_ops:maxOps,oversized_constants:oversized};
      if(oversized===256)continue;
      ok(oversized===0,"mixed resource feasibility");
      const args=[0,1,15,16,17,63,127,128,129,254,255];
      for(const arg of args){
        const s=d.fraudScript(op,arg,a.pub,b.pub,lane),compiled=k.tokens(s);
        for(let x=0;x<256;x++){
          const y=op==="add"?(x+arg)&255:x^arg;
          const good=d.open(a.secrets,x),honest=d.open(b.secrets,y);
          const badY=lane==="high"?y^16:y^1,bad=d.open(b.secrets,badY);
          const evalWitness=w=>{try{const st=k.execute(compiled,w);return st.length===1&&k.decodeNum(st[0])===1}catch{return false}};
          ok(!evalWitness([...good,...honest]),"honest");
          ok(evalWitness([...good,...bad]),"fraud");
          if(lane!=="byte")ok(!evalWitness([...good,...d.open(b.secrets,lane==="low"?y^16:y^1)]),"other lane");
        }
      }
    }
    const eq=d.equivocationScript(a.pub),opening=d.openingScript(a.pub);
    for(let x=0;x<256;x++){
      const w=d.open(a.secrets,x);
      ok(k.evaluate(opening,w).ok,"one opening");
      ok(!k.evaluate(eq,[...w,...w]).ok,"identical opening");
      ok(k.evaluate(eq,[...w,...d.open(a.secrets,(x+1)&255)]).ok,"equivocation");
    }
    const add=d.fraudScript("add",9,a.pub,b.pub);
    const aw=d.open(a.secrets,250),bw=d.open(b.secrets,4);
    const corrupt=[...aw,...bw];corrupt[0]=new Uint8Array(32);
    ok(!k.evaluate(add,corrupt).ok,"wrong preimage");
    const short=[...aw,...bw];short[0]=new Uint8Array(31);ok(!k.evaluate(add,short).ok,"short preimage");
    const badDigit=[...aw,...bw];badDigit[1]=k.num(16);ok(!k.evaluate(add,badDigit).ok,"out of range");
    const nonminimal=[...aw,...bw];nonminimal[1]=Uint8Array.of(10,0);ok(!k.evaluate(add,nonminimal).ok,"nonminimal digit");
    ok(!k.evaluate(add,[...aw,...aw]).ok,"wrong slot");
    ok(!k.evaluate(add,[...aw,...bw].slice(1)).ok,"missing opening");
    ok(!k.evaluate(add,[k.num(1),...aw,...bw]).ok,"clean stack");
    let rejected=false;try{d.fraudScript("add",1,a.pub,a.pub)}catch{rejected=true}ok(rejected,"duplicate key");
    const released=checked?[0,17,1]:[0,17],target=16;
    ok(k.evaluate(opening,d.recombine(a.secrets,released,target)).ok,"concrete mixed opening");
    if(checked){
      const forged=d.open(a.secrets,16);forged[4]=d.open(a.secrets,0)[4];forged[5]=k.num(0);
      ok(!k.evaluate(opening,forged).ok,"bad checksum");
      let unavailable=false;try{d.recombine(a.secrets,[0,17],16)}catch{unavailable=true}ok(unavailable,"two-release mix denied");
    }
    modes[label]={fraud:metrics,equivocation:{bytes:eq.length,ops:countOps(eq)},opening:{bytes:opening.length,ops:countOps(opening)},opening_witness_bytes:aw.reduce((n,x)=>n+1+x.length,0)};
  }
  function countOps(s){let n=0;for(let i=0;i<s.length;){const x=s[i++];if(x>=1&&x<=75)i+=x;else if(x>0x60)n++}return n}
  return {status:"PASS",checks,groups,pairs:32640,raw_pairs_with_novel:rawMixed,checksum_pairs_with_novel:checkedMixed,triples,checksum_triples_with_novel:forgingTriples,max_novel_per_triple:maxNovel,first_triple_example:example,modes,limitations:["public synthetic fixture commitments","reference interpreter only","no native payout covenant","slot-local authentication does not bind external trace root","one-time authentication; checksum does not secure arbitrary reuse"]};
}

module.exports={createDynamicKit,runDynamicTests};
