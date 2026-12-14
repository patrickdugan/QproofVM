"use strict";

function createScriptKit(sha256) {
  const U=Uint8Array, O={ZERO:0,IF:0x63,ELSE:0x67,ENDIF:0x68,VERIFY:0x69,TOALT:0x6b,FROMALT:0x6c,TWODROP:0x6d,TWODUP:0x6e,DROP:0x75,DUP:0x76,PICK:0x79,SWAP:0x7c,SIZE:0x82,EQUAL:0x87,EQUALVERIFY:0x88,ADD:0x93,SUB:0x94,NUMEQUALVERIFY:0x9d,NUMNOTEQUAL:0x9e,GTE:0xa2,WITHIN:0xa5,SHA256:0xa8};
  const need=(v,s)=>{if(!v)throw Error(s)};
  const cat=(...a)=>{let out=new U(a.reduce((n,x)=>n+x.length,0)),i=0;for(const x of a){out.set(x,i);i+=x.length}return out};
  const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");
  const bytes=s=>{need(typeof s==="string"&&s.length%2===0&&/^[0-9a-f]*$/.test(s),"hex");return U.from(s.match(/../g)||[],x=>parseInt(x,16))};
  const equal=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
  const byte=n=>U.of(n);
  const isByte=n=>Number.isInteger(n)&&n>=0&&n<=255;
  function num(n){
    need(Number.isSafeInteger(n)&&Math.abs(n)<=0x7fffffff,"script number");
    if(n===0)return new U();
    let x=Math.abs(n),a=[];while(x){a.push(x%256);x=Math.floor(x/256)}
    if(a.at(-1)&128)a.push(n<0?128:0);else if(n<0)a[a.length-1]|=128;
    return U.from(a);
  }
  function decodeNum(b){
    need(b.length<=4,"scriptnum size");
    if(!b.length)return 0;
    need((b.at(-1)&127)!==0||(b.length>1&&(b[b.length-2]&128)!==0),"nonminimal scriptnum");
    let v=0;for(let i=0;i<b.length;i++)v+=(i===b.length-1?b[i]&127:b[i])*256**i;
    return b.at(-1)&128?-v:v;
  }
  const truth=b=>b.some((v,i)=>v!==0&&!(i===b.length-1&&v===128));
  function push(b){
    need(b instanceof U&&b.length<=75,"small push");
    if(b.length===0)return byte(0);
    if(b.length===1&&b[0]>=1&&b[0]<=16)return byte(0x50+b[0]);
    if(b.length===1&&b[0]===0x81)return byte(0x4f);
    return cat(byte(b.length),b);
  }
  const nPush=n=>push(num(n));
  const ops=(...x)=>U.from(x);
  const range=()=>cat(ops(O.DUP,O.ZERO),nPush(256),ops(O.WITHIN,O.VERIFY));
  function arithmetic(op,arg){
    need(["add","xor"].includes(op)&&isByte(arg),"opcode/arg");
    if(op==="add")return cat(nPush(arg),ops(O.ADD,O.DUP),nPush(256),ops(O.GTE,O.IF),nPush(256),ops(O.SUB,O.ENDIF));
    // Stack: [..., residual]. Move to [..., result=0, residual].
    // Consume high bits of residual, adding exactly the flipped bit to result.
    const out=[ops(O.ZERO,O.SWAP)];
    for(let w=128;w>=1;w>>=1){
      const accumulate=cat(ops(O.SWAP),nPush(w),ops(O.ADD,O.SWAP));
      out.push(ops(O.DUP),nPush(w),ops(O.GTE,O.IF),nPush(w),ops(O.SUB));
      if(!(arg&w))out.push(accumulate);
      out.push(ops(O.ELSE));
      if(arg&w)out.push(accumulate);
      out.push(ops(O.ENDIF));
    }
    out.push(ops(O.DROP));return cat(...out);
  }
  function fraudScript(op,arg,ha,hb){
    need(ha.length===32&&hb.length===32,"commitment length");
    // Witness order: before, after. The after commitment is checked first.
    return cat(ops(O.DUP,O.SHA256),push(hb),ops(O.EQUALVERIFY),range(),ops(O.SWAP,O.DUP,O.SHA256),push(ha),ops(O.EQUALVERIFY),range(),arithmetic(op,arg),ops(O.NUMNOTEQUAL));
  }
  function committedFraud(op,arg,a,b){
    need(isByte(a)&&isByte(b),"byte state");
    return fraudScript(op,arg,sha256(num(a)),sha256(num(b)));
  }
  function hashGate(preimageHash){need(preimageHash.length===32,"hash gate");return cat(ops(O.SHA256),push(preimageHash),ops(O.EQUAL))}
  function p2wsh(script){return cat(ops(0,32),sha256(script))}
  function tokens(script){
    need(script.length<=10000,"script size");
    const t=[];let i=0,opcount=0;
    while(i<script.length){
      const op=script[i++];
      if(op===0)t.push({push:new U()});
      else if(op<=75){need(i+op<=script.length,"truncated push");const data=script.slice(i,i+op);i+=op;need(equal(push(data),cat(byte(op),data)),"nonminimal push");t.push({push:data})}
      else if(op===0x4f)t.push({push:num(-1)});
      else if(op>=0x51&&op<=0x60)t.push({push:num(op-0x50)});
      else{need(Object.values(O).includes(op),"unsupported opcode "+op);opcount++;t.push({op})}
    }
    need(opcount<=201,"opcode limit");return {t,opcount,bytes:script.length};
  }
  function execute(compiled,witness){
    const st=witness.map(x=>U.from(x)),cond=[],alt=[];
    need(st.length<=1000&&st.every(x=>x.length<=520),"initial stack");
    const pop=()=>{need(st.length>0,"stack underflow");return st.pop()};
    const top=()=>{need(st.length>0,"stack underflow");return st.at(-1)};
    const popn=()=>decodeNum(pop());
    const bool=x=>num(x?1:0);
    for(const item of compiled.t){
      const op=item.op,active=cond.every(Boolean);
      if(op===O.IF){let yes=false;if(active){const x=pop();need(!x.length||equal(x,byte(1)),"minimal if");yes=truth(x)}cond.push(yes);continue}
      if(op===O.ELSE){need(cond.length>0,"unmatched else");cond[cond.length-1]=!cond.at(-1);continue}
      if(op===O.ENDIF){need(cond.length>0,"unmatched endif");cond.pop();continue}
      if(!active)continue;
      if(item.push!==undefined){st.push(item.push);continue}
      switch(op){
        case O.DUP:st.push(top());break;
        case O.TOALT:alt.push(pop());break;
        case O.FROMALT:need(alt.length>0,'alt underflow');st.push(alt.pop());break;
        case O.TWODROP:pop();pop();break;
        case O.TWODUP:need(st.length>=2,'2dup');st.push(st.at(-2),st.at(-1));break;
        case O.PICK:{const n=popn();need(n>=0&&n<st.length,'pick range');st.push(st[st.length-1-n]);break}
        case O.SWAP:{const b=pop(),a=pop();st.push(b,a);break}
        case O.DROP:pop();break;
        case O.SIZE:st.push(num(top().length));break;
        case O.SHA256:st.push(sha256(pop()));break;
        case O.EQUAL:{const b=pop(),a=pop();st.push(bool(equal(a,b)));break}
        case O.EQUALVERIFY:{const b=pop(),a=pop();need(equal(a,b),"equalverify");break}
        case O.VERIFY:need(truth(pop()),"verify");break;
        case O.ADD:{const b=popn(),a=popn();st.push(num(a+b));break}
        case O.SUB:{const b=popn(),a=popn();st.push(num(a-b));break}
        case O.GTE:{const b=popn(),a=popn();st.push(bool(a>=b));break}
        case O.NUMEQUALVERIFY:{const b=popn(),a=popn();need(a===b,'numequalverify');break}
        case O.NUMNOTEQUAL:{const b=popn(),a=popn();st.push(bool(a!==b));break}
        case O.WITHIN:{const max=popn(),min=popn(),x=popn();st.push(bool(min<=x&&x<max));break}
        default:throw Error("unsupported active opcode");
      }
      need(st.length+alt.length<=1000&&st.every(x=>x.length<=520)&&alt.every(x=>x.length<=520),"stack limit");
    }
    need(!cond.length,"unbalanced conditional");need(!alt.length,"reference compiler requires balanced altstack");return st;
  }
  function evaluate(script,witness){
    try{const c=tokens(script),st=execute(c,witness);return {ok:st.length===1&&truth(st[0]),stack:st.map(hex),opcount:c.opcount,bytes:c.bytes}}
    catch(e){return {ok:false,reason:e.message}}
  }
  function checkP2WSH(scriptPubKey,witness){
    try{need(witness.length>=1,"missing witness script");const script=witness.at(-1);need(equal(scriptPubKey,p2wsh(script)),"witness program mismatch");return evaluate(script,witness.slice(0,-1))}
    catch(e){return {ok:false,reason:e.message}}
  }
  function le(n,k){need(Number.isSafeInteger(n)&&n>=0,"uint");let v=BigInt(n),a=new U(k);for(let i=0;i<k;i++){a[i]=Number(v&255n);v>>=8n}need(v===0n,"uint overflow");return a}
  const cs=n=>n<253?byte(n):n<=65535?cat(byte(253),le(n,2)):cat(byte(254),le(n,4));
  const varbytes=b=>cat(cs(b.length),b);
  function serialize({txid,vout,outputs,sequence=0xfffffffe,locktime=0,witness},includeWitness=true){
    const prev=bytes(txid);need(prev.length===32&&Number.isInteger(vout)&&vout>=0&&vout<=0xffffffff,"outpoint");
    need(outputs.length>0&&outputs.every(x=>Number.isSafeInteger(x.value)&&x.value>=0&&x.value<=2100000000000000),"outputs");
    const body=cat(byte(1),U.from(prev).reverse(),le(vout,4),byte(0),le(sequence,4),cs(outputs.length),...outputs.map(o=>cat(le(o.value,8),varbytes(bytes(o.script)))));
    const use=includeWitness&&witness&&witness.length>0;
    return cat(le(2,4),...(use?[ops(0,1)]:[]),body,...(use?[cat(cs(witness.length),...witness.map(varbytes))]:[]),le(locktime,4));
  }
  const hashId=b=>hex(U.from(sha256(sha256(b))).reverse());
  function transaction(t){const raw=serialize(t),base=serialize(t,false);return {hex:hex(raw),txid:hashId(base),wtxid:hashId(raw),stripped_bytes:base.length,total_bytes:raw.length,weight:base.length*3+raw.length}}
  return {O,hex,bytes,cat,num,decodeNum,arithmetic,fraudScript,committedFraud,hashGate,p2wsh,tokens,execute,evaluate,checkP2WSH,serialize,transaction};
}

function runScriptTests(k,sha256) {
  let checks=0;const groups={};let group="scriptnum";
  const ok=(v,msg)=>{if(!v)throw Error(group+": "+msg);checks++;groups[group]=(groups[group]||0)+1};
  for(let n=0;n<=256;n++)ok(k.decodeNum(k.num(n))===n,"num "+n);
  ok(k.hex(k.num(128))==="8000","positive high bit");ok(k.hex(k.num(255))==="ff00","255");
  for(const h of ["00","80","0100","0080"]){let bad=false;try{k.decodeNum(k.bytes(h))}catch{bad=true}ok(bad,"nonminimal "+h)}
  group="exhaustive_arithmetic";
  const max={add:{bytes:0,opcount:0},xor:{bytes:0,opcount:0}};
  for(const op of ["add","xor"]){
    for(let arg=0;arg<=255;arg++){
      const c=k.tokens(k.arithmetic(op,arg));
      for(let a=0;a<=255;a++){const st=k.execute(c,[k.num(a)]),expect=op==="add"?(a+arg)&255:a^arg;ok(st.length===1&&k.decodeNum(st[0])===expect,op+" "+arg+" "+a)}
      const fs=k.tokens(k.committedFraud(op,arg,128,255));max[op].bytes=Math.max(max[op].bytes,fs.bytes);max[op].opcount=Math.max(max[op].opcount,fs.opcount);
    }
  }
  group="committed_fraud";
  const args=[0,1,15,16,17,63,127,128,129,254,255];
  for(const op of ["add","xor"])for(const arg of args)for(let a=0;a<=255;a++){
    const expect=op==="add"?(a+arg)&255:a^arg,b=(expect+1)&255;
    const honest=k.committedFraud(op,arg,a,expect),bad=k.committedFraud(op,arg,a,b);
    ok(!k.checkP2WSH(k.p2wsh(honest),[k.num(a),k.num(expect),honest]).ok,"honest "+op+" "+arg+" "+a);
    ok(k.checkP2WSH(k.p2wsh(bad),[k.num(a),k.num(b),bad]).ok,"wrong step");
    ok(!k.checkP2WSH(k.p2wsh(bad),[k.num((a+1)&255),k.num(b),bad]).ok,"wrong before");
    ok(!k.checkP2WSH(k.p2wsh(bad),[k.num(a),k.num(expect),bad]).ok,"wrong after");
  }
  group="malformed";
  const good=k.committedFraud("add",9,250,4);
  ok(!k.evaluate(good,[k.num(250)]).ok,"missing after");
  ok(!k.evaluate(good,[k.num(1),k.num(250),k.num(4)]).ok,"clean stack");
  ok(!k.checkP2WSH(k.p2wsh(good),[k.num(250),k.num(4),k.committedFraud("add",10,250,4)]).ok,"wrong witness script");
  for(const raw of [k.num(256),k.num(-1),k.bytes("00"),k.bytes("80"),k.bytes("0100000000")]){
    const bad=k.fraudScript("add",1,sha256(raw),sha256(k.num(4)));
    ok(!k.evaluate(bad,[raw,k.num(4)]).ok,"out-of-domain before");
    const bad2=k.fraudScript("xor",1,sha256(k.num(4)),sha256(raw));
    ok(!k.evaluate(bad2,[k.num(4),raw]).ok,"out-of-domain after");
  }
  group="payout_independence";
  const pre=k.bytes("11".repeat(32)),gate=k.hashGate(sha256(pre)),payoutA=k.hex(k.p2wsh(k.bytes("51"))),payoutB=k.hex(k.p2wsh(k.bytes("52"))),anchor="6a245150564d"+"ab".repeat(32);
  const tx={txid:"33".repeat(32),vout:0,outputs:[{value:90000,script:payoutA},{value:0,script:anchor}],witness:[pre,gate]};
  const left=k.transaction(tx),right=k.transaction({...tx,outputs:[{value:90000,script:payoutB},tx.outputs[1]]});
  ok(left.txid!==right.txid&&left.wtxid!==right.wtxid,"distinct transactions");
  ok(k.checkP2WSH(k.p2wsh(gate),tx.witness).ok,"hash gate");
  ok(k.checkP2WSH(k.p2wsh(gate),tx.witness).ok,"same witness alternative output");
  ok(!k.checkP2WSH(k.p2wsh(gate),[k.bytes("22".repeat(32)),gate]).ok,"wrong preimage");
  const ftx={...tx,witness:[k.num(250),k.num(4),good]},fleft=k.transaction(ftx),fright=k.transaction({...ftx,outputs:[{value:90000,script:payoutB},tx.outputs[1]]});
  ok(fleft.txid!==fright.txid,"distinct fraud payouts");
  ok(k.checkP2WSH(k.p2wsh(good),ftx.witness).ok,"fraud witness same for both");
  return {status:"PASS",checks,groups,arithmetic_cases:131072,committed_step_cases:2*args.length*256,max_fraud_script:max,example_fraud_script:k.hex(good),hashgate_transactions:{a:left,b:right},fraud_transactions:{a:fleft,b:fright},limitations:["restricted reference interpreter, not Bitcoin Core","synthetic outpoints and amounts","endpoint commitments fixed when script is created","no output introspection, no native payout authorization"]};
}

module.exports={createScriptKit,runScriptTests};
