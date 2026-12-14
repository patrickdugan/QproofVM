"use strict";
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),crypto=require("node:crypto");
const {freePort,runBin,bech32}=require("./regtest.cjs");
const {createScriptKit}=require("./script.cjs"),{createDynamicKit}=require("./dynamic.cjs");
const hash=b=>Uint8Array.from(crypto.createHash("sha256").update(b).digest()),k=createScriptKit(hash),d=createDynamicKit(k,hash);

async function main(){
  const daemon=process.env.BITCOIND||"bitcoind",cli=process.env.BITCOIN_CLI||"bitcoin-cli";
  const datadir=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm-dynamic-regtest-")),port=await freePort();
  const base=["-regtest","-datadir="+datadir,"-rpcport="+port];
  function call(wallet,cmd,...args){
    const out=runBin(cli,[...base,...(wallet?["-rpcwallet=qpvm"]:[]),cmd,...args.map(x=>typeof x==="object"?JSON.stringify(x):String(x))]);
    if(out==="")return null;try{return JSON.parse(out)}catch{return out}
  }
  const rpc=(...a)=>call(false,...a),w=(...a)=>call(true,...a);
  const checks=[],observations=[],cases=[],selected=[],postfund=[];
  function ok(c,m){if(!c)throw Error(m);checks.push(m)}
  let running=false;
  try {
    runBin(daemon,[...base,"-daemon","-listen=0","-connect=0","-discover=0","-dnsseed=0","-fallbackfee=0.0002","-server=1"]);running=true;
    // bitcoin-cli -rpcwait still requires the authentication cookie to exist.
    const cookie=path.join(datadir,"regtest",".cookie");
    for(let i=0;i<600&&!fs.existsSync(cookie);i++)await new Promise(r=>setTimeout(r,100));
    if(!fs.existsSync(cookie))throw Error("regtest RPC cookie did not appear");
    const info=JSON.parse(runBin(cli,[...base,"-rpcwait","-rpcwaittimeout=60","getblockchaininfo"]));ok(info.chain==="regtest","isolated regtest");
    const version=rpc("getnetworkinfo").version;
    rpc("createwallet","qpvm");
    const mining=w("getnewaddress","","bech32");rpc("generatetoaddress",101,mining);
    const payoutA=rpc("validateaddress",w("getnewaddress","","bech32")).scriptPubKey;
    const payoutB=rpc("validateaddress",w("getnewaddress","","bech32")).scriptPubKey;
    ok(payoutA!==payoutB,"distinct disposable payout scripts");
    // Build all script commitments BEFORE funding and before selecting any endpoint.
    function stepCase(name,checked,op,arg,lane){
      const a=d.fixture(name+"-a",checked),b=d.fixture(name+"-b",checked);
      return {name,kind:"fraud",checked,op,arg,lane,a,b,script:d.fraudScript(op,arg,a.pub,b.pub,lane)};
    }
    cases.push(stepCase("raw_add",false,"add",9,"byte"),stepCase("raw_xor",false,"xor",60,"byte"),stepCase("checked_add",true,"add",127,"byte"));
    // Same pair of endpoint keys for the two checksum XOR lanes.
    const a=d.fixture("checked-xor-a",true),b=d.fixture("checked-xor-b",true);
    for(const lane of ["low","high"])cases.push({name:"checked_xor_"+lane,kind:"fraud",checked:true,op:"xor",arg:60,lane,a,b,script:d.fraudScript("xor",60,a.pub,b.pub,lane)});
    for(const checked of [false,true]){
      const name=checked?"checked_eq":"raw_eq",slot=d.fixture(name,checked);
      cases.push({name,kind:"equivocation",checked,slot,script:d.equivocationScript(slot.pub)});
      const openName=checked?"checked_open":"raw_open",openSlot=d.fixture(openName,checked);
      cases.push({name:openName,kind:"opening",checked,slot:openSlot,script:d.openingScript(openSlot.pub)});
    }
    const bad=d.fraudScript("xor",60,a.pub,b.pub,"byte");
    let oversize=false;try{k.tokens(bad)}catch(e){oversize=/opcode limit/.test(e.message)}
    ok(oversize,"full checksum XOR exceeds legacy opcode limit");
    cases.push({name:"checked_xor_full_negative",kind:"oversize",checked:true,a,b,script:bad});
    const amounts={};
    for(const c of cases){
      c.spk=k.hex(k.p2wsh(c.script));c.address=bech32(hash(c.script));
      const v=rpc("validateaddress",c.address);ok(v.isvalid===true&&v.scriptPubKey===c.spk,"address "+c.name);
      if(c.kind!=="oversize"){const meta=k.tokens(c.script);ok(meta.opcount<=201&&c.script.length<=3600,"resources "+c.name)}
      amounts[c.address]=0.001;
    }
    ok(Object.keys(amounts).length===cases.length,"distinct scripts");
    const funding=w("sendmany","",amounts);const fundedBlocks=rpc("generatetoaddress",6,mining);
    const decoded=rpc("decoderawtransaction",w("gettransaction",funding).hex);
    for(const c of cases){
      const matches=decoded.vout.filter(o=>o.scriptPubKey.hex===c.spk);
      ok(matches.length===1&&matches[0].value===0.001,"funded "+c.name);c.vout=matches[0].n;
      ok(rpc("gettxout",funding,c.vout,false)!==null,"confirmed "+c.name);
    }
    const choiceSeed=hash(k.bytes(fundedBlocks.at(-1))),anchor="6a245150564d"+k.hex(choiceSeed);
    // Chosen only once all outputs have confirmed. Synthetic keys are public.
    // Multiple counterfactual openings are deliberate test reuse, never protocol behavior.
    function spend(c,witness,payout=payoutA){
      return k.transaction({txid:funding,vout:c.vout,outputs:[{value:90000,script:payout},{value:0,script:anchor}],witness:[...witness,c.script]});
    }
    function observe(c,label,witness,expected,payout=payoutA){
      const tx=spend(c,witness,payout),parsed=rpc("decoderawtransaction",tx.hex);
      ok(parsed.txid===tx.txid&&parsed.hash===tx.wtxid&&parsed.weight===tx.weight,"wire "+label);
      if(c.kind!=="oversize")ok(k.checkP2WSH(k.bytes(c.spk),[...witness,c.script]).ok===expected,"reference "+label);
      const r=rpc("testmempoolaccept",[tx.hex])[0];
      ok(r.allowed===expected,"Core "+label+": "+JSON.stringify(r));
      observations.push({label,allowed:r.allowed===true,vsize:r.vsize??null,weight:tx.weight,reject_reason:r["reject-reason"]??null,txid:tx.txid});
      return tx;
    }
    for(let i=0;i<cases.length;i++){
      const c=cases[i],x=choiceSeed[i],altX=(x+67)&255;
      if(c.kind==="fraud"){
        const result=z=>c.op==="add"?(z+c.arg)&255:z^c.arg,wrong=y=>c.lane==="high"?y^16:y^1;
        const y=result(x),badY=wrong(y),wa=d.open(c.a.secrets,x),wb=d.open(c.b.secrets,badY);
        postfund.push({name:c.name,x,honest:y,wrong:badY,second_x:altX});
        observe(c,c.name+"_honest",[...wa,...d.open(c.b.secrets,y)],false);
        const fraud=observe(c,c.name+"_fraud_A",[...wa,...wb],true);
        const other=observe(c,c.name+"_fraud_B",[...wa,...wb],true,payoutB);
        ok(fraud.txid!==other.txid,"two payout candidates "+c.name);
        observe(c,c.name+"_second_value",[...d.open(c.a.secrets,altX),...d.open(c.b.secrets,wrong(result(altX)))],true);
        const corrupt=[...wa,...wb];corrupt[0]=new Uint8Array(32);observe(c,c.name+"_bad_preimage",corrupt,false);
        if(c.lane!=="byte")observe(c,c.name+"_other_lane_only",[...wa,...d.open(c.b.secrets,c.lane==="low"?y^16:y^1)],false);
        selected.push({c,tx:other,alternative:fraud});
      } else if(c.kind==="equivocation"){
        const one=d.open(c.slot.secrets,x),two=d.open(c.slot.secrets,altX);
        observe(c,c.name+"_same",[...one,...one],false);
        const tx=observe(c,c.name+"_distinct",[...one,...two],true,payoutB);
        selected.push({c,tx});
      } else if(c.kind==="opening"){
        const one=d.open(c.slot.secrets,x),released=c.checked?[0,1,17]:[0,17];
        observe(c,c.name+"_chosen",one,true);
        const mix=d.recombine(c.slot.secrets,released,16);
        const tx=observe(c,c.name+"_recombined",mix,true,payoutB);
        if(c.checked){
          const invalid=[...d.open(c.slot.secrets,16)];invalid[4]=d.open(c.slot.secrets,0)[4];invalid[5]=k.num(0);
          observe(c,c.name+"_checksum_mismatch",invalid,false);
        }
        selected.push({c,tx});
      } else {
        const y=x^60^1;
        observe(c,c.name,[...d.open(c.a.secrets,x),...d.open(c.b.secrets,y)],false);
      }
    }
    for(const f of selected)ok(rpc("sendrawtransaction",f.tx.hex)===f.tx.txid,"broadcast "+f.c.name);
    const mined=rpc("generatetoaddress",1,mining)[0];
    const txids=rpc("getblock",mined,1).tx;
    for(const f of selected){
      ok(txids.includes(f.tx.txid),"mined "+f.c.name);
      ok(rpc("gettxout",funding,f.c.vout,false)===null,"seal consumed "+f.c.name);
      ok(rpc("gettxout",f.tx.txid,0,false)?.scriptPubKey.hex===payoutB,"disposable payout "+f.c.name);
      if(f.alternative){const r=rpc("testmempoolaccept",[f.alternative.hex])[0];ok(r.allowed===false&&r["reject-reason"]==="missing-inputs","alternative excluded "+f.c.name)}
    }
    rpc("invalidateblock",mined);
    for(const f of selected)ok(rpc("gettxout",funding,f.c.vout,false)!==null,"reorg restored "+f.c.name);
    rpc("reconsiderblock",mined);
    for(const f of selected)ok(rpc("gettxout",funding,f.c.vout,false)===null,"reconsider consumed "+f.c.name);
    return {status:"PASS",chain:"regtest",core_version:version,checks:checks.length,check_labels:checks,observations,funding_txid:funding,choice_block:fundedBlocks.at(-1),choice_seed:k.hex(choiceSeed),postfund,confirmed:selected.map(f=>({name:f.c.name,txid:f.tx.txid,weight:f.tx.weight})),limitations:["public test keys and disposable regtest funds","counterfactual reuse deliberately tested","mempool rejections include policy","slot authentication is not a payout covenant or full trace-binding proof"]};
  } finally {
    if(running){
      try{rpc("stop")}catch(e){console.error("shutdown:",e.message)}
      if(!process.env.KEEP_QPVM_REGTEST){for(let i=0;i<100&&fs.existsSync(path.join(datadir,"regtest",".cookie"));i++)await new Promise(r=>setTimeout(r,100));if(!fs.existsSync(path.join(datadir,"regtest",".cookie")))fs.rmSync(datadir,{recursive:true,force:true})}
    }else fs.rmSync(datadir,{recursive:true,force:true});
  }
}
main().then(r=>console.log(JSON.stringify(r,null,2))).catch(e=>{console.error(e);process.exitCode=1});
