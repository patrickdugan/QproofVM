"use strict";
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),net=require("node:net"),crypto=require("node:crypto"),{spawnSync}=require("node:child_process");
const {createScriptKit}=require("./script.cjs");
const hash=b=>Uint8Array.from(crypto.createHash("sha256").update(b).digest());
const k=createScriptKit(hash);
function freePort(){return new Promise((resolve,reject)=>{const s=net.createServer();s.once("error",reject);s.listen(0,"127.0.0.1",()=>{const port=s.address().port;s.close(e=>e?reject(e):resolve(port))})})}
function runBin(bin,args,timeout=90000){
  const r=spawnSync(bin,args,{encoding:"utf8",timeout,maxBuffer:8*1024*1024});
  if(r.error)throw r.error;
  if(r.status!==0)throw Error(bin+" exited "+r.status+": "+r.stderr.trim().slice(0,1000));
  return r.stdout.trim();
}
function bech32(program){
  const hrp="bcrt",alphabet="qpzry9x8gf2tvdw0s3jn54khce6mua7l",gen=[0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3];
  let acc=0,bits=0;const data=[0];
  for(const v of program){acc=(acc<<8)|v;bits+=8;while(bits>=5){bits-=5;data.push((acc>>>bits)&31)}}
  if(bits)data.push((acc<<(5-bits))&31);
  const expand=[...Array.from(hrp,c=>c.charCodeAt(0)>>5),0,...Array.from(hrp,c=>c.charCodeAt(0)&31)];
  let chk=1;
  for(const v of [...expand,...data,0,0,0,0,0,0]){const top=chk>>>25;chk=((chk&0x1ffffff)<<5)^v;for(let i=0;i<5;i++)if((top>>>i)&1)chk^=gen[i]}
  chk^=1;
  return hrp+"1"+[...data,...Array.from({length:6},(_,i)=>(chk>>>(5*(5-i)))&31)].map(v=>alphabet[v]).join("");
}
async function main(){
  const daemon=process.env.BITCOIND||"bitcoind",cli=process.env.BITCOIN_CLI||"bitcoin-cli";
  const datadir=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm-regtest-")),port=await freePort();
  const base=["-regtest","-datadir="+datadir,"-rpcport="+port];
  const call=(wallet,cmd,...args)=>{
    const out=runBin(cli,[...base,...(wallet?["-rpcwallet=qpvm"]:[]),cmd,...args.map(x=>typeof x==="object"?JSON.stringify(x):String(x))]);
    if(out==="")return null;
    try{return JSON.parse(out)}catch{return out}
  };
  const rpc=(...args)=>call(false,...args),w=(...args)=>call(true,...args);
  const checks=[],observations=[];
  function ok(v,label){if(!v)throw Error("gate failed: "+label);checks.push(label)}
  let running=false;
  try{
    runBin(daemon,[...base,"-daemon","-listen=0","-connect=0","-discover=0","-dnsseed=0","-fallbackfee=0.0002","-server=1"]);
    running=true;
    // bitcoin-cli -rpcwait still requires the authentication cookie to exist.
    const cookie=path.join(datadir,"regtest",".cookie");
    for(let i=0;i<600&&!fs.existsSync(cookie);i++)await new Promise(r=>setTimeout(r,100));
    if(!fs.existsSync(cookie))throw Error("regtest RPC cookie did not appear");
    const info=JSON.parse(runBin(cli,[...base,"-rpcwait","-rpcwaittimeout=60","getblockchaininfo"]));
    ok(info.chain==="regtest","isolated regtest");
    const version=rpc("getnetworkinfo").version;
    rpc("createwallet","qpvm");
    const mining=w("getnewaddress","","bech32");
    rpc("generatetoaddress",101,mining);
    const addressA=w("getnewaddress","","bech32"),addressB=w("getnewaddress","","bech32");
    const payoutA=rpc("validateaddress",addressA).scriptPubKey,payoutB=rpc("validateaddress",addressB).scriptPubKey;
    ok(payoutA!==payoutB,"distinct payout outputs");
    const pre=k.bytes("11".repeat(32)),gate=k.hashGate(hash(pre));
    const cases=[
      {name:"hash_gate",script:gate,witness:[pre]},
      {name:"add_fraud",script:k.committedFraud("add",9,250,4),witness:[k.num(250),k.num(4)]},
      {name:"add_honest",script:k.committedFraud("add",9,250,3),witness:[k.num(250),k.num(3)]},
      {name:"xor_fraud",script:k.committedFraud("xor",60,165,152),witness:[k.num(165),k.num(152)]},
      {name:"xor_honest",script:k.committedFraud("xor",60,165,153),witness:[k.num(165),k.num(153)]},
      {name:"range_reject",script:k.fraudScript("add",1,hash(k.num(256)),hash(k.num(3))),witness:[k.num(256),k.num(3)]}
    ];
    const amounts={};
    for(const c of cases){
      c.spk=k.hex(k.p2wsh(c.script));c.address=bech32(hash(c.script));c.fullWitness=[...c.witness,c.script];
      const v=rpc("validateaddress",c.address);
      ok(v.isvalid===true&&v.scriptPubKey===c.spk,"Core address "+c.name);
      amounts[c.address]=0.001;
    }
    const funding=w("sendmany","",amounts);rpc("generatetoaddress",6,mining);
    const funded=w("gettransaction",funding),decoded=rpc("decoderawtransaction",funded.hex);
    for(const c of cases){
      const matches=decoded.vout.filter(o=>o.scriptPubKey.hex===c.spk);
      ok(matches.length===1&&matches[0].value===0.001,"funded "+c.name);c.vout=matches[0].n;
      ok(rpc("gettxout",funding,c.vout,false)!==null,"confirmed output "+c.name);
    }
    const anchor="6a245150564d"+"ab".repeat(32);
    function spend(c,payout,witness=c.fullWitness){
      return k.transaction({txid:funding,vout:c.vout,outputs:[{value:90000,script:payout},{value:0,script:anchor}],witness});
    }
    function accept(label,tx,expected){
      const parsed=rpc("decoderawtransaction",tx.hex);
      ok(parsed.txid===tx.txid&&parsed.hash===tx.wtxid&&parsed.weight===tx.weight,"Core wire "+label);
      const r=rpc("testmempoolaccept",[tx.hex])[0];
      observations.push({label,allowed:r.allowed===true,reject_reason:r["reject-reason"]??null,reject_details:r["reject-details"]??null,vsize:r.vsize??null,weight:tx.weight,txid:tx.txid});
      ok(r.allowed===expected,"mempool "+label+": "+JSON.stringify(r));
      return tx;
    }
    let selected,alternative,bridgeResult=null;const selectedFraud=[];
    for(const c of cases){
      const expected=["hash_gate","add_fraud","xor_fraud"].includes(c.name);
      ok(k.checkP2WSH(k.bytes(c.spk),c.fullWitness).ok===expected,"reference "+c.name);
      const left=accept(c.name+"_A",spend(c,payoutA),expected);
      const right=accept(c.name+"_B",spend(c,payoutB),expected);
      ok(left.txid!==right.txid,"competing outputs "+c.name);
      if(c.name==="hash_gate"){
        selected=left;alternative=right;
        accept("hash_gate_bad_preimage",spend(c,payoutA,[k.bytes("22".repeat(32)),c.script]),false);
      }
      if(c.name==="add_fraud"){accept("add_bad_opening",spend(c,payoutA,[k.num(250),k.num(3),c.script]),false);selectedFraud.push({c,selected:right,alternative:left});}
      if(c.name==="xor_fraud"){accept("xor_bad_opening",spend(c,payoutA,[k.num(164),k.num(152),c.script]),false);selectedFraud.push({c,selected:right,alternative:left});}
    }
    if(process.argv[2]){
      const {directFixture}=require("./direct.cjs"),c=cases[0];
      bridgeResult=await directFixture(process.argv[2],funding,c.vout,rpc("getblockhash",0),k,hash,c.spk,c.fullWitness,payoutB);
      ok(bridgeResult.overlay.honest==="VALID_EVIDENCE"&&bridgeResult.overlay.redirected==="INVALID_EVIDENCE","real PQ-signed intent distinguishes native payouts");
      alternative=accept("direct_bridge_authorized",bridgeResult.honest,true);
      selected=accept("direct_bridge_redirected",bridgeResult.redirected,true);
    }
    ok(rpc("sendrawtransaction",selected.hex)===selected.txid,bridgeResult?"broadcast PQ-rejected alternative":"broadcast first alternative");
    for(const f of selectedFraud)ok(rpc("sendrawtransaction",f.selected.hex)===f.selected.txid,"broadcast fraud payout B "+f.c.name);
    const block=rpc("generatetoaddress",1,mining)[0];
    const c=cases[0];
    ok(rpc("gettxout",funding,c.vout,false)===null,"seal consumed on canonical chain");
    accept("alternative_after_confirmation",alternative,false);
    if(bridgeResult)ok(rpc("gettxout",selected.txid,0,false)?.scriptPubKey.hex===payoutB,"PQ-rejected payout confirmed in native block");
    for(const f of selectedFraud){
      ok(rpc("gettxout",funding,f.c.vout,false)===null,"fraud seal consumed "+f.c.name);
      ok(rpc("gettxout",f.selected.txid,0,false)?.scriptPubKey.hex===payoutB,"fraud payout B confirmed "+f.c.name);
      accept(f.c.name+"_alternative_after_confirmation",f.alternative,false);
    }
    rpc("invalidateblock",block);
    ok(rpc("gettxout",funding,c.vout,false)!==null,"chain-only UTXO restored after invalidation");
    for(const f of selectedFraud)ok(rpc("gettxout",funding,f.c.vout,false)!==null,"fraud seal restored "+f.c.name);
    rpc("reconsiderblock",block);
    ok(rpc("gettxout",funding,c.vout,false)===null,"seal consumed after reconsideration");
    for(const f of selectedFraud)ok(rpc("gettxout",funding,f.c.vout,false)===null,"fraud seal consumed again "+f.c.name);
    return {status:"PASS",chain:"regtest",core_version:version,checks:checks.length,check_labels:checks,observations,funding_txid:funding,selected_txid:selected.txid,alternative_txid:alternative.txid,direct_bridge:bridgeResult,limitations:["synthetic isolated wallet, no actual Q-Proof enrollment on regtest","reference and Core gates use fixed endpoint commitments, not dynamic Merkle authentication","mempool acceptance includes standardness; rejected cases are not independently classified as consensus invalid"]};
  } finally {
    if(running){
      try{rpc("stop")}catch(e){console.error("regtest shutdown:",e.message)}
      // Keep the isolated temp dir only when explicitly requested for debugging.
      if(!process.env.KEEP_QPVM_REGTEST){
        for(let i=0;i<100&&fs.existsSync(path.join(datadir,"regtest",".cookie"));i++)await new Promise(r=>setTimeout(r,100));
        if(!fs.existsSync(path.join(datadir,"regtest",".cookie")))fs.rmSync(datadir,{recursive:true,force:true});
      }
    }else fs.rmSync(datadir,{recursive:true,force:true});
  }
}
if(require.main===module)main().then(r=>console.log(JSON.stringify(r,null,2))).catch(e=>{console.error(e);process.exitCode=1});
module.exports={freePort,runBin,bech32};
