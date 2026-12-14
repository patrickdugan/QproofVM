"use strict";
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),crypto=require("node:crypto");
const {loadPinnedBundle}=require("../qpvm/test.cjs"),{createProtocol}=require("../qpvm/protocol.cjs");
const {createWireKit}=require("./compact-wire.cjs"),{createPinKit}=require("./plan-pin.cjs");
const {createLMS}=require("./lms.cjs"),{createLMSRegistration}=require("./lms-registration.cjs");
const {createRetirementKit,createRotationKit}=require("./lms-retirement.cjs"),{createForkKit,createSyncKit}=require("./lms-sync.cjs");
const {createCompactForkKit,createFragmentKit}=require("./lifecycle-wire.cjs"),{createKnownArmKit}=require("./known-arm.cjs");
const {initializeHistory,openHistory}=require("./lms-observer.cjs"),{initializeForkJournal,openForkJournal,forkGuard,initializeSyncArchive,openSyncArchive}=require("./lms-sync-store.cjs");
const {freePort,runBin}=require("./regtest.cjs");
const blobId=b=>crypto.createHash("sha1").update("blob "+b.length+"\0").update(b).digest("hex");
const hash=x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest());
async function main(){
  const labels=[],ok=(v,m)=>{if(!v)throw Error(m);labels.push(m)};
  const input=fs.readFileSync(process.argv[2]),receiptBytes=fs.readFileSync(path.join(__dirname,"../receipts/qpvm12-core.json"));
  ok(blobId(input)==="e1f2b963f4f2497b9db97cd1c4bed5f394ed8434","pinned upstream browser bundle");
  ok(blobId(receiptBytes)==="37c6b6f242196bdba6744602d2700f45c7f302d9","pinned prior real-signature receipt");
  const b=loadPinnedBundle(input.toString("utf8")),prior=JSON.parse(receiptBytes);
  let slh=0;const verify=(...args)=>{slh++;return b.xo(...args)};
  const p=createProtocol(b.Q,verify),wire=createWireKit(p),pins=createPinKit(p,wire,verify,"PLAN"),lms=createLMS(hash);
  const reg=createLMSRegistration(p,wire,pins,lms,verify,"PLAN"),ret=createRetirementKit(p,wire,lms,reg),rot=createRotationKit(p,wire,reg,ret,verify),fork=createForkKit(p,wire,rot),sync=createSyncKit(p,wire,reg,ret);
  const full=createCompactForkKit(p,wire,reg,ret,rot,fork),known=createKnownArmKit(p,wire,reg,ret,rot),fragments=createFragmentKit(p,wire,known.max_bytes);
  // Same deliberately public root fixture as QPVM-12. Never sign with a
  // production identity. The two generation-two LMS keys are public fixtures.
  const scheme=b.Sf["SLH-DSA-SHA2-128f"],keys=scheme.keygen(Uint8Array.from({length:32},(_,i)=>i+1));
  const sign=(v,c)=>b.fy(scheme.sign(b.Ye(b.ct(v)),keys.secretKey,b.Ye(c)));
  const genesis=prior.fork.initial_delegation,e=prior.fork.public_evidence,trust={scope:genesis.descriptor.scope,public_key:b.fy(Uint8Array.of(...scheme.prefix,...keys.publicKey)),initial_pin:e.initial_pin};
  const count=fn=>{const before=slh,value=fn();return {value,calls:slh-before}};
  function measured(history,other,expected){
    const g=history.length,i=g-1,old=fork.compare(trust,genesis,history,[...history.slice(0,i),other]).evidence;
    const base=count(()=>fork.validate(trust,genesis,old));
    ok(base.value&&base.calls===6*g+1,"legacy full verification root signature calls g="+g);
    const prep=count(()=>known.open(trust,genesis,history)),encode=count(()=>prep.value.encode(i,other)),decode=count(()=>prep.value.decode(encode.value));
    ok(prep.calls===1+2*g,"verified cache construction root signature calls g="+g);
    ok(encode.calls===2&&decode.calls===2,"two newly verified root signatures g="+g);
    ok(decode.value&&wire.same(decode.value.evidence,old)&&fork.validate(trust,genesis,decode.value.evidence),"full authentic proof reconstructed g="+g);
    ok(decode.value.evidence_id===fork.evidenceId(trust,genesis,old)&&encode.value.length===expected,"exact proof ID and length g="+g);
    return {session:prep.value,packet:encode.value,result:decode.value,metrics:{generation:g,qpf2_bytes:full.encode(trust,genesis,old).length,qpk3_bytes:encode.value.length,full_validate_slh_calls:base.calls,cache_build_slh_calls:prep.calls,encode_slh_calls:encode.calls,decode_slh_calls:decode.calls}};
  }
  const datadir=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm13-known-arm-")),daemon=process.env.BITCOIND||"bitcoind",cli=process.env.BITCOIN_CLI||"bitcoin-cli",port=await freePort();
  const base=["-regtest","-datadir="+datadir,"-rpcport="+port];
  function call(wallet,cmd,...args){
    const out=runBin(cli,[...base,...(wallet?["-rpcwallet=qpvm"]:[]),cmd,...args.map(x=>typeof x==="object"?JSON.stringify(x):String(x))]);
    if(out==="")return null;try{return JSON.parse(out)}catch{return out}
  }
  const rpc=(...a)=>call(false,...a),w=(...a)=>call(true,...a);
  let running=false;
  try{
    ok(e.prefix.length===0&&e.first.statement.evidence_id===e.second.statement.evidence_id&&ret.validate(e.first.evidence,genesis.descriptor.lms_public_key),"actual shared LMS retirement proof");
    const g1=measured([e.first],e.second,34308);
    ok(g1.result.evidence_id===prior.fork.evidence_id&&g1.metrics.qpf2_bytes===71288,"historical QPVM-12 exact conflict");
    ok(known.open(trust,genesis,[]).decode(g1.packet)===null,"missing known arm is unavailable");
    const bad=g1.packet.slice();bad[bad.length-1]^=1;ok(g1.session.decode(bad)===null,"actual altered SLH rotation signature rejected");
    const prev=e.first.next.descriptor,act=prev.policy.activation_height+prev.policy.window+prev.policy.min_depth-1;
    function freshStep(marker){
      const fixture=lms.fixture(Uint8Array.from({length:16},(_,i)=>(marker+i)&255),hash(Uint8Array.from({length:32},(_,i)=>(marker*3+i)&255)));
      const pub=p.hex(fixture.publicKey);fixture.close();
      const descriptor=reg.descriptor(trust.scope,{...prev.policy,activation_height:act},pub),next={descriptor,signature:sign(descriptor,reg.C)};
      const statement=rot.statement(2,prev,descriptor,"voluntary");
      return {next,statement,signature:sign(statement,rot.C),evidence:null};
    }
    const left=freshStep(161),right=freshStep(193),g2=measured([e.first,left],right,34308);
    ok(g2.metrics.qpf2_bytes===105527,"new real generation-two proof includes full prior reuse prefix");
    ok(g2.session.decode(g1.packet)?.evidence_id===prior.fork.evidence_id,"later verified cache still accepts earlier fork");
    keys.secretKey.fill(0);

    // Fresh isolated Core instance is only an evidence transport test.
    // The historical contract parent is not asserted to exist on this chain.
    runBin(daemon,[...base,"-daemon","-listen=0","-connect=0","-discover=0","-dnsseed=0","-fallbackfee=0.0002","-server=1"]);running=true;
    const cookie=path.join(datadir,"regtest",".cookie");
    for(let i=0;i<600&&!fs.existsSync(cookie);i++)await new Promise(r=>setTimeout(r,100));
    if(!fs.existsSync(cookie))throw Error("regtest RPC cookie did not appear");
    const info=JSON.parse(runBin(cli,[...base,"-rpcwait","-rpcwaittimeout=60","getblockchaininfo"]));ok(info.chain==="regtest","isolated regtest");
    const version=rpc("getnetworkinfo").version;
    rpc("createwallet","qpvm");const mining=w("getnewaddress","","bech32");rpc("generatetoaddress",105,mining);
    const state=path.join(datadir,"observer");fs.mkdirSync(state,{mode:0o700});
    const hp=path.join(state,"history"),jp=path.join(state,"journal"),ap=path.join(state,"old-retirement");
    let history=initializeHistory(hp,trust,genesis,rot),journal=initializeForkJournal(jp,trust,history,fork),archive=initializeSyncArchive(ap,genesis.descriptor.lms_public_key,sync,ret);
    ok(journal.inspect([e.first]).status==="PEER_EXTENDS_LOCAL","known arm locally verified as observed history");
    ok(history.load().head.generation===0,"observation does not adopt arm");
    ok(archive.importProof(e.first.evidence).status==="LMS_KEY_RETIRED","prior retirement retained independently");
    const packed=fragments.pack(g1.packet),from=rpc("getblockcount"),carriers=[];
    const unavailable=known.open(trust,genesis,[]);
    function receive(){
      const tip=rpc("getbestblockhash"),height=rpc("getblockcount"),scripts=[];
      for(let h=from+1;h<=height;h++){
        const id=rpc("getblockhash",h),block=rpc("getblock",id,2);
        if(block.hash!==id||block.height!==h)throw Error("inconsistent active block");
        for(const tx of block.tx)for(const o of tx.vout)if(o.value===0&&o.scriptPubKey.hex.startsWith("6a"))scripts.push(o.scriptPubKey.hex);
      }
      if(rpc("getbestblockhash")!==tip)throw Error("unstable scan");
      const a=fragments.assemble(packed.root,scripts);
      if(a.status!=="COMPLETE")return {status:a.status,received:a.received};
      ok(unavailable.decode(a.data)===null,"mined bytes alone do not supply known arm");
      return g1.session.importProof(journal,a.data);
    }
    let lastBlock;
    for(const i of [1,0]){
      const data=packed.payloads[i],raw=rpc("createrawtransaction",[],[{data:p.hex(data)}]),funded=w("fundrawtransaction",raw),signed=w("signrawtransactionwithwallet",funded.hex);
      ok(signed.complete,"carrier signed "+i);
      const tx=rpc("decoderawtransaction",signed.hex);
      ok(rpc("testmempoolaccept",[signed.hex])[0].allowed,"native relay "+i);
      lastBlock=rpc("generateblock",mining,[signed.hex]).hash;
      const got=rpc("getrawtransaction",tx.txid,true,lastBlock);
      ok(got.hex===signed.hex&&got.vout.some(o=>o.value===0&&o.scriptPubKey.hex===packed.scripts[i]),"mined exact fragment "+i);
      carriers.push({index:i,txid:tx.txid,height:rpc("getblockcount"),payload_bytes:data.length,vsize:tx.vsize});
      const r=receive();
      if(i===1)ok(r.status==="INCOMPLETE"&&journal.status().status==="NO_OBSERVED_FORK","partial transport does not freeze");
      else ok(r.status==="LIFECYCLE_FORK"&&r.evidence_id===g1.result.evidence_id,"complete authenticated transport freezes");
    }
    rpc("invalidateblock",lastBlock);
    ok(receive().status==="INCOMPLETE","orphan removes active fragment availability");
    history=openHistory(hp,trust,rot);journal=openForkJournal(jp,trust,history,fork);archive=openSyncArchive(ap,genesis.descriptor.lms_public_key,sync,ret);
    ok(journal.status().status==="LIFECYCLE_FORK"&&journal.status().evidence_id===g1.result.evidence_id,"fork freeze survives orphan and restart");
    ok(archive.status().status==="LMS_KEY_RETIRED"&&history.load().head.generation===0,"retirement survives and no adoption");
    const baseGuard={select:()=>({status:"UNEXPECTED"}),bind:()=>({status:"UNEXPECTED"})},guarded=forkGuard(journal,baseGuard,history);
    ok(guarded.select().status==="LIFECYCLE_FORK"&&guarded.bind().status==="LIFECYCLE_FORK","existing guard remains frozen");
    rpc("reconsiderblock",lastBlock);
    ok(receive().status==="LIFECYCLE_FORK","duplicate proof cannot clear freeze");
    return {status:"PASS",chain:"regtest",core_version:version,checks:labels.length,check_labels:labels,historical_receipt_blob:blobId(receiptBytes),historical_evidence_id:g1.result.evidence_id,crypto:[g1.metrics,g2.metrics],transport:{payload_bytes:packed.payloads.reduce((s,x)=>s+x.length,0),fragments:packed.count,actual_vsize:carriers.reduce((s,x)=>s+x.vsize,0),root:packed.root,carriers,late_after_orphan:journal.status().status,retirement_after_orphan:archive.status().status},limitations:["public synthetic identities and historical evidence transported on fresh isolated regtest","known-arm cache requires locally verified signed history; no proof of unavailable arms","two SLH calls are hot decoding only; durable journal still fully replays","no native payout guarantee or new delegated lifecycle authority"]};
  }finally{
    keys.secretKey.fill(0);
    if(running){try{rpc("stop")}catch(e){console.error("shutdown:",e.message)};for(let i=0;i<100&&fs.existsSync(path.join(datadir,"regtest",".cookie"));i++)await new Promise(r=>setTimeout(r,100));if(!fs.existsSync(path.join(datadir,"regtest",".cookie")))fs.rmSync(datadir,{recursive:true,force:true})}
    else fs.rmSync(datadir,{recursive:true,force:true});
  }
}
main().then(r=>console.log(JSON.stringify(r,null,2))).catch(e=>{console.error(e);process.exitCode=1});
