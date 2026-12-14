"use strict";
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),crypto=require("node:crypto");
const previous=require("../qpvm/test.cjs"),{createProtocol}=require("../qpvm/protocol.cjs"),{createEnrollmentAdapter}=require("../qpvm/enrollment.cjs"),{createScriptKit}=require("./script.cjs"),{createDynamicKit}=require("./dynamic.cjs"),{createCompactKit}=require("./compact.cjs"),{createBindingKit}=require("./binding.cjs"),{createInteractiveKit,nextIndex,narrow}=require("./interactive.cjs");
const {freePort,runBin,bech32}=require("./regtest.cjs");
const {createRootKit}=require("./root-audit.cjs"),{createClockKit}=require("./audit-clock.cjs");
const {createWireKit}=require("./compact-wire.cjs"),{createPinKit}=require("./plan-pin.cjs");

async function main(){
  const fixture=fs.readFileSync(process.argv[2]);
  const blob=crypto.createHash("sha1").update("blob "+fixture.length+"\0").update(fixture).digest("hex");
  if(blob!=="e1f2b963f4f2497b9db97cd1c4bed5f394ed8434")throw Error("wrong upstream bundle");
  const b=previous.loadPinnedBundle(fixture.toString("utf8"));
  let captured;
  await previous.run(b,(hash,verify)=>{
    const p=createProtocol(hash,verify);
    return {...p,verifyEvidence(...args){const r=p.verifyEvidence(...args);if(!captured&&r.status==="VALID_EVIDENCE")captured={p,args};return r}};
  },createEnrollmentAdapter);
  if(!captured)throw Error("missing synthetic enrollment");
  const {p,args}=captured,[original,,, ,,, ,priorFixture]=args;
  const standing=args[2],k=createScriptKit(b.Q),d=createDynamicKit(k,b.Q),compact=createCompactKit(k,d),q=createBindingKit(p,k,d,b.xo,compact),interactive=createInteractiveKit(p,k,q,b.xo),rootAudit=createRootKit(p,k,q,b.xo),clock=createClockKit(p),wire=createWireKit(p),pins=createPinKit(p,wire,b.xo,q.C.plan);
  const scheme=b.Sf["SLH-DSA-SHA2-128f"],keys=scheme.keygen(Uint8Array.from({length:32},(_,i)=>i+1));
  const sign=(v,c)=>b.fy(scheme.sign(b.Ye(b.ct(v)),keys.secretKey,b.Ye(c)));
  const hash=x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest());
  const copy=x=>JSON.parse(JSON.stringify(x)),checks=[],observations=[];
  const ok=(v,m)=>{if(!v)throw Error(m);checks.push(m)};
  const rejects=(fn,m)=>{let rejected=false;try{fn()}catch{rejected=true}ok(rejected,m)};
  const daemon=process.env.BITCOIND||"bitcoind",cli=process.env.BITCOIN_CLI||"bitcoin-cli";
  const datadir=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm07-regtest-")),port=await freePort();
  const base=["-regtest","-datadir="+datadir,"-rpcport="+port];
  function call(wallet,cmd,...args){
    const out=runBin(cli,[...base,...(wallet?["-rpcwallet=qpvm"]:[]),cmd,...args.map(x=>typeof x==="object"?JSON.stringify(x):String(x))]);
    if(out==="")return null;try{return JSON.parse(out)}catch{return out}
  }
  const rpc=(...a)=>call(false,...a),w=(...a)=>call(true,...a);
  let running=false;
  try{
    ok(b.fy(Uint8Array.of(...scheme.prefix,...keys.publicKey))===original.enrollment.public_key,"fixture identity");
    runBin(daemon,[...base,"-daemon","-listen=0","-connect=0","-discover=0","-dnsseed=0","-fallbackfee=0.0002","-server=1"]);running=true;
    const cookie=path.join(datadir,"regtest",".cookie");
    for(let i=0;i<600&&!fs.existsSync(cookie);i++)await new Promise(r=>setTimeout(r,100));
    if(!fs.existsSync(cookie))throw Error("regtest RPC cookie did not appear");
    const info=JSON.parse(runBin(cli,[...base,"-rpcwait","-rpcwaittimeout=60","getblockchaininfo"]));ok(info.chain==="regtest","isolated regtest");
    const version=rpc("getnetworkinfo").version,chain_id=rpc("getblockhash",0);
    rpc("createwallet","qpvm");const mining=w("getnewaddress","","bech32");rpc("generatetoaddress",121,mining);
    const payoutA=rpc("validateaddress",w("getnewaddress","","bech32")).scriptPubKey;
    const payoutB=rpc("validateaddress",w("getnewaddress","","bech32")).scriptPubKey;
    ok(payoutA!==payoutB,"distinct disposable destinations");
    const n=7,program=Array.from({length:n},(_,i)=>({op:"xor",arg:(17+37*i)&255}));
    const slotsA=Array.from({length:n+1},(_,i)=>d.fixture("qpvm07-a-"+i,true)),slotsB=Array.from({length:n+1},(_,i)=>d.fixture("qpvm07-b-"+i,true));
    const planA=q.makePlan(program,slotsA.map(x=>x.pub),"checked",2),planB=q.makePlan(program,slotsB.map(x=>x.pub),"checked",2),compiledA=q.compile(planA),compiledB=q.compile(planB);
    const sealPre=hash(Uint8Array.of(75,11,7)),sealScript=k.hashGate(hash(sealPre)),sealSpk=k.hex(k.p2wsh(sealScript));
    const allRows=[...compiledA.rows,...compiledB.rows,{script:sealScript,spk:sealSpk}],amounts={};
    for(const row of allRows){
      const address=bech32(hash(row.script)),v=rpc("validateaddress",address);
      ok(v.isvalid&&v.scriptPubKey===row.spk,"funding script");
      if(amounts[address])throw Error("duplicate funding script");amounts[address]=0.001;
    }
    const funding=w("sendmany","",amounts),blocks=rpc("generatetoaddress",6,mining),wf=w("gettransaction",funding),fundBlock=wf.blockhash;
    const decoded=rpc("decoderawtransaction",wf.hex);
    const findVout=spk=>{const rows=decoded.vout.filter(x=>x.scriptPubKey.hex===spk&&x.value===0.001);ok(rows.length===1,"unique funded vout");return rows[0].n};
    const mapA=compiledA.rows.map(r=>findVout(r.spk)),mapB=compiledB.rows.map(r=>findVout(r.spk)),sealVout=findVout(sealSpk);
    ok(new Set([...mapA,...mapB,sealVout]).size===allRows.length,"unique plan and seal outpoints");
    function fundingView(){
      const tip=rpc("getbestblockhash"),header=rpc("getblockheader",fundBlock),tx=rpc("getrawtransaction",funding,true,fundBlock);
      ok(header.confirmations>=6&&rpc("getblockhash",header.height)===fundBlock&&tx.txid===funding,"funding in active chain");
      const outputs=[...mapA,...mapB].map(vout=>{
        const o=tx.vout.find(x=>x.n===vout),utxo=rpc("gettxout",funding,vout,false);
        if(!o||Math.round(o.value*1e8)!==100000)throw Error("funding value");
        if(utxo&&(utxo.bestblock!==tip||utxo.scriptPubKey.hex!==o.scriptPubKey.hex||Math.round(utxo.value*1e8)!==100000))throw Error("UTXO snapshot mismatch");
        return {vout,script:o.scriptPubKey.hex,value:100000,unspent:!!utxo};
      });
      ok(rpc("getbestblockhash")===tip,"stable funding snapshot");
      return {txid:funding,chain_id,confirmed:true,outputs};
    }
    const initial=hash(k.bytes(blocks.at(-1)))[0],manifest={...original,chain_id,nonce:"70".repeat(32),genesis_seal:{txid:funding,vout:sealVout},initial_state_root:p.stateRoot(initial),seal_script:sealSpk,program};
    const manifestSig=sign(manifest,p.C.manifest),prior={epoch:0,seal:manifest.genesis_seal,state_root:manifest.initial_state_root},audit_policy={request_window:3,response_window:3,min_depth:2};
    let local={manifest,manifestSig,standing,prior,funding:fundingView(),audit_policy};
    const a=q.planCertificate(local,planA,mapA).certificate,bc=q.planCertificate(local,planB,mapB).certificate,sa=sign(a,q.C.plan),sb=sign(bc,q.C.plan),wrong=sign(a,rootAudit.C);
    const bundleA={plan:planA,mapping:mapA,plan_certificate:a,plan_signature:sa},bundleB={plan:planB,mapping:mapB,plan_certificate:bc,plan_signature:sb};
    const activation_height=rpc("getblockcount"),pinLocal={scope:pins.scopeOf(a),public_key:manifest.enrollment.public_key,activation_height,window:3,min_depth:2};
    ok(wire.same(pins.scopeOf(a),pins.scopeOf(bc)),"competing plans have identical epoch scope");
    function scan(from){
      const tip=rpc("getbestblockhash"),tip_height=rpc("getblockcount"),events=[];
      for(let height=from;height<=tip_height;height++){
        const bh=rpc("getblockhash",height),block=rpc("getblock",bh,2);
        if(block.hash!==bh||block.height!==height)throw Error("block mismatch");
        for(let tx_index=0;tx_index<block.tx.length;tx_index++){
          const tx=block.tx[tx_index];for(const o of tx.vout)if(o.value===0&&o.scriptPubKey.hex.startsWith("6a"))events.push({height,tx_index,vout:o.n,txid:tx.txid,script:o.scriptPubKey.hex});
        }
      }
      if(rpc("getbestblockhash")!==tip)throw Error("unstable scan");
      return {tip_height,complete_from:from,complete_through:tip_height,events};
    }
    const select=()=>pins.select(pinLocal,scan(activation_height));
    const coins=w("listunspent",6).filter(x=>x.spendable&&x.amount>0.1);
    ok(coins.length>=4,"independent confirmed registration fee inputs");
    function build(data,coin){
      const inputs=coin?[{txid:coin.txid,vout:coin.vout}]:[];
      const raw=rpc("createrawtransaction",inputs,[{data:p.hex(data)}]),funded=w("fundrawtransaction",raw,coin?{add_inputs:false}:{}),signed=w("signrawtransactionwithwallet",funded.hex);
      if(!signed.complete)throw Error("publication signing");
      const tx=rpc("decoderawtransaction",signed.hex);
      return {hex:signed.hex,txid:tx.txid,vsize:tx.vsize,payload_bytes:data.length,script:wire.push(data)};
    }
    const wrongTx=build(pins.payload(a,wrong),coins[0]),aTx=build(pins.payload(a,sa),coins[1]),bTx=build(pins.payload(bc,sb),coins[2]),dupTx=build(pins.payload(a,sa),coins[3]);
    function mine(txs){
      const block=rpc("generateblock",mining,txs.map(t=>t.hex)).hash,height=rpc("getblockcount");
      for(const tx of txs){
        const got=rpc("getrawtransaction",tx.txid,true,block);
        ok(got.hex===tx.hex&&got.vout.some(o=>o.value===0&&o.scriptPubKey.hex===tx.script),"exact publication mined");
      }
      return {block,height};
    }
    for(const tx of [wrongTx,aTx,bTx,dupTx])ok(rpc("testmempoolaccept",[tx.hex])[0].allowed,"registration transaction standard on isolated Core");
    mine([wrongTx]);const aBlock=mine([aTx]);mine([bTx,dupTx]);
    ok(select().status==="REGISTRATION_UNSETTLED","full registration window not settled");
    mine([]);
    const first=select();
    ok(first.status==="PIN_SELECTED"&&first.selected.txid===aTx.txid&&first.distinct_valid===2&&first.signature_attempts===3,"earliest valid signed certificate, wrong context ignored and duplicate deduped");
    ok(pins.bind(first,local,bundleA,q).status==="PIN_BOUND","first plan binds actual funding");
    ok(pins.bind(first,local,null,q).status==="PINNED_DATA_REQUIRED"&&pins.bind(first,local,bundleB,q).status==="PINNED_PLAN_REJECTED","withheld first plan never falls through to later");
    rpc("invalidateblock",aBlock.block);
    ok(select().status==="REGISTRATION_UNSETTLED","reorg revokes old settled pin");
    mine([bTx]);mine([dupTx]);mine([]);
    const second=select();
    ok(second.status==="PIN_SELECTED"&&second.selected.txid===bTx.txid&&second.distinct_valid===2&&second.selected.pin!==first.selected.pin,"reorg changes canonical first pin");
    ok(pins.bind(second,local,bundleB,q).status==="PIN_BOUND"&&pins.bind(second,local,bundleA,q).status==="PINNED_PLAN_REJECTED","canonical replacement binds actual alternate plan");
    local={...local,plan_pin:second.selected.pin};
    const honest=p.traceFor(initial,program),bad=honest.slice(),edge=2;bad[edge+1]^=16;
    const tree=rootAudit.tree(bad),blank={version:2,inputs:[{...prior.seal,script:"",sequence:0xfffffffe}],outputs:[{value:90000,script:sealSpk},{value:0,script:p.TAG+p.ZERO}],locktime:0};
    const transition={version:1,manifest_hash:p.manifestHash(manifest),network:manifest.network,chain_id,epoch:1,parent:prior.seal,role:"operator",previous_state_root:prior.state_root,next_state_root:p.stateRoot(bad.at(-1)),trace_root:tree.root,intent_hash:p.intent(p.parse(p.encodeTx(blank))),successor_vout:0};
    const transition_signature=sign(transition,p.C.transition),anchored=p.parse(p.encodeTx(blank,p.anchor(transition,transition_signature)));
    const anchor=k.transaction({...prior.seal,outputs:anchored.outputs,sequence:anchored.inputs[0].sequence,locktime:anchored.locktime,witness:[sealPre,sealScript]});
    const audit_certificate=rootAudit.certificate(bc,transition,anchor.txid,audit_policy),audit_signature=sign(audit_certificate,rootAudit.C);
    const header={...bundleB,transition,transition_signature,raw:anchor.hex,audit_certificate,audit_signature};
    ok(rpc("testmempoolaccept",[anchor.hex])[0].allowed,"signed anchor accepted");
    const anchorBlock=rpc("generateblock",mining,[anchor.hex]).hash,anchorHeight=rpc("getblockcount");
    ok(anchorHeight>second.end+pinLocal.min_depth-1&&rpc("getrawtransaction",anchor.txid,true,anchorBlock).hex===anchor.hex,"anchor mined after settled registration window");
    mine([]);
    const checked=rootAudit.start(local,header),fresh=()=>checked.restart();
    const answer=r=>r.kind==="opening"?{merkle:tree.opening(r.index),opening:d.open(slotsB[r.index].secrets,bad[r.index]).map(k.hex)}:tree.split(r.level,r.index);
    const publications=[];
    function auditView(){
      const v=scan(anchorHeight);
      if(rpc("getblockhash",anchorHeight)!==anchorBlock||rpc("getrawtransaction",anchor.txid,true,anchorBlock).hex!==anchor.hex)throw Error("anchor inactive");
      return wire.expand({...v,anchor_height:anchorHeight,anchor_txid:anchor.txid},clock);
    }
    function publish(records){
      const payload=wire.payload(records),tx=build(payload);
      ok(rpc("testmempoolaccept",[tx.hex])[0].allowed,"compact carrier accepted");
      const loc=mine([tx]);publications.push({records:records.length,height:loc.height,txid:tx.txid,vsize:tx.vsize,payload_bytes:payload.length,legacy_single_payload_bytes:records.reduce((sum,r)=>sum+clock.payload(r).length/2,0)});return tx;
    }
    let st=checked.state(),seq=0;
    while(st.status==="REQUEST"){
      const request=clock.requestRecord(checked.session,seq,st.request),response=clock.responseRecord(request,answer(st.request));
      if(seq===0){
        // A valid but same-block response cannot satisfy the strict later-block clock.
        publish([request,response,request]);mine([]);
        ok(clock.replay(fresh,auditView()).status==="WAITING_RESPONSE","batch cannot preplay same-block response");
      }else publish([request]);
      publish([response]);mine([]);
      st=checked.accept(response.response);seq++;
    }
    const replay=clock.replay(fresh,auditView());
    ok(replay.status==="AUTHENTICATED_FRAUD"&&replay.audit.index===edge&&wire.same(replay.audit.witness,st.witness),"compact canonical replay reconstructs exact fraud");
    ok(select().selected.pin===second.selected.pin,"post-window publications do not change pin");
    const row=compiledB.rows.findIndex(x=>x.kind==="fraud"&&x.index===edge&&x.lane==="byte");
    ok(replay.audit.outpoint.vout===mapB[row],"fraud points to selected plan");
    // Actual native batching cost for eight independent wire namespaces.
    // They are codec/relay fixtures, not eight authenticated active contracts.
    const batch=Array.from({length:8},(_,i)=>clock.requestRecord(p.objectHash("QPVM/TEST/BATCH-SESSION/v1",{index:i}),0,{kind:"opening",index:0}));
    const compareCoin=w("listunspent",1).find(c=>c.spendable&&c.amount>0.1);
    ok(!!compareCoin,"batch comparison fee input");
    const single=batch.map(r=>build(wire.payload([r]),compareCoin)),batched=build(wire.payload(batch),compareCoin);
    ok(single.every(t=>rpc("testmempoolaccept",[t.hex])[0].allowed)&&rpc("testmempoolaccept",[batched.hex])[0].allowed,"same-input counterfactual single/batch carriers");
    mine([batched]);
    const witness=replay.audit.witness.map(k.bytes);
    const spend=(dest,wit=witness)=>k.transaction({...replay.audit.outpoint,outputs:[{value:90000,script:dest}],witness:wit});
    const left=spend(payoutA),right=spend(payoutB),badW=witness.slice();badW[0]=new Uint8Array(32);
    ok(rpc("testmempoolaccept",[left.hex])[0].allowed&&rpc("testmempoolaccept",[right.hex])[0].allowed&&!rpc("testmempoolaccept",[spend(payoutA,badW).hex])[0].allowed,"native fraud payout boundary and wrong opening");
    const fraudBlock=rpc("generateblock",mining,[right.hex]).hash;
    ok(rpc("getblock",fraudBlock,1).tx.includes(right.txid)&&rpc("gettxout",funding,mapB[row],false)===null,"selected native fraud mined");
    ok(pins.bind(second,{...local,funding:fundingView()},bundleB,q).status==="PINNED_PLAN_REJECTED","pin remains but spent plan cannot bind");
    return {status:"PASS",chain:"regtest",core_version:version,checks:checks.length,check_labels:checks,pin:{activation_height,window:pinLocal.window,min_depth:pinLocal.min_depth,first:{pin:first.selected.pin,txid:first.selected.txid,height:first.selected.height,distinct_valid:first.distinct_valid},after_reorg:{pin:second.selected.pin,txid:second.selected.txid,height:second.selected.height,distinct_valid:second.distinct_valid},registration_payload_bytes:aTx.payload_bytes,registration_vsize:aTx.vsize,anchor_height:anchorHeight,anchor_txid:anchor.txid},audit:{steps:n,rounds:seq,fault_edge:edge,requests:replay.audit.requests,publications,compact_payload_bytes:publications.reduce((s,x)=>s+x.payload_bytes,0),legacy_single_payload_bytes:publications.reduce((s,x)=>s+x.legacy_single_payload_bytes,0),actual_publication_vsize:publications.reduce((s,x)=>s+x.vsize,0),fraud_txid:right.txid,fraud_vsize:Math.ceil(right.weight/4)},batch:{records:8,single_payload_bytes:single.reduce((s,x)=>s+x.payload_bytes,0),batch_payload_bytes:batched.payload_bytes,single_candidate_vsize:single.reduce((s,x)=>s+x.vsize,0),batch_vsize:batched.vsize,txid:batched.txid},limitations:["synthetic upstream enrollment, isolated regtest execution, public fixture keys","fixed registration policy and authenticated scope locally agreed; first signed certificate may be unavailable or semantically invalid","registration requires full signed certificate but plan data remains off-chain","complete stable canonical scans assumed; registration can change under reorg","same-session strict inter-block clock retained; batching cost fixtures are separate namespaces, not independently active audits","native payout and response-dependent penalty remain unresolved"]};
  }finally{
    keys.secretKey.fill(0);
    if(running){
      try{rpc("stop")}catch(e){console.error("shutdown:",e.message)}
      if(!process.env.KEEP_QPVM_REGTEST){for(let i=0;i<100&&fs.existsSync(path.join(datadir,"regtest",".cookie"));i++)await new Promise(r=>setTimeout(r,100));if(!fs.existsSync(path.join(datadir,"regtest",".cookie")))fs.rmSync(datadir,{recursive:true,force:true})}
    }else fs.rmSync(datadir,{recursive:true,force:true});
  }
}
main().then(r=>console.log(JSON.stringify(r,null,2))).catch(e=>{console.error(e);process.exitCode=1});
