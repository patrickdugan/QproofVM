"use strict";
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),crypto=require("node:crypto");
const previous=require("../qpvm/test.cjs"),{createProtocol}=require("../qpvm/protocol.cjs"),{createEnrollmentAdapter}=require("../qpvm/enrollment.cjs"),{createScriptKit}=require("./script.cjs"),{createDynamicKit}=require("./dynamic.cjs"),{createCompactKit}=require("./compact.cjs"),{createBindingKit}=require("./binding.cjs"),{createInteractiveKit,nextIndex,narrow}=require("./interactive.cjs");
const {freePort,runBin,bech32}=require("./regtest.cjs");
const {createRootKit}=require("./root-audit.cjs"),{createClockKit}=require("./audit-clock.cjs");
const {createWireKit}=require("./compact-wire.cjs"),{createPinKit}=require("./plan-pin.cjs"),{createLMSRegistration}=require("./lms-registration.cjs"),{createLMS}=require("./lms.cjs"),{initialize,signAfterReserve}=require("./lms-ledger.cjs");
const {createRetirementKit,createRotationKit}=require("./lms-retirement.cjs"),{initializeArchive,openArchive,initializeHistory,openHistory,guard}=require("./lms-observer.cjs");
const {createSyncKit,createForkKit}=require("./lms-sync.cjs"),{initializeSyncArchive,openSyncArchive,initializeForkJournal,openForkJournal,forkGuard}=require("./lms-sync-store.cjs");
const {createCompactForkKit,createFragmentKit,createChoiceKit}=require("./lifecycle-wire.cjs");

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
  const standing=args[2],k=createScriptKit(b.Q),d=createDynamicKit(k,b.Q),compact=createCompactKit(k,d),q=createBindingKit(p,k,d,b.xo,compact),interactive=createInteractiveKit(p,k,q,b.xo),rootAudit=createRootKit(p,k,q,b.xo),clock=createClockKit(p),wire=createWireKit(p),pins=createPinKit(p,wire,b.xo,q.C.plan),lms=createLMS(x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest())),tickets=createLMSRegistration(p,wire,pins,lms,b.xo,q.C.plan),retirement=createRetirementKit(p,wire,lms,tickets),rotation=createRotationKit(p,wire,tickets,retirement,b.xo),sync=createSyncKit(p,wire,tickets,retirement),fork=createForkKit(p,wire,rotation),codec=createCompactForkKit(p,wire,tickets,retirement,rotation,fork),fragments=createFragmentKit(p,wire,codec.max_bytes),choice=createChoiceKit(p,wire,rotation);
  const scheme=b.Sf["SLH-DSA-SHA2-128f"],keys=scheme.keygen(Uint8Array.from({length:32},(_,i)=>i+1));
  const sign=(v,c)=>b.fy(scheme.sign(b.Ye(b.ct(v)),keys.secretKey,b.Ye(c)));
  const hash=x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest());
  const copy=x=>JSON.parse(JSON.stringify(x)),checks=[],observations=[];
  const ok=(v,m)=>{if(!v)throw Error(m);checks.push(m)};
  const rejects=(fn,m)=>{let rejected=false;try{fn()}catch{rejected=true}ok(rejected,m)};
  const daemon=process.env.BITCOIND||"bitcoind",cli=process.env.BITCOIN_CLI||"bitcoin-cli";
  const datadir=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm12-regtest-")),port=await freePort();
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
    const slotsA=Array.from({length:n+1},(_,i)=>d.fixture("qpvm12-a-"+i,true)),slotsB=Array.from({length:n+1},(_,i)=>d.fixture("qpvm12-b-"+i,true));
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
    const initial=hash(k.bytes(blocks.at(-1)))[0],manifest={...original,chain_id,nonce:"c0".repeat(32),genesis_seal:{txid:funding,vout:sealVout},initial_state_root:p.stateRoot(initial),seal_script:sealSpk,program};
    const manifestSig=sign(manifest,p.C.manifest),prior={epoch:0,seal:manifest.genesis_seal,state_root:manifest.initial_state_root},audit_policy={request_window:3,response_window:3,min_depth:2};
    let local={manifest,manifestSig,standing,prior,funding:fundingView(),audit_policy};
    const activation_height=rpc("getblockcount"),policy={activation_height,window:3,min_depth:2};
    const a=q.planCertificate(local,planA,mapA).certificate,bc=q.planCertificate(local,planB,mapB).certificate,scope=pins.scopeOf(a);
    ok(wire.same(scope,pins.scopeOf(bc)),"competing plans have identical epoch scope");
    // Public deterministic test seed and identifier. No real keys or funds.
    const signer=lms.fixture(Uint8Array.from({length:16},(_,i)=>i+71),hash(Uint8Array.of(9,9,9)));
    const delegation=tickets.descriptor(scope,policy,k.hex(signer.publicKey)),delegation_signature=sign(delegation,tickets.C),delegation_pin=tickets.id(delegation);
    const pinLocal={scope,policy,public_key:manifest.enrollment.public_key,delegation,delegation_signature,delegation_pin};
    const key=delegation.lms_public_key,trust={scope,public_key:pinLocal.public_key,initial_pin:delegation_pin},genesis={descriptor:delegation,signature:delegation_signature};
    const archiveDir=path.join(datadir,"old-observations"),historyDir=path.join(datadir,"rotation-history"),peerDir=path.join(datadir,"peer-observations");
    let archive=initializeArchive(archiveDir,key,retirement),history=initializeHistory(historyDir,trust,genesis,rotation),oldGuard=guard(history,archive,tickets,retirement);
    ok(b.xo(delegation,delegation_signature,pinLocal.public_key,tickets.C)&&!b.xo(delegation,delegation_signature,pinLocal.public_key,q.C.plan),"real SLH delegation signature domain");
    // Delegation is signed before either body signature/digest exists.
    const sa=sign(a,q.C.plan),sb=sign(bc,q.C.plan);
    const bundleA={plan:planA,mapping:mapA,plan_certificate:a,plan_signature:sa},bundleB={plan:planB,mapping:mapB,plan_certificate:bc,plan_signature:sb};
    const da=tickets.digest(a,sa),db=tickets.digest(bc,sb),ledger=path.join(datadir,"lms-reservation"),keyId=k.hex(hash(signer.publicKey));
    initialize(ledger,keyId);
    const cbyte=n=>hash(Uint8Array.of(0x51,n));
    const sigA=k.hex(signAfterReserve(ledger,keyId,0,()=>signer.sign(0,tickets.message(delegation_pin,da),cbyte(1))));
    const sigB=k.hex(signAfterReserve(ledger,keyId,1,()=>signer.sign(1,tickets.message(delegation_pin,db),cbyte(2))));
    rejects(()=>signAfterReserve(ledger,keyId,0,()=>{throw Error("must not sign")}),"durable slot cannot be reused");
    ok(lms.verify(signer.publicKey,tickets.message(delegation_pin,da),k.bytes(sigA))&&lms.verify(signer.publicKey,tickets.message(delegation_pin,db),k.bytes(sigB)),"real LMS signatures");
    const unknown=p.H("QPVM/TEST/UNAUTHORIZED-LMS/v1",k.bytes(da));
    ok(!lms.verify(signer.publicKey,tickets.message(delegation_pin,unknown),k.bytes(sigA)),"LMS body mutation rejected");
    // Deliberately bypass fixture guard in the isolated counterfactual only.
    const reuseSig=k.hex(signer.unsafeTestSign(0,tickets.message(delegation_pin,db),cbyte(3)));
    ok(lms.verify(signer.publicKey,tickets.message(delegation_pin,db),k.bytes(reuseSig)),"counterfactual second signature really verifies");
    const sigSame=k.hex(signer.unsafeTestSign(0,tickets.message(delegation_pin,da),cbyte(4)));
    const cross=p.H("QPVM/TEST/OTHER-DELEGATION/v1",k.bytes(delegation_pin));
    const sigCross=k.hex(signer.unsafeTestSign(0,tickets.message(cross,db),cbyte(5)));
    signer.close();
    const recA={delegation:delegation_pin,body:da,signature:sigA},recB={delegation:delegation_pin,body:db,signature:sigB},recReuse={delegation:delegation_pin,body:db,signature:reuseSig};
    const same={...recA,signature:sigSame},crossRecord={delegation:cross,body:db,signature:sigCross};
    ok(retirement.observe(key,recA)?.slot===0&&retirement.observe(key,recB)?.slot===1,"real observations authenticate");
    rejects(()=>retirement.proof(key,recA,recA),"exact duplicate not reuse");
    rejects(()=>retirement.proof(key,recA,recB),"distinct slots not reuse");
    ok(retirement.validate(retirement.proof(key,recA,same),key),"same-message distinct signature retires");
    ok(retirement.validate(retirement.proof(key,recA,crossRecord),key),"cross-delegation signature reuse retires");
    ok(retirement.observe(key,{...recA,body:unknown})===null,"invalid mutation not evidence");
    ok(tickets.select({...pinLocal,delegation_signature:sa},{tip_height:activation_height,complete_from:activation_height,complete_through:activation_height,events:[]}).status==="UNKNOWN_REGISTRATION_VIEW","wrong delegation signature rejected");
    ok(tickets.select({...pinLocal,policy:{...policy,window:4}},{tip_height:activation_height,complete_from:activation_height,complete_through:activation_height,events:[]}).status==="UNKNOWN_REGISTRATION_VIEW","delegated policy substitution rejected");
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
    const selectOld=()=>oldGuard.select(pinLocal,scan(activation_height));
    const coins=w("listunspent",6).filter(x=>x.spendable&&x.amount>0.1);
    ok(coins.length>=4,"independent confirmed registration fee inputs");
    function build(data,coin){
      const inputs=coin?[{txid:coin.txid,vout:coin.vout}]:[];
      const raw=rpc("createrawtransaction",inputs,[{data:p.hex(data)}]),funded=w("fundrawtransaction",raw,coin?{add_inputs:false}:{}),signed=w("signrawtransactionwithwallet",funded.hex);
      if(!signed.complete)throw Error("publication signing");
      const tx=rpc("decoderawtransaction",signed.hex);
      return {hex:signed.hex,txid:tx.txid,vsize:tx.vsize,payload_bytes:data.length,script:wire.push(data)};
    }
    const wrongTx=build(tickets.payload(delegation_pin,unknown,sigA),coins[0]),aTx=build(tickets.payload(delegation_pin,da,sigA),coins[1]),bTx=build(tickets.payload(delegation_pin,db,sigB),coins[2]),dupTx=build(tickets.payload(delegation_pin,da,sigA),coins[3]);
    const reuseTx=build(tickets.payload(delegation_pin,db,reuseSig),coins[3]);
    const fullTx=build(pins.payload(a,sa),coins[1]);
    ok(rpc("testmempoolaccept",[fullTx.hex])[0].allowed,"full-certificate comparison accepted using same fee input");
    ok(aTx.payload_bytes===1360&&fullTx.payload_bytes===17293,"exact carrier comparison");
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
    ok(selectOld().status==="REGISTRATION_UNSETTLED","full registration window not settled");
    mine([]);
    const first=selectOld();
    ok(first.status==="LMS_SELECTED"&&first.selected.txid===aTx.txid&&first.selected.body===da&&first.valid_slots===2&&first.attempts===3,"earliest authenticated ticket, invalid membership ignored and duplicate deduped");
    const firstBound=oldGuard.bind(pinLocal,scan(activation_height),local,bundleA,q);
    ok(firstBound.status==="LMS_BOUND","first body binds actual funding and SLH plan");
    ok(tickets.bind(first,pinLocal,local,null,q).status==="LMS_DATA_REQUIRED"&&tickets.bind(first,pinLocal,local,bundleB,q).status==="LMS_REJECTED","withheld first body never falls through to later");
    ok(tickets.bind(first,pinLocal,local,{...bundleA,plan_signature:sb},q).status==="LMS_REJECTED","exact signed body substitution rejected");
    ok(archive.status().status==="NO_OBSERVED_REUSE"&&archive.status().observations===2,"exact retransmission remains one observation");
    const sxDir=path.join(datadir,"sync-x"),syDir=path.join(datadir,"sync-y"),szDir=path.join(datadir,"sync-z");
    let sx=initializeSyncArchive(sxDir,key,sync,retirement),sy=initializeSyncArchive(syDir,key,sync,retirement);
    const sz=initializeSyncArchive(szDir,key,sync,retirement);
    ok(sx.receive([recA,recB]).status==="NO_OBSERVED_REUSE","observer X saw two distinct signing slots");
    rpc("invalidateblock",aBlock.block);
    ok(selectOld().status==="REGISTRATION_UNSETTLED","reorg revokes old settled pin");
    const reuseBranch=mine([aTx,reuseTx]);mine([]);mine([]);
    const reused=tickets.select(pinLocal,scan(activation_height));
    ok(reused.status==="LMS_REUSE_DETECTED"&&reused.slot===0,"mined alternate branch proves visible slot reuse");
    ok(sy.observe(recReuse).status==="NO_OBSERVED_REUSE","observer Y saw only conflicting orphan candidate");
    const retired=selectOld(),proof=retired.evidence;
    ok(retired.status==="LMS_KEY_RETIRED"&&retirement.validate(proof,key),"guard durably retires reused key");
    ok(wire.same(retirement.decode(retirement.script(proof)),proof),"public evidence binary roundtrip");
    const evidenceId=retirement.proofId(proof);
    ok(evidenceId===retirement.proofId(retirement.proof(key,recReuse,recA)),"order-independent proof identity");
    const badProof=copy(proof);badProof.second.body=unknown;
    ok(!retirement.validate(badProof,key),"invalid proof rejected");
    let peer=initializeArchive(peerDir,key,retirement);
    ok(peer.importProof(badProof).status==="INVALID_PROOF"&&peer.status().observations===0,"invalid proof leaves archive unchanged");
    ok(peer.importProof(proof).status==="LMS_KEY_RETIRED","peer imports self-authenticating public evidence");
    rpc("invalidateblock",reuseBranch.block);
    mine([bTx]);mine([dupTx]);mine([]);
    rejects(()=>signAfterReserve(ledger,keyId,0,()=>0),"reorg does not unburn slot zero");
    rejects(()=>signAfterReserve(ledger,keyId,1,()=>0),"reorg does not unburn slot one");
    const clean=tickets.select(pinLocal,scan(activation_height));
    ok(clean.status==="LMS_SELECTED"&&clean.selected.txid===bTx.txid,"legacy canonical-only selector sees clean replacement");
    ok(sx.status().status==="NO_OBSERVED_REUSE"&&sy.status().status==="NO_OBSERVED_REUSE","partitioned observers have no individually observed reuse");
    const invX=sx.inventory(),invY=sy.inventory(),dx=sx.delta(invY),dy=sy.delta(invX);
    const packetX=sync.script(key,dx),packetY=sync.script(key,dy);
    ok(dx.length===2&&dy.length===1,"inventory-directed missing records");
    ok(sx.receivePacket(packetY).status==="LMS_KEY_RETIRED"&&sy.receivePacket(packetX).status==="LMS_KEY_RETIRED","real LMS delta exchange discovers split reuse");
    ok(wire.same(sx.snapshot(),sy.snapshot()),"independent normalized snapshots converge");
    const splitSnapshot=sync.snapshotId(key,sx.snapshot());
    sx=openSyncArchive(sxDir,key,sync,retirement);sy=openSyncArchive(syDir,key,sync,retirement);
    ok(sx.status().status==="LMS_KEY_RETIRED"&&sy.status().status==="LMS_KEY_RETIRED","both survive restart and reorg");
    ok(!sx.merge(sync.normalize(key,[])).changed&&!sy.merge(sy.snapshot()).changed,"empty and repeated snapshots cannot clear evidence");
    const beforeBad=sync.snapshotId(key,sx.snapshot());
    rejects(()=>sx.receive([recA,{...recB,body:unknown}]),"mixed valid-invalid packet rejected atomically");
    ok(sync.snapshotId(key,sx.snapshot())===beforeBad,"rejected exchange preserves prior state");
    ok(sz.importProof(proof).status==="LMS_KEY_RETIRED","third peer imports public proof");
    sz.receive([same,crossRecord,recB]);sx.merge(sz.snapshot());sy.merge(sx.snapshot());sz.merge(sy.snapshot());
    const mergedSnapshot=sync.snapshotId(key,sx.snapshot());
    ok(wire.same(sx.snapshot(),sy.snapshot())&&wire.same(sx.snapshot(),sz.snapshot()),"three peers converge after additional valid exposure evidence");
    ok(retirement.validate(proof,key)&&sx.status().status==="LMS_KEY_RETIRED","prior proof remains valid after bounded replacement");
    ok(guard(history,sx,tickets,retirement).select(pinLocal,scan(activation_height)).status==="LMS_KEY_RETIRED","merged archive blocks clean canonical selection");
    archive=openArchive(archiveDir,key,retirement);peer=openArchive(peerDir,key,retirement);history=openHistory(historyDir,trust,rotation);
    oldGuard=guard(history,archive,tickets,retirement);
    ok(archive.status().status==="LMS_KEY_RETIRED"&&peer.status().status==="LMS_KEY_RETIRED","restart preserves both retired observers across reorg");
    ok(selectOld().status==="LMS_KEY_RETIRED"&&oldGuard.bind(pinLocal,scan(activation_height),local,bundleB,q).status==="LMS_KEY_RETIRED","clean canonical branch cannot reactivate old key");
    const proofTx=build(retirement.proofPayload(proof));
    ok(proofTx.payload_bytes===2772&&rpc("testmempoolaccept",[proofTx.hex])[0].allowed,"public proof carrier accepted");
    mine([proofTx]);
    const lateDir=path.join(datadir,"late-observer"),lateArchive=initializeArchive(lateDir,key,retirement),lateGuard=guard(history,lateArchive,tickets,retirement);
    ok(lateGuard.select(pinLocal,scan(activation_height)).status==="LMS_KEY_RETIRED","late observer retires from out-of-window proof publication");
    // An alternative exchange carrier is mined outside the registration window.
    // The carrier is evidence transport only, never an eligible QPL9 ticket.
    const exchangeTx=build(sync.packet(key,[recA,recReuse]));
    ok(exchangeTx.payload_bytes===2773&&rpc("testmempoolaccept",[exchangeTx.hex])[0].allowed,"two-record authenticated exchange carrier accepted");
    const exchangeBlock=mine([exchangeTx]);
    const lateSync=initializeSyncArchive(path.join(datadir,"late-sync"),key,sync,retirement);
    const published=scan(activation_height).events.find(e=>e.txid===exchangeTx.txid&&e.script===exchangeTx.script);
    ok(!!published&&lateSync.receivePacket(published.script).status==="LMS_KEY_RETIRED","late isolated observer receives actual mined exchange packet");
    rpc("invalidateblock",exchangeBlock.block);
    ok(lateSync.status().status==="LMS_KEY_RETIRED","orphaning exchange carrier cannot retract learned proof");
    rpc("reconsiderblock",exchangeBlock.block);
    ok(guard(history,lateSync,tickets,retirement).select(pinLocal,scan(activation_height)).status==="LMS_KEY_RETIRED","late archive remains retired");
    // Recovery requires explicitly agreed signed successor, settled old window,
    // fresh LMS tree, and the same unspent parent. No automatic fallback.
    const nextSigner=lms.fixture(Uint8Array.from({length:16},(_,i)=>i+101),hash(Uint8Array.of(10,10,10)));
    const nextPolicy={activation_height:rpc("getblockcount")+2,window:3,min_depth:2};
    const nextDelegation=tickets.descriptor(scope,nextPolicy,k.hex(nextSigner.publicKey)),nextSignature=sign(nextDelegation,tickets.C),nextPin=tickets.id(nextDelegation);
    const nextLocal={scope,policy:nextPolicy,public_key:pinLocal.public_key,delegation:nextDelegation,delegation_signature:nextSignature,delegation_pin:nextPin};
    const step={next:{descriptor:nextDelegation,signature:nextSignature},statement:rotation.statement(1,delegation,nextDelegation,"reuse",proof),evidence:proof};
    step.signature=sign(step.statement,rotation.C);
    const nextDir=path.join(datadir,"new-observations"),nextArchive=initializeSyncArchive(nextDir,nextDelegation.lms_public_key,sync,retirement);
    const journalDir=path.join(datadir,"fork-journal");let journal=initializeForkJournal(journalDir,trust,history,fork);
    const approval=rotation.id(step.statement),choiceFrom=activation_height+policy.window+policy.min_depth-1;
    const choiceView=()=>scan(choiceFrom),readChoice=()=>choice.select(trust,genesis,[],step,approval,choiceView());
    ok(readChoice().status==="WAITING_CHOICE","agreed signed choice awaits publication");
    const markerCoin=w("listunspent",1).find(x=>x.spendable&&x.amount>0.1);
    ok(!!markerCoin,"disposable marker fee input");
    const markerTx=build(choice.payload(approval),markerCoin),unapprovedMarker=build(choice.payload("ff".repeat(32)),markerCoin);
    ok(markerTx.payload_bytes===36&&rpc("testmempoolaccept",[markerTx.hex])[0].allowed&&rpc("testmempoolaccept",[unapprovedMarker.hex])[0].allowed,"choice marker and unrelated marker individually standard");
    const badMarkerBlock=mine([unapprovedMarker]);mine([]);
    ok(readChoice().status==="CHOICE_WINDOW_EXPIRED","unapproved marker cannot satisfy agreed choice");
    rpc("invalidateblock",badMarkerBlock.block);
    ok(readChoice().status==="WAITING_CHOICE","reorg restores pending publication window");
    const markerBlock=mine([markerTx]);
    ok(readChoice().status==="WAITING_CHOICE","one confirmation insufficient");
    mine([]);
    const selectedChoice=readChoice();
    ok(selectedChoice.status==="CHOICE_PUBLISHED"&&selectedChoice.txid===markerTx.txid&&selectedChoice.id===approval&&selectedChoice.height===markerBlock.height,"exact approved marker settles on replacement branch");
    const recovery={tip_height:rpc("getblockcount"),parent_unspent:!!rpc("gettxout",funding,sealVout,false),no_accepted_successor:true,approved_rotation:approval};
    ok(recovery.parent_unspent,"actual parent remains unspent before recovery");
    rejects(()=>history.append(step,{...recovery,parent_unspent:false},nextArchive,archive),"spent parent guard");
    rejects(()=>history.append(step,{...recovery,no_accepted_successor:false},nextArchive,archive),"accepted successor guard");
    rejects(()=>history.append(step,{...recovery,tip_height:activation_height},nextArchive,archive),"unsettled previous window");
    rejects(()=>history.append(step,{...recovery,approved_rotation:"00".repeat(32)},nextArchive,archive),"unapproved rotation");
    rejects(()=>history.append({...step,signature:nextSignature},recovery,nextArchive,archive),"rotation context substitution");
    rejects(()=>history.append(step,{...recovery,tip_height:nextPolicy.activation_height+1},nextArchive,archive),"activation already passed");
    const recoveryGuard=forkGuard(journal,oldGuard,history);
    rejects(()=>choice.append(trust,history,recoveryGuard,step,recovery,{...choiceView(),events:[]},nextArchive,archive),"publication gate denies missing marker");
    ok(choice.append(trust,history,recoveryGuard,step,recovery,choiceView(),nextArchive,archive).pin===nextPin,"settled explicit choice and local guards rotate to fresh key");
    history=openHistory(historyDir,trust,rotation);
    ok(history.load().head.generation===1&&history.load().head.pin===nextPin,"rotation journal survives restart");
    journal=openForkJournal(journalDir,trust,history,fork);ok(journal.status().status==="NO_OBSERVED_FORK"&&journal.status().observed_generation===1,"clean observed lineage survives recovery");
    oldGuard=guard(history,archive,tickets,retirement);
    ok(selectOld().status==="STALE_DELEGATION","old delegation cannot reenter after rotation");
    // Even a fresh valid SLH descriptor using an earlier LMS key is rejected.
    const back=tickets.descriptor(scope,{activation_height:nextPolicy.activation_height+5,window:3,min_depth:2},key);
    const backStep={next:{descriptor:back,signature:sign(back,tickets.C)},statement:rotation.statement(2,nextDelegation,back,"voluntary"),evidence:null};
    backStep.signature=sign(backStep.statement,rotation.C);
    rejects(()=>rotation.replay(trust,genesis,[step,backStep]),"previous public key cannot return under new descriptor");
    const repeatedI=tickets.descriptor(scope,back.policy,nextDelegation.lms_public_key.slice(0,48)+"ab".repeat(32));
    const repeatedStep={next:{descriptor:repeatedI,signature:sign(repeatedI,tickets.C)},statement:rotation.statement(2,nextDelegation,repeatedI,"voluntary"),evidence:null};
    repeatedStep.signature=sign(repeatedStep.statement,rotation.C);
    rejects(()=>rotation.replay(trust,genesis,[step,repeatedStep]),"LMS tree identifier cannot repeat in lineage");
    const nextLedger=path.join(datadir,"new-reservation"),newKeyId=k.hex(hash(nextSigner.publicKey));
    initialize(nextLedger,newKeyId);
    const newSig=k.hex(signAfterReserve(nextLedger,newKeyId,0,()=>nextSigner.sign(0,tickets.message(nextPin,db),cbyte(6))));nextSigner.close();
    const newTx=build(tickets.payload(nextPin,db,newSig));
    ok(rpc("testmempoolaccept",[newTx.hex])[0].allowed,"replacement LMS ticket accepted");
    mine([newTx]);mine([]);mine([]);mine([]);
    const newBase=guard(history,openSyncArchive(nextDir,nextDelegation.lms_public_key,sync,retirement),tickets,retirement),newGuard=forkGuard(journal,newBase,history),select=()=>newGuard.select(nextLocal,scan(nextPolicy.activation_height));
    const second=select();
    ok(second.status==="LMS_SELECTED"&&second.selected.body===db&&second.selected.txid===newTx.txid,"fresh delegated registration selected");
    const secondBound=newGuard.bind(nextLocal,scan(nextPolicy.activation_height),local,bundleB,q);
    ok(secondBound.status==="LMS_BOUND"&&secondBound.pin!==firstBound.pin,"recovered plan binds actual alternate funding");
    local={...local,plan_pin:secondBound.pin};
    const honest=p.traceFor(initial,program),bad=honest.slice(),edge=2;bad[edge+1]^=16;
    const tree=rootAudit.tree(bad),blank={version:2,inputs:[{...prior.seal,script:"",sequence:0xfffffffe}],outputs:[{value:90000,script:sealSpk},{value:0,script:p.TAG+p.ZERO}],locktime:0};
    const transition={version:1,manifest_hash:p.manifestHash(manifest),network:manifest.network,chain_id,epoch:1,parent:prior.seal,role:"operator",previous_state_root:prior.state_root,next_state_root:p.stateRoot(bad.at(-1)),trace_root:tree.root,intent_hash:p.intent(p.parse(p.encodeTx(blank))),successor_vout:0};
    const transition_signature=sign(transition,p.C.transition),anchored=p.parse(p.encodeTx(blank,p.anchor(transition,transition_signature)));
    const anchor=k.transaction({...prior.seal,outputs:anchored.outputs,sequence:anchored.inputs[0].sequence,locktime:anchored.locktime,witness:[sealPre,sealScript]});
    const audit_certificate=rootAudit.certificate(bc,transition,anchor.txid,audit_policy),audit_signature=sign(audit_certificate,rootAudit.C);
    const header={...bundleB,transition,transition_signature,raw:anchor.hex,audit_certificate,audit_signature};
    ok(rpc("testmempoolaccept",[anchor.hex])[0].allowed,"signed anchor accepted");
    const anchorBlock=rpc("generateblock",mining,[anchor.hex]).hash,anchorHeight=rpc("getblockcount");
    ok(anchorHeight>second.end+nextPolicy.min_depth-1&&rpc("getrawtransaction",anchor.txid,true,anchorBlock).hex===anchor.hex,"anchor mined after settled registration window");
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
    ok(select().selected.body===second.selected.body,"post-window publications do not change ticket");
    const row=compiledB.rows.findIndex(x=>x.kind==="fraud"&&x.index===edge&&x.lane==="byte");
    ok(replay.audit.outpoint.vout===mapB[row],"fraud points to selected plan");
    const witness=replay.audit.witness.map(k.bytes);
    const spend=(dest,wit=witness)=>k.transaction({...replay.audit.outpoint,outputs:[{value:90000,script:dest}],witness:wit});
    const left=spend(payoutA),right=spend(payoutB),badW=witness.slice();badW[0]=new Uint8Array(32);
    ok(rpc("testmempoolaccept",[left.hex])[0].allowed&&rpc("testmempoolaccept",[right.hex])[0].allowed&&!rpc("testmempoolaccept",[spend(payoutA,badW).hex])[0].allowed,"native fraud payout boundary and wrong opening");
    const fraudBlock=rpc("generateblock",mining,[right.hex]).hash;
    ok(rpc("getblock",fraudBlock,1).tx.includes(right.txid)&&rpc("gettxout",funding,mapB[row],false)===null,"selected native fraud mined");
    ok(newGuard.bind(nextLocal,scan(nextPolicy.activation_height),{...local,funding:fundingView()},bundleB,q).status==="LMS_REJECTED","ticket remains but spent plan cannot bind");
    // The main lineage completed its isolated native experiment before a
    // conflicting signed history was disclosed. Now freeze that lineage.
    // Use the independently published RFC LMS key as the alternate public key;
    // no alternate secret is needed to verify a root-signed rotation conflict.
    const vector=JSON.parse(fs.readFileSync(path.join(__dirname,"../fixtures/rfc8554-test1.json"),"utf8"));
    const alternate=tickets.descriptor(scope,nextPolicy,vector.public_key);
    const altStep={next:{descriptor:alternate,signature:sign(alternate,tickets.C)},statement:rotation.statement(1,delegation,alternate,"reuse",proof),evidence:proof};
    altStep.signature=sign(altStep.statement,rotation.C);
    ok(rotation.replay(trust,genesis,[altStep]).pin!==nextPin,"independent valid root-signed alternative");
    ok(journal.inspect([{...altStep,signature:nextSignature}]).status==="PEER_HISTORY_REJECTED","invalid peer cannot latch fork");
    const conflict=journal.inspect([altStep]);
    ok(conflict.status==="LIFECYCLE_FORK"&&fork.validate(trust,genesis,conflict.evidence),"real incompatible SLH rotation statements freeze adopted history");
    ok(newGuard.select(nextLocal,scan(nextPolicy.activation_height)).status==="LIFECYCLE_FORK"&&newGuard.bind(nextLocal,scan(nextPolicy.activation_height),local,bundleB,q).status==="LIFECYCLE_FORK","fork blocks guarded selection and binding");
    rejects(()=>newGuard.append(backStep,recovery,nextArchive,archive),"fork blocks further append");
    journal=openForkJournal(journalDir,trust,history,fork);
    ok(journal.status().evidence_id===conflict.evidence_id&&journal.inspect([]).status==="LIFECYCLE_FORK","fork latch survives restart and stale peer");
    const ph=initializeHistory(path.join(datadir,"partition-history"),trust,genesis,rotation),pjDir=path.join(datadir,"partition-journal");
    let pj=initializeForkJournal(pjDir,trust,ph,fork);
    ok(pj.inspect([step]).status==="PEER_EXTENDS_LOCAL"&&ph.load().head.generation===0,"peer extension observed without adoption");
    pj=openForkJournal(pjDir,trust,ph,fork);
    ok(pj.inspect([altStep]).status==="LIFECYCLE_FORK"&&pj.status().evidence_id===conflict.evidence_id&&ph.load().head.generation===0,"peer-peer conflict detected before local adoption");
    const imported=initializeForkJournal(path.join(datadir,"imported-journal"),trust,ph,fork);
    ok(imported.importProof(conflict.evidence).evidence_id===conflict.evidence_id,"independent observer verifies portable signed fork evidence");
    // Compact encoding preserves all four root signatures and one shared
    // LMS reuse proof. It is a transport representation, never a shortcut
    // around the existing full-lineage validation.
    const raw=codec.encode(trust,genesis,conflict.evidence),packed=fragments.pack(raw);
    ok(raw.length===71288&&packed.count===3,"generation-one shared-proof binary size");
    const roundtrip=codec.decode(trust,genesis,raw);
    ok(roundtrip&&wire.same(roundtrip,conflict.evidence)&&fork.evidenceId(trust,genesis,roundtrip)===conflict.evidence_id,"real compact proof exact roundtrip");
    const baselineBytes=fs.readFileSync(path.join(__dirname,"../receipts/qpvm11-core.json"));
    ok(crypto.createHash("sha1").update("blob "+baselineBytes.length+"\0").update(baselineBytes).digest("hex")==="1a5403480e0a7b9240031524b9cf2438c8d4ea58","pinned QPVM11 native proof fixture");
    const baseline=JSON.parse(baselineBytes),baseGenesis=baseline.fork.initial_delegation,baseTrust={scope:baseGenesis.descriptor.scope,public_key:trust.public_key,initial_pin:tickets.id(baseGenesis.descriptor)},baseProof=baseline.fork.public_evidence;
    const baseRaw=codec.encode(baseTrust,baseGenesis,baseProof),baseDecoded=codec.decode(baseTrust,baseGenesis,baseRaw);
    ok(baseDecoded&&wire.same(baseDecoded,baseProof)&&fork.evidenceId(baseTrust,baseGenesis,baseDecoded)===baseline.fork.evidence_id,"historical independent full proof reproduces");
    // A separate local observer has not yet seen the conflict. Deliver
    // actual mined shards in non-order, then remove the last shard's block.
    const lateHistory=initializeHistory(path.join(datadir,"compact-late-history"),trust,genesis,rotation),lateJournalDir=path.join(datadir,"compact-late-journal");
    let compactJournal=initializeForkJournal(lateJournalDir,trust,lateHistory,fork);
    const from=rpc("getblockcount"),carrierReceipts=[];
    function receiveFork(){
      const v=scan(from),r=fragments.assemble(packed.root,v.events.map(e=>e.script));
      if(r.status!=="COMPLETE")return {status:r.status,received:r.received};
      const proof=codec.decode(trust,genesis,r.data);
      if(!proof)return {status:"INVALID_COMPLETE_PROOF"};
      const accepted=compactJournal.importProof(proof);
      return {status:accepted.status,evidence_id:accepted.evidence_id,received:r.received};
    }
    ok(receiveFork().status==="INCOMPLETE"&&compactJournal.status().status==="NO_OBSERVED_FORK","unknown transport root alone does not latch");
    let lastBlock;
    for(const index of [2,0,1]){
      const tx=build(packed.payloads[index]);
      ok(rpc("testmempoolaccept",[tx.hex])[0].allowed,"fragment relay policy "+index);
      lastBlock=mine([tx]);
      carrierReceipts.push({index,txid:tx.txid,height:lastBlock.height,payload_bytes:tx.payload_bytes,vsize:tx.vsize});
      const received=receiveFork();
      if(index!==1)ok(received.status==="INCOMPLETE"&&compactJournal.status().status==="NO_OBSERVED_FORK","partial mined proof cannot freeze");
      else ok(received.status==="LIFECYCLE_FORK"&&received.evidence_id===conflict.evidence_id,"complete mined binary proof independently freezes");
    }
    rpc("invalidateblock",lastBlock.block);
    ok(receiveFork().status==="INCOMPLETE","orphaned last fragment removes chain availability");
    compactJournal=openForkJournal(lateJournalDir,trust,lateHistory,fork);
    ok(compactJournal.status().status==="LIFECYCLE_FORK"&&compactJournal.status().evidence_id===conflict.evidence_id,"previously verified conflict remains frozen after reorg and restart");
    rpc("reconsiderblock",lastBlock.block);
    ok(receiveFork().status==="LIFECYCLE_FORK","canonical replay cannot clear conflict");
    const corrupted=raw.slice();corrupted[corrupted.length-1]^=1;const badPacked=fragments.pack(corrupted);
    const allBad=fragments.assemble(badPacked.root,badPacked.scripts);
    ok(allBad.status==="COMPLETE"&&codec.decode(trust,genesis,allBad.data)===null,"valid Merkle transport of bad signature cannot latch");
    const frozenChoice=forkGuard(compactJournal,{select:()=>({status:"unexpected"}),bind:()=>({status:"unexpected"})},lateHistory);
    ok(frozenChoice.select().status==="LIFECYCLE_FORK","compact proof import blocks guarded selection");
    rejects(()=>choice.append(trust,lateHistory,frozenChoice,step,recovery,choiceView(),nextArchive,archive),"later publication cannot bypass frozen lifecycle");
    return {status:"PASS",chain:"regtest",core_version:version,checks:checks.length,check_labels:checks,choice:{approved_rotation:approval,payload_bytes:markerTx.payload_bytes,vsize:markerTx.vsize,txid:markerTx.txid,height:markerBlock.height,activation_height:nextPolicy.activation_height,unapproved_branch_status:"CHOICE_WINDOW_EXPIRED",selected_status:selectedChoice.status,required_depth:nextPolicy.min_depth},fork:{generation:1,evidence_id:conflict.evidence_id,json_bytes:p.canonical(conflict.evidence).length,binary_bytes:raw.length,fragment_root:packed.root,fragment_count:packed.count,fragment_payload_bytes:carrierReceipts.reduce((sum,x)=>sum+x.payload_bytes,0),fragment_vsize:carrierReceipts.reduce((sum,x)=>sum+x.vsize,0),carriers:carrierReceipts,baseline_commit:"6ad9ee0e5a0014d8c0390b0982f9514a8e8ed85a",baseline_json_bytes:baseline.fork.evidence_json_bytes,baseline_binary_bytes:baseRaw.length,late_after_orphan:compactJournal.status().status,initial_delegation:genesis,public_evidence:conflict.evidence},rotation:{generation:history.load().head.generation,new_delegation:nextPin,new_registration_vsize:newTx.vsize,anchor_height:anchorHeight,anchor_txid:anchor.txid},audit:{steps:n,rounds:seq,fraud_vsize:Math.ceil(right.weight/4),fraud_txid:right.txid},limitations:["public synthetic LMS/SLH fixture keys and isolated regtest","compact proof requires already authenticated scope, genesis and root identity","fragment root proves transport consistency only; complete signature verification required","36-byte marker requires pre-agreed exact signed candidate and full local recovery/fork guards","partial availability and missing observations may prevent agreement; no automatic conflict resolution","native payout and response-dependent penalties unresolved"]};


  }finally{
    keys.secretKey.fill(0);
    if(running){
      try{rpc("stop")}catch(e){console.error("shutdown:",e.message)}
      if(!process.env.KEEP_QPVM_REGTEST){for(let i=0;i<100&&fs.existsSync(path.join(datadir,"regtest",".cookie"));i++)await new Promise(r=>setTimeout(r,100));if(!fs.existsSync(path.join(datadir,"regtest",".cookie")))fs.rmSync(datadir,{recursive:true,force:true})}
    }else fs.rmSync(datadir,{recursive:true,force:true});
  }
}
main().then(r=>console.log(JSON.stringify(r,null,2))).catch(e=>{console.error(e);process.exitCode=1});
