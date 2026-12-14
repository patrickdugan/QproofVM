"use strict";
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),crypto=require("node:crypto");
const previous=require("../qpvm/test.cjs"),{createProtocol}=require("../qpvm/protocol.cjs"),{createEnrollmentAdapter}=require("../qpvm/enrollment.cjs"),{createScriptKit}=require("./script.cjs"),{createDynamicKit}=require("./dynamic.cjs"),{createCompactKit}=require("./compact.cjs"),{createBindingKit}=require("./binding.cjs"),{createInteractiveKit,nextIndex,narrow}=require("./interactive.cjs");
const {freePort,runBin,bech32}=require("./regtest.cjs");
const {createRootKit}=require("./root-audit.cjs"),{createClockKit}=require("./audit-clock.cjs");
const {createWireKit}=require("./compact-wire.cjs"),{createPinKit}=require("./plan-pin.cjs"),{createLMSRegistration}=require("./lms-registration.cjs"),{createLMS}=require("./lms.cjs"),{initialize,signAfterReserve}=require("./lms-ledger.cjs");
const {createRetirementKit,createRotationKit}=require("./lms-retirement.cjs"),{initializeArchive,openArchive,initializeHistory,openHistory,guard}=require("./lms-observer.cjs");
const {createSyncKit,createForkKit}=require("./lms-sync.cjs"),{initializeSyncArchive,openSyncArchive,initializeForkJournal,openForkJournal,forkGuard}=require("./lms-sync-store.cjs");
const {createCompactForkKit,createFragmentKit,createChoiceKit}=require("./lifecycle-wire.cjs");
const {createLifecycleGrantKit}=require("./lifecycle-grant.cjs"),{initializeGrantArchive,openGrantArchive}=require("./lifecycle-grant-store.cjs"),{createSuccessorKit}=require("./delegated-successor.cjs");

async function main(){
  const execution20=process.env.QPVM20_EXECUTION==="1";
  const template19=process.env.QPVM19_TEMPLATE==="1"||execution20;
  const accept18=process.env.QPVM18_ACCEPT==="1"||template19;
  const accept17=process.env.QPVM17_ACCEPT==="1"||accept18;
  const continue17=process.env.QPVM17_CONTINUE==="1"||accept17;
  const replay16=process.env.QPVM16_REPLAY==="1",accept16=process.env.QPVM16_ACCEPT==="1"||continue17;
  if(replay16&&accept16)throw Error("separate counterfactual native campaigns");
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
  const rootSignatureContexts=[];
  const sign=(v,c)=>{rootSignatureContexts.push(c);return b.fy(scheme.sign(b.Ye(b.ct(v)),keys.secretKey,b.Ye(c)))};
  const templateMode=x=>execution20?x.store.executionTemplate:x.store.template;
  const hash=x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest());
  const copy=x=>JSON.parse(JSON.stringify(x)),checks=[],observations=[];
  const ok=(v,m)=>{if(!v)throw Error(m);checks.push(m)};
  const rejects=(fn,m)=>{let rejected=false;try{fn()}catch{rejected=true}ok(rejected,m)};
  const daemon=process.env.BITCOIND||"bitcoind",cli=process.env.BITCOIN_CLI||"bitcoin-cli";
  const datadir=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm15-regtest-")),port=await freePort();
  const base=["-regtest","-datadir="+datadir,"-rpcport="+port];
  function call(wallet,cmd,...args){
    const out=runBin(cli,[...base,...(wallet?["-rpcwallet=qpvm"]:[]),cmd,...args.map(x=>typeof x==="object"?JSON.stringify(x):String(x))]);
    if(out==="")return null;try{return JSON.parse(out)}catch{return out}
  }
  const rpc=(...a)=>call(false,...a),w=(...a)=>call(true,...a);
  const {launch,stopAndClean}=require("./regtest-process.cjs");
  let node=null;
  try{
    ok(b.fy(Uint8Array.of(...scheme.prefix,...keys.publicKey))===original.enrollment.public_key,"fixture identity");
    node=launch(daemon,[...base,"-listen=0","-connect=0","-discover=0","-dnsseed=0","-fallbackfee=0.0002","-server=1"]);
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
    const slotsA=Array.from({length:n+1},(_,i)=>d.fixture("qpvm15-a-"+i,true)),slotsB=Array.from({length:n+1},(_,i)=>d.fixture("qpvm15-b-"+i,true));
    const planA=q.makePlan(program,slotsA.map(x=>x.pub),"checked",2),planB=q.makePlan(program,slotsB.map(x=>x.pub),"checked",2),compiledA=q.compile(planA),compiledB=q.compile(planB);
    const planC=accept18?q.makePlan(program,Array.from({length:n+1},(_,i)=>d.fixture("qpvm18-c-"+i,true).pub),"checked",2):null;
    const compiledC=accept18?q.compile(planC):null;
    const sealPre=hash(Uint8Array.of(75,11,7)),sealScript=k.hashGate(hash(sealPre)),sealSpk=k.hex(k.p2wsh(sealScript));
    const allRows=[...compiledA.rows,...compiledB.rows,...(compiledC?.rows??[]),{script:sealScript,spk:sealSpk}],amounts={};
    for(const row of allRows){
      const address=bech32(hash(row.script)),v=rpc("validateaddress",address);
      ok(v.isvalid&&v.scriptPubKey===row.spk,"funding script");
      if(amounts[address])throw Error("duplicate funding script");amounts[address]=0.001;
    }
    const funding=w("sendmany","",amounts),blocks=rpc("generatetoaddress",6,mining),wf=w("gettransaction",funding),fundBlock=wf.blockhash;
    const decoded=rpc("decoderawtransaction",wf.hex);
    const findVout=spk=>{const rows=decoded.vout.filter(x=>x.scriptPubKey.hex===spk&&x.value===0.001);ok(rows.length===1,"unique funded vout");return rows[0].n};
    const mapA=compiledA.rows.map(r=>findVout(r.spk)),mapB=compiledB.rows.map(r=>findVout(r.spk)),sealVout=findVout(sealSpk);
    const mapC=compiledC?compiledC.rows.map(r=>findVout(r.spk)):[];
    ok(new Set([...mapA,...mapB,...mapC,sealVout]).size===allRows.length,"unique plan and seal outpoints");
    function fundingView(){
      const tip=rpc("getbestblockhash"),header=rpc("getblockheader",fundBlock),tx=rpc("getrawtransaction",funding,true,fundBlock);
      ok(header.confirmations>=6&&rpc("getblockhash",header.height)===fundBlock&&tx.txid===funding,"funding in active chain");
      const outputs=[...mapA,...mapB,...mapC].map(vout=>{
        const o=tx.vout.find(x=>x.n===vout),utxo=rpc("gettxout",funding,vout,false);
        if(!o||Math.round(o.value*1e8)!==100000)throw Error("funding value");
        if(utxo&&(utxo.bestblock!==tip||utxo.scriptPubKey.hex!==o.scriptPubKey.hex||Math.round(utxo.value*1e8)!==100000))throw Error("UTXO snapshot mismatch");
        return {vout,script:o.scriptPubKey.hex,value:100000,unspent:!!utxo};
      });
      ok(rpc("getbestblockhash")===tip,"stable funding snapshot");
      return {txid:funding,chain_id,confirmed:true,outputs};
    }
    const initial=hash(k.bytes(blocks.at(-1)))[0],manifest={...original,chain_id,nonce:"f0".repeat(32),genesis_seal:{txid:funding,vout:sealVout},initial_state_root:p.stateRoot(initial),seal_script:sealSpk,program};
    const manifestSig=sign(manifest,p.C.manifest),prior={epoch:0,seal:manifest.genesis_seal,state_root:manifest.initial_state_root},audit_policy={request_window:3,response_window:3,min_depth:2};
    let local={manifest,manifestSig,standing,prior,funding:fundingView(),audit_policy};
    const from=rpc("getblockcount"),pub=manifest.enrollment.public_key;
    const scope=q.planCertificate(local,planA,mapA).scope;
    const fixtureLMS=i=>lms.fixture(Uint8Array.from({length:16},(_,j)=>(i+j)&255),hash(Uint8Array.of(15,i)));
    const oldSigner=fixtureLMS(17),authority=fixtureLMS(81),successor=fixtureLMS(145),alternate=fixtureLMS(193);
    const old=tickets.descriptor(scope,{activation_height:from-4,window:3,min_depth:2},k.hex(oldSigner.publicKey)),genesis={descriptor:old,signature:sign(old,tickets.C)},trust={scope,public_key:pub,initial_pin:tickets.id(old)};
    const oldRecord=i=>{
      const body=p.H("QPVM15/OLD/PUBLIC-FIXTURE/v1",Uint8Array.of(i));
      return {delegation:trust.initial_pin,body,signature:k.hex(oldSigner.unsafeTestSign(0,tickets.message(trust.initial_pin,body),hash(Uint8Array.of(15,0,i))))};
    };
    const evidence=retirement.proof(old.lms_public_key,oldRecord(1),oldRecord(2));oldSigner.close();
    ok(retirement.validate(evidence,old.lms_public_key),"real old key retirement");
    const grantKit=createLifecycleGrantKit(p,wire,tickets,retirement,rotation,lms,b.xo),prepared=grantKit.prepare(trust,genesis,[]);
    const opts={authority_key:k.hex(authority.publicKey),publication_end:from+2,min_activation:from+3,max_activation:from+5,window:3,min_depth:2,reason:"reuse"};
    const grant=prepared.descriptor(opts,evidence),signature=sign(grant,grantKit.C),grant_pin=grantKit.id(grant),config={trust,genesis,steps:[],grant,signature,grant_pin,evidence};
    const successorKit=createSuccessorKit(p,wire,pins,tickets,retirement,rotation,lms,grantKit,b.xo,q.C.plan),root=path.join(datadir,"qpvm15");
    fs.mkdirSync(root,{mode:0o700});const dir=n=>path.join(root,n);
    const session=prepared.open(grant,signature,grant_pin,evidence),keyA=k.hex(successor.publicKey),keyB=k.hex(alternate.publicKey),activation=from+4;
    alternate.close();
    const authorityLedger=dir("authority-ledger"),authorityId=retirement.keyId(grant.authority_key);
    initialize(authorityLedger,authorityId);
    const choice=(key,slot,at)=>({grant:grant_pin,key,activation:at,signature:k.hex(signAfterReserve(authorityLedger,authorityId,slot,()=>authority.sign(slot,session.message(key,at),hash(Uint8Array.of(15,1,slot)))))});
    const a=choice(keyA,0,activation),z=choice(keyB,1,activation+1);authority.close();
    const approved=session.observe(a).choice,conflict=session.conflict(a,z),sid=successorKit.id(grant_pin,approved.choice_id,approved.next);
    ok(sid!==tickets.id(approved.next)&&session.validProof(conflict),"typed successor identity and genuine conflict");
    let history=initializeHistory(dir("history"),trust,genesis,rotation),journal=initializeForkJournal(dir("root-journal"),trust,history,fork),oldArchive=initializeSyncArchive(dir("old"),old.lms_public_key,sync,retirement);
    ok(oldArchive.importProof(evidence).status==="LMS_KEY_RETIRED","old proof persisted");
    const configFor=name=>({...config,archives:{history:dir("history"),journal:dir("root-journal"),old_archive:dir("old"),grant_archive:dir(name+"-grant"),successor_archive:dir(name+"-key")}});
    const mkObserver=name=>({name,store:successorKit.initialize(dir(name),configFor(name)),grantArchive:initializeGrantArchive(dir(name+"-grant"),session),successorArchive:initializeSyncArchive(dir(name+"-key"),keyA,sync,retirement)});
    const main=mkObserver("main"),peer=mkObserver("peer"),revoked=mkObserver("revoked"),other=mkObserver("other");
    const postConflict=replay16?mkObserver("post-conflict"):null,postRevoked=replay16?mkObserver("post-revoked"):null;
    const executionReuse=execution20?mkObserver("execution-reuse"):null;
    function reopen(x){x.store=successorKit.open(dir(x.name),configFor(x.name));x.grantArchive=openGrantArchive(dir(x.name+"-grant"),session);x.successorArchive=openSyncArchive(dir(x.name+"-key"),keyA,sync,retirement)}
    function env(x){return {history,journal,oldArchive,grantArchive:x.grantArchive,successorArchive:x.successorArchive}}
    function scan(){
      const tip=rpc("getbestblockhash"),height=rpc("getblockcount"),events=[];
      for(let h=from;h<=height;h++){
        const bh=rpc("getblockhash",h),block=rpc("getblock",bh,2);
        if(block.hash!==bh||block.height!==h)throw Error("unstable block");
        for(let ti=0;ti<block.tx.length;ti++){const tx=block.tx[ti];for(const o of tx.vout)if(o.value===0&&o.scriptPubKey.hex.startsWith("6a"))events.push({height:h,tx_index:ti,vout:o.n,txid:tx.txid,script:o.scriptPubKey.hex})}
      }
      if(rpc("getbestblockhash")!==tip)throw Error("unstable scan");
      return {tip_height:height,tip_hash:tip,complete_from:from,complete_through:height,events};
    }
    const parentUnspent=()=>!!rpc("gettxout",funding,sealVout,false);
    const context=v=>({tip_height:v.tip_height,parent_unspent:parentUnspent(),no_accepted_successor:history.load().steps.length===0,approved_grant:grant_pin,approved_choice:approved.choice_id});
    const select=x=>{const v=scan();return x.store.select(env(x),context(v),v)};
    const adopt=x=>{const v=scan();return x.store.adopt(env(x),context(v),v)};
    const bind=(x,bundle)=>{const v=scan();return x.store.bind(env(x),context(v),v,{...local,funding:fundingView()},bundle,q)};
    const coins=w("listunspent",6).filter(c=>c.spendable&&c.amount>0.1);
    ok(coins.length>=(accept18?11:8),"separate confirmed disposable fee inputs");
    const carriers=[];
    function publish(label,data,script){
      const coin=coins[carriers.length],raw=rpc("createrawtransaction",[{txid:coin.txid,vout:coin.vout}],[{data:k.hex(data)}]),funded=w("fundrawtransaction",raw,{add_inputs:false}),signed=w("signrawtransactionwithwallet",funded.hex);
      ok(signed.complete,"carrier signed "+label);const tx=rpc("decoderawtransaction",signed.hex);
      ok(rpc("testmempoolaccept",[signed.hex])[0].allowed,"native carrier "+label);
      const block=rpc("generateblock",mining,[signed.hex]).hash,got=rpc("getrawtransaction",tx.txid,true,block);
      ok(got.hex===signed.hex&&got.vout.some(o=>o.value===0&&o.scriptPubKey.hex===script),"exact mined carrier "+label);
      const r={label,txid:tx.txid,block,height:rpc("getblockcount"),payload_bytes:data.length,vsize:tx.vsize};carriers.push(r);return r;
    }
    const mineEmpty=()=>rpc("generateblock",mining,[]).hash;
    ok(select(main).status==="ADOPTION_REQUIRED"&&main.store.legacyGate().status==="DELEGATED_MODE_PINNED","explicit typed adoption required");
    const adoptionTx=publish("delegated_choice",session.payload(a),session.script(a));
    ok(adopt(main).status==="LIFECYCLE_WINDOW_UNSETTLED","premature adoption blocked");
    mineEmpty();mineEmpty();
    for(const x of [main,peer,revoked,other,...(replay16?[postConflict,postRevoked]:[]),...(execution20?[executionReuse]:[])]){
      const adopted=adopt(x);ok(adopted.status==="DELEGATED_SUCCESSOR_ADOPTED"&&adopted.adoption.successor_id===sid,"explicit adoption "+x.name);
    }
    ok(history.load().head.generation===0&&parentUnspent(),"legacy history and native parent unchanged");
    reopen(main);ok(main.store.adoption().adoption.successor_id===sid,"durable adoption reopened");
    const certA=q.planCertificate(local,planA,mapA).certificate,certB=q.planCertificate(local,planB,mapB).certificate,sa=sign(certA,q.C.plan),sb=sign(certB,q.C.plan),bundleA={plan:planA,mapping:mapA,plan_certificate:certA,plan_signature:sa},bundleB={plan:planB,mapping:mapB,plan_certificate:certB,plan_signature:sb};
    const bodyA=tickets.digest(certA,sa),bodyB=tickets.digest(certB,sb),successorLedger=dir("successor-ledger"),successorId=retirement.keyId(keyA);
    initialize(successorLedger,successorId);
    const signedReg=(id,body,slot)=>({delegation:id,body,signature:k.hex(signAfterReserve(successorLedger,successorId,slot,()=>successor.sign(slot,tickets.message(id,body),hash(Uint8Array.of(15,2,slot)))))});
    const legacy=signedReg(tickets.id(approved.next),bodyB,2),rA=signedReg(sid,bodyA,0),rB=signedReg(sid,bodyB,1);
    const publishReg=(name,r)=>publish(name,tickets.payload(r.delegation,r.body,r.signature),tickets.script(r.delegation,r.body,r.signature));
    mineEmpty();ok(rpc("getblockcount")===activation,"successor registration activation");
    publishReg("legacy_id_control",legacy);
    const first=publishReg("typed_registration_first",rA);publishReg("typed_registration_later",rB);
    ok(select(main).status==="REGISTRATION_UNSETTLED","registration must settle");
    const settlement=mineEmpty(),selected=select(main);
    ok(selected.status==="DELEGATED_REGISTRATION_SELECTED"&&selected.selected.body===bodyA&&selected.selected.txid===first.txid,"earliest typed registration excludes legacy carrier");
    ok(bind(main,null).status==="LMS_DATA_REQUIRED"&&bind(main,bundleB).status==="LMS_REJECTED","withheld first body cannot fall through");
    const bound=bind(main,bundleA);
    ok(bound.status==="DELEGATED_PLAN_BOUND"&&bound.successor_id===sid,"real signed plan and native funding bound");
    rpc("invalidateblock",settlement);ok(select(main).status==="REGISTRATION_UNSETTLED","orphaned settlement blocks selection");rpc("reconsiderblock",settlement);
    ok(bind(main,bundleA).pin===bound.pin,"reconsider restores selected binding");
    const originalTip=rpc("getbestblockhash"),originalHeight=rpc("getblockcount");
    rpc("invalidateblock",adoptionTx.block);
    let replacement;
    while(rpc("getblockcount")<originalHeight){const bh=mineEmpty();if(!replacement)replacement=bh}
    ok(select(main).status==="NO_CANONICAL_DELEGATED_CHOICE"&&main.store.adoption().adoption.successor_id===sid,"orphaned adoption freezes use without deleting record");
    rpc("invalidateblock",replacement);rpc("reconsiderblock",adoptionTx.block);
    ok(rpc("getbestblockhash")===originalTip&&bind(main,bundleA).pin===bound.pin,"original exact publication restored");
    rejects(()=>signAfterReserve(successorLedger,successorId,0,()=>0),"registration slot cannot be reused");
    // Gate before anchoring. No legacy successor descriptor signature exists.
    local={...local,funding:fundingView(),plan_pin:bound.pin};
    const honest=p.traceFor(initial,program),bad=honest.slice(),edge=2;if(!accept16)bad[edge+1]^=16;
    const tree=rootAudit.tree(bad),blank={version:2,inputs:[{...prior.seal,script:"",sequence:0xfffffffe}],outputs:[{value:90000,script:sealSpk},{value:0,script:p.TAG+p.ZERO}],locktime:0};
    const transition={version:1,manifest_hash:p.manifestHash(manifest),network:manifest.network,chain_id,epoch:1,parent:prior.seal,role:"operator",previous_state_root:prior.state_root,next_state_root:p.stateRoot(bad.at(-1)),trace_root:tree.root,intent_hash:p.intent(p.parse(p.encodeTx(blank))),successor_vout:0};
    const transition_signature=sign(transition,p.C.transition),anchored=p.parse(p.encodeTx(blank,p.anchor(transition,transition_signature)));
    const anchor=k.transaction({...prior.seal,outputs:anchored.outputs,sequence:anchored.inputs[0].sequence,locktime:anchored.locktime,witness:[sealPre,sealScript]});
    const audit_certificate=rootAudit.certificate(certA,transition,anchor.txid,audit_policy),audit_signature=sign(audit_certificate,rootAudit.C);
    const header={...bundleA,transition,transition_signature,raw:anchor.hex,audit_certificate,audit_signature};
    ok(rpc("testmempoolaccept",[anchor.hex])[0].allowed,"signed anchor accepted");
    const anchorBlock=rpc("generateblock",mining,[anchor.hex]).hash,anchorHeight=rpc("getblockcount");
    ok(rpc("getrawtransaction",anchor.txid,true,anchorBlock).hex===anchor.hex&&!parentUnspent(),"exact anchor mined, parent consumed");
    ok(select(main).status==="RECOVERY_GUARD_FAILED","no new registration after parent consumed");
    function replaySnapshot(){
      const v=scan(),bh=rpc("getblockhash",anchorHeight),block=rpc("getblock",bh,2);
      const spenders=block.tx.filter(t=>t.vin.some(i=>i.txid===prior.seal.txid&&i.vout===prior.seal.vout));
      if(spenders.length!==1||spenders[0].txid!==anchor.txid)throw Error("canonical parent spend unavailable");
      const now=fundingView(),past=copy(now),spent=new Set(),start=rpc("getblockheader",fundBlock).height;
      if(anchorHeight-start<6)throw Error("historical funding depth");
      for(let h=start;h<anchorHeight;h++){
        const hash=rpc("getblockhash",h),b=rpc("getblock",hash,2);
        if(b.hash!==hash||b.height!==h)throw Error("unstable historical block");
        for(const tx of b.tx)for(const i of tx.vin)if(i.txid===funding)spent.add(i.vout);
      }
      for(const o of past.outputs)o.unspent=!spent.has(o.vout);
      // Known local fixture state: the fraudulent anchor was never accepted.
      const snapshot={tip_height:v.tip_height,tip_hash:v.tip_hash,parent:prior.seal,
        anchor:{txid:spenders[0].txid,height:anchorHeight,block_hash:bh,raw:rpc("getrawtransaction",spenders[0].txid,true,bh).hex},
        before:{height:anchorHeight-1,block_hash:rpc("getblockhash",anchorHeight-1),parent_unspent:!spent.has(sealVout),
          no_accepted_successor:true,funding:past},funding_now:now,min_anchor_depth:1,accepted_successor:null};
      if(parentUnspent()||rpc("getbestblockhash")!==v.tip_hash)throw Error("unstable consumed-parent snapshot");
      return {v,snapshot};
    }
    function replay(x){
      let r;try{r=replaySnapshot()}catch(e){return {status:"UNKNOWN_ANCHOR_VIEW",reason:e.message}}
      return x.store.replayAnchor(env(x),context(r.v),r.v,local,header,r.snapshot,q);
    }
    if(accept16){
      function accept(x,trace=honest,h=header){
        let r;try{r=replaySnapshot()}catch(e){return {status:"UNKNOWN_ANCHOR_VIEW",reason:e.message}}
        return x.store.acceptAnchor(env(x),context(r.v),r.v,local,h,trace,r.snapshot,q);
      }
      function current(x){
        let r;try{r=replaySnapshot()}catch(e){
          // Even a missing anchor snapshot must freeze, without losing the
          // record or relying on the peer to resupply its historical body.
          const v=scan();return x.store.replayAccepted(env(x),context(v),v,local,null,q);
        }
        return x.store.replayAccepted(env(x),context(r.v),r.v,local,r.snapshot,q);
      }
      ok(accept(main).status==="UNKNOWN_ANCHOR_REPLAY"&&main.store.accepted()===null,"pinned depth blocks early acceptance");
      const depthBlock=mineEmpty();
      const wrong=honest.slice();wrong[2]^=1;
      ok(accept(main,null).status==="ACCEPTED_DATA_REQUIRED"&&main.store.accepted()===null,"withheld trace cannot accept");
      ok(accept(main,wrong).status==="UNKNOWN_ACCEPTED_SUCCESSOR"&&main.store.accepted()===null,"actual full replay rejects mutated trace");
      const a=accept(main),acceptedB=accept(revoked);
      ok(a.status==="DELEGATED_SUCCESSOR_ACCEPTED"&&a.computation==="FULL_TRACE_VERIFIED"&&a.successor.state_root===p.stateRoot(honest.at(-1)),"actual honest anchor accepted with full VM execution");
      ok(acceptedB.record_id===a.record_id,"independent honest acceptance agrees");
      const seal=rpc("gettxout",anchor.txid,0,false);
      ok(seal&&seal.scriptPubKey.hex===sealSpk&&Math.round(seal.value*1e8)===90000,"actual successor outpoint unspent");
      reopen(main);ok(main.store.accepted().record_id===a.record_id&&current(main).status==="ACCEPTED_SUCCESSOR_CURRENT","reopen and full replay from retained body");
      ok(accept(main).status==="ACCEPTED_SUCCESSOR_CURRENT","idempotent acceptance");
      ok(accept(main,wrong).status==="ACCEPTED_SUCCESSOR_RETAINED","cannot replace retained trace");
      rpc("invalidateblock",depthBlock);
      ok(current(main).status==="ACCEPTED_SUCCESSOR_FROZEN","depth loss freezes accepted successor");
      rpc("reconsiderblock",depthBlock);
      ok(current(main).record_id===a.record_id&&current(main).status==="ACCEPTED_SUCCESSOR_CURRENT","depth restoration revalidates");
      rpc("invalidateblock",anchorBlock);
      ok(parentUnspent()&&current(main).status==="ACCEPTED_SUCCESSOR_FROZEN"&&main.store.accepted().record_id===a.record_id,"anchor orphan freezes durable record");
      ok(select(main).status==="ACCEPTED_SUCCESSOR_RETAINED"&&bind(main,bundleA).status==="ACCEPTED_SUCCESSOR_RETAINED","orphan cannot reauthorize a new plan");
      rpc("reconsiderblock",anchorBlock);
      ok(current(main).status==="ACCEPTED_SUCCESSOR_CURRENT","original canonical anchor restored");
      let continuationReceipt=null;
      if(continue17){
        const peerAccepted=accept(peer);
        ok(peerAccepted.status==="DELEGATED_SUCCESSOR_ACCEPTED"&&peerAccepted.record_id===a.record_id,"independent peer for cross-purpose retirement control");
        if(accept18)ok(accept(other).record_id===a.record_id,"independent observer for direct permit revocation");
        if(execution20)ok(accept(executionReuse).record_id===a.record_id,"independent execution reuse observer");
        const continuationObservers=[main,revoked,peer,...(accept18?[other]:[]),...(execution20?[executionReuse]:[])];
        const positiveRootStart=rootSignatureContexts.length;
        let executionReceipt=null;
        const {createContinuationKit}=require("./epoch-continuation.cjs");
        const kit17=createContinuationKit(p,wire,pins,tickets,retirement,b.xo,q.C.plan),L=main.store.continuationLineage();
        ok(L.record_id===a.record_id&&L.registration_key===keyA&&L.historical_keys.length===3,"exact accepted mixed-mode ancestor lineage");
        const start=rpc("getblockcount"),opts17={publication_from:start,publication_end:start+2,activation_height:start+4,window:3,min_depth:2};
        let permit17,sig17,s17,templateSession=null,templateStatement=null,templateRevocationContext=null,templateSigningContext=null;
        if(template19){
          const {createTemplatePermitKit}=require("./epoch-template-permit.cjs"),policy=createTemplatePermitKit(p,wire,b.xo,execution20);
          templateRevocationContext=policy.R;templateSigningContext=policy.C;
          const settings={count:7,delay:0,publication_blocks:2,activation_delay:2,window:3,min_depth:2,anchor_grace:3,expiry_height:start+100};
          templateStatement=policy.prepare(L,settings);
          const rootSignature=sign(templateStatement,policy.C);
          templateSession=policy.open(L,templateStatement,rootSignature);
          for(const x of continuationObservers){
            const r=replaySnapshot(),childOut=rpc("gettxout",anchor.txid,0,false);
            const child_binding={...local,prior:a.successor,funding:fundingView()};
            const ctx={env:env(x),local:context(r.v),view:r.v,binding:local,snapshot:r.snapshot,q,
              approved_template:templateSession.pin,child:{tip_height:r.v.tip_height,tip_hash:r.v.tip_hash,parent:a.successor.seal,
                parent_unspent:!!childOut,no_accepted_successor:true},child_binding};
            ok(templateMode(x).pin(ctx,templateStatement,rootSignature).status==="TEMPLATE_PINNED","one actual root template pinned "+x.name);
          }
          const derived=templateMode(main).session(L);
          permit17=derived.permit;sig17=derived.reference;s17=derived.session;
          ok(permit17.version===(execution20?3:2)&&permit17.template===templateSession.pin&&Object.keys(opts17).every(k=>permit17[k]===opts17[k]),"deterministic first derived window");
          ok(sig17===templateSession.pin&&sig17.length===64,"derived reference is not root signature");
        }else{
          permit17=kit17.prepare(L,opts17);sig17=sign(permit17,kit17.C);s17=kit17.open(L,permit17,sig17);
        }
        const childSigner=fixtureLMS(229),childKey=k.hex(childSigner.publicKey),childDesc=s17.descriptor(childKey),choiceBody=s17.choice(childDesc),childId=s17.childId(childDesc);
        for(const badKey of L.historical_keys)rejects(()=>s17.descriptor(badKey),"historical key excluded");
        const sameTree=L.historical_keys[0].slice(0,48)+"ff".repeat(32);
        rejects(()=>s17.descriptor(sameTree),"historical identifier excluded even with different root");
        let secondAnchor=null,secondHeight=null;
        function secondSnapshot(v){
          if(!secondAnchor)return null;
          try{
            const bh=rpc("getblockhash",secondHeight),block=rpc("getblock",bh,2),parent=a.successor.seal;
            const spenders=block.tx.filter(t=>t.vin.some(i=>i.txid===parent.txid&&i.vout===parent.vout));
            if(spenders.length!==1||spenders[0].txid!==secondAnchor.txid)return null;
            const firstBlock=rpc("getblockhash",anchorHeight),firstTx=rpc("getrawtransaction",parent.txid,true,firstBlock);
            if(firstTx.txid!==parent.txid||firstTx.vout[parent.vout].scriptPubKey.hex!==sealSpk)throw Error("historical second parent");
            const now=fundingView(),past=copy(now),spent=new Set();let parentSpent=false;
            const from=rpc("getblockheader",fundBlock).height;
            for(let h=from;h<secondHeight;h++){
              const hash=rpc("getblockhash",h),b=rpc("getblock",hash,2);
              if(b.hash!==hash||b.height!==h)throw Error("unstable historical child block");
              for(const tx of b.tx)for(const i of tx.vin){
                if(i.txid===funding)spent.add(i.vout);
                if(i.txid===parent.txid&&i.vout===parent.vout)parentSpent=true;
              }
            }
            for(const o of past.outputs)o.unspent=!spent.has(o.vout);
            const snapshot={tip_height:v.tip_height,tip_hash:v.tip_hash,parent,
              anchor:{txid:secondAnchor.txid,height:secondHeight,block_hash:bh,raw:rpc("getrawtransaction",secondAnchor.txid,true,bh).hex},
              before:{height:secondHeight-1,block_hash:rpc("getblockhash",secondHeight-1),parent_unspent:!parentSpent,
                no_accepted_successor:true,funding:past},funding_now:now};
            if(rpc("getbestblockhash")!==v.tip_hash)throw Error("unstable second snapshot");
            return snapshot;
          }catch{return null}
        }
        function childContext(x){
          let r;
          try{r=replaySnapshot()}catch(e){r={v:scan(),snapshot:null}}
          const childOut=rpc("gettxout",anchor.txid,0,false),childBinding={...local,prior:a.successor,funding:fundingView()};
          const child_snapshot=accept17?secondSnapshot(r.v):null;
          if(rpc("getbestblockhash")!==r.v.tip_hash)throw Error("unstable child snapshot");
          return {env:env(x),local:context(r.v),view:r.v,binding:local,snapshot:r.snapshot,q,child_snapshot,
            ...(template19?{approved_template:templateSession.pin}:{}),
            child:{tip_height:r.v.tip_height,tip_hash:r.v.tip_hash,parent:a.successor.seal,parent_unspent:!!childOut,no_accepted_successor:true,approved_permit:s17.pin,approved_choice:choiceBody},
            child_binding:childBinding};
        }
        const st=x=>template19?templateMode(x).continuation:x.store.continuation;
        if(execution20){
          ok(templateStatement.version===2&&templateStatement.execution_auth==="scoped_lms_v1"&&permit17.execution_auth==="scoped_lms_v1","explicit signed execution authority");
          ok(main.store.template.pin(childContext(main),templateStatement,sig17).status==="UNKNOWN_TEMPLATE","ordinary template fallback excluded");
        }
        if(template19)ok(main.store.continuation.pin(childContext(main),kit17.prepare(L,opts17),sig17).status==="CONTINUATION_MODE_CONFLICT","exact mode cannot replace pinned template");
        for(const x of continuationObservers)ok(st(x).pin(childContext(x),permit17,sig17).status==="CONTINUATION_PERMIT_PINNED","root opt-in continuation permit "+x.name);
        const linkSig=k.hex(signAfterReserve(successorLedger,successorId,3,()=>successor.sign(3,tickets.message(s17.link_id,choiceBody),hash(Uint8Array.of(17,3)))));
        const link={delegation:s17.link_id,body:choiceBody,signature:linkSig},linkTx=publishReg("epoch2_link",link);
        ok(st(main).adopt(childContext(main),childDesc).status==="CONTINUATION_WINDOW_UNSETTLED","unsettled link");
        mineEmpty();mineEmpty();
        ok(st(main).adopt(childContext(main),null).status==="CONTINUATION_CHOICE_DATA_REQUIRED","withheld child descriptor");
        for(const x of continuationObservers)ok(st(x).adopt(childContext(x),childDesc).status==="CONTINUATION_CHILD_ADOPTED","adopt exact child "+x.name);
        reopen(main);ok(st(main).adoption().child_id===childId,"child durable across reopen");
        const nextLocal=childContext(main).child_binding,cert17=q.planCertificate(nextLocal,planB,mapB).certificate;
        const rootPlan17=execution20?null:sign(cert17,q.C.plan);
        ok(cert17.epoch===2&&wire.same(cert17.parent,a.successor.seal),"real funded epoch-two plan scoped to accepted seal");
        const childLedger=dir("child-ledger"),childKeyId=retirement.keyId(childKey);initialize(childLedger,childKeyId);
        const body17=execution20?s17.execution.planBody(cert17):tickets.digest(cert17,rootPlan17);
        const sigReg17=k.hex(signAfterReserve(childLedger,childKeyId,0,()=>childSigner.sign(0,tickets.message(childId,body17),hash(Uint8Array.of(17,4)))));
        const r17={delegation:childId,body:body17,signature:sigReg17},sigPlan17=execution20?sigReg17:rootPlan17;
        const bundle17={plan:planB,mapping:mapB,plan_certificate:cert17,plan_signature:sigPlan17};
        mineEmpty();ok(rpc("getblockcount")===opts17.activation_height,"child activation");
        const reg17=publishReg("epoch2_registration",r17);
        ok(st(main).select(childContext(main)).status==="CONTINUATION_REGISTRATION_UNSETTLED","unsettled child registration");
        mineEmpty();mineEmpty();const settle17=mineEmpty();
        ok(st(main).bind(childContext(main),null).status==="LMS_DATA_REQUIRED","selected child body required");
        ok(st(main).bind(childContext(main),bundleA).status==="CONTINUATION_PLAN_REJECTED","old epoch plan rejected");
        if(execution20){
          ok(st(main).bind(childContext(main),{...bundle17,plan_signature:sa}).status==="CONTINUATION_PLAN_REJECTED","legacy root signature cannot replace selected LMS plan authorization");
          ok(st(main).bind(childContext(main),{...bundle17,mapping:mapA}).status==="CONTINUATION_PLAN_REJECTED","actual funded output mapping substitution rejected");
        }
        const bound17=st(main).bind(childContext(main),bundle17);
        ok(bound17.status==="CONTINUATION_PLAN_BOUND"&&bound17.predecessor===a.record_id&&bound17.child_id===childId,"actual two-epoch lineage and funded child plan bound");
        ok(st(revoked).bind(childContext(revoked),bundle17).pin===bound17.pin,"independent observer agrees");
        ok(st(peer).bind(childContext(peer),bundle17).pin===bound17.pin,"peer initially has current descendant");
        // A public synthetic same-slot counterexample: the old registration
        // and the new cross-purpose link authenticate under one LMS tree.
        const reusedLink={delegation:s17.link_id,body:choiceBody,signature:k.hex(successor.unsafeTestSign(0,tickets.message(s17.link_id,choiceBody),hash(Uint8Array.of(17,9))))};
        const cross=retirement.proof(keyA,rA,reusedLink);
        ok(retirement.validate(cross,keyA)&&peer.successorArchive.importProof(cross).status==="LMS_KEY_RETIRED","actual registration/link cross-purpose reuse proof");
        reopen(peer);const crossFrozen=st(peer).bind(childContext(peer),bundle17);
        ok(crossFrozen.status==="CONTINUATION_ANCESTOR_FROZEN"&&crossFrozen.cause==="LMS_KEY_RETIRED","inherited cross-purpose retirement after reopen");
        rpc("invalidateblock",settle17);
        ok(st(main).select(childContext(main)).status==="CONTINUATION_REGISTRATION_UNSETTLED","orphaned child settlement");
        rpc("reconsiderblock",settle17);
        ok(st(main).bind(childContext(main),bundle17).pin===bound17.pin,"exact canonical child registration restored");
        let acceptedSecond=null,acceptedThird=null,testThird=null;
        if(accept17){
          const trace2=p.traceFor(honest.at(-1),program),tree2=p.tree(trace2);
          const blank2={version:2,inputs:[{...a.successor.seal,script:"",sequence:0xfffffffe}],outputs:[{value:80000,script:sealSpk},{value:0,script:p.TAG+p.ZERO}],locktime:0};
          const transition2={...pins.scopeOf(cert17),previous_state_root:a.successor.state_root,next_state_root:p.stateRoot(trace2.at(-1)),
            trace_root:tree2.root,intent_hash:p.intent(p.parse(p.encodeTx(blank2))),successor_vout:0};
          const sig2=execution20?k.hex(signAfterReserve(childLedger,childKeyId,2,()=>childSigner.sign(2,
            tickets.message(s17.execution.transitionDelegation(childId,cert17),s17.execution.transitionBody(childId,cert17,transition2)),hash(Uint8Array.of(20,2))))):sign(transition2,p.C.transition);
          const anchored2=p.parse(p.encodeTx(blank2,execution20?s17.execution.anchor(childId,cert17,transition2,sig2):p.anchor(transition2,sig2)));
          secondAnchor=k.transaction({...a.successor.seal,outputs:anchored2.outputs,sequence:anchored2.inputs[0].sequence,locktime:anchored2.locktime,witness:[sealPre,sealScript]});
          const h2={...bundle17,transition:transition2,transition_signature:sig2,raw:secondAnchor.hex};
          if(execution20){
            const ex=s17.execution,adopted=st(main).adoption(),binding=childContext(main).child_binding;
            ok(ex.full(adopted,binding,h2,trace2).status==="VALID_EVIDENCE","real scoped LMS transition verified");
            ok(p.verifyEvidence(binding.manifest,binding.manifestSig,binding.standing,transition2,sig2,h2.raw,trace2,binding.prior).status==="INVALID_EVIDENCE","legacy verifier rejects actual scoped LMS signature");
            ok(ex.full(adopted,binding,{...h2,transition_signature:sigReg17},trace2).status==="INVALID_EVIDENCE","plan registration signature cannot authorize transition");
            const falseTrace=trace2.slice();falseTrace[1]^=1;
            const falseStatement={...transition2,trace_root:p.tree(falseTrace).root};
            const falseSig=k.hex(signAfterReserve(childLedger,childKeyId,3,()=>childSigner.sign(3,
              tickets.message(ex.transitionDelegation(childId,cert17),ex.transitionBody(childId,cert17,falseStatement)),hash(Uint8Array.of(20,3)))));
            const falseRaw=p.encodeTx(blank2,ex.anchor(childId,cert17,falseStatement,falseSig));
            const failure=ex.full(adopted,binding,{...h2,transition:falseStatement,transition_signature:falseSig,raw:falseRaw},falseTrace);
            ok(failure.status==="INVALID_EVIDENCE"&&/execution/.test(failure.reason),"real LMS-signed matching-root fraudulent trace rejected off chain");
            rejects(()=>signAfterReserve(childLedger,childKeyId,0,()=>0),"shared ledger prevents plan/transition slot reuse");
          }
          ok(rpc("testmempoolaccept",[secondAnchor.hex])[0].allowed,"second canonical anchor mempool acceptance");
          const block2=rpc("generateblock",mining,[secondAnchor.hex]).hash;secondHeight=rpc("getblockcount");
          ok(rpc("getrawtransaction",secondAnchor.txid,true,block2).hex===secondAnchor.hex&&!rpc("gettxout",anchor.txid,0,false),"first accepted successor genuinely consumed");
          const accept2=(x,t=trace2)=>st(x).acceptAnchor(childContext(x),h2,t),current2=x=>st(x).replayAccepted(childContext(x));
          ok(accept2(main).status==="UNKNOWN_CONTINUATION_ANCHOR_REPLAY"&&st(main).accepted()===null,"second depth pinned");
          const depth2=mineEmpty(),wrong2=trace2.slice();wrong2[1]^=1;
          ok(accept2(main,null).status==="ACCEPTED_DATA_REQUIRED"&&st(main).accepted()===null,"second trace withheld");
          ok(accept2(main,wrong2).status==="UNKNOWN_ACCEPTED_SUCCESSOR"&&st(main).accepted()===null,"second trace mutation rejected");
          const accepted2=accept2(main),accepted2b=accept2(revoked);
          ok(accepted2.status==="CONTINUATION_SUCCESSOR_ACCEPTED"&&accepted2.computation==="FULL_TRACE_VERIFIED"&&accepted2.successor.epoch===2&&accepted2.successor.state_root===p.stateRoot(trace2.at(-1)),"second honest native transition fully verified");
          ok(accepted2b.record_id===accepted2.record_id,"independent second acceptance agrees");
          if(accept18)ok(accept2(other).record_id===accepted2.record_id,"third observer accepts second anchor");
          if(execution20)ok(accept2(executionReuse).record_id===accepted2.record_id,"reuse observer accepts second anchor");
          const u=rpc("gettxout",secondAnchor.txid,0,false);
          ok(u&&Math.round(u.value*1e8)===80000&&u.scriptPubKey.hex===sealSpk,"second actual accepted successor output");
          const envelope=st(main).accepted();
          ok(envelope.record.authorization.predecessor===a.record_id&&envelope.record.authorization.child_id===childId,"exact two-transition lineage retained");
          reopen(main);ok(current2(main).record_id===accepted2.record_id&&current2(main).status==="CONTINUATION_SUCCESSOR_CURRENT","second independent journal reopen");
          ok(accept2(main).status==="CONTINUATION_SUCCESSOR_CURRENT","second idempotent acceptance");
          rpc("invalidateblock",depth2);
          ok(current2(main).status==="CONTINUATION_SUCCESSOR_FROZEN","second depth loss freezes journal");
          rpc("reconsiderblock",depth2);
          ok(current2(main).record_id===accepted2.record_id,"second depth restored");
          rpc("invalidateblock",block2);
          ok(current2(main).status==="CONTINUATION_SUCCESSOR_FROZEN"&&st(main).accepted().record_id===accepted2.record_id,"second anchor orphan preserves journal");
          ok(st(main).bind(childContext(main),bundle17).status==="CONTINUATION_ACCEPTED_RETAINED","orphan cannot rebind old child plan");
          rpc("reconsiderblock",block2);
          ok(current2(main).status==="CONTINUATION_SUCCESSOR_CURRENT"&&current(main).status==="ACCEPTED_SUCCESSOR_CURRENT","both accepted anchors replay at same tip");
          acceptedSecond={acceptance:accepted2,record_bytes:Buffer.byteLength(p.canonical(envelope)),trace:trace2,
            anchor:{txid:secondAnchor.txid,block:block2,height:secondHeight,vsize:Math.ceil(secondAnchor.weight/4)}};
          if(accept18){
            const bounded=x=>template19?templateMode(x).bounded:x.store.bounded;
            const P=bounded(main).predecessor(3);
            ok(P.record_id===accepted2.record_id&&P.authority_id===childId&&P.registration_key===childKey&&P.historical_keys.length===4,"exact cumulative three-epoch ancestry");
            const start3=rpc("getblockcount"),opts3={publication_from:start3,publication_end:start3+2,activation_height:start3+4,window:3,min_depth:2};
            let permit3,permitSig3,s3;
            if(template19){
              const derived=templateMode(main).session(P);
              permit3=derived.permit;permitSig3=derived.reference;s3=derived.session;
              ok(permit3.version===(execution20?3:2)&&permit3.template===templateSession.pin&&Object.keys(opts3).every(k=>permit3[k]===opts3[k]),"deterministic second derived window");
              ok(permitSig3===sig17&&permitSig3===templateSession.pin,"same root reference for both continuations");
            }else{permit3=kit17.prepare(P,opts3);permitSig3=sign(permit3,kit17.C);s3=kit17.open(P,permit3,permitSig3)}
            const signer3=fixtureLMS(33),key3=k.hex(signer3.publicKey),desc3=s3.descriptor(key3),choice3=s3.choice(desc3),id3=s3.childId(desc3);
            for(const oldKey of P.historical_keys)rejects(()=>s3.descriptor(oldKey),"all historical keys excluded at third epoch");
            rejects(()=>s3.descriptor(P.historical_keys[0].slice(0,48)+"ff".repeat(32)),"old tree identifier excluded at third epoch");
            let anchor3=null,height3=null;
            function thirdSnapshot(v){
              if(!anchor3)return null;
              try{
                const bh=rpc("getblockhash",height3),block=rpc("getblock",bh,2),parent=accepted2.successor.seal;
                const spenders=block.tx.filter(t=>t.vin.some(i=>i.txid===parent.txid&&i.vout===parent.vout));
                if(spenders.length!==1||spenders[0].txid!==anchor3.txid)return null;
                const firstBlock=rpc("getblockhash",secondHeight),firstTx=rpc("getrawtransaction",parent.txid,true,firstBlock);
                if(firstTx.txid!==parent.txid||firstTx.vout[parent.vout].scriptPubKey.hex!==sealSpk)throw Error("historical third parent");
                const now=fundingView(),past=copy(now),spent=new Set();let parentSpent=false;
                const from=rpc("getblockheader",fundBlock).height;
                for(let h=from;h<height3;h++){
                  const hash=rpc("getblockhash",h),b=rpc("getblock",hash,2);
                  if(b.hash!==hash||b.height!==h)throw Error("unstable historical child block");
                  for(const tx of b.tx)for(const i of tx.vin){
                    if(i.txid===funding)spent.add(i.vout);
                    if(i.txid===parent.txid&&i.vout===parent.vout)parentSpent=true;
                  }
                }
                for(const o of past.outputs)o.unspent=!spent.has(o.vout);
                const snapshot={tip_height:v.tip_height,tip_hash:v.tip_hash,parent,
                  anchor:{txid:anchor3.txid,height:height3,block_hash:bh,raw:rpc("getrawtransaction",anchor3.txid,true,bh).hex},
                  before:{height:height3-1,block_hash:rpc("getblockhash",height3-1),parent_unspent:!parentSpent,
                    no_accepted_successor:true,funding:past},funding_now:now};
                if(rpc("getbestblockhash")!==v.tip_hash)throw Error("unstable third snapshot");
                return snapshot;
              }catch{return null}
            }

            function ctx3(x){
              const c=childContext(x),v=c.view,u=rpc("gettxout",secondAnchor.txid,0,false);
              const child_binding={...local,prior:accepted2.successor,funding:fundingView()},child_snapshot=thirdSnapshot(v);
              if(rpc("getbestblockhash")!==v.tip_hash)throw Error("unstable bounded view");
              return {...c,epochs:[{epoch:2,child:c.child,child_binding:c.child_binding,child_snapshot:c.child_snapshot},
                {epoch:3,child:{tip_height:v.tip_height,tip_hash:v.tip_hash,parent:accepted2.successor.seal,parent_unspent:!!u,no_accepted_successor:true,
                  approved_permit:s3.pin,approved_choice:choice3},child_binding,child_snapshot}]};
            }
            const st3=x=>bounded(x).at(3),current3=x=>st3(x).replayAccepted(ctx3(x));
            const thirdObservers=[main,revoked,other,...(execution20?[executionReuse]:[])];
            for(const x of thirdObservers)ok(st3(x).pin(ctx3(x),permit3,permitSig3).status==="CONTINUATION_PERMIT_PINNED","third permit "+x.name);
            const ls=k.hex(signAfterReserve(childLedger,childKeyId,1,()=>childSigner.sign(1,tickets.message(s3.link_id,choice3),hash(Uint8Array.of(18,1)))));
            const link3=publishReg("epoch3_link",{delegation:s3.link_id,body:choice3,signature:ls});
            mineEmpty();mineEmpty();
            for(const x of thirdObservers)ok(st3(x).adopt(ctx3(x),desc3).status==="CONTINUATION_CHILD_ADOPTED","third key adopted "+x.name);
            const cert3=q.planCertificate(ctx3(main).epochs[1].child_binding,planC,mapC).certificate,rootPlan3=execution20?null:sign(cert3,q.C.plan);
            const body3=execution20?s3.execution.planBody(cert3):tickets.digest(cert3,rootPlan3),ledger3=dir("third-ledger"),keyId3=retirement.keyId(key3);initialize(ledger3,keyId3);
            const rs3=k.hex(signAfterReserve(ledger3,keyId3,0,()=>signer3.sign(0,tickets.message(id3,body3),hash(Uint8Array.of(18,2)))));
            const ps3=execution20?rs3:rootPlan3;
            mineEmpty();ok(rpc("getblockcount")===opts3.activation_height,"third registration activation");
            const reg3=publishReg("epoch3_registration",{delegation:id3,body:body3,signature:rs3});
            mineEmpty();mineEmpty();mineEmpty();
            const bundle3={plan:planC,mapping:mapC,plan_certificate:cert3,plan_signature:ps3},bound3=st3(main).bind(ctx3(main),bundle3);
            ok(bound3.status==="CONTINUATION_PLAN_BOUND"&&bound3.predecessor===accepted2.record_id&&bound3.child_id===id3,"third actual funded plan bound");
            const tr3=p.traceFor(trace2.at(-1),program),tree3=p.tree(tr3);
            const blank3={version:2,inputs:[{...accepted2.successor.seal,script:"",sequence:0xfffffffe}],outputs:[{value:70000,script:sealSpk},{value:0,script:p.TAG+p.ZERO}],locktime:0};
            const trans3={...pins.scopeOf(cert3),previous_state_root:accepted2.successor.state_root,next_state_root:p.stateRoot(tr3.at(-1)),trace_root:tree3.root,
              intent_hash:p.intent(p.parse(p.encodeTx(blank3))),successor_vout:0};
            const ts3=execution20?k.hex(signAfterReserve(ledger3,keyId3,2,()=>signer3.sign(2,
              tickets.message(s3.execution.transitionDelegation(id3,cert3),s3.execution.transitionBody(id3,cert3,trans3)),hash(Uint8Array.of(20,4))))):sign(trans3,p.C.transition);
            const raw3=p.parse(p.encodeTx(blank3,execution20?s3.execution.anchor(id3,cert3,trans3,ts3):p.anchor(trans3,ts3)));
            anchor3=k.transaction({...accepted2.successor.seal,outputs:raw3.outputs,sequence:raw3.inputs[0].sequence,locktime:raw3.locktime,witness:[sealPre,sealScript]});
            const header3={...bundle3,transition:trans3,transition_signature:ts3,raw:anchor3.hex};
            ok(rpc("testmempoolaccept",[anchor3.hex])[0].allowed,"third anchor native mempool acceptance");
            const block3=rpc("generateblock",mining,[anchor3.hex]).hash;height3=rpc("getblockcount");
            const accept3=(x,t=tr3)=>st3(x).acceptAnchor(ctx3(x),header3,t);
            ok(accept3(main).status==="UNKNOWN_CONTINUATION_ANCHOR_REPLAY","third anchor confirmation depth");
            mineEmpty();const bad3=tr3.slice();bad3[1]^=1;
            ok(accept3(main,bad3).status==="UNKNOWN_ACCEPTED_SUCCESSOR"&&st3(main).accepted()===null,"third trace mutation rejected");
            const a3=accept3(main);
            ok(a3.status==="CONTINUATION_SUCCESSOR_ACCEPTED"&&a3.successor.epoch===3&&a3.computation==="FULL_TRACE_VERIFIED","third actual anchor fully accepted "+JSON.stringify(a3));
            for(const x of thirdObservers.slice(1))ok(accept3(x).record_id===a3.record_id,"independent third acceptance "+x.name);
            const u3=rpc("gettxout",anchor3.txid,0,false);
            ok(u3&&Math.round(u3.value*1e8)===70000&&u3.scriptPubKey.hex===sealSpk&&!rpc("gettxout",secondAnchor.txid,0,false),"third actual accepted outpoint");
            reopen(main);ok(current3(main).record_id===a3.record_id,"all three journals replay after reopen");
            rpc("invalidateblock",block3);
            ok(current3(main).status==="CONTINUATION_SUCCESSOR_FROZEN"&&st3(main).accepted().record_id===a3.record_id,"third reorg preserves journal");
            ok(st3(main).bind(ctx3(main),bundle3).status==="CONTINUATION_ACCEPTED_RETAINED","third orphan cannot rebind");
            rpc("reconsiderblock",block3);
            ok(current3(main).status==="CONTINUATION_SUCCESSOR_CURRENT"&&current2(main).status==="CONTINUATION_SUCCESSOR_CURRENT"&&current(main).status==="ACCEPTED_SUCCESSOR_CURRENT","exact three-anchor branch restored");
            if(execution20){
              // Sign a distinct purpose in the already used public-fixture
              // slot; this deliberate negative control is delivered only
              // to the counterfactual independent observer.
              const ex=s17.execution,reused={delegation:ex.transitionDelegation(childId,cert17),body:ex.transitionBody(childId,cert17,transition2)};
              reused.signature=k.hex(childSigner.unsafeTestSign(0,tickets.message(reused.delegation,reused.body),hash(Uint8Array.of(20,9))));
              const reuseProof=retirement.proof(childKey,r17,reused);
              ok(retirement.validate(reuseProof,childKey)&&st(executionReuse).observeLMS(reused).status==="LMS_KEY_RETIRED","real plan/transition cross-purpose retirement proof");
              reopen(executionReuse);
              ok(current3(executionReuse).cause==="LMS_KEY_RETIRED"&&st3(executionReuse).accepted().record_id===a3.record_id,"cross-purpose retirement inherited after reopen");
              ok(current3(main).status==="CONTINUATION_SUCCESSOR_CURRENT","positive observer unaffected by private negative evidence");
              const positiveContexts=rootSignatureContexts.slice(positiveRootStart);
              ok(positiveContexts.length===1&&positiveContexts[0]===templateSigningContext,"one positive root authorization signature; zero plan/transition root signatures");
              ok(sigPlan17===sigReg17&&ps3===rs3&&[sig2,ts3].every(s=>s.length===2584),"selected plan signature reused exactly; two compact transition signatures");
              executionReceipt={positive_root_signature_count:positiveContexts.length,positive_root_signature_contexts:positiveContexts,
                plan_registration_signatures:2,transition_signatures:2,continuation_link_signatures:2,lms_signature_bytes:1292,
                positive_authorization_signature_bytes:17088+6*1292,qpvm19_control_bytes:17088+2*(2*17088+2*1292),
                cross_purpose_retirement:"LMS_KEY_RETIRED",signed_fraud:"REJECTED_BY_FULL_EXECUTION"};
            }
            // Publish root-signed middle-permit revocation on an isolated branch.
            let revTx,revCause;
            if(template19){
              const rev=sign(templateSession.revocation(2),templateRevocationContext),script=templateSession.script(2,rev);
              ok(templateSession.decode(script).epoch===2&&templateSession.decode(script).signature===rev&&!templateSession.verifyRevocation(3,rev),"actual epoch-specific template revocation");
              revTx=publish("epoch2_template_revocation",templateSession.payload(2,rev),script);revCause="TEMPLATE_EPOCH_REVOKED";
            }else{
              const rev2=sign(s17.revoke.statement(),kit17.R);
              ok(s17.revoke.decode(s17.revoke.script(rev2))===rev2&&s3.revoke.decode(s17.revoke.script(rev2))===null,"real SLH permit-specific carrier");
              revTx=publish("epoch2_permit_revocation",s17.revoke.payload(rev2),s17.revoke.script(rev2));revCause="CONTINUATION_PERMIT_REVOKED";
            }
            const frozen3=current3(other);
            ok(frozen3.status==="CONTINUATION_SUCCESSOR_FROZEN"&&frozen3.cause===revCause&&current2(other).cause===revCause,"actual middle revocation freezes descendants");
            ok(current(other).status==="ACCEPTED_SUCCESSOR_CURRENT","prior first acceptance unaffected");
            rpc("invalidateblock",revTx.block);reopen(other);
            ok(current3(other).cause===revCause&&st3(other).accepted().record_id===a3.record_id,"revocation sticky across orphan/reopen");
            ok(current3(main).status==="CONTINUATION_SUCCESSOR_CURRENT","observer lacking delivered revocation remains current");
            acceptedThird={acceptance:a3,record_bytes:Buffer.byteLength(p.canonical(st3(main).accepted())),anchor:{txid:anchor3.txid,block:block3,height:height3,vsize:Math.ceil(anchor3.weight/4)},
              permit_id:s3.pin,link_vsize:link3.vsize,registration_vsize:reg3.vsize,revocation_vsize:revTx.vsize,revocation_payload_bytes:revTx.payload_bytes,revocation_cause:frozen3.cause};
            if(template19){
              const e2=st(main).accepted().record.authorization,e3=st3(main).accepted().record.authorization;
              ok(e2.version===(execution20?3:2)&&e3.version===(execution20?3:2)&&e2.template===templateSession.pin&&e3.template===templateSession.pin,"both native accepted records bind one template");
              if(execution20)ok(e2.execution_auth==="scoped_lms_v1"&&e3.execution_auth==="scoped_lms_v1","both accepted records retain execution authority mode");
            }
            testThird=(x,cause)=>{const r=current3(x);ok(r.status==="CONTINUATION_SUCCESSOR_FROZEN"&&r.cause===cause&&st3(x).accepted().record_id===a3.record_id,"third inherits "+cause)};
            signer3.close();
          }
        }
        // Preserve this closure for inherited conflict tests below.
        continuationReceipt={permit_id:s17.pin,link_id:s17.link_id,child_id:childId,predecessor:a.record_id,plan_pin:bound17.pin,
          permit_signature_bytes:template19?0:17088,link_signature_bytes:1292,link_vsize:linkTx.vsize,registration_vsize:reg17.vsize,scope:cert17,cross_purpose_retirement:crossFrozen.cause,
          ...(template19?{template:{id:templateSession.pin,signature_bytes:17088,signature_count:1,statement_bytes:Buffer.byteLength(p.canonical(templateStatement)),derived_continuations:2,authority_signature_bytes:17088+2*1292,exact_permit_control_bytes:2*(17088+1292)}}:{}),
          ...(execution20?{execution:executionReceipt}:{}),...(accept17?{second:acceptedSecond}:{}),...(accept18?{third:acceptedThird}:{})};
        continuationReceipt.testInherited=(x,cause)=>{
          const r=st(x).bind(childContext(x),bundle17);
          ok(r.status==="CONTINUATION_ANCESTOR_FROZEN"&&r.cause===cause,"inherited "+cause);
          if(accept17){
            const frozen=st(x).replayAccepted(childContext(x));
            ok(frozen.status==="CONTINUATION_SUCCESSOR_FROZEN"&&frozen.cause===cause&&st(x).accepted().record_id===acceptedSecond.acceptance.record_id,"accepted descendant inherits "+cause);
          }
          if(accept18)testThird(x,cause);
        };
        childSigner.close();
      }
      const late=publish("accepted_late_conflict",session.proofPayload(conflict),session.proofScript(conflict)),frozen=current(main);
      ok(frozen.status==="ACCEPTED_SUCCESSOR_FROZEN"&&frozen.cause==="DELEGATED_CHOICE_CONFLICT","late conflict freezes accepted state");
      rpc("invalidateblock",late.block);reopen(main);
      ok(current(main).cause==="DELEGATED_CHOICE_CONFLICT"&&main.store.accepted().record_id===a.record_id,"conflict persists across orphan/reopen");
      if(continue17)continuationReceipt.testInherited(main,"DELEGATED_CHOICE_CONFLICT");
      const rev=sign(session.revocation(),grantKit.R),lateRev=publish("accepted_late_revocation",session.revokePayload(rev),session.revokeScript(rev));
      ok(current(revoked).cause==="LIFECYCLE_GRANT_REVOKED","late root revocation freezes accepted state");
      rpc("invalidateblock",lateRev.block);reopen(revoked);
      ok(current(revoked).cause==="LIFECYCLE_GRANT_REVOKED"&&revoked.store.accepted().record_id===acceptedB.record_id,"revocation persists across orphan/reopen");
      if(continue17){continuationReceipt.testInherited(revoked,"LIFECYCLE_GRANT_REVOKED");delete continuationReceipt.testInherited}
      successor.close();
      return {status:"PASS",chain:"regtest",core_version:version,checks:checks.length,check_labels:checks.length?checks:[],acceptance:a,
        ...(continue17?{continuation:continuationReceipt}:{}),record_bytes:Buffer.byteLength(p.canonical(main.store.accepted())),trace:honest,anchor:{txid:anchor.txid,block:anchorBlock,height:anchorHeight,vsize:Math.ceil(anchor.weight/4)},
        late_conflict:current(main),late_revocation:current(revoked),carriers,
        limitations:["synthetic identities and isolated regtest; one terminal delegated hop","trusted serialized nonrollback storage and local Core chain reader","full trace verification; separate native payout and penalties unresolved"]};
    }
    let replayReceipt=null;
    if(replay16){
      const r=replay(main);
      ok(r.status==="DELEGATED_ANCHOR_AUTHORIZATION_REPLAYED"&&r.computation==="NOT_VERIFIED"&&r.funding_state==="ALL_UNSPENT","actual canonical consumed-anchor authorization replay");
      reopen(main);ok(replay(main).evidence_id===r.evidence_id,"reopened replay reproduces ID");
      replayReceipt=r;
      // This is a genuinely signed, canonical bad trace, not merely a
      // mutation of an honest trace commitment. Settle the journal's depth
      // and exercise its independent full execution rejection.
      mineEmpty();
      const badView=replaySnapshot(),denied=main.store.acceptAnchor(env(main),context(badView.v),badView.v,local,header,bad,badView.snapshot,q);
      ok(denied.status==="UNKNOWN_ACCEPTED_SUCCESSOR"&&/execution/.test(denied.reason)&&main.store.accepted()===null,"signed canonical fraud cannot enter accepted journal");
    }
    const audit=rootAudit.start(local,header),answer=r=>r.kind==="opening"?{merkle:tree.opening(r.index),opening:d.open(slotsA[r.index].secrets,bad[r.index]).map(k.hex)}:tree.split(r.level,r.index);
    let st=audit.state(),rounds=0;
    while(st.status==="REQUEST"){st=audit.accept(answer(st.request));rounds++}
    ok(st.status==="AUTHENTICATED_FRAUD"&&st.index===edge,"authenticated selective root audit");
    const row=compiledA.rows.findIndex(x=>x.kind==="fraud"&&x.index===edge&&x.lane==="byte");
    ok(st.outpoint.txid===funding&&st.outpoint.vout===mapA[row],"audit identifies actual selected plan output");
    const witness=st.witness.map(k.bytes),spend=dest=>k.transaction({...st.outpoint,outputs:[{value:90000,script:dest}],witness});
    const left=spend(payoutA),right=spend(payoutB);
    ok(rpc("testmempoolaccept",[left.hex])[0].allowed&&rpc("testmempoolaccept",[right.hex])[0].allowed,"native payout boundary reproduced");
    const fraudBlock=rpc("generateblock",mining,[right.hex]).hash;
    ok(rpc("getblock",fraudBlock,1).tx.includes(right.txid)&&rpc("gettxout",funding,mapA[row],false)===null,"mapped native fraud witness mined");
    if(replay16){
      const r=replay(main);
      ok(r.status==="DELEGATED_ANCHOR_AUTHORIZATION_REPLAYED"&&r.funding_state==="SOME_SPENT"&&r.evidence_id===replayReceipt.evidence_id,"historical replay after mined fraud");
      const lc=publish("post_anchor_conflict",session.proofPayload(conflict),session.proofScript(conflict));
      ok(replay(postConflict).status==="DELEGATED_CHOICE_CONFLICT","canonical late conflict after consumed parent");
      rpc("invalidateblock",lc.block);reopen(postConflict);
      ok(replay(postConflict).status==="DELEGATED_CHOICE_CONFLICT","post-anchor conflict survives orphan and reopen");
      const rv=sign(session.revocation(),grantKit.R),lr=publish("post_anchor_revocation",session.revokePayload(rv),session.revokeScript(rv));
      ok(replay(postRevoked).status==="LIFECYCLE_GRANT_REVOKED","canonical late revocation after consumed parent");
      rpc("invalidateblock",lr.block);reopen(postRevoked);
      ok(replay(postRevoked).status==="LIFECYCLE_GRANT_REVOKED","post-anchor revocation survives orphan and reopen");
      ok(replay(main).evidence_id===replayReceipt.evidence_id,"observer lacking late evidence still replays");
      replayReceipt={before_fraud:replayReceipt,after_fraud:r,late_conflict:replay(postConflict).status,late_revocation:replay(postRevoked).status};
    }
    // Counterfactual branches after the positive experiment. No further
    // accepted successor or payout is made after exposing conflicting evidence.
    rpc("invalidateblock",anchorBlock);
    if(replay16)ok(replay(main).status==="UNKNOWN_ANCHOR_VIEW","orphaned anchor unavailable for replay");
    ok(parentUnspent()&&bind(main,bundleA).status==="DELEGATED_PLAN_BOUND","counterfactual restores unspent parent and plan");
    const late=publish("late_delegated_conflict",session.proofPayload(conflict),session.proofScript(conflict));
    ok(select(main).status==="DELEGATED_CHOICE_CONFLICT","late conflict blocks adopted registration");
    rpc("invalidateblock",late.block);reopen(main);
    ok(select(main).status==="DELEGATED_CHOICE_CONFLICT","orphan and reopen preserve grant conflict");
    ok(bind(peer,bundleA).status==="DELEGATED_PLAN_BOUND","isolated peer without delivered evidence can disagree");
    const rev=sign(session.revocation(),grantKit.R),revTx=publish("root_revocation",session.revokePayload(rev),session.revokeScript(rev));
    ok(select(revoked).status==="LIFECYCLE_GRANT_REVOKED","root revocation blocks adopted registration");
    rpc("invalidateblock",revTx.block);reopen(revoked);
    ok(select(revoked).status==="LIFECYCLE_GRANT_REVOKED","revocation survives orphan and reopen");
    const altGrant=prepared.descriptor({...opts,max_activation:from+6},evidence),altSig=sign(altGrant,grantKit.C);
    ok(other.store.observeGrant({grant:altGrant,signature,evidence}).status==="INVALID_OR_SAME_GRANT","invalid alternative grant ignored");
    ok(other.store.observeGrant({grant:altGrant,signature:altSig,evidence}).status==="ROOT_GRANT_CONFLICT","valid alternative grant freezes same predecessor");
    reopen(other);ok(select(other).status==="ROOT_GRANT_CONFLICT","grant-scope freeze survives reopen");
    const reuse={delegation:sid,body:bodyB,signature:k.hex(successor.unsafeTestSign(0,tickets.message(sid,bodyB),hash(Uint8Array.of(15,9))))};
    successor.close();
    const reuseProof=retirement.proof(keyA,rA,reuse);
    ok(peer.successorArchive.importProof(reuseProof).status==="LMS_KEY_RETIRED"&&select(peer).status==="LMS_KEY_RETIRED","late same-slot successor exposure blocks");
    // A root-signed competing legacy rotation is a cross-mode stop,
    // even when no root-level fork has yet been observed.
    const rootStep={next:{descriptor:approved.next,signature:sign(approved.next,tickets.C)},statement:approved.statement,signature:sign(approved.statement,rotation.C),evidence};
    ok(journal.inspect([rootStep]).status==="PEER_EXTENDS_LOCAL"&&select(peer).status==="ROOT_EXTENSION_OBSERVED","cross-mode root extension blocks delegated successor");
    const altChoice=session.observe(z).choice,rootAlt={next:{descriptor:altChoice.next,signature:sign(altChoice.next,tickets.C)},statement:altChoice.statement,signature:sign(altChoice.statement,rotation.C),evidence};
    const rootFork=fork.compare(trust,genesis,[rootStep],[rootAlt]);
    ok(journal.importProof(rootFork.evidence).status==="LIFECYCLE_FORK"&&select(main).status==="LIFECYCLE_FORK","original root fork retains precedence");
    ok(history.load().head.generation===0,"legacy history was never promoted");
    return {status:"PASS",chain:"regtest",core_version:version,checks:checks.length,check_labels:checks,...(replay16?{anchor_replay:replayReceipt}:{}),authorization:{grant_pin,grant_json_bytes:p.canonical(grant).length,grant_raw_signature_bytes:17088,old_proof_bytes:retirement.proofPayload(evidence).length,successor_id:sid,legacy_descriptor_id:tickets.id(approved.next),adoption:main.store.adoption().adoption,selected_body:bodyA,plan_pin:bound.pin,activation_height:activation,legacy_generation:history.load().head.generation},carriers,audit:{steps:n,rounds,anchor_height:anchorHeight,anchor_txid:anchor.txid,fraud_txid:right.txid,fraud_vsize:Math.ceil(right.weight/4),fraud_block:fraudBlock,payload_bytes:st.response_json_bytes??null,publication:"off-chain authenticated openings; actual anchor and fraud mined"},outcomes:{conflict:main.grantArchive.status().status,revocation:revoked.grantArchive.status().status,grant_conflict:"ROOT_GRANT_CONFLICT",successor_reuse:peer.successorArchive.status().status,root_fork:journal.status().status},limitations:["synthetic upstream enrollment, public fixture keys and isolated regtest","one terminal delegated hop; no mixed-mode legacy history promotion","complete local stable chain view and trusted nonrollback archive association; explicit local approval required","post-anchor dispute replay uses pinned pre-anchor verified plan; no new post-spend adoption","native payout and response-dependent penalty unresolved"]};
  }finally{
    keys.secretKey.fill(0);
    await stopAndClean(node,rpc,datadir,!!process.env.KEEP_QPVM_REGTEST);
  }
}
main().then(r=>console.log(JSON.stringify(r,null,2))).catch(e=>{console.error(e);process.exitCode=1});
