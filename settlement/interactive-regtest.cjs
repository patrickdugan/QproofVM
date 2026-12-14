"use strict";
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),crypto=require("node:crypto");
const previous=require("../qpvm/test.cjs"),{createProtocol}=require("../qpvm/protocol.cjs"),{createEnrollmentAdapter}=require("../qpvm/enrollment.cjs"),{createScriptKit}=require("./script.cjs"),{createDynamicKit}=require("./dynamic.cjs"),{createCompactKit}=require("./compact.cjs"),{createBindingKit}=require("./binding.cjs"),{createInteractiveKit,nextIndex,narrow}=require("./interactive.cjs");
const {freePort,runBin,bech32}=require("./regtest.cjs");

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
  const standing=args[2],k=createScriptKit(b.Q),d=createDynamicKit(k,b.Q),compact=createCompactKit(k,d),q=createBindingKit(p,k,d,b.xo,compact),interactive=createInteractiveKit(p,k,q,b.xo);
  const scheme=b.Sf["SLH-DSA-SHA2-128f"],keys=scheme.keygen(Uint8Array.from({length:32},(_,i)=>i+1));
  const sign=(v,c)=>b.fy(scheme.sign(b.Ye(b.ct(v)),keys.secretKey,b.Ye(c)));
  const hash=x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest());
  const copy=x=>JSON.parse(JSON.stringify(x)),checks=[],observations=[];
  const ok=(v,m)=>{if(!v)throw Error(m);checks.push(m)};
  const rejects=(fn,m)=>{let rejected=false;try{fn()}catch{rejected=true}ok(rejected,m)};
  const daemon=process.env.BITCOIND||"bitcoind",cli=process.env.BITCOIN_CLI||"bitcoin-cli";
  const datadir=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm05-regtest-")),port=await freePort();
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
    rpc("createwallet","qpvm");const mining=w("getnewaddress","","bech32");rpc("generatetoaddress",101,mining);
    const payoutA=rpc("validateaddress",w("getnewaddress","","bech32")).scriptPubKey;
    const payoutB=rpc("validateaddress",w("getnewaddress","","bech32")).scriptPubKey;
    ok(payoutA!==payoutB,"distinct disposable destinations");
    const n=15,program=Array.from({length:n},(_,i)=>({op:"xor",arg:(17+37*i)&255}));
    const slots=Array.from({length:n+1},(_,i)=>d.fixture("qpvm05-native-"+i,true));
    const plan=q.makePlan(program,slots.map(x=>x.pub),"checked",2),compiled=q.compile(plan);
    const legacy=q.compile(q.makePlan(program,slots.map(x=>x.pub),"checked",1));
    ok(compiled.rows.length===2*n+1&&legacy.rows.length===3*n+1,"compact output count");
    const sealPre=hash(Uint8Array.of(123,45,67)),sealScript=k.hashGate(hash(sealPre)),sealSpk=k.hex(k.p2wsh(sealScript));
    const amounts={};
    for(const row of [...compiled.rows,{script:sealScript,spk:sealSpk}]){
      const address=bech32(hash(row.script)),v=rpc("validateaddress",address);
      ok(v.isvalid&&v.scriptPubKey===row.spk,"core funding script "+row.spk.slice(0,16));
      if(amounts[address])throw Error("duplicate funding destination");amounts[address]=0.001;
    }
    const funding=w("sendmany","",amounts),blocks=rpc("generatetoaddress",6,mining);
    const walletFunding=w("gettransaction",funding),fundBlock=walletFunding.blockhash;
    const decoded=rpc("decoderawtransaction",walletFunding.hex);
    const findVout=spk=>{const rows=decoded.vout.filter(x=>x.scriptPubKey.hex===spk&&x.value===0.001);ok(rows.length===1,"unique funded output "+spk.slice(0,16));return rows[0].n;};
    const mapping=compiled.rows.map(row=>findVout(row.spk)),sealVout=findVout(sealSpk);
    const mapSet=new Set(mapping);
    ok(mapSet.size===compiled.rows.length&&!mapSet.has(sealVout),"unique mapped outpoints");
    // Take a node-derived snapshot. All queried UTXOs must share the same active tip.
    function fundingView(requireUnspent=true){
      const tip=rpc("getbestblockhash"),header=rpc("getblockheader",fundBlock);
      ok(header.confirmations>=6&&rpc("getblockhash",header.height)===fundBlock,"funding active and deep");
      const tx=rpc("getrawtransaction",funding,true,fundBlock);
      ok(tx.txid===funding&&tx.blockhash===fundBlock,"funding bytes from canonical block");
      const outputs=mapping.map((vout,i)=>{
        const output=tx.vout.find(x=>x.n===vout);
        const utxo=rpc("gettxout",funding,vout,false);
        if(!output||output.scriptPubKey.hex!==compiled.rows[i].spk||Math.round(output.value*1e8)!==100000)throw Error("funded output mismatch");
        if(requireUnspent&&(!utxo||utxo.bestblock!==tip||utxo.confirmations<6||utxo.scriptPubKey.hex!==output.scriptPubKey.hex||Math.round(utxo.value*1e8)!==100000))throw Error("not a confirmed unspent plan output");
        if(utxo&&(utxo.bestblock!==tip||utxo.scriptPubKey.hex!==output.scriptPubKey.hex||Math.round(utxo.value*1e8)!==100000))throw Error("UTXO snapshot mismatch");
        return {vout,script:output.scriptPubKey.hex,value:Math.round(output.value*1e8),unspent:!!utxo};
      });
      ok(rpc("getbestblockhash")===tip,"stable canonical funding snapshot");
      return {txid:funding,chain_id,confirmed:true,outputs};
    }
    const view=fundingView();
    const choice=hash(k.bytes(blocks.at(-1))),initial=choice[0],edge=choice[1]%n;
    const manifest={...original,chain_id,nonce:"50".repeat(32),genesis_seal:{txid:funding,vout:sealVout},initial_state_root:p.stateRoot(initial),seal_script:sealSpk,program};
    const manifestSig=sign(manifest,p.C.manifest),prior={epoch:0,seal:manifest.genesis_seal,state_root:manifest.initial_state_root};
    let local={manifest,manifestSig,standing,prior,funding:view};
    const plan_certificate=q.planCertificate(local,plan,mapping).certificate,plan_signature=sign(plan_certificate,q.C.plan);
    local={...local,plan_pin:p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",plan_certificate)};
    const honest=p.traceFor(initial,program),bad=honest.slice();
    bad[edge+1]^=16;for(let i=edge+1;i<n;i++)bad[i+1]=bad[i]^program[i].arg;
    ok(bad[n]!==honest[n],"persistent terminal discrepancy");
    const blank={version:2,inputs:[{...prior.seal,script:"",sequence:0xfffffffe}],outputs:[{value:90000,script:sealSpk},{value:0,script:p.TAG+p.ZERO}],locktime:0};
    function makeHeader(trace){
      const tree=p.tree(trace),transition={version:1,manifest_hash:p.manifestHash(manifest),network:manifest.network,chain_id,epoch:1,parent:prior.seal,role:"operator",previous_state_root:prior.state_root,next_state_root:p.stateRoot(trace.at(-1)),trace_root:tree.root,intent_hash:p.intent(p.parse(p.encodeTx(blank))),successor_vout:0};
      const transition_signature=sign(transition,p.C.transition);
      const anchored=p.parse(p.encodeTx(blank,p.anchor(transition,transition_signature)));
      const tx=k.transaction({...prior.seal,outputs:anchored.outputs,sequence:anchored.inputs[0].sequence,locktime:anchored.locktime,witness:[sealPre,sealScript]});
      const interactive_certificate=interactive.certificate(plan_certificate,transition),interactive_signature=sign(interactive_certificate,interactive.C);
      return {tree,tx,header:{plan,mapping,plan_certificate,plan_signature,transition,transition_signature,raw:tx.hex,interactive_certificate,interactive_signature}};
    }
    const made=makeHeader(bad),{header,tree,tx:anchor}=made;
    const anchorCheck=rpc("testmempoolaccept",[anchor.hex])[0];ok(anchorCheck.allowed===true,"native anchor accepted");
    ok(rpc("sendrawtransaction",anchor.hex)===anchor.txid,"anchor broadcast");
    const anchorBlock=rpc("generatetoaddress",1,mining)[0];
    ok(rpc("getblock",anchorBlock,1).tx.includes(anchor.txid)&&rpc("getrawtransaction",anchor.txid,true,anchorBlock).hex===anchor.hex,"exact signed anchor mined");
    ok(rpc("gettxout",funding,sealVout,false)===null,"old seal consumed");
    local={...local,funding:fundingView()};
    const response=(trace,t,i)=>({merkle:t.opening(i),opening:d.open(slots[i].secrets,trace[i]).map(k.hex)});
    function drive(sess,trace,t){
      let st=sess.state();while(st.status==="REQUEST")st=sess.accept(response(trace,t,st.index));return st;
    }
    const session=interactive.start(local,header),result=drive(session,bad,tree);
    ok(result.status==="AUTHENTICATED_FRAUD"&&result.index===edge,"localized exact fault "+JSON.stringify(result.requests));
    ok(result.requests.length<=2+Math.ceil(Math.log2(n)),"logarithmic opening bound");
    const rowIndex=compiled.rows.findIndex(x=>x.kind==="fraud"&&x.index===edge&&x.lane==="byte");
    ok(result.outpoint.txid===funding&&result.outpoint.vout===mapping[rowIndex],"exact native funding outpoint");
    ok(result.witness.at(-1)===k.hex(compiled.rows[rowIndex].script)&&k.checkP2WSH(k.bytes(compiled.rows[rowIndex].spk),result.witness.map(k.bytes)).ok,"native full-byte XOR witness");
    const openings=bad.map((x,i)=>d.open(slots[i].secrets,x).map(k.hex));
    const transcript_certificate=q.transcriptCertificate(plan_certificate,header.transition,openings);
    const full=q.verify(local,{...header,trace:bad,openings,transcript_certificate,transcript_signature:sign(transcript_certificate,q.C.transcript)});
    ok(full.status==="AUTHENTICATED_FRAUD"&&full.fraud.length===1&&p.canonical(full.fraud[0].witness)===p.canonical(result.witness)&&full.fraud[0].outpoint.vout===result.outpoint.vout,"full publication agrees with interactive proof");
    rejects(()=>interactive.start({...local,plan_pin:"00".repeat(32)},header),"wrong plan pin rejected");
    rejects(()=>interactive.start(local,{...header,interactive_signature:header.plan_signature}),"wrong certificate context rejected");
    rejects(()=>interactive.start(local,{...header,raw:anchor.hex.slice(0,-8)+"01000000"}),"anchor substitution rejected");
    const wrongIndex=interactive.start(local,header);ok(wrongIndex.accept(response(bad,tree,n)).status==="REJECTED_RESPONSE","wrong requested index");
    const noAnswer=interactive.start(local,header);ok(noAnswer.accept(null).status==="UNAVAILABLE","withholding not fraud");
    const wrongMerkle=interactive.start(local,header),corrupt=response(bad,tree,0);corrupt.merkle.branch[0]="00".repeat(32);
    ok(wrongMerkle.accept(corrupt).status==="REJECTED_RESPONSE","wrong Merkle branch");
    const wrongSlot=interactive.start(local,header),swapped=response(bad,tree,0);swapped.opening=d.open(slots[1].secrets,bad[0]).map(k.hex);
    ok(wrongSlot.accept(swapped).status==="REJECTED_RESPONSE","wrong slot");
    const reconverged=honest.slice();reconverged[1]^=1;const sameEnd=makeHeader(reconverged);
    const noFraud=drive(interactive.start(local,sameEnd.header),reconverged,sameEnd.tree);
    ok(noFraud.status==="ENDPOINT_AGREEMENT_UNCHECKED","reconvergent errors cannot be certified honest from endpoints");
    // This is a counterfactual signed header, not a second confirmed anchor.
    const legitimate=drive(interactive.start(local,makeHeader(honest).header),honest,p.tree(honest));
    ok(legitimate.status==="ENDPOINT_AGREEMENT_UNCHECKED","honest terminal agreement also unchecked");
    const witness=result.witness.map(k.bytes);
    const spend=(dest,wit=witness)=>k.transaction({...result.outpoint,outputs:[{value:90000,script:dest},{value:0,script:p.TAG+k.hex(choice)}],witness:wit});
    function observe(label,tx,expected){
      const core=rpc("decoderawtransaction",tx.hex);ok(core.txid===tx.txid&&core.hash===tx.wtxid&&core.weight===tx.weight,"wire "+label);
      const r=rpc("testmempoolaccept",[tx.hex])[0];ok(r.allowed===expected,"Core "+label+" "+JSON.stringify(r));
      observations.push({label,allowed:r.allowed===true,vsize:r.vsize??null,weight:tx.weight,reason:r["reject-reason"]??null,txid:tx.txid});return tx;
    }
    const a=observe("localized_fraud_a",spend(payoutA),true),alt=observe("localized_fraud_b",spend(payoutB),true);
    const wrong=witness.slice();wrong[0]=new Uint8Array(32);observe("bad_opening",spend(payoutA,wrong),false);
    const correct=[...d.open(slots[edge].secrets,honest[edge]),...d.open(slots[edge+1].secrets,honest[edge+1]),compiled.rows[rowIndex].script];
    observe("honest_step",spend(payoutA,correct),false);
    ok(rpc("sendrawtransaction",alt.hex)===alt.txid,"alternative output-independent payout broadcast");
    const mined=rpc("generatetoaddress",1,mining)[0];
    ok(rpc("getblock",mined,1).tx.includes(alt.txid),"localized full-byte XOR proof mined");
    ok(rpc("gettxout",funding,result.outpoint.vout,false)===null,"dispute output consumed");
    ok(rpc("gettxout",alt.txid,0,false)?.scriptPubKey.hex===payoutB,"confirmed alternative payout");
    ok(rpc("testmempoolaccept",[a.hex])[0].allowed===false,"competing spend excluded");
    rejects(()=>interactive.start({...local,funding:fundingView(false)},header),"fresh node view rejects spent plan output");
    rpc("invalidateblock",mined);
    const restored={...local,funding:fundingView()};
    ok(drive(interactive.start(restored,header),bad,tree).outpoint.vout===result.outpoint.vout,"plan valid again after block invalidation");
    rpc("reconsiderblock",mined);ok(rpc("gettxout",funding,result.outpoint.vout,false)===null,"reconsider consumes dispute output");
    // Disclosure-only communication comparison. Plan/certificates and transport
    // envelope excluded in both cases; the local verifier still executes O(N).
    const bigN=255,bigProgram=Array.from({length:bigN},(_,i)=>({op:"xor",arg:(i*37+17)&255})),bigTrace=p.traceFor(13,bigProgram);
    bigTrace[bigN]^=1;const bigTree=p.tree(bigTrace),bigSlots=Array.from({length:bigN+1},(_,i)=>d.fixture("qpvm05-cost-"+i,true));
    const bigOpenings=bigTrace.map((x,i)=>d.open(bigSlots[i].secrets,x).map(k.hex));
    let lo=0,hi=bigN,indices=[lo,hi],mid;while((mid=nextIndex(lo,hi))!==null){indices.push(mid);[lo,hi]=narrow(lo,hi,mid,true)}
    const bigResponses=indices.reduce((sum,i)=>sum+p.canonical({merkle:bigTree.opening(i),opening:bigOpenings[i]}).length,0);
    ok(indices.length===10,"255-step worst-path opening count");
    const receipt={status:"PASS",chain:"regtest",core_version:version,checks:checks.length,check_labels:checks,native:{program_steps:n,legacy_outputs:legacy.rows.length,compact_outputs:compiled.rows.length,compiled_script_bytes:compiled.rows[rowIndex].script.length,compiled_opcount:k.tokens(compiled.rows[rowIndex].script).opcount,funding_txid:funding,funding_block:fundBlock,anchor_txid:anchor.txid,anchor_block:anchorBlock,choice_block:blocks.at(-1),fault_edge:edge,requests:result.requests,localized_vout:result.outpoint.vout,confirmed_fraud_txid:alt.txid,confirmed_fraud_block:mined,observations,interactive_response_json_bytes:result.response_json_bytes,full_disclosure_json_bytes:p.canonical({trace:bad,openings}).length},cost_255:{legacy_all_xor_outputs:766,compact_all_xor_outputs:511,output_only_stripped_bytes_before:766*43,output_only_stripped_bytes_after:511*43,full_openings:256,interactive_openings:indices.length,full_disclosure_json_bytes:p.canonical({trace:bigTrace,openings:bigOpenings}).length,interactive_response_json_bytes:bigResponses},limitations:["synthetic Q-Proof enrollment linked to isolated regtest chain ID under test-only namespace","public fixture keys; repeated disclosures are counterfactual tests","local node checks the actual funded plan and anchor; client API requires trusted local chain view and plan pin","terminal mismatch required for bisection; terminal agreement is unchecked; withholding yields unavailable","no on-chain challenge deadline or adaptive covenant; all step and equivocation outputs pre-funded","no native payout authorization; mempool rejections policy-inclusive"]};
    return receipt;
  }finally{
    keys.secretKey.fill(0);
    if(running){
      try{rpc("stop")}catch(e){console.error("shutdown:",e.message)}
      if(!process.env.KEEP_QPVM_REGTEST){for(let i=0;i<100&&fs.existsSync(path.join(datadir,"regtest",".cookie"));i++)await new Promise(r=>setTimeout(r,100));if(!fs.existsSync(path.join(datadir,"regtest",".cookie")))fs.rmSync(datadir,{recursive:true,force:true})}
    }else fs.rmSync(datadir,{recursive:true,force:true});
  }
}
main().then(r=>console.log(JSON.stringify(r,null,2))).catch(e=>{console.error(e);process.exitCode=1});
