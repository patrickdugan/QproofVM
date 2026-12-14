"use strict";
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),crypto=require("node:crypto");
const previous=require("../qpvm/test.cjs"),{createProtocol}=require("../qpvm/protocol.cjs"),{createEnrollmentAdapter}=require("../qpvm/enrollment.cjs"),{createScriptKit}=require("./script.cjs"),{createDynamicKit}=require("./dynamic.cjs"),{createCompactKit}=require("./compact.cjs"),{createBindingKit}=require("./binding.cjs"),{createInteractiveKit,nextIndex,narrow}=require("./interactive.cjs");
const {freePort,runBin,bech32}=require("./regtest.cjs");
const {createRootKit}=require("./root-audit.cjs"),{createClockKit}=require("./audit-clock.cjs");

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
  const standing=args[2],k=createScriptKit(b.Q),d=createDynamicKit(k,b.Q),compact=createCompactKit(k,d),q=createBindingKit(p,k,d,b.xo,compact),interactive=createInteractiveKit(p,k,q,b.xo),rootAudit=createRootKit(p,k,q,b.xo),clock=createClockKit(p);
  const scheme=b.Sf["SLH-DSA-SHA2-128f"],keys=scheme.keygen(Uint8Array.from({length:32},(_,i)=>i+1));
  const sign=(v,c)=>b.fy(scheme.sign(b.Ye(b.ct(v)),keys.secretKey,b.Ye(c)));
  const hash=x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest());
  const copy=x=>JSON.parse(JSON.stringify(x)),checks=[],observations=[];
  const ok=(v,m)=>{if(!v)throw Error(m);checks.push(m)};
  const rejects=(fn,m)=>{let rejected=false;try{fn()}catch{rejected=true}ok(rejected,m)};
  const daemon=process.env.BITCOIND||"bitcoind",cli=process.env.BITCOIN_CLI||"bitcoin-cli";
  const datadir=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm06-regtest-")),port=await freePort();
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
    const n=14,program=Array.from({length:n},(_,i)=>({op:"xor",arg:(17+37*i)&255}));
    const slots=Array.from({length:n+1},(_,i)=>d.fixture("qpvm06-native-"+i,true));
    const plan=q.makePlan(program,slots.map(x=>x.pub),"checked",2),compiled=q.compile(plan);
    const legacy=q.compile(q.makePlan(program,slots.map(x=>x.pub),"checked",1));
    ok(compiled.rows.length===2*n+1&&legacy.rows.length===3*n+1,"compact output count");
    const sealPre=hash(Uint8Array.of(123,45,67)),sealScript=k.hashGate(hash(sealPre)),sealSpk=k.hex(k.p2wsh(sealScript));
    const lockHeight=rpc("getblockcount")+12,penaltyPre=hash(Uint8Array.of(88,77,66));
    const lockNum=k.num(lockHeight);
    const penaltyScript=k.cat(Uint8Array.of(lockNum.length),lockNum,Uint8Array.of(0xb1,0x75),k.hashGate(hash(penaltyPre)));
    const penaltySpk=k.hex(k.p2wsh(penaltyScript));
    const amounts={};
    for(const row of [...compiled.rows,{script:sealScript,spk:sealSpk},{script:penaltyScript,spk:penaltySpk}]){
      const address=bech32(hash(row.script)),v=rpc("validateaddress",address);
      ok(v.isvalid&&v.scriptPubKey===row.spk,"core funding script "+row.spk.slice(0,16));
      if(amounts[address])throw Error("duplicate funding destination");amounts[address]=0.001;
    }
    const funding=w("sendmany","",amounts),blocks=rpc("generatetoaddress",6,mining);
    const walletFunding=w("gettransaction",funding),fundBlock=walletFunding.blockhash;
    const decoded=rpc("decoderawtransaction",walletFunding.hex);
    const findVout=spk=>{const rows=decoded.vout.filter(x=>x.scriptPubKey.hex===spk&&x.value===0.001);ok(rows.length===1,"unique funded output "+spk.slice(0,16));return rows[0].n;};
    const mapping=compiled.rows.map(row=>findVout(row.spk)),sealVout=findVout(sealSpk),penaltyVout=findVout(penaltySpk);
    const mapSet=new Set(mapping);
    ok(mapSet.size===compiled.rows.length&&!mapSet.has(sealVout)&&!mapSet.has(penaltyVout)&&sealVout!==penaltyVout,"unique mapped outpoints");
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
    const choice=hash(k.bytes(blocks.at(-1))),initial=choice[0],edge=choice[1]%(n-1);
    const manifest={...original,chain_id,nonce:"60".repeat(32),genesis_seal:{txid:funding,vout:sealVout},initial_state_root:p.stateRoot(initial),seal_script:sealSpk,program};
    const manifestSig=sign(manifest,p.C.manifest),prior={epoch:0,seal:manifest.genesis_seal,state_root:manifest.initial_state_root};
    const audit_policy={request_window:3,response_window:3,min_depth:2};
    let local={manifest,manifestSig,standing,prior,funding:view,audit_policy};
    const plan_certificate=q.planCertificate(local,plan,mapping).certificate,plan_signature=sign(plan_certificate,q.C.plan);
    local={...local,plan_pin:p.objectHash("QPVM/DYNAMIC/PLAN-CERT/v1",plan_certificate)};
    const honest=p.traceFor(initial,program),bad=honest.slice();
    bad[edge+1]^=16;
    ok(bad[n]===honest[n]&&p.tree(bad).root!==p.tree(honest).root,"reconvergent fault with matching terminal state");
    const blank={version:2,inputs:[{...prior.seal,script:"",sequence:0xfffffffe}],outputs:[{value:90000,script:sealSpk},{value:0,script:p.TAG+p.ZERO}],locktime:0};
    function makeHeader(trace,tree=rootAudit.tree(trace),finalRoot=p.stateRoot(trace.at(-1))){
      const transition={version:1,manifest_hash:p.manifestHash(manifest),network:manifest.network,chain_id,epoch:1,parent:prior.seal,role:"operator",previous_state_root:prior.state_root,next_state_root:finalRoot,trace_root:tree.root,intent_hash:p.intent(p.parse(p.encodeTx(blank))),successor_vout:0};
      const transition_signature=sign(transition,p.C.transition),anchored=p.parse(p.encodeTx(blank,p.anchor(transition,transition_signature)));
      const tx=k.transaction({...prior.seal,outputs:anchored.outputs,sequence:anchored.inputs[0].sequence,locktime:anchored.locktime,witness:[sealPre,sealScript]});
      const audit_certificate=rootAudit.certificate(plan_certificate,transition,tx.txid,audit_policy),audit_signature=sign(audit_certificate,rootAudit.C);
      return {tree,tx,header:{plan,mapping,plan_certificate,plan_signature,transition,transition_signature,raw:tx.hex,audit_certificate,audit_signature}};
    }
    const made=makeHeader(bad),{header,tree,tx:anchor}=made;
    ok(rpc("testmempoolaccept",[anchor.hex])[0].allowed,"native anchor accepted");
    ok(rpc("sendrawtransaction",anchor.hex)===anchor.txid,"anchor broadcast");
    const anchorBlock=rpc("generatetoaddress",1,mining)[0],anchorHeight=rpc("getblockcount");
    ok(rpc("getrawtransaction",anchor.txid,true,anchorBlock).hex===anchor.hex,"exact signed anchor mined");
    ok(rpc("gettxout",funding,sealVout,false)===null,"old seal consumed");
    rpc("generatetoaddress",1,mining);
    local={...local,funding:fundingView()};
    const checked=rootAudit.start(local,header),fresh=()=>checked.restart();
    const answer=(trace,t,request)=>request.kind==="opening"?{merkle:t.opening(request.index),opening:d.open(slots[request.index].secrets,trace[request.index]).map(k.hex)}:t.split(request.level,request.index);
    function drive(session,trace,t){
      let state=session.state();while(state.status==="REQUEST")state=session.accept(answer(trace,t,state.request));return state;
    }
    const direct=drive(fresh(),bad,tree);
    ok(direct.status==="AUTHENTICATED_FRAUD"&&direct.index===edge,"root audit localizes first wrong step despite terminal agreement");
    ok(direct.requests.length<=4+Math.ceil(Math.log2(n+1))&&direct.requests.filter(r=>r.kind==="opening").length<=4,"split and opening bounds");
    const rowIndex=compiled.rows.findIndex(x=>x.kind==="fraud"&&x.index===edge&&x.lane==="byte");
    ok(direct.outpoint.txid===funding&&direct.outpoint.vout===mapping[rowIndex],"localized funded outpoint");
    const openings=bad.map((x,i)=>d.open(slots[i].secrets,x).map(k.hex));
    const transcript_certificate=q.transcriptCertificate(plan_certificate,header.transition,openings);
    const full=q.verify(local,{...header,trace:bad,openings,transcript_certificate,transcript_signature:sign(transcript_certificate,q.C.transcript)});
    ok(full.status==="AUTHENTICATED_FRAUD"&&full.fraud.length===2&&full.fraud[0].index===edge&&p.canonical(full.fraud[0].witness)===p.canonical(direct.witness),"full disclosure agrees on first of two wrong steps");
    // Counterfactual signed headers, not additional canonical transitions.
    const good=makeHeader(honest),goodResult=drive(rootAudit.start(local,good.header),honest,good.tree);
    ok(goodResult.status==="TRACE_ROOT_MATCH"&&goodResult.availability==="ENDPOINTS_ONLY"&&goodResult.requests.length===2,"honest root match does not certify all openings available");
    const wrongFinal=makeHeader(bad,tree,p.stateRoot(bad[n]^1));
    ok(drive(rootAudit.start(local,wrongFinal.header),bad,tree).status==="INVALID_FINAL_STATE","signed final root mismatch");
    function malformed(index){
      const levels=rootAudit.tree(honest).levels.map(x=>x.slice());
      levels[0][index]="00".repeat(32);
      for(let j=1;j<levels.length;j++)for(let i=0;i<levels[j].length;i++)levels[j][i]=rootAudit.node(levels[j-1][2*i],levels[j-1][2*i+1]);
      const depth=levels.length-1,top=levels[depth][0];
      return {root:rootAudit.wrap(honest.length,top),top,depth,split(level,i){return {left:levels[level-1][2*i],right:levels[level-1][2*i+1]}},opening(i){
        const branch=[];let j=i;for(let level=0;level<depth;level++){branch.push(levels[level][j^1]);j>>=1}return {index:i,state:honest[i],branch};
      }};
    }
    const padding=malformed(n+1),padHeader=makeHeader(honest,padding);
    ok(drive(rootAudit.start(local,padHeader.header),honest,padding).status==="NONCANONICAL_PADDING","signed malformed padding detected");
    const invalidLeaf=malformed(1),invalidLeafHeader=makeHeader(honest,invalidLeaf);
    ok(drive(rootAudit.start(local,invalidLeafHeader.header),honest,invalidLeaf).status==="NONCANONICAL_STATE_LEAF","signed non-byte leaf detected");
    const splitTest=fresh();let splitState=splitTest.state();
    for(let i=0;i<2;i++)splitState=splitTest.accept(answer(bad,tree,splitState.request));
    ok(splitState.request.kind==="split","split requested");
    const splitBad=answer(bad,tree,splitState.request);splitBad.left="00".repeat(32);
    ok(splitTest.accept(splitBad).status==="REJECTED_RESPONSE","unauthenticated split rejected");
    ok(fresh().accept(null).status==="UNAVAILABLE","withholding distinct from fraud");
    rejects(()=>rootAudit.start({...local,audit_policy:{...audit_policy,response_window:4}},header),"signed deadline policy mismatch");
    rejects(()=>rootAudit.start(local,{...header,audit_signature:header.plan_signature}),"wrong audit signature context");
    rejects(()=>rootAudit.start({...local,plan_pin:"00".repeat(32)},header),"wrong plan pin");
    // Full bodies are carried in zero-valued, canonical OP_RETURN outputs.
    // No response body or height is taken from a peer's claimed timestamp.
    const publications=[];
    function publish(record){
      const raw=rpc("createrawtransaction",[],[{data:clock.payload(record)}]);
      const funded=w("fundrawtransaction",raw),signed=w("signrawtransactionwithwallet",funded.hex);
      ok(signed.complete,"publication signed by disposable wallet");
      const txid=rpc("sendrawtransaction",signed.hex),block=rpc("generatetoaddress",1,mining)[0],height=rpc("getblockcount");
      const tx=rpc("getrawtransaction",txid,true,block);
      ok(tx.vout.some(o=>o.value===0&&o.scriptPubKey.hex===clock.script(record)),"canonical full record mined "+record.kind+":"+record.seq);
      const r={kind:record.kind,seq:record.seq,height,block,txid,vsize:tx.vsize,payload_bytes:clock.payload(record).length/2};
      publications.push(r);return r;
    }
    function scan(){
      const tip=rpc("getbestblockhash"),tip_height=rpc("getblockcount"),events=[];
      if(rpc("getblockhash",anchorHeight)!==anchorBlock||rpc("getrawtransaction",anchor.txid,true,anchorBlock).hex!==anchor.hex)throw Error("anchor not canonical");
      for(let height=anchorHeight;height<=tip_height;height++){
        const blockhash=rpc("getblockhash",height),block=rpc("getblock",blockhash,2);
        if(block.hash!==blockhash||block.height!==height)throw Error("block mismatch");
        for(let tx_index=0;tx_index<block.tx.length;tx_index++){
          const tx=block.tx[tx_index];for(const o of tx.vout)if(o.value===0&&o.scriptPubKey.hex.startsWith("6a"))events.push({height,tx_index,vout:o.n,txid:tx.txid,script:o.scriptPubKey.hex});
        }
      }
      if(rpc("getbestblockhash")!==tip)throw Error("unstable canonical scan");
      return {anchor_height:anchorHeight,anchor_txid:anchor.txid,tip_height,complete_from:anchorHeight,complete_through:tip_height,events};
    }
    const penaltyTx=k.transaction({txid:funding,vout:penaltyVout,outputs:[{value:90000,script:payoutB}],locktime:lockHeight,sequence:0xfffffffe,witness:[penaltyPre,penaltyScript]});
    const penaltyAllowed=()=>rpc("testmempoolaccept",[penaltyTx.hex])[0].allowed===true;
    let st=checked.state(),seq=0;
    const req0=clock.requestRecord(checked.session,seq,st.request),pr0=publish(req0);
    ok(pr0.height+audit_policy.response_window===lockHeight,"bond lock height equals response deadline");
    ok(clock.replay(fresh,scan()).status==="WAITING_REQUEST","request not yet settled");
    ok(!penaltyAllowed(),"time-only bond cannot spend early");
    const emptyBranch=rpc("generatetoaddress",audit_policy.response_window+audit_policy.min_depth-1,mining);
    const expired=clock.replay(fresh,scan());
    ok(expired.status==="RESPONSE_WINDOW_EXPIRED"&&expired.deadline===lockHeight,"no timely response on canonical branch");
    const comparisonHeight=rpc("getblockcount");
    ok(penaltyAllowed(),"time-only bond spendable after absent response");
    rpc("invalidateblock",emptyBranch[0]);
    ok(rpc("getblockcount")===pr0.height,"reorg removes expired branch");
    const invalid=clock.responseRecord(req0,answer(bad,tree,{kind:"opening",index:n}));
    const invalidPublication=publish(invalid);
    const firstAnswer=answer(bad,tree,st.request),firstResponse=publish(clock.responseRecord(req0,firstAnswer));
    rpc("generatetoaddress",comparisonHeight-rpc("getblockcount"),mining);
    const timely=clock.replay(fresh,scan());
    ok(timely.status==="WAITING_REQUEST"&&timely.rounds.length===1&&timely.rounds[0].response_txid===firstResponse.txid&&timely.rounds[0].invalid_before_valid===1,"replayed timely full body after reorg, invalid submission ignored");
    ok(rpc("getblockcount")===comparisonHeight&&penaltyAllowed(),"identical time-only bond spendable despite timely response");
    const timing={comparison_height:comparisonHeight,deadline:lockHeight,expired_status:expired.status,timely_status:timely.status,early_bond_allowed:false,expired_bond_allowed:true,timely_bond_allowed:true,bond_txid:penaltyTx.txid,invalid_submission_txid:invalidPublication.txid,timely_response_txid:firstResponse.txid};
    st=checked.accept(firstAnswer);seq++;
    while(st.status==="REQUEST"){
      const req=clock.requestRecord(checked.session,seq,st.request);publish(req);
      const resp=answer(bad,tree,st.request);publish(clock.responseRecord(req,resp));
      rpc("generatetoaddress",audit_policy.min_depth-1,mining);
      st=checked.accept(resp);seq++;
    }
    const replay=clock.replay(fresh,scan());
    ok(replay.status==="AUTHENTICATED_FRAUD"&&replay.rounds.length===seq&&p.canonical(replay.audit.witness)===p.canonical(direct.witness),"full native publication reconstructs exact authenticated fraud");
    const wrongSession=clock.responseRecord({...req0,session:"ff".repeat(32)},firstAnswer);
    ok(clock.decode(clock.script(wrongSession)).session!==checked.session,"cross-session record encoded separately");
    const witness=replay.audit.witness.map(k.bytes);
    const spend=(dest,wit=witness)=>k.transaction({...replay.audit.outpoint,outputs:[{value:90000,script:dest},{value:0,script:p.TAG+k.hex(choice)}],witness:wit});
    function observe(label,tx,expected){
      const core=rpc("decoderawtransaction",tx.hex);ok(core.txid===tx.txid&&core.hash===tx.wtxid&&core.weight===tx.weight,"wire "+label);
      const r=rpc("testmempoolaccept",[tx.hex])[0];ok(r.allowed===expected,"Core "+label+" "+JSON.stringify(r));
      observations.push({label,allowed:r.allowed===true,vsize:r.vsize??null,weight:tx.weight,reason:r["reject-reason"]??null,txid:tx.txid});return tx;
    }
    const a=observe("reconvergent_fraud_a",spend(payoutA),true),alt=observe("reconvergent_fraud_b",spend(payoutB),true);
    const wrong=witness.slice();wrong[0]=new Uint8Array(32);observe("bad_opening",spend(payoutA,wrong),false);
    const correct=[...d.open(slots[edge].secrets,honest[edge]),...d.open(slots[edge+1].secrets,honest[edge+1]),compiled.rows[rowIndex].script];
    observe("honest_step",spend(payoutA,correct),false);
    ok(rpc("sendrawtransaction",alt.hex)===alt.txid,"alternative fraud payout broadcast");
    ok(rpc("sendrawtransaction",penaltyTx.hex)===penaltyTx.txid,"time-only bond broadcast despite completed timely audit");
    const mined=rpc("generatetoaddress",1,mining)[0],minedTxids=rpc("getblock",mined,1).tx;
    ok(minedTxids.includes(alt.txid)&&minedTxids.includes(penaltyTx.txid),"fraud and time-only bond both mined");
    ok(rpc("gettxout",funding,replay.audit.outpoint.vout,false)===null&&rpc("gettxout",funding,penaltyVout,false)===null,"both outputs consumed");
    ok(rpc("testmempoolaccept",[a.hex])[0].allowed===false,"competing fraud spend excluded");
    rejects(()=>rootAudit.start({...local,funding:fundingView(false)},header),"fresh node view rejects spent plan output");
    rpc("invalidateblock",mined);
    const restored=rootAudit.start({...local,funding:fundingView()},header);
    ok(clock.replay(()=>restored.restart(),scan()).status==="AUTHENTICATED_FRAUD","canonical audit still verifies after fraud block invalidation");
    rpc("reconsiderblock",mined);ok(rpc("gettxout",funding,replay.audit.outpoint.vout,false)===null,"reconsider consumes dispute output");
    // Actual canonical JSON response sizes, not total network or funding costs.
    const bigN=255,bigProgram=Array.from({length:bigN},(_,i)=>({op:"xor",arg:(i*37+17)&255}));
    const bigHonest=p.traceFor(13,bigProgram),bigBad=bigHonest.slice();bigBad[129]^=16;
    const ht=rootAudit.tree(bigHonest),bt=rootAudit.tree(bigBad),bigSlots=Array.from({length:bigN+1},(_,i)=>d.fixture("qpvm06-cost-"+i,true));
    const bigOpenings=bigBad.map((x,i)=>d.open(bigSlots[i].secrets,x).map(k.hex));
    let level=bt.depth,index=0,splitBytes=0,splitCount=0;
    while(level>0){
      const r=bt.split(level,index);splitBytes+=p.canonical(r).length;splitCount++;
      const left=2*index;level--;index=left+(r.left===ht.levels[level][left]?1:0);
    }
    ok(index===129&&splitCount===8,"255-step reconvergent root path");
    const openingIndices=[0,bigN,index-1,index],openingBytes=openingIndices.reduce((sum,i)=>sum+p.canonical({merkle:bt.opening(i),opening:bigOpenings[i]}).length,0);
    return {status:"PASS",chain:"regtest",core_version:version,checks:checks.length,check_labels:checks,native:{program_steps:n,funding_txid:funding,anchor_txid:anchor.txid,anchor_block:anchorBlock,anchor_height:anchorHeight,fault_edge:edge,terminal_agreement:true,requests:replay.audit.requests,rounds:replay.rounds.map(r=>({seq:r.seq,request_height:r.request_height,response_height:r.response_height,request_txid:r.request_txid,response_txid:r.response_txid,invalid_before_valid:r.invalid_before_valid})),response_json_bytes:replay.audit.response_json_bytes,full_disclosure_json_bytes:p.canonical({trace:bad,openings}).length,publications,localized_vout:replay.audit.outpoint.vout,confirmed_fraud_txid:alt.txid,confirmed_block:mined,observations,timing},cost_255:{full_disclosure_json_bytes:p.canonical({trace:bigBad,openings:bigOpenings}).length,split_responses:splitCount,opening_responses:openingIndices.length,response_json_bytes:splitBytes+openingBytes,split_json_bytes:splitBytes,opening_json_bytes:openingBytes},limitations:["synthetic enrollment with test-only regtest chain namespace; public fixture keys","local complete canonical scan and stable tip required; reorg-sensitive policy","deadlines require full on-chain record publication, are economic acceptance rules, and cannot assign responsibility for censorship","root equality proves canonical trace commitment under hash binding, not all slot-opening availability","no output covenant or consensus-enforced response-dependent penalty; time-only path spends in both worlds","O(N) local computation and prefunding; mempool rejection policy-inclusive"]};
  }finally{
    keys.secretKey.fill(0);
    if(running){
      try{rpc("stop")}catch(e){console.error("shutdown:",e.message)}
      if(!process.env.KEEP_QPVM_REGTEST){for(let i=0;i<100&&fs.existsSync(path.join(datadir,"regtest",".cookie"));i++)await new Promise(r=>setTimeout(r,100));if(!fs.existsSync(path.join(datadir,"regtest",".cookie")))fs.rmSync(datadir,{recursive:true,force:true})}
    }else fs.rmSync(datadir,{recursive:true,force:true});
  }
}
main().then(r=>console.log(JSON.stringify(r,null,2))).catch(e=>{console.error(e);process.exitCode=1});
