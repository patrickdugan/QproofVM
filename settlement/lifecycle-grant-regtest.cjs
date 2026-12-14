"use strict";
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),crypto=require("node:crypto");
const {loadPinnedBundle}=require("../qpvm/test.cjs"),{createProtocol}=require("../qpvm/protocol.cjs");
const {createWireKit}=require("./compact-wire.cjs"),{createPinKit}=require("./plan-pin.cjs"),{createLMS}=require("./lms.cjs"),{createLMSRegistration}=require("./lms-registration.cjs");
const {createRetirementKit,createRotationKit}=require("./lms-retirement.cjs"),{createForkKit,createSyncKit}=require("./lms-sync.cjs");
const {createCompactForkKit}=require("./lifecycle-wire.cjs"),{createKnownArmKit}=require("./known-arm.cjs");
const {initializeHistory,openHistory}=require("./lms-observer.cjs"),{initializeForkJournal,openForkJournal,initializeSyncArchive,openSyncArchive}=require("./lms-sync-store.cjs");
const {createLifecycleGrantKit}=require("./lifecycle-grant.cjs"),{initializeGrantArchive,openGrantArchive,authorizeCandidate}=require("./lifecycle-grant-store.cjs");
const {initialize,signAfterReserve}=require("./lms-ledger.cjs"),{freePort,runBin}=require("./regtest.cjs"),{launch,stopAndClean}=require("./regtest-process.cjs");
const hash=x=>Uint8Array.from(crypto.createHash("sha256").update(x).digest());
const blobId=b=>crypto.createHash("sha1").update("blob "+b.length+"\0").update(b).digest("hex");
async function main(){
  const labels=[],ok=(v,m)=>{if(!v)throw Error(m);labels.push(m)},reject=fn=>{try{fn();return false}catch{return true}};
  const input=fs.readFileSync(process.argv[2]);ok(blobId(input)==="e1f2b963f4f2497b9db97cd1c4bed5f394ed8434","pinned upstream");
  const b=loadPinnedBundle(input.toString("utf8"));let slhCalls=0,lmsCalls=0;
  const verify=(...a)=>{slhCalls++;return b.xo(...a)},impl=createLMS(hash),lms={...impl,verify(...a){lmsCalls++;return impl.verify(...a)}};
  const p=createProtocol(b.Q,verify),wire=createWireKit(p),pins=createPinKit(p,wire,verify,"PLAN"),reg=createLMSRegistration(p,wire,pins,lms,verify,"PLAN"),ret=createRetirementKit(p,wire,lms,reg),rot=createRotationKit(p,wire,reg,ret,verify),fork=createForkKit(p,wire,rot),sync=createSyncKit(p,wire,reg,ret);
  const kit=createLifecycleGrantKit(p,wire,reg,ret,rot,lms,verify),full=createCompactForkKit(p,wire,reg,ret,rot,fork),known=createKnownArmKit(p,wire,reg,ret,rot);
  // Public deterministic fixtures only. Distinct I and seed per LMS tree.
  const fixture=i=>lms.fixture(Uint8Array.from({length:16},(_,j)=>(i+j)&255),hash(Uint8Array.of(14,i)));
  const scheme=b.Sf["SLH-DSA-SHA2-128f"],keys=scheme.keygen(Uint8Array.from({length:32},(_,i)=>i+1)),pub=b.fy(Uint8Array.of(...scheme.prefix,...keys.publicKey));
  const sign=(v,c)=>b.fy(scheme.sign(b.Ye(b.ct(v)),keys.secretKey,b.Ye(c)));
  const datadir=fs.mkdtempSync(path.join(os.tmpdir(),"qpvm14-grant-")),daemon=process.env.BITCOIND||"bitcoind",cli=process.env.BITCOIN_CLI||"bitcoin-cli",port=await freePort();
  const base=["-regtest","-datadir="+datadir,"-rpcport="+port];
  function call(wallet,cmd,...args){
    const out=runBin(cli,[...base,...(wallet?["-rpcwallet=qpvm"]:[]),cmd,...args.map(x=>typeof x==="object"?JSON.stringify(x):String(x))]);
    if(out==="")return null;try{return JSON.parse(out)}catch{return out}
  }
  const rpc=(...a)=>call(false,...a),w=(...a)=>call(true,...a);
  let node=null,oldSigner,authority;
  try{
    node=launch(daemon,[...base,"-listen=0","-connect=0","-discover=0","-dnsseed=0","-fallbackfee=0.0002","-server=1"]);
    const cookie=path.join(datadir,"regtest",".cookie");
    for(let i=0;i<600&&!fs.existsSync(cookie);i++)await new Promise(r=>setTimeout(r,100));
    if(!fs.existsSync(cookie))throw Error("regtest RPC cookie did not appear");
    const info=JSON.parse(runBin(cli,[...base,"-rpcwait","-rpcwaittimeout=60","getblockchaininfo"]));ok(info.chain==="regtest","isolated regtest");
    const version=rpc("getnetworkinfo").version;
    rpc("createwallet","qpvm");const mining=w("getnewaddress","","bech32");rpc("generatetoaddress",105,mining);
    const address=w("getnewaddress","","bech32"),spk=rpc("validateaddress",address).scriptPubKey,txid=w("sendtoaddress",address,0.001);
    rpc("generatetoaddress",6,mining);
    const funded=rpc("decoderawtransaction",w("gettransaction",txid).hex),outputs=funded.vout.filter(o=>o.value===0.001&&o.scriptPubKey.hex===spk);
    ok(outputs.length===1,"unique synthetic parent");const parent={txid,vout:outputs[0].n},from=rpc("getblockcount");
    const parentUnspent=()=>!!rpc("gettxout",txid,parent.vout,false);
    ok(parentUnspent(),"actual parent unspent");
    ok(w("lockunspent",false,[parent])===true,"reserve synthetic parent outside fee inputs");
    const coins=w("listunspent",6).filter(c=>c.spendable&&c.amount>0.1);
    ok(coins.length>=4,"four distinct confirmed disposable fee inputs");
    oldSigner=fixture(17);authority=fixture(81);
    const scope={version:1,manifest_hash:p.H("QPVM/TEST/GRANT-MANIFEST/v1",p.bytes(txid)),network:"signet",chain_id:rpc("getblockhash",0),epoch:1,parent,role:"operator"};
    const old=reg.descriptor(scope,{activation_height:from-4,window:3,min_depth:2},p.hex(oldSigner.publicKey)),genesis={descriptor:old,signature:sign(old,reg.C)},trust={scope,public_key:pub,initial_pin:reg.id(old)};
    const oldBodyA=p.H("QPVM/TEST/OLD-BODY/v1",Uint8Array.of(1)),oldBodyB=p.H("QPVM/TEST/OLD-BODY/v1",Uint8Array.of(2));
    const oldRec=(body,n)=>({delegation:trust.initial_pin,body,signature:p.hex(oldSigner.unsafeTestSign(0,reg.message(trust.initial_pin,body),hash(Uint8Array.of(1,n))))});
    const evidence=ret.proof(old.lms_public_key,oldRec(oldBodyA,1),oldRec(oldBodyB,2));oldSigner.close();
    ok(ret.validate(evidence,old.lms_public_key),"actual previous registration key retirement");
    const prepared=kit.prepare(trust,genesis,[]),grant=prepared.descriptor({authority_key:p.hex(authority.publicKey),publication_end:from+2,min_activation:from+3,max_activation:from+5,window:3,min_depth:2,reason:"reuse"},evidence);
    const grantSignature=sign(grant,kit.C),session=prepared.open(grant,grantSignature,kit.id(grant),evidence);
    ok(grant.publication_from===from&&grant.previous===trust.initial_pin,"root grant binds local predecessor and policy");
    ok(reject(()=>prepared.open(grant,grantSignature,"00".repeat(32),evidence)),"different pin rejected");
    const successorA=fixture(145),successorB=fixture(193),keyA=p.hex(successorA.publicKey),keyB=p.hex(successorB.publicKey);successorA.close();successorB.close();
    const state=path.join(datadir,"qpvm14");fs.mkdirSync(state,{mode:0o700});
    const dir=n=>path.join(state,n),ledger=dir("ledger"),keyId=ret.keyId(grant.authority_key);
    initialize(ledger,keyId);
    function signed(key,activation,slot){
      return {grant:session.pin,key,activation,signature:p.hex(signAfterReserve(ledger,keyId,slot,()=>authority.sign(slot,session.message(key,activation),hash(Uint8Array.of(14,slot)))))};
    }
    const a=signed(keyA,from+5,0),z=signed(keyB,from+4,1);
    ok(reject(()=>signAfterReserve(ledger,keyId,0,()=>0)),"reservation survives and rejects reuse");
    const before={slh:slhCalls,lms:lmsCalls},one=session.observe(a),work={new_root_verifications:slhCalls-before.slh,new_lms_verifications:lmsCalls-before.lms};
    ok(one?.choice&&work.new_root_verifications===0&&work.new_lms_verifications>=1,"cached grant choice verification");
    const two=session.observe(z),bad={...a,activation:a.activation-1};ok(two?.choice&&session.observe(bad)===null,"actual altered choice rejected");
    const approved=one.choice.choice_id,conflict=session.conflict(a,z);
    ok(conflict.kind==="DELEGATED_CHOICE_CONFLICT"&&session.validProof(conflict),"actual distinct-slot choices conflict");
    ok(wire.same(session.decodeProof(session.proofScript(conflict)),conflict),"actual portable delegated proof");
    const rev=sign(session.revocation(),kit.R);ok(session.decodeRevocation(session.revokeScript(rev))===rev,"actual independent root revocation");
    // Do not adopt: the new carrier authorizes a candidate under a different
    // relation. Legacy steps still require their own exact root signatures.
    function legacy(c){return {next:{descriptor:c.next,signature:sign(c.next,reg.C)},statement:c.statement,signature:sign(c.statement,rot.C),evidence}}
    const rootA=legacy(one.choice),rootB=legacy(two.choice),rootConflict=fork.compare(trust,genesis,[rootA],[rootB]).evidence;
    ok(fork.validate(trust,genesis,rootConflict),"legacy fully signed control");
    const qpf2=full.encode(trust,genesis,rootConflict),qpk3=known.open(trust,genesis,[rootA]).encode(0,rootB);
    ok(qpf2.length===71288&&qpk3.length===34308,"actual legacy transport sizes");
    ok(reject(()=>rot.replay(trust,genesis,[{next:{descriptor:one.choice.next,signature:a.signature},statement:one.choice.statement,signature:a.signature,evidence}])),"delegated signature cannot enter legacy history");
    let history=initializeHistory(dir("history"),trust,genesis,rot),journal=initializeForkJournal(dir("journal"),trust,history,fork),oldArchive=initializeSyncArchive(dir("old"),old.lms_public_key,sync,ret);
    ok(oldArchive.importProof(evidence).status==="LMS_KEY_RETIRED","old retirement persisted");
    let archive=initializeGrantArchive(dir("observations"),session);
    const scan=()=>{
      const tip=rpc("getbestblockhash"),height=rpc("getblockcount"),events=[];
      for(let h=from;h<=height;h++){
        const id=rpc("getblockhash",h),block=rpc("getblock",id,2);
        if(block.hash!==id||block.height!==h)throw Error("unstable block");
        for(let ti=0;ti<block.tx.length;ti++){const tx=block.tx[ti];for(const o of tx.vout)if(o.value===0&&o.scriptPubKey.hex.startsWith("6a"))events.push({height:h,tx_index:ti,vout:o.n,txid:tx.txid,script:o.scriptPubKey.hex})}
      }
      if(rpc("getbestblockhash")!==tip)throw Error("unstable scan");
      return {tip_height:height,complete_from:from,complete_through:height,events};
    };
    const gate=(store=archive,j=journal,patch={})=>{
      const view=scan();return authorizeCandidate(session,store,history,j,oldArchive,{tip_height:view.tip_height,parent_unspent:parentUnspent(),no_accepted_successor:history.load().steps.length===0,approved_choice:approved,...patch},view);
    };
    const carriers=[];
    function minePayload(label,data,script){
      const coin=coins[carriers.length],raw=rpc("createrawtransaction",[{txid:coin.txid,vout:coin.vout}],[{data:p.hex(data)}]),funded=w("fundrawtransaction",raw,{add_inputs:false}),signed=w("signrawtransactionwithwallet",funded.hex);
      ok(signed.complete,"wallet carrier signature "+label);
      const tx=rpc("decoderawtransaction",signed.hex);ok(rpc("testmempoolaccept",[signed.hex])[0].allowed,"native carrier relay "+label);
      const block=rpc("generateblock",mining,[signed.hex]).hash,got=rpc("getrawtransaction",tx.txid,true,block);
      ok(got.hex===signed.hex&&got.vout.some(o=>o.value===0&&o.scriptPubKey.hex===script),"exact mined carrier "+label);
      const row={label,txid:tx.txid,block,height:rpc("getblockcount"),payload_bytes:data.length,vsize:tx.vsize};carriers.push(row);return row;
    }
    ok(gate().status==="LIFECYCLE_WINDOW_UNSETTLED","window not settled");
    const ca=minePayload("approved",session.payload(a),session.script(a));
    ok(gate().status==="LIFECYCLE_WINDOW_UNSETTLED","one record before settlement");
    rpc("generatetoaddress",2,mining);
    const selected=gate();ok(selected.status==="DELEGATED_CANDIDATE_READY"&&selected.choice.choice_id===approved&&selected.publication.txid===ca.txid,"actual canonical preapproved candidate");
    ok(gate(archive,journal,{parent_unspent:false}).status==="RECOVERY_GUARD_FAILED","unspent parent guard");
    ok(gate(archive,journal,{approved_choice:"ff".repeat(32)}).status==="DELEGATED_CHOICE_NOT_APPROVED","exact local choice guard");
    ok(history.load().head.generation===0,"candidate never adopted");
    const cb=minePayload("conflicting_after_window",session.payload(z),session.script(z));
    ok(gate().status==="DELEGATED_CHOICE_CONFLICT","out-of-window authentic alternative freezes");
    rpc("invalidateblock",cb.block);
    history=openHistory(dir("history"),trust,rot);journal=openForkJournal(dir("journal"),trust,history,fork);archive=openGrantArchive(dir("observations"),session);oldArchive=openSyncArchive(dir("old"),old.lms_public_key,sync,ret);
    ok(gate().status==="DELEGATED_CHOICE_CONFLICT"&&oldArchive.status().status==="LMS_KEY_RETIRED","orphan and reopen cannot clear either freeze");
    const clean=initializeGrantArchive(dir("clean"),session);
    ok(gate(clean).status==="DELEGATED_CANDIDATE_READY","late client without evidence can differ");
    const cf=minePayload("portable_conflict",session.proofPayload(conflict),session.proofScript(conflict));
    ok(gate(clean).status==="DELEGATED_CHOICE_CONFLICT","late observer learns portable proof");
    rpc("invalidateblock",cf.block);
    ok(openGrantArchive(dir("clean"),session).status().status==="DELEGATED_CHOICE_CONFLICT","late observer keeps orphan proof");
    const revoked=initializeGrantArchive(dir("revoked"),session);
    ok(gate(revoked).status==="DELEGATED_CANDIDATE_READY","separate revocation control");
    const cr=minePayload("root_revocation",session.revokePayload(rev),session.revokeScript(rev));
    ok(gate(revoked).status==="LIFECYCLE_GRANT_REVOKED","root revocation blocks choice");
    rpc("invalidateblock",cr.block);
    ok(gate(openGrantArchive(dir("revoked"),session)).status==="LIFECYCLE_GRANT_REVOKED","root revocation persists after reorg");
    const rootFrozen=initializeGrantArchive(dir("root-frozen"),session);
    ok(journal.inspect([rootA]).status==="PEER_EXTENDS_LOCAL"&&gate(rootFrozen).status==="ROOT_EXTENSION_OBSERVED","observed legacy root alternative blocks separate mode");
    ok(journal.importProof(rootConflict).status==="LIFECYCLE_FORK"&&gate(rootFrozen).status==="LIFECYCLE_FORK","existing root conflict has precedence");
    journal=openForkJournal(dir("journal"),trust,history,fork);ok(gate(rootFrozen).status==="LIFECYCLE_FORK","root freeze persists");
    // Deliberate public-fixture-only reuse controls AFTER positive branches.
    const reuse={...a,signature:p.hex(authority.unsafeTestSign(0,session.message(a.key,a.activation),hash(Uint8Array.of(14,99))))};
    const out={grant:session.pin,key:keyA,activation:from+6,signature:p.hex(authority.unsafeTestSign(0,session.message(keyA,from+6),hash(Uint8Array.of(14,98))))};
    const foreign={...a,grant:"11".repeat(32),signature:p.hex(authority.unsafeTestSign(0,session.message(keyA,a.activation,"11".repeat(32)),hash(Uint8Array.of(14,97))))};
    const reused=initializeGrantArchive(dir("reuse"),session);reused.observe(a);
    ok(reused.observe(reuse).status==="LIFECYCLE_KEY_RETIRED","same statement different signature burns authority");
    for(const r of [out,foreign])ok(session.observe(r)?.choice===null&&session.conflict(a,r).kind==="LIFECYCLE_KEY_RETIRED","ineligible or foreign same-slot cryptographic exposure");
    authority.close();
    ok(parentUnspent()&&history.load().head.generation===0,"no spend and no adopted lifecycle change");
    return {status:"PASS",chain:"regtest",core_version:version,checks:labels.length,check_labels:labels,scope,genesis,grant,grant_signature:grantSignature,old_evidence:evidence,public_choice:a,public_alternative:z,public_conflict:conflict,root_revocation_signature:rev,metrics:{grant_json_bytes:p.canonical(grant).length,grant_raw_signature_bytes:17088,old_evidence_payload_bytes:ret.proofPayload(evidence).length,choice_payload_bytes:session.payload(a).length,delegated_conflict_payload_bytes:session.proofPayload(conflict).length,root_revocation_payload_bytes:session.revokePayload(rev).length,legacy_qpf2_bytes:qpf2.length,legacy_qpk3_bytes:qpk3.length,hot_choice_verifications:work},carriers,outcomes:{persistent_conflict:archive.status().status,late_conflict:openGrantArchive(dir("clean"),session).status().status,root_revoked:openGrantArchive(dir("revoked"),session).status().status,authority_reused:reused.status().status,root_fork:journal.status().status,old_key:oldArchive.status().status,adopted_generation:history.load().head.generation,parent_unspent:parentUnspent()},limitations:["public synthetic identities and isolated regtest; previous enrollment proof is not production Q-Proof","new scoped candidate authorization relation, pre-agreed root grant and old evidence required","legacy root-signed promotion remains necessary; no delegated successor adopted","branch-independent local latches require delivery, durable storage, dedicated LMS key and nonrollback signing state","native payout and response-dependent penalties unresolved"]};
  }finally{
    if(oldSigner)oldSigner.close();if(authority)authority.close();keys.secretKey.fill(0);
    await stopAndClean(node,rpc,datadir,!!process.env.KEEP_QPVM_REGTEST);
  }
}
main().then(r=>console.log(JSON.stringify(r,null,2))).catch(e=>{console.error(e);process.exitCode=1});
