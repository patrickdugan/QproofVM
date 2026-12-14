//! Disposable adapter for actual pinned BitVM terminal edge constructors.
//! No graph, wallet, or nonce state is exported. No network calls.
use std::{collections::HashMap,io::{self,BufRead,Write},str::FromStr};
use bitcoin::{Amount,Network,OutPoint,PublicKey,ScriptBuf,Transaction,consensus::encode::serialize_hex,hex::DisplayHex};
use bridge::{
 commitments::CommitmentMessageId as C,
 connectors::{base::{P2wshConnector,TaprootConnector},connector_0::Connector0,connector_1::Connector1,
 connector_4::Connector4,connector_5::Connector5,connector_c::ConnectorC},
 contexts::{base::generate_keys_from_secret,operator::OperatorContext,verifier::VerifierContext},
 scripts::{generate_burn_script_address,generate_pay_to_pubkey_script_address},
 superblock::{SUPERBLOCK_MESSAGE_LENGTH,SUPERBLOCK_HASH_MESSAGE_LENGTH},
 constants::START_TIME_MESSAGE_LENGTH,
 transactions::{base::{BaseTransaction,Input,MIN_RELAY_FEE_TAKE_2,MIN_RELAY_FEE_KICK_OFF_TIMEOUT},
 take_2::Take2Transaction,kick_off_timeout::KickOffTimeoutTransaction,
 assert_transactions::utils::{groth16_commitment_secrets_to_public_keys,merge_to_connector_c_commits_public_key},
 pre_signed::PreSignedTransaction,pre_signed_musig2::PreSignedMusig2Transaction}
};
use bitvm::signatures::signing_winternitz::{WinternitzSecret,WinternitzPublicKey};
use serde_json::{json,Value};
const UPSTREAM:&str="c620dbfaacebdf778e765a6681985350389973b1";
fn emit(v:Value){println!("QPB03:{}",v);io::stdout().flush().unwrap();}
fn read(lines:&mut impl Iterator<Item=io::Result<String>>)->Value{
 serde_json::from_str(&lines.next().expect("command").unwrap()).unwrap()
}
fn spec(address:bitcoin::Address,value:u64,script:ScriptBuf,path:&str)->Value{
 json!({"address":address.to_string(),"value":value,"script":address.script_pubkey().as_bytes().to_lower_hex_string(),
 "leaf":script.as_bytes().to_lower_hex_string(),"path":path})
}
fn input(v:&Value,amount:u64)->Input{
 assert_eq!(v["value"].as_u64(),Some(amount));
 Input{outpoint:OutPoint::from_str(v["outpoint"].as_str().unwrap()).unwrap(),amount:Amount::from_sat(amount)}
}
fn describe(t:&Transaction)->Value{
 let mut stripped=t.clone();for i in &mut stripped.input{i.witness.clear();}
 json!({"raw":serialize_hex(t),"stripped":serialize_hex(&stripped),"txid":t.compute_txid().to_string(),
 "vsize":t.vsize(),"paths":t.input.iter().map(|i|i.witness.len()).collect::<Vec<_>>()})
}
fn main(){
 let mut lines=io::stdin().lock().lines();
 let init=read(&mut lines);assert_eq!(init["network"],"regtest");
 let secrets=init["ecc"].as_array().unwrap();assert_eq!(secrets.len(),3);
 let s:Vec<&str>=secrets.iter().map(|x|x.as_str().unwrap()).collect();
 let n=Network::Regtest;
 let members:Vec<PublicKey>=s[1..].iter().map(|x|generate_keys_from_secret(n,x).1).collect();
 let op=OperatorContext::new(n,s[0],&members);
 let va=VerifierContext::new(n,s[1],&members);let vb=VerifierContext::new(n,s[2],&members);
 let mut wots=HashMap::new();
 for (id,len) in [(C::StartTime,START_TIME_MESSAGE_LENGTH),(C::SuperblockHash,SUPERBLOCK_HASH_MESSAGE_LENGTH),(C::Superblock,SUPERBLOCK_MESSAGE_LENGTH)]{
    let secret=WinternitzSecret::new(len);wots.insert(id,WinternitzPublicKey::from(&secret));
 }
 let c0=Connector0::new(n,&op.n_of_n_taproot_public_key);
 let c4=Connector4::new(n,&op.operator_public_key);
 let c5=Connector5::new(n,&op.n_of_n_taproot_public_key);
 // Build the real assertion connector with the upstream default proof VK
 // and complete intermediate-value commitment roster. No dummy leaf tree.
 let commitments=C::generate_commitment_secrets();
 let (e1,e2)=groth16_commitment_secrets_to_public_keys(&commitments);
 let cp=merge_to_connector_c_commits_public_key(&e1,&e2);
 let cc=ConnectorC::new(n,&op.operator_taproot_public_key,&cp);
 let scripts_len=cc.taproot_scripts_len();
 assert!(scripts_len>0);
 let c1=Connector1::new(n,&op.operator_taproot_public_key,&op.n_of_n_taproot_public_key,&wots);
 let take_vals=[200000u64,50000,50000,100000];let time_val=200000u64;
 let payout=generate_pay_to_pubkey_script_address(n,&op.operator_public_key).script_pubkey();
 let reward=generate_pay_to_pubkey_script_address(n,&va.verifier_public_key).script_pubkey();
 let burn=generate_burn_script_address(n).script_pubkey();
 emit(json!({"stage":"setup","upstream":UPSTREAM,"network":"regtest",
 "members":[op.operator_public_key.to_string(),va.verifier_public_key.to_string(),vb.verifier_public_key.to_string()],
 "connector_c_assertion_leaves":scripts_len,"connector_c_commitment_keys":cp.len(),
 "take2":{"inputs":[spec(c0.generate_taproot_address(),take_vals[0],c0.generate_taproot_leaf_script(1),"tapleaf"),
 spec(c4.generate_address(),take_vals[1],c4.generate_script(),"p2wsh"),
 spec(c5.generate_taproot_address(),take_vals[2],c5.generate_taproot_leaf_script(0),"tapleaf"),
 spec(cc.generate_taproot_address(),take_vals[3],ScriptBuf::new(),"tapkey")],
 "fee":MIN_RELAY_FEE_TAKE_2,"payout":payout.as_bytes().to_lower_hex_string()},
 "timeout":{"inputs":[spec(c1.generate_taproot_address(),time_val,c1.generate_taproot_leaf_script(1),"tapleaf")],
 "fee":MIN_RELAY_FEE_KICK_OFF_TIMEOUT,"reward":reward.as_bytes().to_lower_hex_string(),"sink":burn.as_bytes().to_lower_hex_string()},
 "max_csv":c4.num_blocks_timelock.max(c1.num_blocks_timelock_leaf_1)}));
 let fund=read(&mut lines);let t=fund["take2"].as_array().unwrap();let u=fund["timeout"].as_array().unwrap();
 assert_eq!(t.len(),4);assert_eq!(u.len(),1);
 let mut take=Take2Transaction::new(&op,&c0,&c4,&c5,&cc,input(&t[0],take_vals[0]),
 input(&t[1],take_vals[1]),input(&t[2],take_vals[2]),input(&t[3],take_vals[3]));
 let na=take.push_nonces(&va);let nb=take.push_nonces(&vb);
 take.pre_sign(&va,&c0,&c5,&na);take.pre_sign(&vb,&c0,&c5,&nb);
 take.sign(&op,&cc);
 assert!(take.has_all_signatures(&members));
 let mut timeout=KickOffTimeoutTransaction::new(&op,&c1,input(&u[0],time_val));
 let na=timeout.push_nonces(&va);let nb=timeout.push_nonces(&vb);
 timeout.pre_sign(&va,&c1,&na);timeout.pre_sign(&vb,&c1,&nb);
 assert!(timeout.has_all_signatures(&members));
 // The only dynamic completion performed in the experiment is a legitimate
 // reward destination chosen by the pre-enrolled verifier role.
 timeout.add_output(reward);
 emit(json!({"stage":"transactions","take2":describe(&take.finalize()),
 "timeout":describe(&timeout.finalize()),
 "take2_prevout_scripts":take.prev_outs().iter().map(|o|o.script_pubkey.as_bytes().to_lower_hex_string()).collect::<Vec<_>>(),
 "timeout_prevout_scripts":timeout.prev_outs().iter().map(|o|o.script_pubkey.as_bytes().to_lower_hex_string()).collect::<Vec<_>>() }));
}
