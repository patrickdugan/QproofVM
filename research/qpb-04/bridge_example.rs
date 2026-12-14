//! Isolated source-level terminal Disprove experiment. All keys disposable.
//! Generates real upstream assertion tree and invalid-proof witness AFTER
//! setup template emission. No external services, no full peg-out assertion history.
use std::{io::{self,BufRead,Write},str::FromStr};
use bitcoin::{Amount,Network,OutPoint,PublicKey,ScriptBuf,Transaction,consensus::encode::serialize_hex,hex::DisplayHex};
use bridge::{
 commitments::CommitmentMessageId as C,
 connectors::{base::TaprootConnector,connector_5::Connector5,connector_c::ConnectorC},
 contexts::{base::generate_keys_from_secret,operator::OperatorContext,verifier::VerifierContext},
 scripts::{generate_burn_script_address,generate_pay_to_pubkey_script_address},
 transactions::{base::{BaseTransaction,Input,MIN_RELAY_FEE_DISPROVE},
 disprove::DisproveTransaction,
 assert_transactions::utils::{groth16_commitment_secrets_to_public_keys,merge_to_connector_c_commits_public_key,sign_assert_tx_with_groth16_proof},
 pre_signed::PreSignedTransaction,pre_signed_musig2::PreSignedMusig2Transaction}
};
use bitvm::chunk::api::type_conversion_utils::RawProof;
use ark_bn254::Bn254;
use ark_groth16::{Groth16,prepare_verifying_key};
use serde_json::{json,Value};
const UPSTREAM:&str="c620dbfaacebdf778e765a6681985350389973b1";
fn emit(v:Value){println!("QPB04:{}",v);io::stdout().flush().unwrap();}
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
 "vsize":t.vsize(),"weight":t.weight().to_wu(),"paths":t.input.iter().map(|i|i.witness.len()).collect::<Vec<_>>()})
}
fn main(){
 let mut lines=io::stdin().lock().lines();
 let init=read(&mut lines);assert_eq!(init["network"],"regtest");
 let keys=init["ecc"].as_array().unwrap();assert_eq!(keys.len(),3);
 let s:Vec<&str>=keys.iter().map(|x|x.as_str().unwrap()).collect();
 let n=Network::Regtest;
 let members:Vec<PublicKey>=s[1..].iter().map(|x|generate_keys_from_secret(n,x).1).collect();
 let op=OperatorContext::new(n,s[0],&members);
 let va=VerifierContext::new(n,s[1],&members);let vb=VerifierContext::new(n,s[2],&members);
 let c5=Connector5::new(n,&op.n_of_n_taproot_public_key);
 let commitments=C::generate_commitment_secrets();
 let (e1,e2)=groth16_commitment_secrets_to_public_keys(&commitments);
 let cp=merge_to_connector_c_commits_public_key(&e1,&e2);
 let cc=ConnectorC::new(n,&op.operator_taproot_public_key,&cp);
 let count=cc.taproot_scripts_len();assert!(count>0);
 let fee=MIN_RELAY_FEE_DISPROVE;
 let vals=[fee,2_000_000u64];
 let reward=generate_pay_to_pubkey_script_address(n,&va.verifier_public_key).script_pubkey();
 let burn=generate_burn_script_address(n).script_pubkey();
 emit(json!({"stage":"setup","upstream":UPSTREAM,"network":"regtest","members":[op.operator_public_key.to_string(),va.verifier_public_key.to_string(),vb.verifier_public_key.to_string()],
 "assertion_leaves":count,"commitment_keys":cp.len(),"inputs":[spec(c5.generate_taproot_address(),vals[0],c5.generate_taproot_leaf_script(1),"tapleaf"),
 spec(cc.generate_taproot_address(),vals[1],ScriptBuf::new(),"fraudleaf")],
 "fee":fee,"reward":reward.as_bytes().to_lower_hex_string(),"sink":burn.as_bytes().to_lower_hex_string()}));
 let f=read(&mut lines);let inputs=f["inputs"].as_array().unwrap();assert_eq!(inputs.len(),2);
 let mut disprove=DisproveTransaction::new(&op,&c5,&cc,input(&inputs[0],vals[0]),input(&inputs[1],vals[1]));
 let na=disprove.push_nonces(&va);let nb=disprove.push_nonces(&vb);
 disprove.pre_sign(&va,&c5,&na);disprove.pre_sign(&vb,&c5,&nb);
 assert!(disprove.has_all_signatures(&members));
 let mut template=disprove.tx().clone();for i in &mut template.input{i.witness.clear();}
 assert!(template.output[1].script_pubkey.is_empty());
 emit(json!({"stage":"template","stripped":serialize_hex(&template),
 "prevout_scripts":disprove.prev_outs().iter().map(|o|o.script_pubkey.as_bytes().to_lower_hex_string()).collect::<Vec<_>>() }));
 // Do not generate the proof-specific fraud witness or choose the selected
 // assertion leaf until the caller has completed the isolated enrollment.
 let cmd=read(&mut lines);assert_eq!(cmd["stage"],"execute");
 let good=RawProof::default();
 let pvk=prepare_verifying_key(&good.vk);
 assert!(Groth16::<Bn254>::verify_proof(&pvk,&good.proof,&good.public).unwrap(),"default proof must verify");
 let mut bad=good.clone();bad.proof.a=-good.proof.a;
 assert!(!Groth16::<Bn254>::verify_proof(&pvk,&bad.proof,&bad.public).unwrap(),"changed proof must fail");
 // Only one message per synthetic Winternitz key. The valid proof is checked
 // by Arkworks without signing it under the same commitment roster.
 let (w1,w2)=sign_assert_tx_with_groth16_proof(&commitments,&bad);
 assert_eq!(w1.len()+w2.len(),cp.len());
 let (leaf,witness)=cc.generate_disprove_witness(w1,w2,&bad.vk).expect("actual upstream fraud witness");
 assert!(leaf<count&&!witness.is_empty());
 let (script,_)=cc.taproot_script_and_control_block(leaf);
 let script_bytes=script.len();
 disprove.add_input_output(&cc,leaf,witness,reward);
 let tx=disprove.finalize();
 emit(json!({"stage":"transactions","disprove":describe(&tx),"selected_leaf":leaf,
 "fraud_script_bytes":script_bytes,"valid_proof_verified":true,"invalid_proof_rejected":true,
 "one_time_keys_signed_once":true}));
}
