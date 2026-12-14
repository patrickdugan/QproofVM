use qproof_slh_core::{self as core,Hash256};
use risc0_zkvm::{default_prover,default_executor,ExecutorEnv,InnerReceipt,ProverOpts,Receipt};
use sha2::{Digest,Sha256};
use serde_json::json;
use std::{fs,time::Instant};
include!(concat!(env!("OUT_DIR"), "/methods.rs"));
struct Sha;
impl Hash256 for Sha {fn digest(x:&[u8])->[u8;32]{Sha256::digest(x).into()}}
fn hex(x:&[u8])->String{x.iter().map(|b|format!("{b:02x}")).collect()}
fn env(data:&Vec<u8>)->ExecutorEnv<'static>{
    ExecutorEnv::builder().segment_limit_po2(18).session_limit(Some(16*1024*1024))
        .write(data).unwrap().build().unwrap()
}
fn accepted(receipt:&Receipt,expected:&[u8])->bool{
    matches!(receipt.inner,InnerReceipt::Composite(_)|InnerReceipt::Succinct(_))
        && receipt.verify(QPROOF10_GUEST_ID).is_ok() && receipt.journal.bytes==expected
}
fn main(){
    assert_eq!(std::env::var("RISC0_PROVER").as_deref(),Ok("ipc"));
    assert_eq!(std::env::var("RISC0_DEV_MODE").as_deref(),Ok("0"));
    let mut args=std::env::args().skip(1);
    let path=args.next().expect("fixture file");
    let mode=args.next().unwrap_or("composite".into());
    let data=fs::read(path).unwrap();let(journal,stats)=core::prove_relation::<Sha>(&data).unwrap();
    let session=default_executor().execute(env(&data),QPROOF10_GUEST_ELF).unwrap();
    assert_eq!(session.journal.bytes,journal);
    // A bad signature or incomplete path must fail the guest itself.
    let mut negative=vec![];
    let input=core::parse(&data).unwrap();
    let base=data.len()-core::SIG_BYTES;
    for (label,pos) in [("R",base),("FORS",base+32),("WOTS",base+16+33*112),("last path",data.len()-1),
            ("public key",13+18),("context",63),("message",63+input.context.len())]{
        let mut bad=data.clone();bad[pos]^=1;
        assert!(core::prove_relation::<Sha>(&bad).is_err());
        let exec=default_executor().execute(env(&bad),QPROOF10_GUEST_ELF);
        assert!(exec.is_err() || exec.unwrap().journal.bytes.is_empty(),"invalid guest produced journal");
        negative.push(label);
    }
    let bad=data[..data.len()-16].to_vec();
    let exec=default_executor().execute(env(&bad),QPROOF10_GUEST_ELF);
    assert!(exec.is_err() || exec.unwrap().journal.bytes.is_empty());
    negative.push("dropped path bytes");
    println!("{}",json!({"status":"QPROOF10_GUEST_EXECUTION_PASS","journal_bytes":journal.len(),
        "image_id":QPROOF10_GUEST_ID,"negative_guest_executions":negative,
        "message_bytes":input.message.len(),"context_bytes":input.context.len(),
        "hash_calls":stats.hash_calls,"padded_sha256_blocks":stats.padded_sha256_blocks}));
    if mode=="execute"{return;}
    let opts=if mode=="succinct"{ProverOpts::succinct()}else{assert_eq!(mode,"composite");ProverOpts::composite()};
    let start=Instant::now();
    let info=default_prover().prove_with_opts(env(&data),QPROOF10_GUEST_ELF,&opts).unwrap();
    let proving_ms=start.elapsed().as_secs_f64()*1000.;
    let r=info.receipt;
    assert!(matches!((&r.inner,mode.as_str()),(InnerReceipt::Composite(_),"composite")|(InnerReceipt::Succinct(_),"succinct")));
    assert!(accepted(&r,&journal));
    let serialized=bincode::serialize(&r).unwrap();
    let round:Receipt=bincode::deserialize(&serialized).unwrap();
    assert!(accepted(&round,&journal));
    let mut verify_times=vec![];
    for _ in 0..3{let t=Instant::now();assert!(accepted(&round,&journal));verify_times.push(t.elapsed().as_secs_f64()*1000.);}
    verify_times.sort_by(|a,b|a.partial_cmp(b).unwrap());
    // Receiver must select the exact public statement independently. Reuse
    // the genuine receipt against a changed expected statement, not a host bit.
    let mut replay=vec![];
    for (label,pos) in [("DER key",13+18),("context",63),("message",63+input.context.len()),("signature commitment",journal.len()-1)]{
        let mut wrong=journal.clone();wrong[pos]^=1;assert!(!accepted(&round,&wrong));replay.push(label);
    }
    let mut wrong_image=QPROOF10_GUEST_ID;wrong_image[0]^=1;
    assert!(round.verify(wrong_image).is_err());replay.push("image ID");
    let mut changed=round.clone();changed.journal.bytes[63]^=1;
    assert!(!accepted(&changed,&journal));replay.push("tampered authenticated journal");
    fs::write("receipt.bin",&serialized).unwrap();
    println!("{}",serde_json::to_string_pretty(&json!({"status":"QPROOF10_FULL_SLH_STARK_PASS",
        "mode":mode,"guest_image_id":QPROOF10_GUEST_ID,"receipt_bytes":serialized.len(),
        "seal_bytes":round.inner.seal_size(),"receipt_sha256":hex(&Sha::digest(&serialized)),
        "journal_bytes":journal.len(),"journal_sha256":hex(&Sha::digest(&journal)),
        "proving_ms":proving_ms,"median_verify_ms":verify_times[1],
        "segments":info.stats.segments,"total_cycles":info.stats.total_cycles,"user_cycles":info.stats.user_cycles,
        "negative_guest_executions":negative,"statement_rejections":replay,
        "fake_receipt":false,"groth16":false,"full_custody_proof":false,"pq_soundness_certified":false})).unwrap());
}
