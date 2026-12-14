#![no_main]
use qproof_slh_core::{self as core,Hash256};
use risc0_zkvm::{guest::env,sha::{Impl,Sha256}};
risc0_zkvm::guest::entry!(main);
struct Accelerated;
impl Hash256 for Accelerated {
    fn digest(bytes:&[u8])->[u8;32]{Impl::hash_bytes(bytes).as_bytes().try_into().unwrap()}
}
fn main(){
    let data:Vec<u8>=env::read();
    // Do not accept any host-supplied intermediate validity flag or digest.
    let (journal,_)=core::prove_relation::<Accelerated>(&data).expect("invalid SLH signature or encoding");
    env::commit_slice(&journal);
}
