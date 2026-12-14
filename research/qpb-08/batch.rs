use qproof_slh_core::{parse,verify,Hash256};
use sha2::{Digest,Sha256};
use std::{fs,time::Instant,hint::black_box};
struct Sha;
impl Hash256 for Sha {fn digest(x:&[u8])->[u8;32]{Sha256::digest(x).into()}}
fn main(){
    let data=fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let f=parse(&data).unwrap();
    let run=||verify::<Sha>(&f.der[18..],f.message,f.context,black_box(f.sig)).unwrap();
    println!("n,repeat,cpu_ms");
    for n in [1,2,4,8,16,32]{
        run();
        for r in 0..3{
            let t=Instant::now();
            for _ in 0..n{black_box(run());}
            println!("{n},{r},{}",t.elapsed().as_secs_f64()*1000.);
        }
    }
}
