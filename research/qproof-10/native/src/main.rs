use qproof_slh_core::{self as core, Hash256, SIG_BYTES};
use sha2::{Digest,Sha256};
use serde_json::json;
use std::{fs,path::Path,time::Instant};
struct Sha;
impl Hash256 for Sha {fn digest(x:&[u8])->[u8;32]{Sha256::digest(x).into()}}
fn hex(x:&[u8])->String{x.iter().map(|b|format!("{b:02x}")).collect()}
fn main(){
    let dir=std::env::args().nth(1).expect("fixture directory");
    let mut profiles=vec![];let mut ncontrols=0;
    for name in ["dag","zero","bind","empty-context","max-context","unicode"]{
        let data=fs::read(Path::new(&dir).join(format!("{name}.bin"))).unwrap();
        let input=core::parse(&data).unwrap();
        let mut timings=vec![];let mut result=None;
        for _ in 0..7{
            let t=Instant::now();let (journal,stats)=core::prove_relation::<Sha>(&data).unwrap();
            timings.push(t.elapsed().as_secs_f64()*1e3);result=Some((journal,stats));
        }
        let(journal,s)=result.unwrap();
        assert_eq!(s.fors_leaves,33);assert_eq!(s.fors_auth,198);assert_eq!(s.wots_chains,770);
        assert_eq!(s.xmss_auth,66);assert_eq!(s.layers,22);
        assert_eq!(s.hash_calls,3+33+198+1+770*0+s.wots_steps+22+66);
        let mut controls=vec![];
        let base=data.len()-SIG_BYTES;
        let mut offsets=vec![("randomizer".to_string(),0)];
        for tree in 0..33{
            offsets.push((format!("FORS-{tree}-leaf"),16+tree*112));
            for path in 0..6{offsets.push((format!("FORS-{tree}-auth-{path}"),16+tree*112+16*(path+1)));}
        }
        for layer in 0..22{
            offsets.push((format!("XMSS-{layer}-WOTS"),16+33*112+layer*608));
            for path in 0..3{offsets.push((format!("XMSS-{layer}-auth-{path}"),16+33*112+layer*608+560+16*path));}
        }
        // Full structural sweep for the DAG signature, one representative per
        // section for the other messages.
        if name!="dag"{offsets.retain(|(_,i)|[0,16,32,16+33*112,16+33*112+560].contains(i));}
        for (label,off) in offsets{
            let mut changed=data.clone();changed[base+off]^=1;
            assert!(core::prove_relation::<Sha>(&changed).is_err(),"mutation accepted {name}/{label}");controls.push(label);
        }
        let mut changed=data.clone();changed[13+18]^=1;
        assert!(core::prove_relation::<Sha>(&changed).is_err());controls.push("public seed".into());
        let mut changed=data.clone();changed[13+49]^=1;
        assert!(core::prove_relation::<Sha>(&changed).is_err());controls.push("public root".into());
        let mut changed=data.clone();changed[13+1]^=1;
        assert!(core::prove_relation::<Sha>(&changed).is_err());controls.push("DER".into());
        let mut changed=data.clone();changed[63+input.context.len()]^=1;
        assert!(core::prove_relation::<Sha>(&changed).is_err());controls.push("message".into());
        if !input.context.is_empty(){
            let mut changed=data.clone();changed[63]^=1;
            assert!(core::prove_relation::<Sha>(&changed).is_err());controls.push("context".into());
        }else{
            let mut changed=data.clone();changed[8]=1;changed.insert(63,b'x');
            assert!(core::prove_relation::<Sha>(&changed).is_err());controls.push("context".into());
        }
        assert!(core::prove_relation::<Sha>(&data[..data.len()-1]).is_err());controls.push("truncated".into());
        let mut changed=data.clone();changed.push(0);
        assert!(core::prove_relation::<Sha>(&changed).is_err());controls.push("trailing".into());
        let mut changed=data.clone();changed[9..13].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(core::prove_relation::<Sha>(&changed).is_err());controls.push("length overflow".into());
        ncontrols+=controls.len();timings.sort_by(|a,b|a.partial_cmp(b).unwrap());
        fs::write(Path::new(&dir).join(format!("{name}.journal")), &journal).unwrap();
        profiles.push(json!({"name":name,"input_sha256":hex(&Sha::digest(&data)),"journal_sha256":hex(&Sha::digest(&journal)),
            "journal_bytes":journal.len(),"message_bytes":input.message.len(),"context_bytes":input.context.len(),"signature_bytes":SIG_BYTES,
            "hash_calls":s.hash_calls,"padded_sha256_blocks":s.padded_sha256_blocks,"fors_leaves":s.fors_leaves,
            "fors_auth":s.fors_auth,"wots_chains":s.wots_chains,"wots_steps":s.wots_steps,"xmss_auth":s.xmss_auth,
            "layers":s.layers,"median_verify_ms":timings[3],"negative_controls":controls.len()}));
    }
    println!("{}",serde_json::to_string_pretty(&json!({"status":"QPROOF10_FULL_SLH_NATIVE_PASS",
       "profiles":profiles,"negative_controls":ncontrols,"proof_generated":false,
       "scope":"all FIPS 205 pure SHA2-128f signature verification computations; Q07 canonical fixture bytes; synthetic keys"})).unwrap());
}
