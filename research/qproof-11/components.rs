//! QPROOF-11: transparent Spartan-WHIR R1CS proofs of exact SLH-SHA2
//! H_msg and the first complete FORS authentication tree. NOT full SLH.
//! All statement bytes are public. Circuit shape is independent of their
//! values, and the fixed length/schedule is selected by the verifier.
use p3_field::PrimeCharacteristicRing;
use sha2::{Digest,Sha256};
use serde_json::json;
use spartan_whir::{engine::F,R1csShape,R1csWitness,SparseMatEntry,SparseMatrix,
    validate_satisfaction,canonical_r1cs_relation_digest,
    PoseidonProvingKey,PoseidonProof,QuinticExtension,
    SpartanSnarkConfig,MatrixClosingMode,SecurityConfig,SoundnessAssumption,
    recommended_quintic_whir_params};
use bincode::Options;
use std::{fs,path::Path,time::Instant,panic::{catch_unwind,AssertUnwindSafe}};

const ONE:usize=1<<29;
const ZERO:usize=ONE+1;
const PUB:usize=1<<30;
#[derive(Clone,Copy,Debug)]
struct Bit {col:usize,v:u32}
type Byte=[Bit;8];
type Word=[Bit;32];
type Term=(Bit,i64);
fn kbit(v:u32)->Bit{assert!(v<=1);Bit{col:if v==0{ZERO}else{ONE},v}}
fn kbyte(v:u8)->Byte{std::array::from_fn(|i|kbit(u32::from(v>>i&1)))}
fn kword(v:u32)->Word{std::array::from_fn(|i|kbit(v>>i&1))}
fn val(bits:&[Bit])->u64{bits.iter().enumerate().map(|(i,b)|u64::from(b.v)<<i).sum()}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn sha(x:&[u8])->[u8;32]{Sha256::digest(x).into()}
fn field(n:i64)->F{let x=F::from_u32(n.unsigned_abs().try_into().unwrap());if n<0{-x}else{x}}
struct Circuit {
    public:Vec<F>,witness:Vec<F>,mat:[Vec<SparseMatEntry<F>>;3],rows:usize,
    compressions:usize
}
impl Circuit{
    fn new(public:&[u8])->Self{
        Self{public:public.iter().map(|&v|F::from_u32(v.into())).collect(),
            witness:vec![],mat:[vec![],vec![],vec![]],rows:0,compressions:0}
    }
    fn alloc(&mut self,v:u32)->Bit{
        let col=self.witness.len();assert!(col<ONE&&v<=1);
        self.witness.push(F::from_u32(v));Bit{col,v}
    }
    fn row(&mut self,a:&[Term],b:&[Term],c:&[Term]){
        for (j,terms) in [a,b,c].iter().enumerate(){
            // Combine duplicates, including cancellations. Matrix entries
            // contain no witness-dependent coefficients or branch choices.
            let mut t:Vec<(usize,i64)>=terms.iter().filter_map(|(b,c)|
                (b.col!=ZERO&&*c!=0).then_some((b.col,*c))).collect();
            t.sort_unstable_by_key(|x|x.0);
            let mut i=0;
            while i<t.len(){
                let (col,mut s)=t[i];i+=1;
                while i<t.len()&&t[i].0==col{s+=t[i].1;i+=1;}
                if s!=0{self.mat[j].push(SparseMatEntry{row:self.rows,col,val:field(s)});}
            }
        }
        self.rows+=1;
    }
    fn linear(&mut self,t:&[Term]){self.row(t,&[(kbit(1),1)],&[]);}
    fn bit(&mut self,v:u32)->Bit{
        let o=self.alloc(v);self.row(&[(o,1)],&[(o,1),(kbit(1),-1)],&[]);o
    }
    fn public_byte(&mut self,index:usize,v:u8)->Byte{
        let bits=std::array::from_fn(|i|self.bit(u32::from(v>>i&1)));
        self.bind_byte(index,&bits);bits
    }
    fn bind_byte(&mut self,index:usize,b:&Byte){
        assert!(index<self.public.len());
        let mut t:Vec<Term>=b.iter().enumerate().map(|(i,&x)|(x,1i64<<i)).collect();
        // v is not used when emitting constraints; this is a public field wire.
        t.push((Bit{col:PUB+index,v:0},-1));self.linear(&t);
    }
    fn public_bytes(&mut self,offset:usize,v:&[u8])->Vec<Byte>{
        v.iter().enumerate().map(|(i,&x)|self.public_byte(offset+i,x)).collect()
    }
    fn xor(&mut self,a:Bit,b:Bit)->Bit{
        // For Boolean a,b: 2ab=a+b-out, hence out is Boolean.
        if a.col==ZERO{return b;}if b.col==ZERO{return a;}
        if a.col==ONE&&b.col==ONE{return kbit(0);}
        let o=self.alloc(a.v^b.v);
        self.row(&[(a,2)],&[(b,1)],&[(a,1),(b,1),(o,-1)]);o
    }
    fn mux(&mut self,s:Bit,a:Bit,b:Bit)->Bit{
        if s.col==ONE{return a;}if s.col==ZERO{return b;}
        // For Boolean s: s*(a-b)=out-b.
        let o=self.alloc(if s.v==1{a.v}else{b.v});
        self.row(&[(s,1)],&[(a,1),(b,-1)],&[(o,1),(b,-1)]);o
    }
    fn xor3(&mut self,a:&Word,b:&Word,c:&Word)->Word{
        std::array::from_fn(|i|{let x=self.xor(a[i],b[i]);self.xor(x,c[i])})
    }
    fn choose(&mut self,a:&Word,b:&Word,c:&Word)->Word{
        std::array::from_fn(|i|self.mux(a[i],b[i],c[i]))
    }
    fn maj(&mut self,a:&Word,b:&Word,c:&Word)->Word{
        std::array::from_fn(|i|{let x=self.xor(a[i],b[i]);self.mux(x,c[i],a[i])})
    }
    fn add(&mut self,words:&[Word])->Word{
        // Split into two 16-bit limbs. Each addition involves at most five
        // words, with a 3-bit carry; the entire integer equation is <2^20
        // in magnitude, far below the KoalaBear modulus. No field wrap.
        assert!((2..=5).contains(&words.len()));
        let mut carry=[kbit(0);3];let mut out=[kbit(0);32];
        for half in 0..2{
            let off=16*half;
            let total=words.iter().map(|w|val(&w[off..off+16])).sum::<u64>()+val(&carry);
            let bits:[Bit;16]=std::array::from_fn(|i|self.bit((total>>i&1) as u32));
            let next:[Bit;3]=std::array::from_fn(|i|self.bit((total>>(16+i)&1) as u32));
            let mut terms=Vec::with_capacity(words.len()*16+22);
            for w in words{for i in 0..16{terms.push((w[off+i],1i64<<i));}}
            for i in 0..3{terms.push((carry[i],1i64<<i));terms.push((next[i],-(1i64<<(16+i))));}
            for i in 0..16{terms.push((bits[i],-(1i64<<i)));}
            self.linear(&terms);
            out[off..off+16].copy_from_slice(&bits);carry=next;
        }
        out
    }
    fn finish(self)->(R1csShape<F>,R1csWitness<F>,Vec<F>,usize){
        let n=self.witness.len();let io=self.public.len();let rows=self.rows;
        let [a,b,c]=self.mat.map(|mut entries|{
            for e in &mut entries{
                e.col=if e.col==ONE{n}else if e.col>=PUB{n+1+e.col-PUB}else{e.col};
            }
            SparseMatrix{num_rows:rows,num_cols:n+1+io,entries}
        });
        (R1csShape{num_cons:rows,num_vars:n,num_io:io,a,b,c},
            R1csWitness{w:self.witness},self.public,self.compressions)
    }
}
fn ror(x:&Word,n:usize)->Word{std::array::from_fn(|i|x[(i+n)%32])}
fn shr(x:&Word,n:usize)->Word{std::array::from_fn(|i|if i+n<32{x[i+n]}else{kbit(0)})}
const IV:[u32;8]=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
const K:[u32;64]=[
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
fn beword(b:&[Byte])->Word{
    assert_eq!(b.len(),4);std::array::from_fn(|i|b[3-i/8][i%8])
}
fn to_bytes(w:&[Word;8])->Vec<Byte>{
    w.iter().flat_map(|w|(0..4).rev().map(move |j|std::array::from_fn(|i|w[8*j+i]))).collect()
}
fn compress(c:&mut Circuit,initial:[Word;8],block:&[Byte])->[Word;8]{
    assert_eq!(block.len(),64);c.compressions+=1;
    let mut w:Vec<Word>=block.chunks_exact(4).map(beword).collect();
    for i in 16..64{
        let x=w[i-15];let y=w[i-2];
        let a=c.xor3(&ror(&x,7),&ror(&x,18),&shr(&x,3));
        let b=c.xor3(&ror(&y,17),&ror(&y,19),&shr(&y,10));
        w.push(c.add(&[w[i-16],a,w[i-7],b]));
    }
    let [mut a,mut b,mut d0,mut d,mut e,mut f,mut g,mut h]=initial;
    for i in 0..64{
        let s1=c.xor3(&ror(&e,6),&ror(&e,11),&ror(&e,25));
        let ch=c.choose(&e,&f,&g);
        let t1=c.add(&[h,s1,ch,kword(K[i]),w[i]]);
        let s0=c.xor3(&ror(&a,2),&ror(&a,13),&ror(&a,22));
        let maj=c.maj(&a,&b,&d0);
        let na=c.add(&[t1,s0,maj]);let ne=c.add(&[d,t1]);
        h=g;g=f;f=e;e=ne;d=d0;d0=b;b=a;a=na;
    }
    let last=[a,b,d0,d,e,f,g,h];
    std::array::from_fn(|i|c.add(&[initial[i],last[i]]))
}
fn hash(c:&mut Circuit,mut bytes:Vec<Byte>)->Vec<Byte>{
    let len=bytes.len();bytes.push(kbyte(0x80));
    while bytes.len()%64!=56{bytes.push(kbyte(0));}
    bytes.extend(((len as u64)*8).to_be_bytes().into_iter().map(kbyte));
    let mut state=IV.map(kword);
    for block in bytes.chunks_exact(64){state=compress(c,state,block);}
    to_bytes(&state)
}
fn tweak(c:&mut Circuit,mid:[Word;8],addr:&[Byte],input:&[Byte])->Vec<Byte>{
    assert_eq!(addr.len(),22);
    let len=64+addr.len()+input.len();
    let mut b=addr.to_vec();b.extend_from_slice(input);b.push(kbyte(0x80));
    assert!(b.len()<=56);b.resize(56,kbyte(0));
    b.extend(((len as u64)*8).to_be_bytes().into_iter().map(kbyte));
    to_bytes(&compress(c,mid,&b))[..16].to_vec()
}
struct Fixture{r:Vec<u8>,pk:Vec<u8>,ctx:Vec<u8>,msg:Vec<u8>,path:Vec<u8>}
fn parse(x:&[u8])->Fixture{
    assert_eq!(&x[..8],b"QPVMSIG1");
    let n=x[8] as usize;let m=u32::from_be_bytes(x[9..13].try_into().unwrap()) as usize;
    assert_eq!((n,m),(31,924));assert_eq!(x.len(),63+n+m+17088);
    assert_eq!(&x[13..31],&[0x30,0x30,0x30,0x0b,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x03,0x15,0x03,0x21,0x00]);
    let sig=&x[63+n+m..];
    Fixture{r:sig[..16].to_vec(),pk:x[31..63].to_vec(),ctx:x[63..63+n].to_vec(),
        msg:x[63+n..63+n+m].to_vec(),path:sig[16..128].to_vec()}
}
// Native independent reference; both values are later constrained by the R1CS.
fn hmsg_ref(f:&Fixture)->Vec<u8>{
    let mut b=f.r.clone();b.extend(&f.pk);b.extend([0,f.ctx.len() as u8]);
    b.extend(&f.ctx);b.extend(&f.msg);
    let inner=sha(&b);let mut digest=vec![];
    for i in 0..2u32{
        let mut b=f.r.clone();b.extend(&f.pk[..16]);b.extend(inner);b.extend(i.to_be_bytes());
        digest.extend(sha(&b));
    }
    digest.truncate(34);digest
}
fn addr_ref(d:&[u8],height:u8,index:u8)->Vec<u8>{
    let mut a=vec![0];let mut tree=d[25..33].to_vec();tree[0]&=127;
    a.extend(tree);a.push(3);a.extend([0,0,0,d[33]&7]);
    a.extend([0,0,0,height]);a.extend([0,0,0,index]);a
}
fn fors_ref(f:&Fixture,d:&[u8])->Vec<u8>{
    let mut prefix=f.pk[..16].to_vec();prefix.resize(64,0);
    let tweak=|a:&[u8],v:&[u8]|{let mut b=prefix.clone();b.extend(a);b.extend(v);sha(&b)[..16].to_vec()};
    let mut i=d[0]>>2;let mut node=tweak(&addr_ref(d,0,i),&f.path[..16]);
    for h in 1..=6 {
        let s=&f.path[16*h..16*(h+1)];
        let mut v=vec![];
        if i&1==1{v.extend(s);v.extend(&node);}else{v.extend(&node);v.extend(s);}
        i>>=1;node=tweak(&addr_ref(d,h as u8,i),&v);
    }
    node
}
fn hmsg_circuit(public:&[u8],cl:usize,ml:usize)->Circuit{
    assert_eq!(public.len(),48+cl+ml+34);
    let mut c=Circuit::new(public);
    let bits=c.public_bytes(0,&public[..48+cl+ml]);
    let mut b=bits[..48].to_vec();b.extend([kbyte(0),kbyte(cl as u8)]);b.extend(&bits[48..]);
    let inner=hash(&mut c,b);let mut digest=vec![];
    for i in 0..2u32{
        let mut b=bits[..32].to_vec();b.extend(&inner);b.extend(i.to_be_bytes().map(kbyte));
        digest.extend(hash(&mut c,b));
    }
    for (i,x) in digest[..34].iter().enumerate(){c.bind_byte(48+cl+ml+i,x);}
    c
}
fn fors_addr(d:&[Byte],height:usize)->Vec<Byte>{
    let mut a=vec![kbyte(0)];
    let mut tree=d[25..33].to_vec();tree[0][7]=kbit(0);a.extend(tree);a.push(kbyte(3));
    let mut leaf=d[33];leaf[3..].fill(kbit(0));
    a.extend([kbyte(0),kbyte(0),kbyte(0),leaf]);
    a.extend([kbyte(0),kbyte(0),kbyte(0),kbyte(height as u8)]);
    let index:Byte=std::array::from_fn(|i|if i+height<6{d[0][i+height+2]}else{kbit(0)});
    a.extend([kbyte(0),kbyte(0),kbyte(0),index]);
    assert_eq!(a.len(),22);a
}
fn fors_circuit(public:&[u8])->Circuit{
    assert_eq!(public.len(),16+34+112+16);
    let mut c=Circuit::new(public);
    let b=c.public_bytes(0,&public[..162]);
    let mut prefix=b[..16].to_vec();prefix.resize(64,kbyte(0));
    let mid=compress(&mut c,IV.map(kword),&prefix);
    let d=&b[16..50];let p=&b[50..162];
    let mut node=tweak(&mut c,mid,&fors_addr(d,0),&p[..16]);
    for h in 1..=6{
        let s=&p[h*16..(h+1)*16];let right=d[0][h+1];
        let mut v=Vec::with_capacity(32);
        for i in 0..16{v.push(std::array::from_fn(|j|c.mux(right,s[i][j],node[i][j])));}
        for i in 0..16{v.push(std::array::from_fn(|j|c.mux(right,node[i][j],s[i][j])));}
        node=tweak(&mut c,mid,&fors_addr(d,h),&v);
    }
    for (i,b) in node.iter().enumerate(){c.bind_byte(162+i,b);}
    c
}
type Proof=PoseidonProof<QuinticExtension>;
fn decode(b:&[u8])->Result<Proof,Box<bincode::ErrorKind>>{
    bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes().with_limit(64*1024*1024).deserialize(b)
}
fn profile(label:&str,c:Circuit,pub_bytes:&[u8],changes:&[(usize,&str)],out:&Path)->serde_json::Value{
    let start=Instant::now();let(shape,witness,public,blocks)=c.finish();
    let counts=(shape.num_cons,shape.num_vars,shape.num_io);
    let nnz=shape.a.entries.len()+shape.b.entries.len()+shape.c.entries.len();
    assert_eq!(public.len(),pub_bytes.len());
    validate_satisfaction(&shape,&witness,&public).expect("SHA circuit unsatisfied");
    // Negative witness control: changing public values while keeping all
    // private values fixed must violate the actual R1CS.
    let mut negatives=Vec::new();
    for &(i,name) in changes{
        let mut wrong=public.clone();wrong[i]=F::from_u32(u32::from(pub_bytes[i]^1));
        assert!(validate_satisfaction(&shape,&witness,&wrong).is_err(),"{label}/{name}: unconstrained public byte");
        negatives.push(name.to_string());
    }
    let padded=shape.pad_regular().unwrap();
    let digest=canonical_r1cs_relation_digest(&padded,counts.0,counts.1,counts.2).unwrap();
    let nv=padded.num_vars.ilog2() as usize;drop(padded);
    let config=SpartanSnarkConfig{
        matrix_closing:MatrixClosingMode::DirectSparse,
        security:SecurityConfig{security_level_bits:116,merkle_security_bits:116,soundness_assumption:SoundnessAssumption::JohnsonBound},
        whir_params:recommended_quintic_whir_params(nv),spark_whir_params:None,
    };
    let pre_ms=start.elapsed().as_secs_f64()*1000.;
    eprintln!("{label}: {} rows {} witness {} public {} SHA compressions",counts.0,counts.1,counts.2,blocks);
    let start=Instant::now();
    let(pk,vk)=PoseidonProvingKey::<QuinticExtension>::setup(shape,config).expect("WHIR setup");
    let setup_ms=start.elapsed().as_secs_f64()*1000.;
    let vk_bytes=bincode::serialized_size(&vk).unwrap();
    let start=Instant::now();
    let proof=pk.prove(witness,public.clone()).expect("WHIR proof");
    let prove_ms=start.elapsed().as_secs_f64()*1000.;
    drop(pk);
    let bytes=bincode::serialize(&proof).unwrap();assert!(bytes.len()<=64*1024*1024);drop(proof);
    let proof=decode(&bytes).unwrap();
    let mut ver=vec![];
    for _ in 0..3{let t=Instant::now();vk.verify(&public,&proof).expect("WHIR verification");ver.push(t.elapsed().as_secs_f64()*1000.);}
    ver.sort_by(|a,b|a.partial_cmp(b).unwrap());
    // Test receiver binding AND rebind the embedded instance to a wrong
    // expected value. This second test reaches the actual proof verifier.
    for &(i,name) in changes {
        let mut wrong=public.clone();wrong[i]=F::from_u32(u32::from(pub_bytes[i]^1));
        assert!(vk.verify(&wrong,&proof).is_err(),"{label}/{name}: wrong statement");
        let mut altered=decode(&bytes).unwrap();altered.instance.public_inputs=wrong.clone();
        assert!(vk.verify(&wrong,&altered).is_err(),"{label}/{name}: transcript rebinding");
    }
    assert!(decode(&bytes[..bytes.len()-1]).is_err());
    let mut trailing=bytes.clone();trailing.push(0);assert!(decode(&trailing).is_err());
    let mut corrupt=bytes.clone();let i=corrupt.len()/2;corrupt[i]^=1;
    let accepted=catch_unwind(AssertUnwindSafe(||decode(&corrupt).ok().is_some_and(|p|vk.verify(&public,&p).is_ok()))).unwrap_or(false);
    assert!(!accepted,"corrupted proof accepted");
    fs::write(out.join(format!("{label}.proof.bin")),&bytes).unwrap();
    fs::write(out.join(format!("{label}.public.bin")),pub_bytes).unwrap();
    json!({"status":"PASS","label":label,"constraints":counts.0,"witness_variables":counts.1,
        "public_field_elements":counts.2,"public_raw_bytes":pub_bytes.len(),"matrix_nonzeros":nnz,
        "sha256_compressions":blocks,"relation_sha256":hex(&digest),"proof_bytes":bytes.len(),
        "proof_sha256":hex(&sha(&bytes)),"public_sha256":hex(&sha(pub_bytes)),"verifying_key_serialized_bytes":vk_bytes,
        "precheck_ms":pre_ms,"setup_ms":setup_ms,"prove_ms":prove_ms,"median_verify_ms":ver[1],
        "changed_public_fields":negatives,"constraint_mutations_rejected":changes.len(),
        "proof_statement_mutations_rejected":2*changes.len(),"malformed_proofs_rejected":3,
        "security_config_classical_target_bits":116,"pq_soundness_certified":false,"zero_knowledge":false})
}
fn main(){
    let args:Vec<String>=std::env::args().collect();assert_eq!(args.len(),4);
    let data=fs::read(&args[1]).unwrap();let f=parse(&data);let out=Path::new(&args[2]);fs::create_dir_all(out).unwrap();
    let digest=hmsg_ref(&f);let root=fors_ref(&f,&digest);
    let mut h=f.r.clone();h.extend(&f.pk);h.extend(&f.ctx);h.extend(&f.msg);h.extend(&digest);
    let mut p=f.pk[..16].to_vec();p.extend(&digest);p.extend(&f.path);p.extend(&root);
    let label=args[3].as_str();
    // Two statements are derived from exactly the same Q10 signature frame;
    // public opening checks couple seed and digest without trusting a host bit.
    assert_eq!(&h[16..32],&p[..16]);assert_eq!(&h[h.len()-34..],&p[16..50]);
    let v=match label{
        "fors"=>profile("fors",fors_circuit(&p),&p,&[(0,"seed"),(16,"FORS index"),(41,"tree"),(49,"keypair"),(50,"secret element"),(161,"last sibling"),(162,"root")],out),
        "hmsg"=>profile("hmsg",hmsg_circuit(&h,f.ctx.len(),f.msg.len()),&h,&[(0,"R"),(16,"seed"),(32,"public root"),(48,"context"),(48+f.ctx.len(),"message"),(h.len()-1,"digest")],out),
        _=>panic!("choose fors or hmsg"),
    };
    println!("{}",serde_json::to_string_pretty(&json!({"status":"QPROOF11_COMPONENT_SNARK_PASS","profile":v,
        "fixture_sha256":hex(&sha(&data)),"hmsg":hex(&digest),"first_fors_root":hex(&root),
        "backend":"ethereum/spartan-whir@14d6da4211eda59e65cfd0af5e2dcd89d523edc3",
        "full_signature_proof":false,"full_custody_proof":false})).unwrap());
}
