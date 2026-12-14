//! Independent verification of the pure FIPS 205 SLH-DSA-SHA2-128f variant.
//! No signing or secret material. The hash provider is selected at compile time.
//! Verify all 33 FORS trees, 22 XMSS layers, WOTS+ chains, and all path nodes.
//! The public statement binds EXACT message/context bytes; canonical QproofVM
//! JSON semantics must be established by the calling verifier.
pub const SIG_BYTES:usize=17088;
pub const MAX_MESSAGE:usize=65536;
pub const DER_PREFIX:[u8;18]=[0x30,0x30,0x30,0x0b,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x03,0x15,0x03,0x21,0x00];
const N:usize=16;
const K:usize=33;
const A:usize=6;
const D:usize=22;
const HP:usize=3;
const WLEN:usize=35;
type Node=[u8;N];
pub trait Hash256 {fn digest(bytes:&[u8])->[u8;32];}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct Stats {
    pub hash_calls:u64,pub padded_sha256_blocks:u64,pub fors_leaves:u64,
    pub fors_auth:u64,pub wots_chains:u64,pub wots_steps:u64,pub xmss_auth:u64,pub layers:u64,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Error {Encoding,Length,Root}
impl Stats {
    fn hash<H:Hash256>(&mut self,x:&[u8])->[u8;32] {
        self.hash_calls+=1;
        self.padded_sha256_blocks+=((x.len()+9+63)/64) as u64;
        H::digest(x)
    }
}
fn addr(layer:u8,tree:u64,kind:u8,keypair:u32,word1:u32,word2:u32)->[u8;22]{
    let mut a=[0;22];a[0]=layer;a[1..9].copy_from_slice(&tree.to_be_bytes());a[9]=kind;
    a[10..14].copy_from_slice(&keypair.to_be_bytes());
    a[14..18].copy_from_slice(&word1.to_be_bytes());a[18..22].copy_from_slice(&word2.to_be_bytes());a
}
fn tweak<H:Hash256>(stats:&mut Stats,seed:&Node,address:&[u8;22],msg:&[u8])->Node{
    // Largest T_l input is 35 n-byte WOTS public-chain values.
    let mut buf=[0u8;64+22+WLEN*N];
    buf[..N].copy_from_slice(seed);
    buf[64..86].copy_from_slice(address);
    buf[86..86+msg.len()].copy_from_slice(msg);
    stats.hash::<H>(&buf[..86+msg.len()])[..N].try_into().unwrap()
}
fn parent<H:Hash256>(stats:&mut Stats,seed:&Node,address:&[u8;22],node:&Node,sibling:&Node,right:bool)->Node{
    let mut b=[0;2*N];
    if right {b[..N].copy_from_slice(sibling);b[N..].copy_from_slice(node);}
    else {b[..N].copy_from_slice(node);b[N..].copy_from_slice(sibling);}
    tweak::<H>(stats,seed,address,&b)
}
struct Cursor<'a>{sig:&'a[u8],at:usize}
impl Cursor<'_> {
    fn node(&mut self)->Node{
        let n=self.sig[self.at..self.at+N].try_into().unwrap();self.at+=N;n
    }
}
// FIPS 205 base_2b: big-endian, most-significant-bit-first digits.
fn digit(bytes:&[u8],start:usize,width:usize)->u32{
    let mut out=0u32;
    for k in start..start+width {out=(out<<1)|u32::from((bytes[k/8]>>(7-k%8))&1);}
    out
}
fn wots_digits(msg:&Node)->[u32;WLEN]{
    let mut d=[0u32;WLEN];let mut c=0;
    for i in 0..32 {d[i]=digit(msg,4*i,4);c+=15-d[i];}
    // len2=3: 12-bit checksum, left-aligned in the 16-bit representation.
    d[32]=(c>>8)&15;d[33]=(c>>4)&15;d[34]=c&15;d
}
pub fn verify<H:Hash256>(pk:&[u8],message:&[u8],context:&[u8],sig:&[u8])->Result<Stats,Error>{
    if pk.len()!=32||sig.len()!=SIG_BYTES||message.len()>MAX_MESSAGE||context.len()>255{return Err(Error::Length);}
    let seed:Node=pk[..N].try_into().unwrap();
    let root:Node=pk[N..].try_into().unwrap();
    let mut stats=Stats::default();
    let mut cursor=Cursor{sig,at:0};
    let r=cursor.node();
    // Pure mode M' = 0x00 || len(ctx) || ctx || M.
    // H_msg = MGF1-SHA256(R||PK.seed||SHA256(R||PK.seed||PK.root||M'),34).
    let mut b=Vec::with_capacity(50+context.len()+message.len());
    b.extend_from_slice(&r);b.extend_from_slice(&seed);b.extend_from_slice(&root);
    b.extend_from_slice(&[0,context.len() as u8]);b.extend_from_slice(context);b.extend_from_slice(message);
    let inner=stats.hash::<H>(&b);
    let mut mgf=[0u8;68];mgf[..16].copy_from_slice(&r);mgf[16..32].copy_from_slice(&seed);
    mgf[32..64].copy_from_slice(&inner);
    let mut digest=[0u8;34];
    for i in 0..2u32{
        mgf[64..].copy_from_slice(&i.to_be_bytes());
        let h=stats.hash::<H>(&mgf);let j=i as usize*32;
        let len=(34-j).min(32);digest[j..j+len].copy_from_slice(&h[..len]);
    }
    let mut tree=u64::from_be_bytes(digest[25..33].try_into().unwrap()) & ((1u64<<63)-1);
    let mut leaf=u32::from(digest[33]&7);
    // FORS secret elements and six auth nodes per tree. Address tree index
    // includes the tree's offset; final FORS_ROOTS compresses all 33 roots.
    let mut roots=[0u8;K*N];
    for i in 0..K {
        let index=digit(&digest[..25],i*A,A);
        let mut absolute=(i as u32)*(1u32<<A)+index;
        let sk=cursor.node();
        let mut node=tweak::<H>(&mut stats,&seed,&addr(0,tree,3,leaf,0,absolute),&sk);
        stats.fors_leaves+=1;
        for height in 1..=A {
            let sibling=cursor.node();let right=absolute&1!=0;absolute>>=1;
            node=parent::<H>(&mut stats,&seed,&addr(0,tree,3,leaf,height as u32,absolute),&node,&sibling,right);
            stats.fors_auth+=1;
        }
        roots[i*N..(i+1)*N].copy_from_slice(&node);
    }
    let mut node=tweak::<H>(&mut stats,&seed,&addr(0,tree,4,leaf,0,0),&roots);
    // Every XMSS layer authenticates the previous root using a complete WOTS+
    // public-key recovery followed by its three authentication siblings.
    for layer in 0..D {
        let digits=wots_digits(&node);
        let mut wots_pk=[0u8;WLEN*N];
        for (chain,&start) in digits.iter().enumerate(){
            let mut x=cursor.node();
            for step in start..15 {
                x=tweak::<H>(&mut stats,&seed,&addr(layer as u8,tree,0,leaf,chain as u32,step),&x);
                stats.wots_steps+=1;
            }
            stats.wots_chains+=1;wots_pk[chain*N..(chain+1)*N].copy_from_slice(&x);
        }
        node=tweak::<H>(&mut stats,&seed,&addr(layer as u8,tree,1,leaf,0,0),&wots_pk);
        let mut index=leaf;
        for height in 1..=HP {
            let sibling=cursor.node();let right=index&1!=0;index>>=1;
            node=parent::<H>(&mut stats,&seed,&addr(layer as u8,tree,2,0,height as u32,index),&node,&sibling,right);
            stats.xmss_auth+=1;
        }
        stats.layers+=1;leaf=(tree&7) as u32;tree>>=HP;
    }
    if cursor.at!=sig.len()||tree!=0||leaf!=0{return Err(Error::Length);}
    if node!=root{return Err(Error::Root);}
    Ok(stats)
}
pub struct Input<'a>{pub der:&'a[u8],pub context:&'a[u8],pub message:&'a[u8],pub sig:&'a[u8]}
pub fn parse(bytes:&[u8])->Result<Input<'_>,Error>{
    // MAGIC, ctx length u8, message length u32 BE, fixed DER, ctx, M, SIG.
    if bytes.len()<13+50+SIG_BYTES||&bytes[..8]!=b"QPVMSIG1"{return Err(Error::Encoding);}
    let c=bytes[8] as usize;let m=u32::from_be_bytes(bytes[9..13].try_into().unwrap()) as usize;
    if m>MAX_MESSAGE||bytes.len()!=13+50+c+m+SIG_BYTES{return Err(Error::Length);}
    let der=&bytes[13..63];if der[..18]!=DER_PREFIX{return Err(Error::Encoding);}
    Ok(Input{der,context:&bytes[63..63+c],message:&bytes[63+c..63+c+m],sig:&bytes[63+c+m..]})
}
pub fn statement<H:Hash256>(i:&Input<'_>)->Vec<u8>{
    // Journal is the exact signed bytes, key, context and an explicit
    // SHA256 commitment to the signature. No public result bit from host.
    // Signature commitment is experimental; no PQ collision bound asserted.
    let mut v=Vec::with_capacity(13+50+i.context.len()+i.message.len()+32);
    v.extend_from_slice(b"QPVMSPJ1");v.push(i.context.len() as u8);
    v.extend_from_slice(&(i.message.len() as u32).to_be_bytes());
    v.extend_from_slice(i.der);v.extend_from_slice(i.context);v.extend_from_slice(i.message);
    v.extend_from_slice(&H::digest(i.sig));v
}
pub fn prove_relation<H:Hash256>(input:&[u8])->Result<(Vec<u8>,Stats),Error>{
    let i=parse(input)?;let stats=verify::<H>(&i.der[18..],i.message,i.context,i.sig)?;
    Ok((statement::<H>(&i),stats))
}
