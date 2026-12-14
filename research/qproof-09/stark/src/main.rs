//! A STARK of the ordered allocation subrelation, NOT the custody verifier.
//! The public instance supplies all output capacities and a linear frontier
//! topology. Cryptography, outpoints, chain facts and conflicts are external.
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha384};
use std::{fs, panic::{catch_unwind, AssertUnwindSafe}, time::Instant};
use winterfell::{
    crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree},
    math::{fields::f128::BaseElement as B, FieldElement, ToElements},
    matrix::ColMatrix, AcceptableOptions, Air, AirContext, Assertion, AuxRandElements,
    BatchingMethod, CompositionPoly, CompositionPolyTrace, ConstraintCompositionCoefficients,
    DefaultConstraintCommitment, DefaultConstraintEvaluator, DefaultTraceLde, EvaluationFrame,
    FieldExtension, PartitionOptions, Proof, ProofOptions, Prover, StarkDomain,
    TraceInfo, TracePolyTable, TraceTable, TransitionConstraintDegree,
};
type H = Blake3_256<B>;
const MONEY:u64=2_100_000_000_000_000;
const BITS:usize=51;
const S:usize=0; const V:usize=1; const Y:usize=2;
const R:usize=3; const D:usize=4; const A:usize=5;
const F:usize=6; const BURN:usize=7; const WIDTH:usize=8+3*BITS;
const NC:usize=9+3*BITS;
fn f(x:u64)->B {B::new(x as u128)}
fn checked_sum(xs:&[u64])->Option<u64>{
    let mut s=0u64;
    for &x in xs { if x>MONEY{return None;} s=s.checked_add(x)?; }
    (s<=MONEY).then_some(s)
}
#[derive(Clone,Debug,Serialize,Deserialize)]
struct Instance {
    // Opaque receiver-selected label. Included in the Fiat-Shamir public input,
    // not verified as a chain/custody digest by this relation.
    context: [u64;6],
    initial_values: Vec<u64>,
    initial_standing: Vec<u64>,
    outputs: Vec<Vec<u64>>,
    final_allocations: Vec<u64>,
    total_burn: u64,
}
impl Instance {
    fn valid(&self)->bool {
        if self.outputs.is_empty() || self.outputs.len()>256 ||
            self.initial_values.is_empty() || self.initial_values.len()>64 ||
            self.initial_standing.len()!=self.initial_values.len() ||
            self.initial_standing.iter().zip(&self.initial_values).any(|(s,v)|s>v) ||
            checked_sum(&self.initial_standing).is_none() ||
            self.total_burn>MONEY {return false;}
        let Some(mut total)=checked_sum(&self.initial_values) else {return false};
        for out in &self.outputs {
            if out.is_empty() || out.len()>8 {return false;}
            let Some(next)=checked_sum(out) else {return false};
            if next>total {return false;}
            total=next;
        }
        let last=self.outputs.last().unwrap();
        self.final_allocations.len()==last.len() &&
            checked_sum(&self.final_allocations).is_some() &&
            self.final_allocations.iter().zip(last).all(|(s,v)|s<=v)
    }
    fn real_rows(&self)->usize {self.outputs.iter().map(Vec::len).sum()}
    fn len(&self)->usize {(self.real_rows()+1).next_power_of_two().max(8)}
    fn rows(&self)->Vec<(u64,u64)> {
        let mut rows=vec![];
        for out in &self.outputs {
            for (i,&v) in out.iter().enumerate() {rows.push((v,(i+1==out.len()) as u64));}
        }
        // Padding rows are one-output identity stages. They cannot change the
        // bound public endpoint at real_rows, and are still constrained.
        rows.resize(self.len(),(MONEY,1)); rows
    }
    fn start(&self)->u64 {checked_sum(&self.initial_standing).unwrap()}
}
impl ToElements<B> for Instance {
    fn to_elements(&self)->Vec<B>{
        let mut v=vec![f(0x5150564d09),f(1)];
        v.extend(self.context.iter().copied().map(f));
        v.push(f(self.initial_values.len() as u64));
        v.extend(self.initial_values.iter().copied().map(f));
        v.extend(self.initial_standing.iter().copied().map(f));
        v.push(f(self.outputs.len() as u64));
        for out in &self.outputs {v.push(f(out.len() as u64));v.extend(out.iter().copied().map(f));}
        v.push(f(self.final_allocations.len() as u64));
        v.extend(self.final_allocations.iter().copied().map(f)); v.push(f(self.total_burn)); v
    }
}
fn direct(p:&Instance)->(Vec<Vec<u64>>,u64) {
    let mut s=p.start();let mut burn=0;let mut rows=vec![];
    for out in &p.outputs {
        let mut left=s; let mut grant=vec![];
        for &v in out {let a=left.min(v);left-=a;grant.push(a);}
        burn+=left;s=grant.iter().sum();rows.push(grant);
    }
    (rows,burn)
}
fn build_trace(p:&Instance)->TraceTable<B>{
    assert!(p.valid());
    let mut t=TraceTable::new(WIDTH,p.len());
    let(mut s,mut a,mut burned)=(p.start(),0u64,0u64);
    for (i,(v,end)) in p.rows().into_iter().enumerate() {
        let y=s.min(v);let r=s-y;let d=v-y;
        let vals=[s,v,y,r,d,a,end,burned];
        for (j,x) in vals.into_iter().enumerate(){t.set(j,i,f(x));}
        for (group,x) in [y,r,d].into_iter().enumerate(){
            for bit in 0..BITS {t.set(8+group*BITS+bit,i,f((x>>bit)&1));}
        }
        if end==1{s=a+y;a=0;burned+=r;}else{s=r;a+=y;}
    }
    t
}
struct AllocationAir {context:AirContext<B>,p:Instance}
impl Air for AllocationAir {
    type BaseField=B; type PublicInputs=Instance;
    fn new(t:TraceInfo,p:Instance,options:ProofOptions)->Self{
        assert!(p.valid() && t.width()==WIDTH && t.length()==p.len() && !t.is_multi_segment());
        let mut degrees=vec![TransitionConstraintDegree::new(1);NC];
        // r*d=0, flag-controlled state updates, bit boolean constraints.
        for i in [2usize,3,4,5] {degrees[i]=TransitionConstraintDegree::new(2);}
        for i in 9..NC {degrees[i]=TransitionConstraintDegree::new(2);}
        let assertions=2*p.len()+5+p.final_allocations.len();
        Self{context:AirContext::new(t,degrees,assertions,options),p}
    }
    fn evaluate_transition<E:FieldElement+From<B>>(&self,frame:&EvaluationFrame<E>,_:&[E],r:&mut[E]){
        let c=frame.current();let n=frame.next();let end=c[F];
        r[0]=c[S]-c[Y]-c[R];
        r[1]=c[V]-c[Y]-c[D];
        r[2]=c[R]*c[D];
        r[3]=n[S]-(E::ONE-end)*c[R]-end*(c[A]+c[Y]);
        r[4]=n[A]-(E::ONE-end)*(c[A]+c[Y]);
        r[5]=n[BURN]-c[BURN]-end*c[R];
        for (group,col) in [Y,R,D].into_iter().enumerate(){
            let mut value=E::ZERO;
            for bit in 0..BITS {
                let k=group*BITS+bit;let x=c[8+k];
                value+=x*E::from(f(1u64<<bit));
                r[9+k]=x*(x-E::ONE);
            }
            r[6+group]=c[col]-value;
        }
    }
    fn get_assertions(&self)->Vec<Assertion<B>>{
        let p=&self.p;let m=p.real_rows();
        let mut a=vec![Assertion::single(S,0,f(p.start())),Assertion::single(A,0,B::ZERO),
            Assertion::single(BURN,0,B::ZERO),Assertion::single(BURN,m,f(p.total_burn)),
            Assertion::single(S,m,f(p.final_allocations.iter().sum()))];
        for (i,(v,end)) in p.rows().into_iter().enumerate(){
            a.push(Assertion::single(V,i,f(v)));
            a.push(Assertion::single(F,i,f(end)));
        }
        let begin=m-p.final_allocations.len();
        for (i,&v) in p.final_allocations.iter().enumerate(){a.push(Assertion::single(Y,begin+i,f(v)));}
        a
    }
    fn context(&self)->&AirContext<B>{&self.context}
}
struct AllocationProver {options:ProofOptions,p:Instance}
impl Prover for AllocationProver {
    type BaseField=B;type Air=AllocationAir;type Trace=TraceTable<B>;
    type HashFn=H;type VC=MerkleTree<H>;type RandomCoin=DefaultRandomCoin<H>;
    type TraceLde<E:FieldElement<BaseField=B>>=DefaultTraceLde<E,H,Self::VC>;
    type ConstraintCommitment<E:FieldElement<BaseField=B>>=DefaultConstraintCommitment<E,H,Self::VC>;
    type ConstraintEvaluator<'a,E:FieldElement<BaseField=B>>=DefaultConstraintEvaluator<'a,Self::Air,E>;
    fn get_pub_inputs(&self,_:&Self::Trace)->Instance{self.p.clone()}
    fn options(&self)->&ProofOptions{&self.options}
    fn new_trace_lde<E:FieldElement<BaseField=B>>(&self,i:&TraceInfo,m:&ColMatrix<B>,d:&StarkDomain<B>,p:PartitionOptions)->(Self::TraceLde<E>,TracePolyTable<E>){
        DefaultTraceLde::new(i,m,d,p)
    }
    fn build_constraint_commitment<E:FieldElement<BaseField=B>>(&self,t:CompositionPolyTrace<E>,n:usize,d:&StarkDomain<B>,p:PartitionOptions)->(Self::ConstraintCommitment<E>,CompositionPoly<E>){
        DefaultConstraintCommitment::new(t,n,d,p)
    }
    fn new_evaluator<'a,E:FieldElement<BaseField=B>>(&self,a:&'a Self::Air,r:Option<AuxRandElements<E>>,c:ConstraintCompositionCoefficients<E>)->Self::ConstraintEvaluator<'a,E>{
        DefaultConstraintEvaluator::new(a,r,c)
    }
}
fn options()->ProofOptions{
    // Fixed experimental parameters. Classical library estimate, no quantum
    // security certification. The wrapper accepts precisely this set.
    ProofOptions::new(32,8,0,FieldExtension::None,8,31,BatchingMethod::Linear,BatchingMethod::Linear)
}
fn verify_bytes(p:&Instance,bytes:&[u8])->bool{
    if !p.valid() || bytes.len()>4*1024*1024 || bytes.is_empty(){return false;}
    // Research-only bounded buffer wrapper. Catch malformed proof panics; not
    // a fully hardened untrusted deserializer or production fault taxonomy.
    catch_unwind(AssertUnwindSafe(||{
        let Ok(proof)=Proof::from_bytes(bytes) else {return false};
        if proof.to_bytes()!=bytes || proof.trace_info().width()!=WIDTH ||
            proof.trace_info().length()!=p.len() || proof.trace_info().is_multi_segment() ||
            !proof.trace_info().meta().is_empty(){return false;}
        winterfell::verify::<AllocationAir,H,DefaultRandomCoin<H>,MerkleTree<H>>(
            proof,p.clone(),&AcceptableOptions::OptionSet(vec![options()])).is_ok()
    })).unwrap_or(false)
}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn synthetic(depth:usize,split:bool)->Instance{
    let mut p=Instance{context:[depth as u64,split as u64,0,0,0,0],
        initial_values:vec![100000,100000,50000],initial_standing:vec![100000,100000,0],
        outputs:vec![],final_allocations:vec![],total_burn:0};
    let mut value=250000;
    for i in 0..depth {
        let fee=if i==0 {5000} else if i==1 {46000} else {10};
        value-=fee;
        let out=if split&&i%2==0{vec![value/3,value-value/3]}else{vec![value]};
        p.outputs.push(out);
    }
    let(a,b)=direct(&p);p.final_allocations=a.last().unwrap().clone();p.total_burn=b;p
}
fn lower_bound(p:&Instance)->(usize,usize){
    // Q07-like explicit signature count with distinct positive owners and
    // one root/zero attestation per initial input. Hypothetical only.
    let(a,_)=direct(p);
    let mut keys=p.initial_standing.iter().filter(|&&s|s>0).count();
    let mut occurrences=p.initial_values.len();
    for row in a {
        let next=row.iter().filter(|&&s|s>0).count();
        occurrences+=keys+next; keys=next;
    }
    (occurrences,occurrences*17088)
}
fn profile(label:&str,p:&Instance)->serde_json::Value{
    assert!(p.valid());
    let(direct_rows,direct_burn)=direct(p);
    assert_eq!(p.final_allocations,*direct_rows.last().unwrap());assert_eq!(p.total_burn,direct_burn);
    let start=Instant::now();let trace=build_trace(p);let trace_us=start.elapsed().as_micros();
    let start=Instant::now();
    let proof=AllocationProver{options:options(),p:p.clone()}.prove(trace).unwrap();
    let prove_ms=start.elapsed().as_secs_f64()*1000.;
    let estimate=proof.conjectured_security::<H>().bits();
    let bytes=proof.to_bytes();
    let mut times=vec![];
    for _ in 0..3 {let t=Instant::now();assert!(verify_bytes(p,&bytes));times.push(t.elapsed().as_secs_f64()*1000.);}
    times.sort_by(|a,b|a.partial_cmp(b).unwrap());
    // Each mutation is checked against the exact same genuine proof bytes.
    let mut controls=vec![];
    let mut wrong=p.clone();wrong.context[0]^=1;assert!(!verify_bytes(&wrong,&bytes));controls.push("context");
    let mut wrong=p.clone();wrong.final_allocations[0]=wrong.final_allocations[0].saturating_sub(1);
    assert_ne!(wrong.final_allocations,p.final_allocations);assert!(!verify_bytes(&wrong,&bytes));controls.push("final allocation");
    let mut wrong=p.clone();wrong.total_burn+=1;assert!(!verify_bytes(&wrong,&bytes));controls.push("burn");
    let mut wrong=p.clone();wrong.initial_standing[0]-=1;assert!(!verify_bytes(&wrong,&bytes));controls.push("initial standing");
    let mut wrong=p.clone();wrong.outputs[0][0]-=1;assert!(!verify_bytes(&wrong,&bytes));controls.push("capacity");
    if let Some(j)=(1..p.outputs[0].len()).find(|&j|p.outputs[0][0]!=p.outputs[0][j]) {
        let mut wrong=p.clone();wrong.outputs[0].swap(0,j);
        assert_ne!(wrong.outputs,p.outputs);assert!(!verify_bytes(&wrong,&bytes));controls.push("ordered capacity");
    }
    let mut wrong=p.clone();wrong.outputs[0][0]=MONEY;assert!(!verify_bytes(&wrong,&bytes));controls.push("inflated value");
    assert!(!verify_bytes(p,&bytes[..bytes.len()-1]));controls.push("truncated proof");
    let mut changed=bytes.clone();let mid=changed.len()/2;changed[mid]^=1;
    assert!(!verify_bytes(p,&changed));controls.push("corrupted proof");
    let mut extended=bytes.clone();extended.push(0);assert!(!verify_bytes(p,&extended));controls.push("trailing proof bytes");
    let public=serde_json::to_vec(p).unwrap();let(sig_count,sig_bytes)=lower_bound(p);
    json!({"label":label,"depth":p.outputs.len(),"output_rows":p.real_rows(),"trace_rows":p.len(),"trace_width":WIDTH,
        "public_json_bytes":public.len(),"proof_bytes":bytes.len(),"proof_plus_public_bytes":bytes.len()+public.len(),
        "proof_sha384":hex(&Sha384::digest(&bytes)),"conjectured_classical_bits":estimate,
        "trace_us":trace_us,"prove_ms":prove_ms,"median_verify_ms":times[1],"negative_controls":controls,
        "final_allocations":p.final_allocations,"burn":p.total_burn,
        "hypothetical_explicit_signature_count":sig_count,"hypothetical_raw_signature_bytes":sig_bytes,
        "cryptographic_custody_proved":false})
}
#[derive(Deserialize)]
struct Accounting {values:Vec<u64>,standing:Vec<u64>,outputs:Vec<u64>,allocated:Vec<u64>,fee:u64,burn:u64}
#[derive(Deserialize)]
struct Q07 {accounting:Vec<Accounting>}
fn from_q07(e:&Q07,branch:usize)->Instance{
    let rows=[&e.accounting[0],&e.accounting[1],&e.accounting[branch]];
    let p=Instance{context:[7,branch as u64,0,0,0,0],initial_values:rows[0].values.clone(),
        initial_standing:rows[0].standing.clone(),outputs:rows.iter().map(|r|r.outputs.clone()).collect(),
        final_allocations:rows[2].allocated.clone(),total_burn:rows.iter().map(|r|r.burn).sum()};
    let(a,b)=direct(&p);assert_eq!(b,p.total_burn);
    for i in 0..3 {
        let r=rows[i];
        assert_eq!(a[i],r.allocated);
        assert_eq!(r.values.iter().sum::<u64>()-r.outputs.iter().sum::<u64>(),r.fee);
        assert_eq!(r.standing.iter().sum::<u64>()-r.allocated.iter().sum::<u64>(),r.burn);
        if i>0 {assert_eq!(r.values,rows[i-1].outputs);assert_eq!(r.standing,rows[i-1].allocated);}
    }
    p
}
fn main(){
    let path=std::env::args().nth(1).expect("Q07 replay.json path");
    let e:Q07=serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let mut results=vec![];
    for i in [2,3]{let p=from_q07(&e,i);results.push(profile(if i==2{"q07-A"}else{"q07-B"},&p));}
    for depth in [16,64,256] {for split in [false,true]{
        let p=synthetic(depth,split);
        results.push(profile(if split{"synthetic-split-merge"}else{"synthetic-linear"},&p));
    }}
    println!("{}",serde_json::to_string_pretty(&json!({
        "status":"QPROOF09_ACCOUNTING_STARK_PASS","backend":"winterfell-0.13.1",
        "relation":"ordered allocation of a rolling full-consumption frontier",
        "options":{"queries":32,"blowup":8,"field":"f128","extension":"none","hash":"Blake3-256","grinding":0,"fri_fold":8,"fri_remainder":31},
        "profiles":results,"full_custody_proof":false,"recursion":false,"pq_soundness_certified":false
    })).unwrap());
}
