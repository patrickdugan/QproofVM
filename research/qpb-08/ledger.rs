// This file is appended to Q11's example by assemble.py.
// Scalar wires are bounded with bit decompositions. Bit.v is the native
// assignment only, never a matrix coefficient.
fn bounded(c:&mut Circuit, v:u32, bits:usize)->Bit {
    let x=Bit{col:c.witness.len(),v};
    c.witness.push(F::from_u32(v));
    let mut eq=vec![(x,-1)];
    for j in 0..bits {eq.push((c.bit((v>>j)&1),1<<j));}
    c.linear(&eq);
    x
}
fn difference(c:&mut Circuit,a:Bit,b:Bit)->Bit {
    let x=bounded(c,a.v.saturating_sub(b.v),22);
    c.linear(&[(a,1),(b,-1),(x,-1)]);
    x
}
fn ledger(data:&[u8])->Circuit {
    assert_eq!(data.len(),158);
    let mut c=Circuit::new(data);
    c.public_bytes(0,&data[..32]);
    let mut words=data[32..].chunks_exact(3).enumerate().map(|(i,b)|{
        let x=bounded(&mut c,u32::from_le_bytes([b[0],b[1],b[2],0]),20);
        let mut eq=vec![(x,-1)];
        for j in 0..3 {eq.push((Bit{col:PUB+32+3*i+j,v:0},1<<(8*j)));}
        c.linear(&eq);
        x
    }).collect::<Vec<_>>().into_iter();
    let mut next=||words.next().unwrap();
    let mut prev:Vec<(Bit,Bit)>=vec![];
    for (event,(nin,nout)) in [(2,3),(3,3),(1,1)].into_iter().enumerate(){
        let mut values=vec![];
        let mut stakes=vec![];
        for i in 0..nin {
            let (v,s)=(next(),next());
            difference(&mut c,v,s);
            if let Some(&(old_v,old_s))=prev.get(i) {
                c.linear(&[(old_v,1),(v,-1)]);
                c.linear(&[(old_s,1),(s,-1)]);
            }
            values.push((v,1));stakes.push((s,1));
        }
        prev.clear();
        let mut left=bounded(&mut c,stakes.iter().map(|(s,_)|s.v).sum(),22);
        stakes.push((left,-1));c.linear(&stakes);
        let mut burns=vec![];
        for j in 0..nout {
            let (v,s,sink)=(next(),next(),next());
            c.row(&[(sink,1)],&[(sink,1),(kbit(1),-1)],&[]);
            values.push((v,-1));
            let share=bounded(&mut c,left.v.min(v.v),20);
            let slack=difference(&mut c,v,share);
            left=difference(&mut c,left,share);
            c.row(&[(slack,1)],&[(left,1)],&[]);
            c.row(&[(share,1)],&[(kbit(1),1),(sink,-1)],&[(s,1)]);
            burns.extend([(share,1),(s,-1)]);
            if (event==0 && j>=1)||(event==1 && j==2) {prev.push((v,s));}
        }
        let (fee,fee_burn,sink_burn)=(next(),next(),next());
        values.push((fee,-1));c.linear(&values);
        burns.push((sink_burn,-1));c.linear(&burns);
        c.linear(&[(left,1),(fee_burn,-1)]);
        difference(&mut c,fee,fee_burn);
    }
    assert!(words.next().is_none());
    c
}
fn accounting(data:&[u8],out:&Path){
    let changes=[(0,"view"),(32,"funding"),(35,"standing"),(50,"sink"),(71,"fee"),(77,"burn"),(155,"last burn")];
    let t=Instant::now();
    let circuit=ledger(data);
    eprintln!("witness_us={}",t.elapsed().as_micros());
    for &(i,_) in &changes[1..] {
        let mut bad=data.to_vec();bad[i]^=1;
        let (s,w,p,_)=ledger(&bad).finish();
        assert!(validate_satisfaction(&s,&w,&p).is_err(),"fresh witness {i}");
    }
    println!("{}",profile("ledger",circuit,data,&changes,out));
}
