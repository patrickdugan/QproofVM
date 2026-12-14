use crate::{engine::F,SparseMatrix};
use p3_field::{PrimeCharacteristicRing,PrimeField32};
#[link(name="qpb08")]
unsafe extern "C" {
    fn spmv(input:*const u32,output:*mut u32,n:u32,nnz:u32,len:u32);
}
pub fn product(m:&SparseMatrix<F>,z:&[F])->Vec<F>{
    let n=m.num_rows;
    let mut input=vec![0u32;n+1];
    let u=|x:usize|u32::try_from(x).unwrap();
    u(n+1+2*m.entries.len()+z.len()+n);
    for e in &m.entries {input[e.row+1]+=1;}
    for i in 0..n {input[i+1]+=input[i];}
    let mut cursor=input.clone();
    input.resize(n+1+2*m.entries.len(),0);
    for e in &m.entries {
        assert!(e.col<z.len());
        let i=n+1+2*cursor[e.row] as usize;
        cursor[e.row]+=1;
        input[i]=u(e.col);
        input[i+1]=e.val.as_canonical_u32();
    }
    input.extend(z.iter().map(|x|x.as_canonical_u32()));
    let mut out=vec![0u32;n];
    // Synchronous FFI, both slices live throughout the copy and kernel.
    unsafe{spmv(input.as_ptr(),out.as_mut_ptr(),u(n),u(m.entries.len()),u(input.len()))};
    out.into_iter().map(F::from_u32).collect()
}
