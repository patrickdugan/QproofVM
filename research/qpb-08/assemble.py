"""Reuse the pinned Q11 circuit builder, parameters and negative harness."""
from pathlib import Path

here=Path(__file__).resolve().parent
source=Path('../research/qproof-11/components.rs').read_text()
def change(old,new):
    global source
    assert source.count(old)==1, old
    source=source.replace(old,new)

change('let f=parse(&data);','''if std::env::var_os("QPB_TRACE").is_some(){
        tracing_subscriber::fmt().with_ansi(false).with_target(false)
            .with_writer(std::io::stderr)
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE).init();
    }
    if args[3]=="ledger"{
        return accounting(&data,Path::new(&args[2]));
    }
    let f=parse(&data);''')
change('let vk_bytes=', '''let pk_bytes=bincode::serialized_size(&pk).unwrap();
    eprintln!("pk_bytes={pk_bytes}");
    let vk_bytes=''')
change('let start=Instant::now();\n    let proof=pk.prove', '''if let Some(path)=std::env::var_os("QPB_VERIFY"){
        assert_eq!(label,"ledger");
        let proof=decode(&fs::read(path).unwrap()).unwrap();
        vk.verify(&public,&proof).expect("receiver-selected ledger statement");
        return json!({"verified":true});
    }
    let start=Instant::now();
    let proof=pk.prove''')
change('let proof=pk.prove(witness,public.clone()).expect("WHIR proof");',
'''let proof=pk.prove(witness.clone(),public.clone()).expect("WHIR proof");''')
change('drop(pk);','''vk.verify(&public,&proof).unwrap();
    if std::env::var_os("QPB_REPEAT").is_some(){
        for _ in 0..3{
            let t=Instant::now();
            let p=pk.prove(witness.clone(),public.clone()).unwrap();
            eprintln!("warm_prove_us={}",t.elapsed().as_micros());
            vk.verify(&public,&p).unwrap();
        }
    }
    drop(pk);''')
change('let v=match label{','''let build=Instant::now();
    let timed=|c|{eprintln!("witness_us={}",build.elapsed().as_micros());c};
    let v=match label{''')
for f in ['fors_circuit(&p)','hmsg_circuit(&h,f.ctx.len(),f.msg.len())']:
    change(f,'timed('+f+')')
Path('examples/qpb08.rs').write_text(source+'\n'+(here/'ledger.rs').read_text())
