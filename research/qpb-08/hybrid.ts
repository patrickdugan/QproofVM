import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {receive} from './qpb07-compact';

type View=Parameters<typeof receive>[0];
const boundary=51304;
// The local binary and view are selected by the receiver. The wire has no
// key, verifier program, circuit shape, public vector or acceptance flag.
function run(statement:Buffer,proof?:Buffer){
 const dir=mkdtempSync(join(tmpdir(),'qpb08-'));
 try{
   const pub=join(dir,'expected.bin'),file=join(dir,'ledger.proof.bin');
   writeFileSync(pub,statement);
   if(proof)writeFileSync(file,proof);
   const env={LD_LIBRARY_PATH:process.env.LD_LIBRARY_PATH,RAYON_NUM_THREADS:'2',
     ...(proof?{QPB_VERIFY:file}:{})};
   execFileSync(process.env.QPB_LOCAL_BINARY!,[pub,dir,'ledger'],{env,stdio:'pipe',timeout:60000});
   return readFileSync(file);
 }finally{rmSync(dir,{recursive:true,force:true});}
}
export async function verifyCertificate(view:View,wire:Buffer){
 assert(wire.length>boundary&&wire.length<=boundary+65536);
 const {state,publicBytes}=await receive(view,wire.subarray(0,boundary));
 run(publicBytes,wire.subarray(boundary));
 assert(await view[6](view[1].digest),'chain changed during verification');
 return state;
}
export async function roundtrip(view:View,packet:Buffer,expected:Awaited<ReturnType<typeof verifyCertificate>>){
 const {publicBytes}=await receive(view,packet);
 const t=performance.now(),proof=run(publicBytes),wire=Buffer.concat([packet,proof]);
 const prover_process_ms=performance.now()-t;
 const start=performance.now();
 assert.deepEqual(await verifyCertificate(view,wire),expected);
 const cold_process_and_audit_ms=performance.now()-start;
 const stale=Buffer.from(publicBytes);stale[0]^=1;
 assert.throws(()=>run(stale,proof));
 for(const bad of [packet,wire.subarray(0,-1),Buffer.concat([wire,Buffer.of(0)])]){
   await assert.rejects(verifyCertificate(view,bad));
 }
 writeFileSync('hybrid.json',JSON.stringify({wire_bytes:wire.length,proof_bytes:proof.length,
   prover_process_ms,cold_process_and_audit_ms,rejected:4},null,2)+'\n');
}
