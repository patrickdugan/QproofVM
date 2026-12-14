// QPA-01: synthetic replay of the pinned standing function. Node >=22; no npm packages.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
const src=readFileSync(process.argv[2], 'utf8');
const blob=createHash('sha1').update('blob '+Buffer.byteLength(src)+'\0').update(src).digest('hex');
if(blob!=='c5afff164c19b7d31d60a41fa67de8e7ad246c8d')throw Error('Unexpected upstream standing.ts Git blob: '+blob);
async function audit(src) {
  // Deliberately narrow source translation, only TS syntax; no verifier semantics rewritten.
  const start=src.indexOf("export async function rootStanding(");
  if(start<0 || !src.includes("export const MAX_CANDIDATES = 256;")) throw Error("source contract changed");
  let code=src.slice(start);
  for(const [from,to] of [
    [/^export async function rootStanding\([\s\S]*?\): Promise<RootVerdict> \{/,"async function rootStanding(root, txHex, fundingHeight, candidates, headers, policy, charge = () => true) {"],
    ["(reason: string): RootVerdict =>","(reason) =>"],
    ["new Map<string, { least: number | null; unchecked: number | null }>()","new Map()"],
    ["new Set<string>()","new Set()"],
    ["async (r: Receipt) =>","async (r) =>"],
    ["let tag: string;","let tag;"],
    ["r.anchor as { type?: unknown; digest?: unknown; proof?: unknown } | undefined","r.anchor"]
  ]) {const next=code.replace(from,to);if(next===code)throw Error("translation mismatch: "+from);code=next;}
  const verify=(r)=>r.valid?{ok:true,key_id:r.key}:{ok:false,reason:"synthetic invalid"};
  const digest=r=>r.id;
  const anchor=async r=>r.h===null?{ok:false,reason:"synthetic",unchecked:r.u}:{ok:true,height:r.h,unchecked:r.u};
  const rootStanding=new Function("verifyReceiptSignatures","receiptDigest","verifyAnchor","MAX_CANDIDATES",code+"\nreturn rootStanding;")(verify,digest,anchor,256);
  function rec(key,h,u=null,id=key,valid=true,output="fixture"){return {key,h,u,id,valid,claim:{txid:output,vout:0},anchor:{type:"synthetic",digest:id,proof:JSON.stringify([h,u])}};}
  // Independent declarative oracle over accepted observations (not cryptography).
  function spec(root,list,funding,policy) {
    if(!root.valid)return ["invalid",null];
    if(list.length>256)return ["conflicts-unknown",null];
    const same=[root,...list].filter(x=>x.valid&&x.claim.txid===root.claim.txid&&x.claim.vout===root.claim.vout);
    const own=same.filter(x=>x.key===root.key&&x.h!==null).map(x=>x.h);
    if(!own.length)return ["unanchored",null];
    const h=Math.min(...own);
    const rivals=same.filter(x=>x.key!==root.key);
    const earlier=rivals.some(x=>x.h!==null&&x.h<h);
    const unknown=rivals.some(x=>x.u!==null&&x.u<=h);
    const tie=rivals.some(x=>x.h===h);
    if(earlier)return ["superseded",h];
    if(unknown)return ["conflicts-unknown",h];
    if(tie)return ["tied",h];
    if(policy.cutoffHeight===null)return ["conflicts-unknown",h];
    const cut=policy.network!=="mainnet"&&policy.anchorCutoffHeight!==undefined?policy.anchorCutoffHeight:policy.cutoffHeight;
    if(cut===null||h>cut||funding===null||funding>policy.cutoffHeight)return ["after-cutoff",h];
    return ["standing",h];
  }
  const modes=[[null,null],[1,null],[2,null],[3,null],[null,1],[null,2],[2,1],[3,2]];
  const policies=[{network:"mainnet",cutoffHeight:null},{network:"mainnet",cutoffHeight:1},{network:"mainnet",cutoffHeight:3},{network:"testnet4",cutoffHeight:3,anchorCutoffHeight:1},{network:"testnet4",cutoffHeight:3,anchorCutoffHeight:null}];
  const counts={oracle_checks:0,shared_view_checks:0,shared_view_uniqueness_violations:0,oracle_mismatches:0,order_checks:0,order_mismatches:0,same_key_duplicate_checks:0,guard_checks:0,documentation_witnesses:0};
  const failures=[];
  const fail=(name,data)=>{if(failures.length<12)failures.push({name,data});};
  async function check(root,list,funding,policy,complete=true) {
    const got=await rootStanding(root,"synthetic",funding,{receipts:list,complete},{},policy);
    const exp=spec(root,list,funding,policy);counts.oracle_checks++;
    if(got.status!==exp[0]||got.anchor_height!==exp[1]||got.key_id!==(root.valid?root.key:null)){counts.oracle_mismatches++;fail("oracle",{root,list,funding,policy,got,exp});}
    return got.status;
  }
  for(const a of modes)for(const b of modes)for(const funding of [null,0,2,4])for(const policy of policies){
    const list=[rec("H",...a),rec("J",...b)];
    let results=[];
    for(const root of list){
      const baseline=await check(root,list,funding,policy,true);
      const reversed=await check(root,[...list].reverse(),funding,policy,false);
      counts.order_checks++;if(baseline!==reversed){counts.order_mismatches++;fail("order",{list,root,funding,policy});}
      results.push(baseline);
    }
    counts.shared_view_checks++;
    if(results.filter(x=>x==="standing").length>1){counts.shared_view_uniqueness_violations++;fail("uniqueness",{list,results});}
  }
  for(const a of modes)for(const b of modes)for(const c of modes){
    const list=[rec("H",...a),rec("J",...b),rec("K",...c)];
    const policy={network:"mainnet",cutoffHeight:3};
    const results=[];
    for(const root of list){results.push(await check(root,list,0,policy));}
    counts.shared_view_checks++;
    if(results.filter(x=>x==="standing").length>1){counts.shared_view_uniqueness_violations++;fail("uniqueness3",{list,results});}
  }
  const p={network:"mainnet",cutoffHeight:3};
  for(const a of modes)for(const b of modes){
    const root=rec("H",...a,"same");
    const duplicate=rec("H",...b,"same");
    await check(root,[duplicate],0,p);
    counts.same_key_duplicate_checks++;
  }
  const root=rec("H",1), later=rec("J",2), tied=rec("J",1);
  for(const [name,list,expected] of [
    ["later owner commitment",[later],"standing"],["same-block owner commitment",[tied],"tied"],["earlier owner commitment",[root],"superseded"],
    ["unknown older competitor",[rec("J",null,1)],"conflicts-unknown"],["oversize list",Array(257).fill(root),"conflicts-unknown"],
    ["invalid competitor",[rec("J",0,null,"bad",false)],"standing"],["other output",[rec("J",0,null,"other",true,"other")],"standing"]
  ]){
    const selected=name==="earlier owner commitment"?later:root;
    const got=await check(selected,list,0,p);
    counts.guard_checks++;if(got!==expected)fail("guard "+name,{got,expected});
    if(name.includes("owner commitment"))counts.documentation_witnesses++;
  }
  const exhausted=await rootStanding(root,"synthetic",0,{receipts:[],complete:true},{},p,()=>false);
  counts.guard_checks++;if(exhausted.status!=="conflicts-unknown")fail("budget",exhausted);
  const invalid=await check(rec("H",1,null,"badroot",false),[],0,p);
  counts.guard_checks++;if(invalid!=="invalid")fail("invalid root",invalid);
  return {scope:"Exact pinned rootStanding body with seven syntax-only transformations and synthetic receipt/anchor predicates; no real cryptography or chain validation",counts,failures,status:failures.length?"FAIL":"PASS"};
}
const result=await audit(src);console.log(JSON.stringify(result,null,2));if(result.status!=='PASS')process.exitCode=1;
