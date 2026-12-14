/**
 * QPROOF-05: projected client-side custody DAG integration prototype.
 * Staged beside the pinned upstream core/src directory for integration tests.
 * Local catalog and chain snapshot are trust inputs, not assertions by a peer.
 * No network access, production wire decoder, consensus validator, or funding.
 */
import { createHash } from 'node:crypto';
import * as bitcoin from 'bitcoinjs-lib';
import {
  canonical, confirmations, verifyReceiptSignatures, rootStanding, hasExactKeys,
  shadowVerify, keyId, policyProblem, type Receipt, type Policy, type TxInclusion,
  type HeaderSource,
} from './src/index';

const MAX = 21_000_000 * 100_000_000;
const HEX = /^[0-9a-f]{64}$/;
const OP = /^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$/;
export const CONTEXT = 'QPROOFVM/DAG/v1';
export const ZERO_CONTEXT = 'QPROOFVM/ZERO/v1';
const KEY = /^key_[0-9a-f]{96}$/;
const hash = (domain: string, value: unknown) => createHash('sha384').update(domain + '\0' + canonical(value)).digest('hex');
const copy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
const ensure = (v: unknown, why: string) => { if (!v) throw new Error(why); };
const isOP = (s: string) => OP.test(s) && Number(s.split(':')[1]) <= 0xffffffff;
const amount = (n: number) => { ensure(Number.isSafeInteger(n) && n >= 0 && n <= MAX, 'money range'); return n; };
const sum = (xs: number[]) => amount(xs.reduce((s, x) => s + amount(x), 0));
const inputOP = (i: bitcoin.Transaction['ins'][number]) => Buffer.from(i.hash).reverse().toString('hex') + ':' + i.index;

export type ZeroStatement = { domain: string; scope: string; outpoint: string; value: number; reason: string; authority: string };
export type RootEntry =
  | { outpoint: string; kind: 'zero'; statement: ZeroStatement; signature: string }
  | { outpoint: string; kind: 'receipt'; receipt: Receipt; candidates: Receipt[] };
export type TxRecord = { hex: string; inclusion?: TxInclusion };
export type Grant = { vout: number; value: number; standing: number; key: string | null; script: string; binding: string | null };
export type Manifest = {
  domain: string; scope: string; txid: string;
  inputs: { outpoint: string; value: number; standing: number; key: string | null; proof: string }[];
  outputs: Grant[]; fee: number; burn: number;
};
export type Link = { manifest: Manifest; bindings: (Receipt | null)[]; auth: { key: string; signature: string }[] };
type Resolved = { kind: 'zero' | 'positive'; value: number; standing: number; key: string | null; proof: string; depth: number; height: number; pos: number };
export type Verdict = Resolved | { kind: 'unknown' | 'invalid'; reason: string };
type Confirmed = { tx: bitcoin.Transaction; hex: string; height: number; pos: number };
class Unknown extends Error {}
const need = (v: unknown, reason: string) => { if (!v) throw new Unknown(reason); };
const bad = (e: unknown): Verdict => ({ kind: e instanceof Unknown ? 'unknown' : 'invalid', reason: e instanceof Error ? e.message : 'unexpected error' });
const isResolved = (v: Verdict): v is Resolved => v.kind === 'zero' || v.kind === 'positive';
export function catalogDigest(entries: RootEntry[]): string {
  ensure(entries.length <= 256 && entries.every(e => isOP(e.outpoint)), 'catalog bounds');
  ensure(new Set(entries.map(e => e.outpoint)).size === entries.length, 'duplicate catalog root');
  return hash('QPROOFVM/LOCAL-CATALOG/v1', [...entries].sort((a,b) => a.outpoint.localeCompare(b.outpoint)));
}
export function linkDigest(m: Manifest): string { return hash('QPROOFVM/LINK/v1', m); }
/** Include semantic policy only. Bounds and local evidence belong to the view.
 * The test-only header trust bit is explicit. Anchor cutoff override is not
 * relevant for the mainnet-format synthetic fixture accepted by this adapter.
 */
export function policyScope(p: Policy): string {
  return hash('QPROOFVM/SIGNED-SCOPE/v1', { network: p.network, cutoffHeight: p.cutoffHeight,
    minConfirmations: p.minConfirmations, minAnchorDepth: p.minAnchorDepth,
    allowTrustedHeaders: p.allowTrustedHeaders, allocation: 'left-to-right/v1',
    rootRule: 'pinned-type-b-v5/explicit-pq-zero/v1' });
}
/** Identity of the exact signed receipt, independent of its timestamp witness.
 * Timestamp/standing must still be checked on every selected view. */
function signedReceiptId(r: Receipt): string {
  return hash('QPROOFVM/SIGNED-RECEIPT/v1', { claim: r.claim, bitcoin_signature: r.bitcoin_signature, qproof_signature: r.qproof_signature });
}
export type Bundle = { roots: RootEntry[]; records: [string,TxRecord][]; links: [string,Link][] };

/** Header roots are copied from the locally selected chain snapshot.
 * This adapter does not establish PoW or full-chain validity. Only test-only
 * trusted headers are supported by the integration harness. No live use.
 */
export class Snapshot implements HeaderSource {
  readonly kind = 'trusted' as const;
  readonly id: string;
  private readonly roots: Map<number, string>;
  constructor(readonly tip: number, roots: Map<number, Uint8Array>) {
    ensure(Number.isSafeInteger(tip) && tip >= 0 && roots.size <= 256, 'snapshot bounds');
    const entries = [...roots].sort(([a],[b]) => a-b).map(([h,r]) => {
      ensure(Number.isSafeInteger(h) && h >= 0 && h <= tip && r.length === 32, 'bad header root');
      return [h, Buffer.from(r).toString('hex')] as const;
    });
    this.roots = new Map(entries);
    this.id = hash('QPROOFVM/TEST-HEADER-SNAPSHOT/v1', {tip, entries});
    Object.freeze(this);
  }
  async tipHeight() { return this.tip; }
  async merkleRootAt(height: number) {
    const r = this.roots.get(height);
    return r ? Uint8Array.from(Buffer.from(r,'hex')) : null;
  }
}

/** Each verifier owns a fixed snapshot, fixed catalog and copied proof store.
 * The signed scope is stable across tip extensions. Snapshot ID is only a
 * verification/cache scope; signing it would invalidate every historical link.
 */
export class Dag {
  readonly scope: string;
  readonly view: string;
  private readonly roots: Map<string, RootEntry>;
  private readonly links: Map<string, Link>;
  private readonly records: Map<string, TxRecord>;
  private readonly policy: Policy;
  private readonly zeroAuthorities: Set<string>;
  private readonly memo = new Map<string, Verdict>();
  private readonly inFlight = new Set<string>();
  private readonly confirmed = new Map<string, Confirmed>();
  private readonly conflict = new Set<string>();
  private readonly malformed = new Set<string>();
  private initialized = false;
  private verifiedLinks = 0;
  metrics() { return { verifiedLinks: this.verifiedLinks, memoizedOutpoints: this.memo.size }; }

  constructor(readonly headers: Snapshot, p: Policy, catalog: RootEntry[], pinnedCatalog: string,
      records: Map<string, TxRecord>, links: Map<string, Link>, trustedZeroAuthorities: string[]) {
    ensure(p.network === 'mainnet' && p.allowTrustedHeaders === true, 'synthetic mainnet-format fixtures only');
    ensure(!policyProblem(p, headers) && p.cutoffHeight !== null, 'invalid policy');
    ensure(records.size <= 256 && links.size <= 256, 'graph bounds');
    ensure([...records.keys(), ...links.keys()].every(k => HEX.test(k)), 'bad record key');
    ensure(catalogDigest(catalog) === pinnedCatalog, 'local catalog commitment mismatch');
    ensure(Array.isArray(trustedZeroAuthorities) && trustedZeroAuthorities.length <= 256 && trustedZeroAuthorities.every(k=>KEY.test(k)), 'bad local zero authorities');
    this.zeroAuthorities = new Set(trustedZeroAuthorities);
    this.policy = copy(p);
    this.roots = new Map(copy(catalog).map(e => [e.outpoint, e]));
    this.records = new Map([...records].map(([k,v])=>[k,copy(v)]));
    this.links = new Map([...links].map(([k,v])=>[k,copy(v)]));
    this.scope = policyScope(this.policy);
    this.view = hash('QPROOFVM/LOCAL-VIEW/v1', { scope: this.scope, headers: headers.id,
      catalog: pinnedCatalog, policy: this.policy, zeroAuthorities: [...this.zeroAuthorities].sort(),
      records: [...this.records].sort(([a],[b])=>a.localeCompare(b)),
      links: [...this.links].sort(([a],[b])=>a.localeCompare(b)) });
  }

  private async initialize() {
    if (this.initialized) return;
    const spent = new Map<string,string>();
    for (const [id, r] of this.records) {
      try {
        ensure(typeof r.hex === 'string' && r.hex.length <= 800_000 && /^(?:[0-9a-f]{2})+$/.test(r.hex), 'raw tx');
        const tx = bitcoin.Transaction.fromHex(r.hex);
        ensure(tx.toHex() === r.hex && tx.getId() === id, 'noncanonical or mismatched transaction');
        ensure(tx.ins.length > 0 && tx.ins.length <= 64 && tx.outs.length > 0 && tx.outs.length <= 256, 'tx bounds');
        ensure(new Set(tx.ins.map(inputOP)).size === tx.ins.length, 'duplicate input');
        sum(tx.outs.map(o=>Number(o.value)));
        const conf = await confirmations(r.hex,id,r.inclusion,this.headers);
        if (conf < this.policy.minConfirmations) continue;
        const loc = r.inclusion!;
        this.confirmed.set(id,{tx,hex:r.hex,height:loc.height,pos:loc.pos});
        // Only a local observed-conflict check. Missing transactions and
        // consensus validity still require the external chain validator.
        for (const i of tx.ins) {
          const op = inputOP(i);
          if (op === '0'.repeat(64)+':4294967295') continue; // coinbase marker
          const other = spent.get(op);
          if (other && other !== id) { this.conflict.add(other); this.conflict.add(id); }
          spent.set(op,id);
        }
      } catch { this.malformed.add(id); }
    }
    this.initialized = true;
  }
  private getTx(id: string): Confirmed {
    ensure(!this.malformed.has(id),'malformed transaction');
    ensure(!this.conflict.has(id),'observed conflicting confirmed spend');
    const r = this.confirmed.get(id);
    if (!r) throw new Unknown('missing or insufficient confirmed transaction');
    return r;
  }

  async resolve(op: string): Promise<Verdict> {
    await this.initialize();
    return copy(await this.resolveInternal(op,0)); // do not expose memo objects
  }

  private async resolveInternal(op: string, nesting: number): Promise<Verdict> {
    if (nesting > this.policy.maxDepth) return {kind:'invalid',reason:'depth limit'};
    if (!isOP(op)) return {kind:'invalid',reason:'bad outpoint'};
    const memo = this.memo.get(op);
    if (memo) return memo;
    if (this.inFlight.has(op)) return {kind:'invalid',reason:'cycle or concurrent resolution'};
    this.inFlight.add(op);
    let result: Verdict;
    try {
      const [id, voutText] = op.split(':'); const vout = Number(voutText);
      const conf = this.getTx(id); const out = conf.tx.outs[vout];
      ensure(!!out,'missing output index');
      const value = amount(Number(out.value));
      const root = this.roots.get(op), link = this.links.get(id);
      ensure(!(root && link),'root/transition overlap');
      if (root) {
        ensure(conf.height <= this.policy.cutoffHeight!,'root funded after cutoff');
        if (root.kind === 'zero') {
          const z = root.statement;
          ensure(hasExactKeys(z,['domain','scope','outpoint','value','reason','authority']), 'zero statement fields');
          ensure(z.domain === ZERO_CONTEXT && z.scope === this.scope && z.outpoint === op && z.value === value,'zero scope/output binding');
          ensure(typeof z.reason === 'string' && z.reason.length > 0 && z.reason.length <= 256,'zero policy reason');
          const authority = keyId(z.authority);
          ensure(this.zeroAuthorities.has(authority),'zero authority not locally trusted');
          ensure(shadowVerify(z,root.signature,z.authority,ZERO_CONTEXT),'zero signature');
          result = {kind:'zero',value,standing:0,key:null,proof:hash('QPROOFVM/ROOT/v1',{scope:this.scope,op,kind:'zero',statement:z}),depth:0,height:conf.height,pos:conf.pos};
        } else {
          const r = root.receipt;
          ensure(r.claim.format === 'qproof-output-v5','projected roots require v5');
          const check = verifyReceiptSignatures(r,conf.hex,this.policy.network);
          ensure(check.ok && check.outpoint === op,'root receipt binding/signature');
          const standing = await rootStanding(r,conf.hex,conf.height,{receipts:root.candidates,complete:false},this.headers,this.policy);
          if (standing.status === 'unanchored' || standing.status === 'conflicts-unknown') throw new Unknown('root '+standing.status);
          ensure(standing.status === 'standing' && check.ok && standing.key_id === check.key_id,'root '+standing.status);
          result = {kind:'positive',value,standing:value,key:standing.key_id!,proof:hash('QPROOFVM/ROOT/v1',{scope:this.scope,op,value,key:standing.key_id,digest:signedReceiptId(r)}),depth:0,height:conf.height,pos:conf.pos};
        }
      } else {
        if (!link) throw new Unknown('no pinned root or custody link');
        // A transaction may not both issue local roots and carry standing in this epoch.
        ensure(!conf.tx.outs.some((_,i)=>this.roots.has(id+':'+i)),'root/transition overlap');
        const all = await this.verifyLink(id,link,nesting);
        // A valid joint manifest authenticates every output atomically.
        // Cache all siblings within this fixed verifier view.
        for (const [i,r] of all.entries()) this.memo.set(id+':'+i,r);
        this.verifiedLinks++;
        result = all[vout];
      }
    } catch(e) { result = bad(e); }
    this.inFlight.delete(op);
    // Invalid/unknown may be path-budget dependent. Only cache resolved values,
    // whose depth is measured independently of the caller's recursion depth.
    if (isResolved(result)) this.memo.set(op,result);
    return result;
  }

  /** Build the candidate signed manifest from verified inputs and receiver
   * receipt bindings. Receiver Type B signatures are used for binding only,
   * never as new root issuance. Current experiment requires settled txid.
   */
  async expected(id: string, bindings: (Receipt|null)[], nesting = 0): Promise<{manifest:Manifest,depth:number}> {
    await this.initialize();
    const c = this.getTx(id);
    ensure(!c.tx.outs.some((_,i)=>this.roots.has(id+':'+i)),'root/transition overlap');
    ensure(Array.isArray(bindings) && bindings.length === c.tx.outs.length,'binding count');
    const parents: Resolved[] = [];
    const ops = c.tx.ins.map(inputOP);
    for (const op of ops) {
      const r = await this.resolveInternal(op,nesting+1);
      if (r.kind === 'unknown') throw new Unknown('unresolved predecessor: '+r.reason);
      if (!isResolved(r)) throw new Error('invalid predecessor: '+r.reason);
      ensure(r.height < c.height || (r.height === c.height && r.pos < c.pos),'noncausal predecessor');
      parents.push(r);
    }
    const depth = 1 + Math.max(...parents.map(r=>r.depth));
    ensure(depth <= this.policy.maxDepth,'depth limit');
    const vin = sum(parents.map(r=>r.value)), sin = sum(parents.map(r=>r.standing));
    const vout = sum(c.tx.outs.map(o=>Number(o.value)));
    ensure(vout <= vin,'value inflation');
    let left = sin;
    const outputs: Grant[] = [];
    for (const [i,o] of c.tx.outs.entries()) {
      const value = amount(Number(o.value)), standing = Math.min(value,left); left -= standing;
      let key: string|null = null, binding: string|null = null;
      const b = bindings[i];
      if (standing > 0) {
        need(b !== null,'missing recipient binding');
        ensure(b!.claim.format === 'qproof-output-v5','projected bindings require v5');
        const verified = verifyReceiptSignatures(b!,c.hex,this.policy.network);
        ensure(verified.ok && verified.outpoint === id+':'+i,'recipient receipt binding/signature');
        if (!verified.ok) throw new Error('recipient binding');
        key = verified.key_id; binding = signedReceiptId(b!);
      } else ensure(b === null,'zero grant carries binding');
      outputs.push({vout:i,value,standing,key,script:Buffer.from(o.script).toString('hex'),binding});
    }
    return {manifest:{domain:CONTEXT,scope:this.scope,txid:id,inputs:parents.map((r,i)=>({
      outpoint:ops[i],value:r.value,standing:r.standing,key:r.key,proof:r.proof})),outputs,
      fee:vin-vout,burn:left},depth};
  }

  /** Extract the exact dependency closure after successful local replay.
   * A receiver still needs its own authenticated chain and relevant root facts.
   * This deliberately does not create a trusted catalog pin or assert absence.
   */
  async project(target: string): Promise<Bundle> {
    const verdict = await this.resolve(target);
    ensure(isResolved(verdict),'cannot project unresolved target');
    const roots = new Map<string,RootEntry>();
    const records = new Map<string,TxRecord>();
    const links = new Map<string,Link>();
    const visited = new Set<string>();
    const visit = (op: string) => {
      if (visited.has(op)) return;
      visited.add(op);
      const id = op.split(':')[0];
      const c = this.getTx(id);
      records.set(id,this.records.get(id)!);
      const root = this.roots.get(op);
      if (root) { roots.set(op,root); return; }
      if (links.has(id)) return;
      const l = this.links.get(id);
      ensure(!!l,'missing projected link');
      links.set(id,l!);
      for (const i of c.tx.ins) visit(inputOP(i));
    };
    visit(target);
    return copy({roots:[...roots.values()].sort((a,b)=>a.outpoint.localeCompare(b.outpoint)),
      records:[...records].sort(([a],[b])=>a.localeCompare(b)),
      links:[...links].sort(([a],[b])=>a.localeCompare(b))});
  }

  private async verifyLink(id: string, link: Link, nesting: number): Promise<Resolved[]> {
    const {manifest,depth} = await this.expected(id,link.bindings,nesting);
    ensure(canonical(link.manifest) === canonical(manifest),'manifest mismatch');
    const required = [...new Set(manifest.inputs.filter(i=>i.standing>0).map(i=>i.key!))].sort();
    ensure(Array.isArray(link.auth) && link.auth.length === required.length,'authorization coverage');
    const ids = link.auth.map(a=>keyId(a.key)).sort();
    ensure(canonical(ids) === canonical(required),'authorization keys');
    for (const a of link.auth) ensure(shadowVerify(manifest,a.signature,a.key,CONTEXT),'invalid PQ authorization');
    const c = this.getTx(id), proof = linkDigest(manifest);
    return manifest.outputs.map(o=>({kind:o.standing>0?'positive':'zero',value:o.value,standing:o.standing,key:o.key,proof:hash('QPROOFVM/OUTPUT/v1',{link:proof,vout:o.vout}),depth,height:c.height,pos:c.pos}));
  }
}
