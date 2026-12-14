// QPROOF-07 only. The local scan is a trusted channel from scenario.py / chain.py.
// No Network cast, OTS compatibility or peer-selected trust inputs.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { Transaction } from 'bitcoinjs-lib';
import { slh_dsa_sha2_128f as slh } from '@noble/post-quantum/slh-dsa.js';
import { canonical } from './src/canonical';

export class InvalidEvidence extends Error {}
export class Unavailable extends Error {}
export class Exhausted extends Error {}
export class InternalError extends Error {}
export type Failure = 'InvalidEvidence' | 'Unavailable' | 'Exhausted' | 'InternalError';
export function classify(e: unknown): { kind: Failure; reason: string } {
  if (e instanceof InvalidEvidence) return { kind: 'InvalidEvidence', reason: e.message };
  if (e instanceof Unavailable) return { kind: 'Unavailable', reason: e.message };
  if (e instanceof Exhausted) return { kind: 'Exhausted', reason: e.message };
  return { kind: 'InternalError', reason: 'verification failure' };
}
export function ensure(ok: unknown, reason: string): asserts ok {
  if (!ok) throw new InvalidEvidence(reason);
}
export function need(ok: unknown, reason: string): asserts ok {
  if (!ok) throw new Unavailable(reason);
}
export const GENESIS = '0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206';
export const NS = 'QPROOFVM/REGTEST-ONLY/v1/';
export const CONTEXT = NS + 'DAG/v2',
  ZERO_CONTEXT = NS + 'ZERO/v2',
  CLAIM = NS + 'BIND';
export const hash = (tag: string, x: unknown) =>
  createHash('sha384')
    .update(NS + tag + '\0' + canonical(x))
    .digest('hex');
const sha = (b: Uint8Array) => createHash('sha256').update(b).digest();
const dsha = (b: Uint8Array) => sha(sha(b));
const hex = (v: Uint8Array) => Buffer.from(v).toString('hex');
const bytes = (s: string) => Buffer.from(s, 'hex');
export const at = (txid: string, i = 0) => txid + ':' + i;
export const inputOP = (i: Transaction['ins'][number]) => at(hex(Buffer.from(i.hash).reverse()), i.index);
export type Policy = {
  network: 'regtest';
  genesis: string;
  cutoff: number;
  depth: number;
  anchorDepth: number;
  zeroAuthority: string;
};
export function policyScope(p: Policy) {
  ensure(p.network === 'regtest' && p.genesis === GENESIS, 'regtest only');
  ensure(
    [p.cutoff, p.depth, p.anchorDepth].every((x) => Number.isSafeInteger(x) && x > 0 && x < 256),
    'policy bounds'
  );
  return hash('SIGNED-SCOPE/v2', {
    ...p,
    allocation: 'left-to-right/v2',
    roots: 'catalog-opreturn-v1',
    conflict: 'reject-observed-fully-admissible-alternative/v2',
  });
}

export type RecordProof = {
  hex: string;
  blockhash: string;
  tx_count: number;
  inclusion: { height: number; pos: number; branch: string[] };
};
export type Scan = {
  domain: string;
  network: string;
  genesis: string;
  tip: string;
  height: number;
  scan_digest: string;
  headers: [number, string][];
  records: [string, RecordProof][];
  spentness: Record<
    string,
    { state: 'spent' | 'unspent'; spender: string | null; as_of_tip: string; value: number; script: string }
  >;
};
export type Confirmed = { tx: Transaction; height: number; pos: number; proof: RecordProof };
export const scanPin = (s: Scan) => hash('LOCAL-EXPORT', s);

// scanPin commits to the entire selected export, including witness bytes, proof
// shape and confirmed spenders. scan_digest separately identifies the full scan.
export class Chain {
  private readonly local: Scan;
  private readonly records: Map<string, RecordProof>;
  constructor(
    s: Scan,
    readonly pin: string,
    private readonly current: (digest: string) => Promise<boolean>
  ) {
    ensure(scanPin(s) === pin, 'local export commitment');
    ensure(
      s.domain === 'QPROOFVM/LOCAL-REGTEST-EVIDENCE/v0' &&
        s.network === 'regtest' &&
        s.genesis === GENESIS &&
        s.height >= 0 &&
        s.height < 256 &&
        s.headers.length === s.height + 1,
      'scan namespace'
    );
    let prev = '00'.repeat(32);
    for (const [i, [height, h]] of s.headers.entries()) {
      const header = bytes(h);
      ensure(
        i === height && header.length === 80 && hex(Buffer.from(header.subarray(4, 36)).reverse()) === prev,
        'header linkage'
      );
      prev = hex(dsha(header).reverse());
      ensure(i !== 0 || prev === GENESIS, 'header genesis');
    }
    ensure(prev === s.tip, 'scan tip');
    this.local = structuredClone(s);
    this.records = new Map(this.local.records);
    ensure(this.records.size === s.records.length && this.records.size <= 256, 'scan records');
    Object.freeze(this);
  }
  async requireCurrent() {
    need((await this.current(this.local.scan_digest)) === true, 'historical scan');
  }
  status(op: string) {
    const s = this.local.spentness[op];
    need(s && s.as_of_tip === this.local.tip, 'confirmed spentness unavailable');
    return structuredClone(s);
  }
  authenticate(id: string, proof: RecordProof, min: number): Confirmed {
    const local = this.records.get(id);
    need(local, 'absent from local active scan');
    ensure(canonical(proof) === canonical(local), 'record differs from local scan');
    const { height, pos, branch } = proof.inclusion;
    need(this.local.height - height + 1 >= min, 'confirmation depth');
    const header = bytes(this.local.headers[height][1]);
    ensure(height > 0 && hex(dsha(header).reverse()) === proof.blockhash, 'selected block');
    // Parsing follows equality to locally validated bytes. Unexpected parser
    // exceptions therefore propagate as internal errors.
    const tx = Transaction.fromHex(proof.hex);
    ensure(
      tx.toHex() === proof.hex && tx.getId() === id && tx.byteLength(false) !== 64,
      'transaction identity'
    );
    ensure(
      tx.ins.length > 0 && tx.ins.length <= 64 && tx.outs.length > 0 && tx.outs.length <= 256,
      'transaction bounds'
    );
    ensure(new Set(tx.ins.map(inputOP)).size === tx.ins.length, 'duplicate input');
    let n = proof.tx_count,
      i = pos,
      node = bytes(id).reverse();
    ensure(n > 0 && n <= 2048 && i >= 0 && i < n, 'proof dimensions');
    for (const item of branch) {
      const other = bytes(item).reverse();
      const padded = (i ^ 1) >= n;
      ensure(n > 1 && other.length === 32 && other.equals(node) === padded, 'merkle sibling');
      node = dsha(Buffer.concat(i & 1 ? [other, node] : [node, other]));
      n = Math.ceil(n / 2);
      i >>= 1;
    }
    ensure(n === 1 && node.equals(header.subarray(36, 68)), 'merkle inclusion');
    return { tx, height, pos, proof };
  }
}

export type Claim = {
  domain: string;
  scope: string;
  role: 'root' | 'recipient';
  outpoint: string;
  value: number;
  script: string;
  blockhash: string;
  rawDigest: string;
  key: string;
};
export type Receipt = { claim: Claim; pub: string; sig: string; pq: string };
export function claim(
  scope: string,
  role: Claim['role'],
  id: string,
  i: number,
  r: RecordProof,
  key: string,
  tx = Transaction.fromHex(r.hex)
): Claim {
  const out = tx.outs[i];
  return {
    domain: CLAIM,
    scope,
    role,
    outpoint: at(id, i),
    value: Number(out.value),
    script: hex(out.script),
    blockhash: r.blockhash,
    rawDigest: hash('RAW', r.hex),
    key,
  };
}

function derKey(key: string) {
  const der = Buffer.from(key, 'base64url');
  ensure(
    der.length === 50 &&
      der.toString('base64url') === key &&
      hex(der.subarray(0, 18)) === '3030300b0609608648016503040315032100',
    'SLH-DSA-SHA2-128f key'
  );
  return der;
}
export const keyId = (k: string) => 'key_' + createHash('sha384').update(derKey(k)).digest('hex');
// The upstream convenience verifier catches every exception. Use the pinned
// primitive directly so an operational fault cannot invalidate a genuine rival.
export function shadow(value: unknown, signature: string, key: string, context: string) {
  const sig = Buffer.from(signature, 'base64url'),
    raw = derKey(key).subarray(18);
  ensure(sig.length === 17088 && sig.toString('base64url') === signature, 'SLH signature encoding');
  const valid = slh.verify(sig, Buffer.from(canonical(value)), raw, { context: Buffer.from(context) });
  if (typeof valid !== 'boolean') throw new InternalError();
  ensure(valid, 'SLH signature');
}
export function verifyReceipt(r: Receipt, expected: Claim) {
  ensure(canonical(r.claim) === canonical(expected), 'receipt binding');
  const pub = bytes(r.pub),
    sig = bytes(r.sig);
  ensure(/^(02|03)[0-9a-f]{64}$/.test(r.pub) && /^[0-9a-f]{128}$/.test(r.sig), 'P2PKH encoding');
  const pkh = createHash('ripemd160').update(sha(pub)).digest('hex');
  ensure(expected.script === '76a914' + pkh + '88ac', 'P2PKH owner');
  // Bitcoin Core signmessage of the 96 ASCII hex characters. Use the explicit
  // compressed key and compact r||s (recovery header removed by the wallet driver).
  const payload = Buffer.from('\x18Bitcoin Signed Message:\n\x60' + hash('OWNER', expected));
  const key = createPublicKey({
    format: 'der',
    type: 'spki',
    key: Buffer.concat([bytes('3036301006072a8648ce3d020106052b8104000a032200'), pub]),
  });
  const valid = verify('sha256', sha(payload), { key, dsaEncoding: 'ieee-p1363' }, sig);
  if (typeof valid !== 'boolean') throw new InternalError();
  ensure(
    valid &&
      BigInt('0x' + r.sig.slice(64)) <= 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n,
    'owner signature'
  );
  shadow({ claim: r.claim, pub: r.pub, sig: r.sig }, r.pq, r.claim.key, CLAIM);
  return keyId(r.claim.key);
}
