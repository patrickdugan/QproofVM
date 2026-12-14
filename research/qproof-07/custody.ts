// QPROOF-06 v2 Dag specialized to one pinned catalog timestamped as a batch.
// Keep the original upstream-only fixture implementation as a regression control.
import { canonical } from './src/canonical';
import {
  Chain,
  CONTEXT,
  ZERO_CONTEXT,
  at,
  classify,
  claim,
  ensure,
  Exhausted,
  InternalError,
  Unavailable,
  hash,
  inputOP,
  InvalidEvidence,
  keyId,
  need,
  policyScope,
  shadow,
  verifyReceipt,
  type Confirmed,
  type Policy,
  type Receipt,
  type RecordProof,
} from './regtest';

export const MAX_ALTERNATIVES = 8;
const amount = (n: number) => {
  ensure(Number.isSafeInteger(n) && n >= 0 && n <= 21_000_000 * 100_000_000, 'money range');
  return n;
};
const sum = (xs: number[]) => amount(xs.reduce((s, x) => s + amount(x), 0));
export type ZeroStatement = {
  domain: string;
  scope: string;
  outpoint: string;
  value: number;
  reason: string;
  authority: string;
};
export type RootEntry =
  | { outpoint: string; kind: 'zero'; statement: ZeroStatement; signature: string }
  | { outpoint: string; kind: 'receipt'; receipt: Receipt };
export type Grant = {
  vout: number;
  value: number;
  standing: number;
  key: string | null;
  script: string;
  binding: string | null;
};
export type Manifest = {
  domain: string;
  scope: string;
  txid: string;
  inputs: { outpoint: string; value: number; standing: number; key: string | null; proof: string }[];
  outputs: Grant[];
  fee: number;
  burn: number;
};
export type Link = {
  manifest: Manifest;
  bindings: (Receipt | null)[];
  auth: { key: string; signature: string }[];
};
type Resolved = {
  kind: 'zero' | 'positive';
  value: number;
  standing: number;
  key: string | null;
  proof: string;
  depth: number;
  height: number;
  pos: number;
};
export type Alternatives = [string, Link[]][];
export type Bundle = {
  roots: RootEntry[];
  anchor: string;
  records: [string, RecordProof][];
  links: [string, Link][];
  alternatives: Alternatives;
};
export type Pins = { catalog: string; anchor: string; local: string };
export const catalogDigest = (roots: RootEntry[]) =>
  hash(
    'TIMESTAMP',
    [...roots].sort((a, b) => (a.outpoint < b.outpoint ? -1 : a.outpoint > b.outpoint ? 1 : 0))
  );
export const localDigest = (index: Alternatives) => hash('LOCAL-CONFLICT', index);
export type Verdict = Resolved | ReturnType<typeof classify>;
export type Stage = 'transaction' | 'receipt' | 'timestamp' | 'signature' | 'alternative';
export type Hook = (stage: Stage, rival: boolean) => void;
type Cost = 'resolve' | 'parse' | 'spv' | 'receipt' | 'anchor' | 'shadow' | 'transition' | 'alternative';
class Meter {
  private used = 0;
  private exhausted = false;
  private counts: Record<Cost, number> = {
    resolve: 0,
    parse: 0,
    spv: 0,
    receipt: 0,
    anchor: 0,
    shadow: 0,
    transition: 0,
    alternative: 0,
  };
  constructor(private readonly limit: number) {}
  charge(kind: Cost, n = 1) {
    if (this.exhausted || n > this.limit - this.used) {
      this.exhausted = true;
      throw new Exhausted('verification budget exhausted');
    }
    this.used += n;
    this.counts[kind] += n;
  }
  report() {
    return {
      limit: this.limit,
      used: this.used,
      remaining: this.limit - this.used,
      exhausted: this.exhausted,
      counts: { ...this.counts },
    };
  }
}

export class Dag {
  readonly scope: string;
  readonly view: string;
  private readonly policy: Policy;
  private readonly roots: Map<string, RootEntry>;
  private readonly links: Map<string, Link>;
  private readonly records: Map<string, RecordProof>;
  private readonly rivals = new Map<string, Link[]>();
  private readonly memo = new Map<string, Resolved>();
  private readonly confirmed = new Map<string, Confirmed>();
  private readonly meter: Meter;
  private readonly anchor: string;
  private readonly catalog: string;
  private poisoned?: Error;
  private busy = false;
  private stamped = false;
  metrics() {
    return { ...this.meter.report(), cached: this.memo.size, confirmed: this.confirmed.size };
  }

  // Trusted local arguments. Admit all peer bytes with decodeBundle first.
  constructor(
    private readonly chain: Chain,
    policy: Policy,
    pins: Pins,
    bundle: Bundle,
    local: Alternatives = [],
    budget = 4096,
    private readonly hook?: Hook
  ) {
    this.policy = structuredClone(policy);
    this.scope = policyScope(this.policy);
    ensure(Number.isSafeInteger(budget) && budget >= 0, 'work bound');
    this.meter = new Meter(budget);
    const b = structuredClone(bundle);
    this.catalog = catalogDigest(b.roots);
    need(this.catalog === pins.catalog, 'pinned root catalog unavailable');
    ensure(b.anchor === pins.anchor, 'wrong timestamp reference');
    this.anchor = b.anchor;
    this.records = new Map(b.records);
    this.links = new Map(b.links);
    this.roots = new Map(b.roots.map((x) => [x.outpoint, x]));
    ensure(
      this.roots.size === b.roots.length &&
        this.links.size === b.links.length &&
        this.records.size === b.records.length,
      'duplicate index'
    );
    ensure(localDigest(local) === pins.local, 'local alternative pin');
    for (const [id, list] of [...b.alternatives, ...structuredClone(local)]) {
      const all = [...(this.rivals.get(id) ?? []), ...list];
      const distinct = new Map(all.map((x) => [canonical(x), x]));
      ensure(distinct.size <= MAX_ALTERNATIVES, 'combined rival count');
      this.rivals.set(id, [...distinct.values()]);
    }
    ensure(this.rivals.size <= 256, 'combined index bounds');
    this.view = hash('VIEW', {
      scope: this.scope,
      pins,
      chain: chain.pin,
      budget,
      bundle: hash('BUNDLE', b),
    });
  }

  private tx(id: string): Confirmed {
    const old = this.confirmed.get(id);
    if (old) return old;
    const r = this.records.get(id);
    need(r, 'missing transaction evidence');
    this.meter.charge('parse');
    this.meter.charge('spv');
    this.hook?.('transaction', false);
    const c = this.chain.authenticate(
      id,
      r,
      id === this.anchor ? this.policy.anchorDepth : this.policy.depth
    );
    this.confirmed.set(id, c);
    return c;
  }
  private root(op: string, root: RootEntry, c: Confirmed, value: number, i: number): Resolved {
    let key: string | null = null;
    ensure(value > 0 && c.height <= this.policy.cutoff, 'root bounds');
    if (root.kind === 'zero') {
      const z = root.statement;
      ensure(
        z.scope === this.scope &&
          z.domain === ZERO_CONTEXT &&
          z.outpoint === op &&
          z.value === value &&
          keyId(z.authority) === this.policy.zeroAuthority,
        'zero policy binding'
      );
      this.meter.charge('shadow');
      this.hook?.('signature', false);
      shadow(z, root.signature, z.authority, ZERO_CONTEXT);
    } else {
      this.meter.charge('receipt');
      this.hook?.('receipt', false);
      key = verifyReceipt(
        root.receipt,
        claim(this.scope, 'root', c.tx.getId(), i, c.proof, root.receipt.claim.key, c.tx)
      );
    }
    const stamp = this.tx(this.anchor);
    ensure(c.height < stamp.height && stamp.height <= this.policy.cutoff, 'timestamp window');
    if (!this.stamped) {
      this.meter.charge('anchor');
      this.hook?.('timestamp', false);
      const out = stamp.tx.outs[0];
      ensure(
        out.value === 0n && Buffer.from(out.script).toString('hex') === '6a30' + this.catalog,
        'timestamp digest'
      );
      this.stamped = true;
    }
    return {
      kind: key ? 'positive' : 'zero',
      key,
      value,
      standing: key ? value : 0,
      depth: 0,
      height: c.height,
      pos: c.pos,
      proof: hash('ROOT/v2', { scope: this.scope, root, anchor: this.anchor }),
    };
  }

  private resolve(op: string, nesting: number): Resolved {
    this.meter.charge('resolve');
    ensure(nesting <= 16 && /^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$/.test(op), 'depth or outpoint');
    const hit = this.memo.get(op);
    if (hit) return hit;
    const [id, vout] = op.split(':'),
      i = Number(vout),
      c = this.tx(id),
      out = c.tx.outs[i];
    ensure(out, 'output index');
    const root = this.roots.get(op),
      link = this.links.get(id);
    if (root) {
      ensure(!link, 'root/transition overlap');
      const result = this.root(op, root, c, amount(Number(out.value)), i);
      this.memo.set(op, result);
      return result;
    }
    need(link, 'no root or custody link');
    const all = this.verifyLink(id, link, nesting, false);
    for (const rival of this.rivals.get(id) ?? []) {
      this.meter.charge('alternative');
      if (canonical(rival.manifest) === canonical(link.manifest)) continue;
      this.hook?.('alternative', true);
      try {
        this.verifyLink(id, rival, nesting, true);
      } catch (e) {
        if (e instanceof InvalidEvidence) continue;
        throw e;
      }
      throw new InvalidEvidence('observed fully authorized manifest equivocation');
    }
    for (const [j, r] of all.entries()) this.memo.set(at(id, j), r);
    return all[i];
  }

  private derive(id: string, bindings: Link['bindings'], nesting: number, rival: boolean) {
    this.meter.charge('transition');
    const c = this.tx(id);
    ensure(
      c.height > this.policy.cutoff && !c.tx.outs.some((_, i) => this.roots.has(at(id, i))),
      'transition epoch'
    );
    ensure(bindings.length === c.tx.outs.length, 'binding count');
    const ops = c.tx.ins.map(inputOP);
    const parents = ops.map((op) => this.resolve(op, nesting + 1));
    ensure(
      parents.every((r) => r.height < c.height || (r.height === c.height && r.pos < c.pos)),
      'noncausal predecessor'
    );
    const depth = 1 + Math.max(...parents.map((r) => r.depth));
    ensure(depth <= 16, 'depth limit');
    const vin = sum(parents.map((r) => r.value)),
      vout = sum(c.tx.outs.map((o) => Number(o.value)));
    ensure(vout <= vin, 'value inflation');
    let left = sum(parents.map((r) => r.standing));
    const outputs: Grant[] = c.tx.outs.map((o, i) => {
      const value = amount(Number(o.value)),
        standing = Math.min(value, left);
      left -= standing;
      let key: string | null = null,
        binding: string | null = null;
      const b = bindings[i];
      if (standing > 0) {
        need(b, 'recipient binding unavailable');
        this.meter.charge('receipt');
        this.hook?.('receipt', rival);
        key = verifyReceipt(b, claim(this.scope, 'recipient', id, i, c.proof, b.claim.key, c.tx));
        binding = hash('SIGNED-RECEIPT/v2', b);
      } else ensure(b === null, 'binding on zero');
      return { vout: i, value, standing, key, script: Buffer.from(o.script).toString('hex'), binding };
    });
    const manifest: Manifest = {
      domain: CONTEXT,
      scope: this.scope,
      txid: id,
      inputs: parents.map((r, i) => ({
        outpoint: ops[i],
        value: r.value,
        standing: r.standing,
        key: r.key,
        proof: r.proof,
      })),
      outputs,
      fee: vin - vout,
      burn: left,
    };
    return { manifest, depth };
  }

  private verifyLink(id: string, link: Link, nesting: number, rival: boolean): Resolved[] {
    const { manifest, depth } = this.derive(id, link.bindings, nesting, rival);
    ensure(canonical(link.manifest) === canonical(manifest), 'manifest mismatch');
    const required = [...new Set(manifest.inputs.filter((i) => i.standing > 0).map((i) => i.key!))].sort();
    ensure(
      canonical(link.auth.map((a) => keyId(a.key)).sort()) === canonical(required),
      'authorization coverage'
    );
    for (const a of link.auth) {
      this.meter.charge('shadow');
      this.hook?.('signature', rival);
      shadow(manifest, a.signature, a.key, CONTEXT);
    }
    const c = this.tx(id),
      proof = hash('LINK/v2', manifest);
    return manifest.outputs.map((o) => ({
      kind: o.standing > 0 ? 'positive' : 'zero',
      value: o.value,
      standing: o.standing,
      key: o.key,
      proof: hash('OUTPUT/v2', { link: proof, vout: o.vout }),
      depth,
      height: c.height,
      pos: c.pos,
    }));
  }

  // Serialize even across the before/after RPC awaits. On failure discard all
  // intermediate siblings, parents and parsed records. Require a fresh instance
  // after operational failures, including a stale tip or exhausted work meter.
  private async run<T>(fn: () => T, live: boolean): Promise<T> {
    need(!this.busy, 'overlapping replay');
    this.busy = true;
    try {
      if (this.poisoned) throw this.poisoned;
      if (live) await this.chain.requireCurrent();
      const result = structuredClone(fn());
      if (live) await this.chain.requireCurrent();
      return result;
    } catch (e) {
      this.memo.clear();
      this.confirmed.clear();
      this.stamped = false;
      if (!this.poisoned && !(e instanceof InvalidEvidence))
        this.poisoned = e instanceof Exhausted || e instanceof Unavailable ? e : new InternalError();
      throw this.poisoned ?? e;
    } finally {
      this.busy = false;
    }
  }
  async historical(op: string): Promise<Verdict> {
    try {
      return await this.run(() => this.resolve(op, 0), false);
    } catch (e) {
      return classify(e);
    }
  }
  async current(op: string) {
    try {
      return await this.run(
        () => ({ standing: this.resolve(op, 0), spentness: this.chain.status(op) }),
        true
      );
    } catch (e) {
      return classify(e);
    }
  }
  // The OP_RETURN commits to the full root catalog. Keep it intact, even
  // when only a subset of the catalog is used by this dependency closure.
  project(op: string): Promise<Bundle> {
    return this.run(() => {
      this.resolve(op, 0);
      const records = new Map<string, RecordProof>([[this.anchor, this.records.get(this.anchor)!]]);
      const links = new Map<string, Link>();
      const alternatives: Alternatives = [];
      const visit = (target: string) => {
        const id = target.split(':')[0];
        records.set(id, this.records.get(id)!);
        if (this.roots.has(target) || links.has(id)) return;
        links.set(id, this.links.get(id)!);
        const rivals = this.rivals.get(id);
        if (rivals) alternatives.push([id, rivals]);
        for (const input of this.tx(id).tx.ins) visit(inputOP(input));
      };
      visit(op);
      return {
        roots: [...this.roots.values()],
        anchor: this.anchor,
        records: [...records],
        links: [...links],
        alternatives,
      };
    }, false);
  }
  // For the local signer. No accepted verdict and no automatic signature.
  expected(id: string, bindings: Link['bindings']) {
    const copy = structuredClone(bindings);
    return this.run(() => this.derive(id, copy, 0, false).manifest, true);
  }
}
