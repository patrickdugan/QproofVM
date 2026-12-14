import assert from 'node:assert/strict';
import { Transaction } from 'bitcoinjs-lib';
import { createHash, randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { canonical } from './src/canonical';
import { shadowIdentity, shadowSign } from './src/shadow-key';
import {
  at,
  Chain,
  CLAIM,
  claim,
  classify,
  CONTEXT,
  GENESIS,
  hash,
  InvalidEvidence,
  policyScope,
  scanPin,
  Unavailable,
  ZERO_CONTEXT,
  type Policy,
  type Receipt,
  type Scan,
} from './regtest';
import {
  Dag,
  catalogDigest,
  localDigest,
  type Alternatives,
  type Bundle,
  type Hook,
  type Link,
  type Pins,
  type RootEntry,
  type Stage,
} from './custody';
import { decodeBundle, encodeBundle, MAX_BUNDLE_BYTES } from './transport';

const driver = spawn('python3', [process.env.SCENARIO!], { stdio: ['pipe', 'pipe', 'inherit'] });
const closed = once(driver, 'close');
const lines = createInterface({ input: driver.stdout })[Symbol.asyncIterator]();
async function request<T>(...params: unknown[]): Promise<T> {
  driver.stdin.write(JSON.stringify(params) + '\n');
  const response = await lines.next();
  assert(!response.done, 'isolated scenario terminated');
  return JSON.parse(response.value);
}
const live = (digest: string) => request<boolean>('current', digest);
type Export = { scan: Scan; mined: number; wall_ns: number; cpu_ns: number };
const scans: unknown[] = [];
async function scan(label: string, ids: string[], outputs: string[]) {
  const { scan: s, mined, wall_ns, cpu_ns } = await request<Export>('scan', ids, outputs);
  const pin = scanPin(s);
  scans.push({
    label,
    height: s.height,
    tip: s.tip,
    scan_digest: s.scan_digest,
    pin,
    mined,
    wall_ns,
    cpu_ns,
    bytes: Buffer.byteLength(canonical(s)),
    spentness: s.spentness,
    selected: s.records.map(([txid, r]) => ({
      txid,
      block: r.blockhash,
      height: r.inclusion.height,
      raw_digest: hash('RAW', r.hex),
      bytes: r.hex.length / 2,
    })),
  });
  return { s, pin, chain: new Chain(s, pin, live) };
}
const clone = <T>(v: T) => structuredClone(v);
const seeds = Array.from({ length: 10 }, () => randomBytes(32));
const keys = seeds.map((seed) => shadowIdentity(seed));
const sign = (i: number, x: unknown, domain: string) => shadowSign(seeds[i], x, domain);
const policy: Policy = {
  network: 'regtest',
  genesis: GENESIS,
  cutoff: 103,
  depth: 2,
  anchorDepth: 2,
  zeroAuthority: keys[2].key_id,
};
const scope = policyScope(policy);
async function bind(
  s: Scan,
  id: string,
  i: number,
  k: number,
  role: 'root' | 'recipient' = 'recipient'
): Promise<Receipt> {
  const c = claim(scope, role, id, i, new Map(s.records).get(id)!, keys[k].public_key);
  const owner = await request<{ pub: string; sig: string }>('owner', at(id, i), hash('OWNER', c));
  const body = { claim: c, ...owner };
  return { ...body, pq: sign(k, body, CLAIM) };
}
function flip(s: string, i = 0) {
  return s.slice(0, i) + (s[i] === 'a' ? 'b' : 'a') + s.slice(i + 1);
}
function trace({ manifest: m }: Link) {
  return {
    txid: m.txid,
    values: m.inputs.map((i) => i.value),
    standing: m.inputs.map((i) => i.standing),
    outputs: m.outputs.map((o) => o.value),
    allocated: m.outputs.map((o) => o.standing),
    fee: m.fee,
    burn: m.burn,
  };
}

async function campaign() {
  const f = await request<string>('fund'),
    zero = at(f, 2);
  const initial = await scan('funding', [f], [at(f), zero]);
  const statement = {
    domain: ZERO_CONTEXT,
    scope,
    outpoint: zero,
    value: 50000,
    authority: keys[2].public_key,
    reason: 'explicit regtest exclusion',
  };
  const roots: RootEntry[] = [
    { outpoint: at(f), kind: 'receipt', receipt: await bind(initial.s, f, 0, 0, 'root') },
    { outpoint: at(f, 1), kind: 'receipt', receipt: await bind(initial.s, f, 1, 1, 'root') },
    { outpoint: zero, kind: 'zero', statement, signature: sign(2, statement, ZERO_CONTEXT) },
  ];
  const catalog = catalogDigest(roots);
  const { anchor, split, merge, a, b } = await request<Record<string, string>>('history', catalog);
  const ids = [f, anchor, split, merge, a, b],
    target = at(a);
  const A = await scan('A', ids, [at(f), zero, at(split), at(merge), target]);
  const pins: Pins = { anchor, catalog, local: localDigest([]) };
  const bundle: Bundle = { anchor, roots, links: [], records: A.s.records, alternatives: [] };
  const open = (
    data = bundle,
    opts: {
      chain?: Chain;
      policy?: Policy;
      pins?: Pins;
      local?: Alternatives;
      budget?: number;
      hook?: Hook;
    } = {}
  ) =>
    new Dag(
      opts.chain ?? A.chain,
      opts.policy ?? policy,
      opts.pins ?? pins,
      data,
      opts.local,
      opts.budget,
      opts.hook
    );
  async function authorize(
    view: ReturnType<typeof open>,
    id: string,
    bindings: Link['bindings'],
    owners: number[]
  ): Promise<Link> {
    const manifest = await view.expected(id, bindings);
    return {
      manifest,
      bindings,
      auth: owners.map((k) => ({ key: keys[k].public_key, signature: sign(k, manifest, CONTEXT) })),
    };
  }
  const first = await authorize(
    open(),
    split,
    [await bind(A.s, split, 0, 3), await bind(A.s, split, 1, 4), null],
    [0, 1]
  );
  bundle.links.push([split, first]);
  const second = await authorize(
    open(),
    merge,
    [await bind(A.s, merge, 0, 5), await bind(A.s, merge, 1, 6)],
    [3, 4]
  );
  bundle.links.push([merge, second]);
  const last = await authorize(open(), a, [await bind(A.s, a, 0, 7)], [5, 6]);
  bundle.links.push([a, last]);
  const rival = await authorize(
    open(),
    split,
    [await bind(A.s, split, 0, 8), first.bindings[1], null],
    [0, 1]
  );
  const local: Alternatives = [[split, [rival]]],
    conflictPins = { ...pins, local: localDigest(local) };
  const controls: Record<string, string> = {};
  function check(name: string, got: string, expected: string) {
    assert.equal(got, expected, name);
    controls[name] = got;
  }
  const wire = encodeBundle(bundle);
  const fromWire = decodeBundle(wire);
  assert.deepEqual(bundle, fromWire);
  const old = open(fromWire);
  const accepted = await old.current(target);
  assert(
    'standing' in accepted && accepted.standing.standing === 190000 && accepted.spentness.state === 'unspent'
  );
  const proof = accepted.standing.proof;
  for (const [id, amounts] of [
    [f, [100000, 100000, 0]],
    [split, [100000, 100000, 0]],
    [merge, [195000, 5000]],
    [a, [190000]],
  ] as const) {
    for (const [i, n] of amounts.entries()) {
      const v = await old.historical(at(id, i));
      assert('standing' in v && v.standing === n && v.kind === (n ? 'positive' : 'zero'));
    }
  }
  const sparse = await old.project(at(split));
  assert.equal(sparse.links.length, 1);
  assert.equal(sparse.records.length, 3);
  const receiver = open(decodeBundle(encodeBundle(sparse)));
  assert.deepEqual(await receiver.historical(at(split)), await old.historical(at(split)));
  assert.equal((await receiver.historical(target)).kind, 'Unavailable');
  const prior = await old.current(zero);
  assert('standing' in prior && prior.standing.kind === 'zero' && prior.spentness.spender === split);
  check('confirmed spent positive root remains historical', (await old.historical(at(f))).kind, 'positive');
  assert.equal(A.s.spentness[at(f)].spender, split);
  const conflict = { ...bundle, alternatives: local };
  check(
    'peer rival',
    (await open(decodeBundle(encodeBundle(conflict))).historical(target)).kind,
    'InvalidEvidence'
  );
  const reverse = clone(bundle);
  reverse.links[0][1] = rival;
  const solo = await open(reverse).historical(at(split));
  assert('key' in solo && solo.key === keys[8].key_id);
  reverse.alternatives = [[split, [first]]];
  check('reversed rival', (await open(reverse).historical(at(split))).kind, 'InvalidEvidence');
  const veto = await open(fromWire, { local, pins: conflictPins }).historical(target);
  assert('reason' in veto && veto.reason.includes('equivocation'));
  check('peer omitted rival retained locally', veto.kind, 'InvalidEvidence');
  check(
    'both sources withhold rival (negative control)',
    (await open(fromWire).historical(target)).kind,
    'positive'
  );
  assert.throws(() => open(bundle, { local }), InvalidEvidence);
  assert.throws(() => new Chain(A.s, initial.pin, live), InvalidEvidence);
  const bogus = clone(A.s);
  bogus.records[0][1].inclusion.branch[0] = GENESIS;
  const edited = clone(bundle);
  edited.records = bogus.records;
  const broken = await open(edited, { chain: new Chain(bogus, scanPin(bogus), live) }).historical(target);
  assert(broken.kind === 'InvalidEvidence' && broken.reason.includes('merkle'));
  check('independent merkle rejection even with matching export', broken.kind, 'InvalidEvidence');
  assert.throws(
    () => new Chain({ ...A.s, network: 'mainnet' }, scanPin({ ...A.s, network: 'mainnet' }), live),
    InvalidEvidence
  );
  assert.throws(() => open(bundle, { policy: { ...policy, genesis: '00'.repeat(32) } }), InvalidEvidence);
  check(
    'wrong policy scope',
    (await open(bundle, { policy: { ...policy, anchorDepth: 3 } }).historical(target)).kind,
    'InvalidEvidence'
  );
  // Mutate only the witness of the actual funding transaction. The txid and
  // inclusion branch still verify. Exact comparison to the local scan must fail.
  const witness = clone(bundle);
  const record = new Map(witness.records).get(f)!;
  const changed = Transaction.fromHex(record.hex);
  changed.ins[0].witness[0][1] ^= 1;
  record.hex = changed.toHex();
  assert.equal(changed.getId(), f);
  const altered = await open(witness).historical(target);
  assert(altered.kind === 'InvalidEvidence' && altered.reason.includes('local scan'));
  check('same txid altered witness', altered.kind, 'InvalidEvidence');
  const partial = clone(rival),
    bad = clone(rival);
  partial.auth.pop();
  bad.auth[1].signature = flip(bad.auth[1].signature);
  const junk: Bundle = { ...bundle, alternatives: [[split, [first, partial, bad]]] };
  check('duplicate, partial and invalid rivals', (await open(junk).historical(target)).kind, 'positive');

  async function negative(
    name: string,
    edit: (data: Bundle) => void,
    expected = 'InvalidEvidence',
    repin = false
  ) {
    const data = clone(bundle);
    edit(data);
    const p = repin ? { ...pins, catalog: catalogDigest(data.roots) } : pins;
    let verdict;
    try {
      verdict = await open(decodeBundle(encodeBundle(data)), { pins: p }).historical(target);
    } catch (e) {
      verdict = classify(e);
    }
    check(name, verdict.kind, expected);
    return verdict;
  }
  await negative('withheld zero', (x) => x.roots.pop(), 'Unavailable');
  await negative('withheld positive enrollment', (x) => x.roots.shift(), 'Unavailable');
  await negative('withheld link', (x) => x.links.shift(), 'Unavailable');
  await negative(
    'missing timestamp',
    (x) => (x.records = x.records.filter(([id]) => id !== anchor)),
    'Unavailable'
  );
  await negative('missing recipient', (x) => (x.links[0][1].bindings[0] = null), 'Unavailable');
  await negative('swapped recipient', (x) => (x.links[0][1].bindings[0] = x.links[0][1].bindings[1]));
  await negative('wrong recipient key', (x) => (x.links[0][1].bindings[0]!.claim.key = keys[7].public_key));
  await negative('omitted signer', (x) => x.links[0][1].auth.pop());
  await negative('duplicate signer', (x) => (x.links[0][1].auth[1] = x.links[0][1].auth[0]));
  await negative('amount changed', (x) => x.links[1][1].manifest.outputs[0].value++);
  await negative('wrong txid', (x) => (x.links[1][1].manifest.txid = a));
  await negative(
    'duplicate input',
    (x) => (x.links[0][1].manifest.inputs[1] = x.links[0][1].manifest.inputs[0])
  );
  await negative(
    'arbitrary zero',
    (x) => {
      const z = x.roots[2];
      assert(z.kind === 'zero');
      z.statement.reason = 'other';
    },
    'InvalidEvidence',
    true
  );
  await negative(
    'bad enrollment PQ',
    (x) => {
      const r = x.roots[0];
      assert(r.kind === 'receipt');
      r.receipt.pq = flip(r.receipt.pq);
    },
    'InvalidEvidence',
    true
  );
  const ownerFail = await negative(
    'bad enrollment owner',
    (x) => {
      const r = x.roots[0];
      assert(r.kind === 'receipt');
      r.receipt.sig = flip(r.receipt.sig);
    },
    'InvalidEvidence',
    true
  );
  assert('reason' in ownerFail && ownerFail.reason === 'owner signature');
  await negative('wrong timestamp commitment', (x) => x.roots.pop(), 'InvalidEvidence', true);
  await negative('wrong block', (x) => (x.records[0][1].blockhash = GENESIS));
  await negative('wrong branch', (x) => (x.records[0][1].inclusion.branch[0] = GENESIS));
  await negative('wrong count', (x) => x.records[0][1].tx_count++);
  await negative('altered raw bytes', (x) => (x.records[0][1].hex = flip(x.records[0][1].hex)));
  const incomplete = clone(rival);
  incomplete.bindings[0] = null;
  check(
    'unavailable rival receipt',
    (await open({ ...bundle, alternatives: [[split, [incomplete]]] }).historical(target)).kind,
    'Unavailable'
  );
  // A verifier failure while evaluating a genuine conflict must never be
  // mistaken for the ordinary false result of a signature check.
  const faults: Record<string, string> = {};
  for (const [stage, rivalOnly] of [
    ['transaction', false],
    ['receipt', false],
    ['timestamp', false],
    ['signature', false],
    ['receipt', true],
    ['signature', true],
    ['alternative', true],
  ] as const) {
    for (const unavailable of [false, true]) {
      const expected = unavailable ? 'Unavailable' : 'InternalError';
      const fault = open(conflict, {
        hook: (s: Stage, r: boolean) => {
          if (s === stage && r === rivalOnly)
            throw unavailable ? new Unavailable('injected') : new Error('injected');
        },
      });
      const v = await fault.historical(target);
      assert.equal(v.kind, expected);
      assert.equal(fault.metrics().cached + fault.metrics().confirmed, 0);
      assert.equal((await fault.historical(zero)).kind, expected);
      faults[[stage, rivalOnly ? 'rival' : 'chosen', expected].join('/')] = v.kind;
    }
  }
  const concurrent = open();
  const [one, two] = await Promise.all([concurrent.current(target), concurrent.historical(zero)]);
  assert('standing' in one && two.kind === 'Unavailable');
  let calls = 0;
  const after = new Chain(A.s, A.pin, async () => ++calls === 1);
  const race = open(bundle, { chain: after });
  const lost = await race.current(target);
  assert('kind' in lost && lost.kind === 'Unavailable' && calls === 2 && race.metrics().cached === 0);
  const costs = [];
  for (const [label, data] of [
    ['baseline', bundle],
    ['adversarial', junk],
  ] as const) {
    const bytes = encodeBundle(data);
    const samples = [];
    for (let i = 0; i < 3; i++) {
      const cpu = process.cpuUsage(),
        start = process.hrtime.bigint();
      const receiver = open(decodeBundle(bytes), { chain: new Chain(A.s, A.pin, live) });
      const v = await receiver.current(target);
      const wall_ns = Number(process.hrtime.bigint() - start),
        usage = process.cpuUsage(cpu);
      assert('standing' in v && v.standing.proof === proof);
      samples.push({
        wall_ns,
        cpu_us: usage.user + usage.system,
        peak_rss_kib: process.resourceUsage().maxRSS,
        work: receiver.metrics(),
      });
    }
    const used = samples[0].work.used;
    assert.equal((await open(data, { budget: used }).historical(target)).kind, 'positive');
    const low = open(data, { budget: used - 1 });
    assert.equal((await low.historical(target)).kind, 'Exhausted');
    assert.equal((await low.historical(zero)).kind, 'Exhausted');
    assert.equal(low.metrics().cached + low.metrics().confirmed, 0);
    costs.push({
      label,
      raw_json_bytes: Buffer.byteLength(canonical(data)),
      encoded_bytes: bytes.length,
      wire_sha256: createHash('sha256').update(bytes).digest('hex'),
      samples,
    });
  }
  const tooMany = Array.from({ length: 8 }, (_, i) => {
    const l = clone(bad);
    l.manifest.burn += i;
    return l;
  });
  assert.throws(
    () => open({ ...bundle, alternatives: [[split, tooMany]] }, { local, pins: conflictPins }),
    InvalidEvidence
  );
  const observed = open(conflict);
  assert.equal((await observed.historical(at(split))).kind, 'InvalidEvidence');
  const lastRivalSignature = open(conflict, { budget: observed.metrics().used - 1 });
  check('exhausted during genuine rival', (await lastRivalSignature.historical(at(split))).kind, 'Exhausted');
  assert.equal(lastRivalSignature.metrics().counts.alternative, 1);
  assert.equal((await lastRivalSignature.historical(zero)).kind, 'Exhausted');
  assert.equal(lastRivalSignature.metrics().cached, 0);
  // Exhaust the next charge after a successful, memoized replay.
  const exact = open(bundle, { budget: costs[0].samples[0].work.used });
  assert.equal((await exact.historical(target)).kind, 'positive');
  assert(exact.metrics().cached > 0);
  check('memo hit after exact budget', (await exact.historical(target)).kind, 'Exhausted');
  assert.equal(exact.metrics().cached, 0);
  const seed = 0x71507;
  let state = seed;
  const random = (n: number) => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return Math.floor((state / 2 ** 32) * n);
  };
  assert.throws(() => decodeBundle(new Uint8Array(MAX_BUNDLE_BYTES + 1)), InvalidEvidence);
  assert.throws(
    () => decodeBundle(Buffer.from('{"anchor":"' + anchor + '",' + wire.toString().slice(1))),
    InvalidEvidence
  );
  for (let i = 0; i < 32; i++) {
    assert.throws(() => decodeBundle(wire.subarray(0, random(wire.length))), InvalidEvidence);
    const data = clone(bundle),
      link = data.links[random(3)][1];
    const sig = link.auth[random(2)];
    sig.signature = flip(sig.signature, random(sig.signature.length - 1));
    const v = await open(decodeBundle(encodeBundle(data))).historical(target);
    assert(v.kind === 'InvalidEvidence' && v.reason === 'SLH signature');
  }

  await request('depth_loss');
  const shallow = await scan('depth loss', ids, [target]);
  assert.equal(shallow.s.height, A.s.height - 1);
  const lostDepth = await open(bundle, { chain: shallow.chain }).historical(target);
  assert(lostDepth.kind === 'Unavailable' && lostDepth.reason === 'confirmation depth');
  check('confirmation loss', lostDepth.kind, 'Unavailable');
  await request('switch');
  const B = await scan('B', ids, [at(f), at(merge), at(b)]);
  assert(B.s.tip !== A.s.tip && B.s.height === A.s.height && B.s.scan_digest !== A.s.scan_digest);
  assert(B.s.spentness[at(merge)].spender === b && A.s.spentness[at(merge)].spender === a);
  assert(!new Map(B.s.records).has(a));
  check('A historical replay on original scan', (await old.historical(target)).kind, 'positive');
  const stale = await old.current(target);
  assert('kind' in stale && stale.kind === 'Unavailable' && old.metrics().cached === 0);
  check('equal height stale cache', stale.kind, 'Unavailable');
  check('A proof on B scan', (await open(bundle, { chain: B.chain }).historical(target)).kind, 'Unavailable');
  const replacement = clone(bundle);
  replacement.links.pop();
  replacement.records = B.s.records;
  const finalB = await authorize(
    open(replacement, { chain: B.chain }),
    b,
    [await bind(B.s, b, 0, 9)],
    [5, 6]
  );
  replacement.links.push([b, finalB]);
  const fresh = open(decodeBundle(encodeBundle(replacement)), { chain: B.chain });
  const result = await fresh.current(at(b));
  assert('standing' in result && result.standing.standing === 180000 && result.spentness.state === 'unspent');
  await request('extend');
  const ext = await scan('extension', ids, [at(b)]);
  const staleB = await fresh.current(at(b));
  assert('kind' in staleB && staleB.kind === 'Unavailable');
  check('stale on extension', staleB.kind, 'Unavailable');
  const extended = open(replacement, { chain: ext.chain });
  assert(extended.scope === fresh.scope && extended.view !== fresh.view);
  const again = await extended.current(at(b));
  assert('standing' in again);
  assert.deepEqual(again.standing, result.standing);
  return {
    status: 'REGTEST_REPLAY_CHECKS_PASSED',
    policy,
    scope,
    pins,
    localConflictPin: conflictPins.local,
    sparse_bytes: encodeBundle(sparse).length,
    scans,
    accounting: [first, second, last, finalB].map(trace),
    controls,
    faults,
    costs,
    seeded: { seed, truncations: 32, signature_mutations: 32 },
    peak_rss_kib: process.resourceUsage().maxRSS,
  };
}
try {
  const receipt = await campaign();
  driver.stdin.end();
  assert.equal((await closed)[0], 0);
  console.log(JSON.stringify(receipt, null, 2));
} finally {
  seeds.forEach((seed) => seed.fill(0));
  driver.stdin.end();
}
