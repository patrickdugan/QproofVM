// QPROOF-06 canonical transport specialized to the regtest-only receipt and exact scan proof.
import { canonical, hasExactKeys } from './src/canonical';
import { CONTEXT, ZERO_CONTEXT, CLAIM, InvalidEvidence } from './regtest';
import { MAX_ALTERNATIVES, type Bundle } from './custody';
export const MAX_BUNDLE_BYTES = 4 * 1024 * 1024;
const VERSION = 'qproofvm-regtest-only-v1';
const MAX = 21_000_000 * 100_000_000;
const H64 = /^[0-9a-f]{64}$/;
const H96 = /^[0-9a-f]{96}$/;
const K = /^key_[0-9a-f]{96}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;

function need(v: unknown, why: string): asserts v {
  if (!v) throw new InvalidEvidence('wire: ' + why);
}
function obj(x: unknown, keys: string[]): Record<string, unknown> {
  need(hasExactKeys(x, keys), 'object fields');
  return x;
}
function list(x: unknown, max: number, min = 0): unknown[] {
  need(Array.isArray(x) && x.length >= min && x.length <= max, 'array bounds');
  return x;
}
function str(x: unknown, max: number, re?: RegExp): string {
  need(
    typeof x === 'string' &&
      x.length > 0 &&
      x.length <= max &&
      !/[\uD800-\uDFFF]/u.test(x) &&
      (!re || re.test(x)),
    'string bounds/encoding'
  );
  return x;
}
function n(x: unknown, max = MAX): number {
  need(
    typeof x === 'number' && Number.isSafeInteger(x) && !Object.is(x, -0) && x >= 0 && x <= max,
    'integer bounds'
  );
  return x;
}
function op(x: unknown): string {
  const s = str(x, 75, /^[0-9a-f]{64}:(0|[1-9][0-9]{0,9})$/);
  n(Number(s.split(':')[1]), 0xffffffff);
  return s;
}
function optionalKey(x: unknown) {
  if (x !== null) str(x, 100, K);
}
function optionalDigest(x: unknown) {
  if (x !== null) str(x, 96, H96);
}
function key(x: unknown) {
  str(x, 3000, B64URL);
}
function sig(x: unknown) {
  str(x, 24000, B64URL);
}
function rawHex(x: unknown, max: number, empty = false) {
  need(
    typeof x === 'string' && x.length <= max && (empty || x.length > 0) && /^(?:[0-9a-f]{2})*$/.test(x),
    'hex bytes'
  );
}
function receipt(x: unknown) {
  const r = obj(x, ['claim', 'pub', 'sig', 'pq']);
  const c = obj(r.claim, [
    'domain',
    'scope',
    'role',
    'outpoint',
    'value',
    'script',
    'blockhash',
    'rawDigest',
    'key',
  ]);
  need(c.domain === CLAIM && (c.role === 'root' || c.role === 'recipient'), 'claim domain or role');
  str(c.scope, 96, H96);
  op(c.outpoint);
  n(c.value);
  rawHex(c.script, 20000);
  str(c.blockhash, 64, H64);
  str(c.rawDigest, 96, H96);
  key(c.key);
  rawHex(r.pub, 66);
  rawHex(r.sig, 128);
  sig(r.pq);
}
function root(x: unknown): string {
  need(x !== null && typeof x === 'object' && 'kind' in x, 'root type');
  if (x.kind === 'zero') {
    const r = obj(x, ['outpoint', 'kind', 'statement', 'signature']),
      z = obj(r.statement, ['domain', 'scope', 'outpoint', 'value', 'reason', 'authority']);
    const id = op(r.outpoint);
    need(z.domain === ZERO_CONTEXT && op(z.outpoint) === id, 'zero domain/outpoint');
    str(z.scope, 96, H96);
    n(z.value);
    str(z.reason, 256);
    key(z.authority);
    sig(r.signature);
    return id;
  }
  need(x.kind === 'receipt', 'root kind');
  const r = obj(x, ['outpoint', 'kind', 'receipt']);
  receipt(r.receipt);
  return op(r.outpoint);
}
function record(x: unknown) {
  const r = obj(x, ['hex', 'inclusion', 'blockhash', 'tx_count']);
  rawHex(r.hex, 800000);
  str(r.blockhash, 64, H64);
  n(r.tx_count, 2048);
  const i = obj(r.inclusion, ['height', 'pos', 'branch']);
  n(i.height, 255);
  n(i.pos, 2047);
  list(i.branch, 32).forEach((h) => str(h, 64, H64));
}
function link(x: unknown) {
  const l = obj(x, ['manifest', 'bindings', 'auth']),
    m = obj(l.manifest, ['domain', 'scope', 'txid', 'inputs', 'outputs', 'fee', 'burn']);
  need(m.domain === CONTEXT, 'manifest context');
  str(m.scope, 96, H96);
  str(m.txid, 64, H64);
  for (const a of list(m.inputs, 64, 1)) {
    const i = obj(a, ['outpoint', 'value', 'standing', 'key', 'proof']);
    op(i.outpoint);
    n(i.value);
    n(i.standing);
    optionalKey(i.key);
    str(i.proof, 96, H96);
  }
  for (const a of list(m.outputs, 256, 1)) {
    const o = obj(a, ['vout', 'value', 'standing', 'key', 'script', 'binding']);
    n(o.vout, 255);
    n(o.value);
    n(o.standing);
    optionalKey(o.key);
    rawHex(o.script, 20000, true);
    optionalDigest(o.binding);
  }
  n(m.fee);
  n(m.burn);
  list(l.bindings, 256).forEach((b) => {
    if (b !== null) receipt(b);
  });
  for (const a of list(l.auth, 64)) {
    const s = obj(a, ['key', 'signature']);
    key(s.key);
    sig(s.signature);
  }
}
function index(x: unknown, check: (v: unknown) => void) {
  const ids = new Set<string>();
  for (const a of list(x, 256)) {
    const p = list(a, 2, 2),
      id = str(p[0], 64, H64);
    need(!ids.has(id), 'duplicate index key');
    ids.add(id);
    check(p[1]);
  }
}
export function decodeBundle(bytes: Uint8Array): Bundle {
  need(
    bytes instanceof Uint8Array && bytes.byteLength > 0 && bytes.byteLength <= MAX_BUNDLE_BYTES,
    'bundle byte limit'
  );
  const text = Buffer.from(bytes).toString('utf8');
  need(Buffer.from(text).equals(bytes), 'invalid UTF-8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    if (e instanceof SyntaxError) throw new InvalidEvidence('JSON syntax');
    throw e;
  }
  const b = obj(parsed, ['version', 'anchor', 'roots', 'records', 'links', 'alternatives']);
  need(b.version === VERSION, 'version');
  str(b.anchor, 64, H64);
  const roots = new Set<string>();
  for (const r of list(b.roots, 256)) {
    const id = root(r);
    need(!roots.has(id), 'duplicate root');
    roots.add(id);
  }
  index(b.records, record);
  index(b.links, link);
  index(b.alternatives, (a) => list(a, MAX_ALTERNATIVES).forEach(link));
  // Equality with canonical UTF-8 JSON rejects repeated object keys, alternate
  // encodings, noncanonical whitespace, negative zero and surplus nesting.
  need(canonical(parsed) === text, 'noncanonical JSON');
  return {
    anchor: b.anchor,
    roots: b.roots,
    records: b.records,
    links: b.links,
    alternatives: b.alternatives,
  } as Bundle;
}
export function encodeBundle(bundle: Bundle): Buffer {
  const bytes = Buffer.from(canonical({ version: VERSION, ...bundle }), 'utf8');
  decodeBundle(bytes);
  return bytes;
}
