"""QPROOF-07 gym: isolated regtest active-chain evidence, stdlib only.

Trust boundary: a locally operated, fully validating Bitcoin Core node. We
recompute block/header/transaction identities, linkage, regtest PoW and txid
Merkle inclusion from raw bytes. This is not an independent Bitcoin consensus
implementation, witness-commitment validator or general SPV chain selector.
"""
from dataclasses import dataclass
from hashlib import sha256, sha384
import json
from types import MappingProxyType

GENESIS = '0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206'
BITS = 0x207fffff
TARGET = 0x7fffff << (8 * (0x20 - 3))
MAX_BLOCKS = 256
MAX_TXS = 2048
MAX_SCAN_BYTES = 32 * 1024 * 1024
MAX_BLOCK_BYTES = 4_000_000
MAX_TX_BYTES = 4_000_000  # QPB-04 isolated local block scan, not peer admission
MAX_ITEMS = 4096
MAX_MONEY = 21_000_000 * 100_000_000
COINBASE = ('00' * 32, 0xffffffff)


class InvalidEvidence(ValueError):
    pass


class Unavailable(RuntimeError):
    pass


def require(ok, reason):
    if not ok:
        raise InvalidEvidence(reason)


def dsha(b):
    return sha256(sha256(b).digest()).digest()


def display(b):
    return b[::-1].hex()


def canon(v):
    return json.dumps(v, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def commitment(domain, value):
    return sha384(domain.encode('ascii') + b'\0' + canon(value)).hexdigest()


def decode_hex(s, limit):
    require(isinstance(s, str) and 0 < len(s) <= limit * 2 and len(s) % 2 == 0, 'hex size')
    try:
        b = bytes.fromhex(s)
    except ValueError as exc:
        raise InvalidEvidence('hex encoding') from exc
    require(b.hex() == s, 'noncanonical hex')
    return b


class Reader:
    def __init__(self, b):
        self.b = b
        self.i = 0

    def take(self, n):
        require(type(n) is int and 0 <= n <= len(self.b) - self.i, 'truncated serialization')
        r = self.b[self.i:self.i+n]
        self.i += n
        return r

    def uint(self, n):
        return int.from_bytes(self.take(n), 'little')

    def compact(self, max_value=MAX_ITEMS):
        tag = self.uint(1)
        if tag < 253:
            n = tag
        else:
            size = {253: 2, 254: 4, 255: 8}[tag]
            n = self.uint(size)
            require(n >= {253: 253, 254: 65536, 255: 4294967296}[tag], 'nonminimal CompactSize')
        require(n <= max_value, 'CompactSize limit')
        return n

    def vec(self, cap=MAX_TX_BYTES):
        return self.take(self.compact(cap))


@dataclass(frozen=True)
class Tx:
    raw: bytes
    stripped: bytes
    txid: str
    inputs: tuple
    outputs: tuple  # ordered (satoshis, script_hex)
    coinbase: bool


def read_tx(r):
    start = r.i
    version = r.take(4)
    # Core rejects marker zero with unknown flag, or superfluous witness data.
    first = r.i
    segwit = r.b[r.i:r.i+1] == b'\0'
    if segwit:
        require(r.take(2) == b'\0\x01', 'witness marker/flag')
        first = r.i
    ni = r.compact()
    require(ni > 0, 'empty inputs')
    ins = []
    for _ in range(ni):
        ins.append((display(r.take(32)), r.uint(4)))
        r.vec(10_000)
        r.take(4)
    no = r.compact()
    require(no > 0, 'empty outputs')
    outs = []
    for _ in range(no):
        value = r.uint(8)
        require(value <= MAX_MONEY, 'output money range')
        outs.append((value, r.vec(10_000).hex()))
    require(sum(v for v, _ in outs) <= MAX_MONEY, 'output sum range')
    end_outputs = r.i
    if segwit:
        have = False
        for _ in range(ni):
            count = r.compact()
            have |= count > 0
            for _ in range(count):
                r.vec()
        require(have, 'superfluous witness serialization')
    locktime = r.take(4)
    raw = r.b[start:r.i]
    stripped = version + r.b[first:end_outputs] + locktime
    require(len(raw) <= MAX_TX_BYTES, 'transaction byte cap')
    require(len(set(ins)) == len(ins), 'duplicate input')
    coinbase = len(ins) == 1 and ins[0] == COINBASE
    require(coinbase or COINBASE not in ins, 'misplaced coinbase marker')
    return Tx(raw, stripped, display(dsha(stripped)), tuple(ins), tuple(outs), coinbase)


def parse_tx(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_TX_BYTES, 'transaction byte cap')
    r = Reader(raw)
    tx = read_tx(r)
    require(r.i == len(raw), 'trailing transaction bytes')
    return tx


def merkle_layers(txids):
    require(0 < len(txids) <= MAX_TXS, 'merkle leaf count')
    layer = [decode_hex(t, 32)[::-1] for t in txids]
    require(all(len(x) == 32 for x in layer), 'merkle hash width')
    layers = [layer]
    while len(layer) > 1:
        # Equal real pairs are ambiguous; padding the last odd leaf is fine.
        require(all(layer[i] != layer[i+1] for i in range(0, len(layer)-1, 2)), 'mutated merkle tree')
        padded = layer + [layer[-1]] if len(layer) % 2 else layer
        layer = [dsha(padded[i] + padded[i+1]) for i in range(0, len(padded), 2)]
        layers.append(layer)
    return layers


def branch_for(layers, pos):
    require(type(pos) is int and 0 <= pos < len(layers[0]), 'merkle position')
    branch = []
    for layer in layers[:-1]:
        peer = pos ^ 1
        branch.append(display(layer[peer] if peer < len(layer) else layer[pos]))
        pos //= 2
    return tuple(branch)


def verify_inclusion(txid, pos, count, branch, root):
    """Strict count/position and odd-padding checks; branch hashes in display order."""
    try:
        require(type(count) is int and 1 <= count <= MAX_TXS, 'merkle count')
        require(type(pos) is int and 0 <= pos < count, 'merkle position')
        require(isinstance(branch, (tuple, list)) and len(branch) <= 32, 'merkle branch')
        node = decode_hex(txid, 32)[::-1]
        require(len(node) == 32 and isinstance(root, bytes) and len(root) == 32, 'merkle width')
        for h in branch:
            require(count > 1, 'extra merkle level')
            other = decode_hex(h, 32)[::-1]
            require(len(other) == 32, 'merkle sibling width')
            if pos ^ 1 >= count:
                require(other == node, 'bad odd-leaf padding')
            else:
                require(other != node, 'ambiguous merkle pair')
            node = dsha(other + node if pos & 1 else node + other)
            pos //= 2
            count = (count + 1) // 2
        return count == 1 and pos == 0 and node == root
    except (InvalidEvidence, TypeError):
        return False


@dataclass(frozen=True)
class Block:
    hash: str
    prev: str
    header: bytes
    txs: tuple
    branches: tuple


def parse_block(raw):
    require(isinstance(raw, bytes) and 81 <= len(raw) <= MAX_BLOCK_BYTES, 'block byte cap')
    r = Reader(raw)
    header = r.take(80)
    bh = dsha(header)
    require(int.from_bytes(header[72:76], 'little') == BITS, 'unexpected fixed regtest difficulty')
    require(int.from_bytes(bh, 'little') <= TARGET, 'regtest proof of work')
    count = r.compact(MAX_TXS)
    require(count > 0, 'empty block')
    txs = tuple(read_tx(r) for _ in range(count))
    require(r.i == len(raw), 'trailing block bytes')
    require(txs[0].coinbase and not any(t.coinbase for t in txs[1:]), 'coinbase position')
    ids = [t.txid for t in txs]
    require(len(set(ids)) == len(ids), 'duplicate block txid')
    layers = merkle_layers(ids)
    require(layers[-1][0] == header[36:68], 'block merkle mismatch')
    return Block(display(bh), display(header[4:36]), header, txs,
                 tuple(branch_for(layers, i) for i in range(count)))


@dataclass(frozen=True)
class Record:
    tx: Tx
    blockhash: str
    height: int
    pos: int
    count: int
    branch: tuple


@dataclass(frozen=True)
class Snapshot:
    genesis: str
    tip: str
    height: int
    blocks: tuple
    records: object
    spent: object
    digest: str

    def record(self, txid, min_conf=1):
        require(type(min_conf) is int and min_conf >= 1, 'confirmation policy')
        rec = self.records.get(txid)
        if rec is None or self.height - rec.height + 1 < min_conf:
            raise Unavailable('transaction absent or unsettled in selected view')
        # Same ambiguity guard as upstream SPV: a 64-byte stripped tx could be
        # confused with a Merkle internal node in an untrusted proof.
        require(len(rec.tx.stripped) != 64, '64-byte stripped transaction')
        block = self.blocks[rec.height]
        require(block.hash == rec.blockhash and verify_inclusion(
            txid, rec.pos, rec.count, rec.branch, block.header[36:68]), 'record inclusion')
        return rec

    def status(self, txid, vout, min_conf=1):
        rec = self.record(txid, min_conf)
        require(type(vout) is int and 0 <= vout < len(rec.tx.outputs), 'output index')
        # Genesis output is not part of the spendable UTXO set.
        if rec.height == 0:
            raise Unavailable('genesis outputs excluded')
        spender = self.spent.get((txid, vout))
        return {'state': 'spent' if spender else 'unspent', 'spender': spender,
                'value': rec.tx.outputs[vout][0], 'script': rec.tx.outputs[vout][1],
                'as_of_tip': self.tip}

    def export(self, txids, min_conf=1):
        ids = sorted(set(txids))
        require(len(ids) <= 256, 'export record count')
        records = []
        for txid in ids:
            rec = self.record(txid, min_conf)
            records.append([txid, {'hex': rec.tx.raw.hex(), 'inclusion': {
                'height': rec.height, 'pos': rec.pos, 'branch': list(rec.branch)},
                'blockhash': rec.blockhash, 'tx_count': rec.count}])
        return {'domain': 'QPROOFVM/LOCAL-REGTEST-EVIDENCE/v0', 'network': 'regtest',
                'genesis': self.genesis, 'tip': self.tip, 'height': self.height,
                'scan_digest': self.digest, 'records': records,
                'headers': [[i, b.header.hex()] for i, b in enumerate(self.blocks)]}


def scan_active(rpc):
    """Scan every active raw block in the bounded isolated chain.

    RPC must be the independently configured local full node, never a peer
    bundle. Abort on an unstable tip or incomplete scan. A completed snapshot
    is historical and must be checked against a fresh selected view before use.
    """
    info = rpc('getblockchaininfo')
    require(info['chain'] == 'regtest' and not info.get('pruned', True), 'regtest unpruned node required')
    height, tip = info['blocks'], info['bestblockhash']
    require(type(height) is int and 0 <= height < MAX_BLOCKS, 'chain height cap')
    if rpc('getbestblockhash') != tip:
        raise Unavailable('tip changed before scan')
    require(rpc('getblockhash', 0) == GENESIS, 'regtest genesis mismatch')
    blocks, records, spent = [], {}, {}
    byte_total = 0
    prev = '00' * 32
    for h in range(height + 1):
        expected = rpc('getblockhash', h)
        raw = decode_hex(rpc('getblock', expected, 0), MAX_BLOCK_BYTES)
        byte_total += len(raw)
        require(byte_total <= MAX_SCAN_BYTES, 'scan byte cap')
        block = parse_block(raw)
        require(block.hash == expected and block.prev == prev, 'active block identity/linkage')
        require(h != 0 or block.hash == GENESIS, 'wrong genesis')
        blocks.append(block)
        for pos, tx in enumerate(block.txs):
            require(tx.txid not in records, 'duplicate active txid')
            require(len(records) < MAX_TXS, 'scan transaction cap')
            if not tx.coinbase:
                for op in tx.inputs:
                    prior = records.get(op[0])
                    require(prior is not None and prior.height > 0 and op[1] < len(prior.tx.outputs), 'missing or noncausal previous output')
                    require(op not in spent, 'active scan double spend')
                    spent[op] = tx.txid
            records[tx.txid] = Record(tx, block.hash, h, pos, len(block.txs), block.branches[pos])
        prev = block.hash
    if prev != tip or rpc('getbestblockhash') != tip or rpc('getblockhash', height) != tip:
        raise Unavailable('tip changed during scan')
    # The tip hash commits to the header chain, and the headers bind the
    # validated txid lists. Include raw block digests for exact snapshot identity.
    digest = commitment('QPROOFVM/REGTEST-SCAN/v0',
        {'genesis': GENESIS, 'tip': tip, 'height': height,
         'blocks': [[b.hash, [t.txid for t in b.txs],
                     [sha384(t.raw).hexdigest() for t in b.txs]] for b in blocks]})
    return Snapshot(GENESIS, tip, height, tuple(blocks),
                    MappingProxyType(records), MappingProxyType(spent), digest)


def require_current(rpc, snapshot):
    info = rpc('getblockchaininfo')
    if (info['chain'] != 'regtest' or info['bestblockhash'] != snapshot.tip
            or info['blocks'] != snapshot.height or rpc('getbestblockhash') != snapshot.tip):
        raise Unavailable('snapshot is historical or node view changed')
