import struct
import unittest
from dataclasses import FrozenInstanceError
from chain import (BITS, GENESIS, TARGET, InvalidEvidence, Unavailable, Reader,
                   dsha, display, parse_tx, parse_block, merkle_layers, branch_for,
                   verify_inclusion, scan_active, require_current)

# Canonical Bitcoin genesis coinbase; regtest has the same tx and own header.
GENESIS_TX = bytes.fromhex(
    '01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d'
    '04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e'
    '206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a010000'
    '00434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38'
    'c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000')
U32 = lambda n: struct.pack('<I', n)
U64 = lambda n: struct.pack('<Q', n)


def coinbase(tag):
    return (U32(2)+b'\x01'+bytes(32)+U32(0xffffffff)+b'\x02'+bytes([1,tag])+U32(0xffffffff)
            +b'\x01'+U64(5000000000)+b'\x01\x51'+U32(0))


def spend(txid, vout=0, value=1000, witness=False):
    body = b'\x01'+bytes.fromhex(txid)[::-1]+U32(vout)+b'\x00'+U32(0xfffffffd)+b'\x01'+U64(value)+b'\x01\x51'
    return U32(2)+(b'\x00\x01' if witness else b'')+body+(b'\x01\x01\x01' if witness else b'')+U32(0)


def block(prev, txs, time=1296688603, forced_nonce=None):
    ids = [parse_tx(t).txid for t in txs]
    root = merkle_layers(ids)[-1][0]
    head = U32(1)+bytes.fromhex(prev)[::-1]+root+U32(time)+U32(BITS)
    for nonce in ([forced_nonce] if forced_nonce is not None else range(10000)):
        header = head+U32(nonce)
        if int.from_bytes(dsha(header),'little') <= TARGET:
            return header+bytes([len(txs)])+b''.join(txs)
    raise AssertionError('toy block mining failed')


class MockRPC:
    """Structurally valid synthetic blocks, NOT consensus-valid UTXOs."""
    def __init__(self):
        genesis = block('00'*32,[GENESIS_TX],1296688602,2)
        self.raw = [genesis]
        first = coinbase(1)
        self.raw.append(block(GENESIS,[first]))
        self.parent = parse_tx(first).txid
        self.child = parse_tx(spend(self.parent, witness=True)).txid
        self.raw.append(block(display(dsha(self.raw[-1][:80])),[coinbase(2),spend(self.parent,witness=True)]))
        self.ids = [display(dsha(b[:80])) for b in self.raw]
        self.change = False
        self.reads = 0

    def __call__(self, m, *args):
        if m == 'getblockchaininfo':
            return {'chain':'regtest','pruned':False,'blocks':len(self.raw)-1,'bestblockhash':self.ids[-1]}
        if m == 'getbestblockhash':
            self.reads += 1
            return 'ff'*32 if self.change and self.reads > 1 else self.ids[-1]
        if m == 'getblockhash':
            return self.ids[args[0]]
        if m == 'getblock':
            return self.raw[self.ids.index(args[0])].hex()
        raise AssertionError(m)


class ChainTests(unittest.TestCase):
    def test_genesis(self):
        b = parse_block(block('00'*32,[GENESIS_TX],1296688602,2))
        self.assertEqual(b.hash, GENESIS)
        self.assertEqual(b.txs[0].txid, '4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b')

    def test_witness_stripped_identity(self):
        a,b = parse_tx(spend('11'*32)),parse_tx(spend('11'*32,witness=True))
        self.assertEqual(a.txid,b.txid)
        self.assertEqual(b.stripped,a.raw)
        self.assertNotEqual(b.raw,a.raw)

    def test_compact_and_truncation(self):
        for raw in [b'\xfd\xfc\x00',b'\xfe\xff\xff\x00\x00',b'\xff'+bytes(8),b'\xfd']:
            with self.assertRaises(InvalidEvidence):
                Reader(raw).compact()
        for raw in [GENESIS_TX[:-1],GENESIS_TX+b'\0',b'']:
            with self.assertRaises(InvalidEvidence):
                parse_tx(raw)

    def test_bad_witness(self):
        r = spend('11'*32,witness=True)
        for raw in [r[:5]+b'\x02'+r[6:],r[:-7]+b'\x00'+r[-4:]]:
            with self.assertRaises(InvalidEvidence):
                parse_tx(raw)

    def test_merkle_grid(self):
        for n in range(1,34):
            ids = [dsha(bytes([n,i])).hex() for i in range(n)]
            layers = merkle_layers(ids)
            root = layers[-1][0]
            for i,t in enumerate(ids):
                proof = branch_for(layers,i)
                self.assertTrue(verify_inclusion(t,i,n,proof,root))
                self.assertFalse(verify_inclusion(t,n,n,proof,root))
                self.assertFalse(verify_inclusion(t,i,n,proof+('00'*32,),root))
                self.assertFalse(verify_inclusion('ff'*32,i,n,proof,root))
                if proof:
                    self.assertFalse(verify_inclusion(t,i,n,proof[:-1],root))

    def test_mutated_merkle(self):
        with self.assertRaises(InvalidEvidence):
            merkle_layers(['11'*32,'11'*32])
        ids=['11'*32,'22'*32,'33'*32]
        layers=merkle_layers(ids)
        proof=branch_for(layers,2)
        self.assertFalse(verify_inclusion(ids[2],2,3,('44'*32,proof[1]),layers[-1][0]))

    def test_bad_block(self):
        rpc=MockRPC()
        b=rpc.raw[-1]
        for raw in [b[:-1],b+b'\0',b[:72]+bytes(4)+b[76:],b[:36]+bytes(32)+b[68:]]:
            with self.assertRaises(InvalidEvidence):
                parse_block(raw)

    def test_scan(self):
        rpc=MockRPC()
        s=scan_active(rpc)
        self.assertEqual(s.height,2)
        self.assertEqual(s.status(rpc.parent,0)['spender'],rpc.child)
        self.assertEqual(s.status(rpc.child,0)['state'],'unspent')
        self.assertEqual(len(s.export([rpc.child])['records']),1)
        require_current(rpc,s)
        with self.assertRaises(Unavailable):
            s.record('ff'*32)
        with self.assertRaises(Unavailable):
            s.record(rpc.child,2)
        with self.assertRaises(FrozenInstanceError):
            s.tip='ff'*32
        with self.assertRaises(TypeError):
            s.records[rpc.child]=None

    def test_wrong_view(self):
        rpc=MockRPC()
        rpc.change=True
        with self.assertRaises(Unavailable):
            scan_active(rpc)

    def test_wrong_network(self):
        rpc=MockRPC()
        def other(m,*a):
            v=rpc(m,*a)
            if m=='getblockchaininfo':
                v['chain']='main'
            return v
        with self.assertRaises(InvalidEvidence):
            scan_active(other)


if __name__=='__main__':
    unittest.main(verbosity=2)
