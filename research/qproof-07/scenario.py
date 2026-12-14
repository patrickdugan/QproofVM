"""Local test driver. Only the trusted harness speaks this line protocol."""
import base64
import json
import sys
import time
from chain import scan_active, require_current, Unavailable, parse_tx, require, MAX_BLOCKS
from gym import isolated


class Scenario:
    def __init__(self, node):
        self.rpc, self.wallet = node.call, node.wallet
        self.rpc('createwallet', 'qproof07')
        self.miner = self.wallet('getnewaddress', '', 'bech32')
        self.addresses = {}
        self.mined = 0
        self.snapshots = {}
        self.mine(101)

    def mine(self, count):
        self.mined += count
        require(self.mined < MAX_BLOCKS, 'scenario cap including orphaned blocks and genesis')
        return self.rpc('generatetoaddress', count, self.miner)

    def sign(self, raw):
        result = self.wallet('signrawtransactionwithwallet', raw)
        require(result['complete'], 'wallet signing')
        return parse_tx(bytes.fromhex(result['hex']))

    def publish(self, tx):
        require(self.rpc('sendrawtransaction', tx.raw.hex()) == tx.txid, 'broadcast mismatch')

    def remember(self, tx, addresses):
        for i, address in enumerate(addresses):
            require(self.rpc('validateaddress', address)['scriptPubKey'] == tx.outputs[i][1], 'recipient')
            self.addresses[f'{tx.txid}:{i}'] = address

    def spend(self, parent, values):
        ins = [dict(txid=parent, vout=i, sequence=0xfffffffd) for i in range(
            sum(op.startswith(parent + ':') for op in self.addresses))]
        outs = {self.wallet('getnewaddress', '', 'legacy'): v/100_000_000 for v in values}
        tx = self.sign(self.rpc('createrawtransaction', ins, outs))
        require(tx.inputs == tuple((parent, i) for i in range(len(ins))), 'input order')
        require([v for v, _ in tx.outputs] == values, 'amounts')
        self.remember(tx, outs)
        return tx

    def fund(self):
        outputs = {self.wallet('getnewaddress', '', 'legacy'): v for v in (.001, .001, .0005)}
        raw = self.rpc('createrawtransaction', [], outputs)
        tx = self.sign(self.wallet('fundrawtransaction', raw, {'changePosition': 3})['hex'])
        self.remember(tx, outputs)
        self.publish(tx)
        self.mine(1)
        self.funding = tx.txid
        require(self.wallet('lockunspent', False, [dict(txid=tx.txid, vout=i) for i in range(3)]),
                'reserve roots during timestamp funding')
        return tx.txid

    def history(self, digest):
        raw = self.rpc('createrawtransaction', [], {'data': digest})
        anchor = self.sign(self.wallet('fundrawtransaction', raw, {'changePosition': 1})['hex'])
        self.publish(anchor)
        self.mine(1)
        self.wallet('lockunspent', True)
        split = self.spend(self.funding, [100000, 100000, 45000])
        self.publish(split)
        self.mine(1)
        merge = self.spend(split.txid, [195000, 46000])
        self.publish(merge)
        self.mine(1)
        self.a = self.spend(merge.txid, [190000])
        self.b = self.spend(merge.txid, [180000])
        self.publish(self.a)
        self.blocks = self.mine(2)
        return dict(anchor=anchor.txid, split=split.txid, merge=merge.txid,
                    a=self.a.txid, b=self.b.txid)

    def scan(self, ids, outputs):
        wall, cpu = time.perf_counter_ns(), time.process_time_ns()
        view = scan_active(self.rpc)
        data = view.export([i for i in ids if i in view.records])
        data['spentness'] = {}
        for op in outputs:
            txid, idx = op.split(':')
            state = view.status(txid, int(idx))
            utxo = self.rpc('gettxout', txid, int(idx), False)
            require((utxo is None) == (state['state'] == 'spent'), 'Core confirmed UTXO disagreement')
            data['spentness'][op] = state
        require_current(self.rpc, view)
        self.snapshots[view.digest] = view
        return dict(scan=data, mined=self.mined, wall_ns=time.perf_counter_ns()-wall,
                    cpu_ns=time.process_time_ns()-cpu)

    def request(self, method, *args):
        if method == 'fund':
            return self.fund()
        if method == 'owner':
            op, digest = args
            address = self.addresses[op]
            sig = base64.b64decode(self.wallet('signmessage', address, digest), validate=True)
            require(len(sig) == 65 and 31 <= sig[0] <= 34, 'compressed P2PKH signature')
            return dict(pub=self.wallet('getaddressinfo', address)['pubkey'], sig=sig[1:].hex())
        if method == 'history':
            return self.history(*args)
        if method == 'scan':
            return self.scan(*args)
        if method == 'current':
            try:
                require_current(self.rpc, self.snapshots[args[0]])
                return True
            except Unavailable:
                return False
        if method == 'depth_loss':
            self.rpc('invalidateblock', self.blocks[1])
        elif method == 'switch':
            self.rpc('invalidateblock', self.blocks[0])
            self.publish(self.b)
            self.mine(2)
        elif method == 'extend':
            self.mine(1)
        else:
            raise ValueError('unknown scenario request')
        require(self.rpc('getconnectioncount') == 0, 'isolation')


if __name__ == '__main__':
    with isolated() as node:
        scenario = Scenario(node)
        for line in sys.stdin:
            print(json.dumps(scenario.request(*json.loads(line)), separators=(',', ':')), flush=True)
