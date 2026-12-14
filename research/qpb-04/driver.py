#!/usr/bin/env python3
"""Test-only local RPC bridge. No external peer, wallet or real funds."""
import json, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'qproof-07'))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from chain import scan_active, require_current, Unavailable, GENESIS, parse_tx, require
from gym import isolated, RPCError

class Scenario:
    def __init__(self,node):
        self.r=node.call; self.w=node.wallet; self.snapshots={}
        self.r('createwallet','qproof07')
        self.miner=self.w('getnewaddress','','bech32')
        self.mined=0; self.mine(101)
    def mine(self,n):
        require(type(n) is int and n>=1 and self.mined+n<256,'block cap')
        self.mined+=n; return self.r('generatetoaddress',n,self.miner)
    def send(self,raw):
        tx=parse_tx(bytes.fromhex(raw))
        require(self.r('sendrawtransaction',raw)==tx.txid,'txid mismatch')
        return tx.txid
    def fund(self,outputs):
        require(isinstance(outputs,dict) and 1<=len(outputs)<=8,'funding shape')
        raw=self.r('createrawtransaction',[],outputs)
        raw=self.w('fundrawtransaction',raw,{'changePosition':len(outputs)})['hex']
        sig=self.w('signrawtransactionwithwallet',raw)
        require(sig['complete'],'wallet funding')
        txid=self.send(sig['hex'])
        return {'txid':txid,'hex':sig['hex'],'vsize':self.r('decoderawtransaction',sig['hex'])['vsize']}
    def scan(self):
        s=scan_active(self.r);require_current(self.r,s);self.snapshots[s.digest]=s
        return {'network':'regtest','genesis':GENESIS,'tip':s.tip,'height':s.height,'digest':s.digest,
                'roots':[[i,b.header[36:68].hex()] for i,b in enumerate(s.blocks)],
                'records':[[id,{'hex':rec.tx.raw.hex(),'stripped':rec.tx.stripped.hex(),'height':rec.height,
                                'pos':rec.pos,'branch':list(rec.branch),'blockhash':rec.blockhash}]
                           for id,rec in s.records.items() if not rec.tx.coinbase],
                'spent':[[f'{id}:{i}',v] for (id,i),v in s.spent.items()]}
    def request(self,m,*a):
        if m=='fund':return self.fund(*a)
        if m=='mine':return self.mine(*a)
        if m=='send':return self.send(*a)
        if m=='test':return self.r('testmempoolaccept',[a[0]])[0]
        if m=='mine_raw':
            # Explicit isolated consensus test. Does not claim relay eligibility.
            raw=a[0]; tx=parse_tx(bytes.fromhex(raw))
            require(self.mined+1<256,'block cap')
            old=self.r('getbestblockhash')
            try: result=self.r('generateblock',self.miner,[raw])
            except RPCError:
                require(self.r('getbestblockhash')==old,'failed candidate altered tip')
                return {'accepted':False}
            require(result['hash']==self.r('getbestblockhash'),'selected block')
            require(tx.txid in self.r('getblock',result['hash'],1)['tx'],'exact tx inclusion')
            self.mined+=1
            return {'accepted':True,'block':result['hash']}
        if m=='vsize':return self.r('decoderawtransaction',a[0])['vsize']
        if m=='scan':return self.scan()
        if m=='current':
            try:require_current(self.r,self.snapshots[a[0]]);return True
            except Unavailable:return False
        if m=='invalidate':self.r('invalidateblock',a[0]);return True
        if m=='reconsider':self.r('reconsiderblock',a[0]);return True
        if m=='network':return {'version':self.r('getnetworkinfo')['version'],'peers':self.r('getconnectioncount')}
        raise ValueError('unknown test command')

if __name__=='__main__':
    with isolated() as n:
        s=Scenario(n)
        for line in sys.stdin:
            print(json.dumps(s.request(*json.loads(line)),separators=(',',':')),flush=True)
