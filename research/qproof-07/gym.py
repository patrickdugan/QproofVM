#!/usr/bin/env python3
"""Disposable Bitcoin Core regtest smoke gym. No external peer or wallet."""
import base64
import contextlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from chain import (GENESIS, InvalidEvidence, Unavailable, scan_active, require_current,
                   parse_tx, verify_inclusion, decode_hex)

CORE_VERSION = 310300
MAX_RPC_RESPONSE = 12 * 1024 * 1024


class RPCError(RuntimeError):
    pass


class Node:
    def __init__(self, path, port):
        self.cookie = Path(path) / 'regtest' / '.cookie'
        self.port = port

    def call(self, method, *params, wallet=False):
        con = http.client.HTTPConnection('127.0.0.1', self.port, timeout=20)
        try:
            token = base64.b64encode(self.cookie.read_bytes().strip()).decode('ascii')
            body = json.dumps({'jsonrpc':'1.0','id':'qproof07','method':method,'params':params})
            con.request('POST','/wallet/qproof07' if wallet else '/',body,
                        {'Authorization':'Basic '+token,'Content-Type':'application/json'})
            res = con.getresponse()
            raw = res.read(MAX_RPC_RESPONSE+1)
            if len(raw)>MAX_RPC_RESPONSE:
                raise RPCError('RPC response cap')
            result = json.loads(raw)
            if result.get('error') is not None:
                raise RPCError(method+': RPC error '+str(result['error'].get('code')))
            if res.status != 200:
                raise RPCError(method+': HTTP status '+str(res.status))
            return result['result']
        finally:
            con.close()

    def wallet(self, method, *params):
        return self.call(method,*params,wallet=True)


@contextlib.contextmanager
def isolated():
    binary = os.environ.get('BITCOIND','bitcoind')
    with tempfile.TemporaryDirectory(prefix='qproof07-regtest-') as tmp:
        with socket.socket() as s:
            s.bind(('127.0.0.1',0))
            port = s.getsockname()[1]
        node = Node(tmp,port)
        args = [binary,'-regtest','-datadir='+tmp,'-server=1','-rpcport='+str(port),
                '-rpcbind=127.0.0.1','-rpcallowip=127.0.0.1','-listen=0','-connect=0',
                '-discover=0','-dnsseed=0','-networkactive=0','-fallbackfee=0.0002',
                '-txindex=1','-persistmempool=0','-printtoconsole=0']
        proc = subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            deadline=time.monotonic()+60
            while True:
                if proc.poll() is not None:
                    raise RPCError('disposable node exited during startup')
                try:
                    info=node.call('getblockchaininfo')
                    break
                except (OSError,RPCError,ValueError):
                    if time.monotonic()>deadline: raise RPCError('node startup timeout')
                    time.sleep(.1)
            if info['chain']!='regtest' or node.call('getblockhash',0)!=GENESIS:
                raise RPCError('wrong isolated chain')
            if node.call('getnetworkinfo')['version']!=CORE_VERSION:
                raise RPCError('unexpected Core version; require 31.3')
            if node.call('getconnectioncount')!=0:
                raise RPCError('unexpected peer connection')
            yield node
        finally:
            try: node.call('stop')
            except (OSError,RPCError,ValueError): pass
            try: proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)


def main():
    checks=[]
    def ok(v,label):
        if not v: raise AssertionError(label)
        checks.append(label)
    def rejects(fn,exc,label):
        try: fn()
        except exc: checks.append(label)
        else: raise AssertionError(label)
    with isolated() as node:
        r,w=node.call,node.wallet
        r('createwallet','qproof07')
        miner=w('getnewaddress','','bech32')
        r('generatetoaddress',101,miner)
        addr=w('getnewaddress','','bech32')
        script=r('validateaddress',addr)['scriptPubKey']
        parent=w('sendtoaddress',addr,0.01)
        r('generatetoaddress',1,miner)
        initial=scan_active(r)
        prec=initial.record(parent)
        matches=[i for i,(v,s) in enumerate(prec.tx.outputs) if v==1_000_000 and s==script]
        ok(len(matches)==1,'exact funded outpoint')
        vout=matches[0]
        ok(initial.status(parent,vout)['state']=='unspent','initial canonical unspent')
        utxo=r('gettxout',parent,vout,False)
        ok(utxo is not None and utxo['bestblock']==initial.tip and utxo['scriptPubKey']['hex']==script,'Core UTXO cross-check')
        def child(amount):
            dest=w('getnewaddress','','bech32')
            raw=r('createrawtransaction',[{'txid':parent,'vout':vout,'sequence':0xfffffffd}],{dest:amount})
            signed=w('signrawtransactionwithwallet',raw)
            ok(signed['complete'],'disposable child signed')
            tx=parse_tx(decode_hex(signed['hex'],400000))
            ok(tx.inputs==((parent,vout),),'exact child input')
            return tx
        a=child(.00999)
        b=child(.00990)
        ok(a.txid!=b.txid,'competing synthetic transactions')
        ok(r('testmempoolaccept',[a.raw.hex()])[0]['allowed'],'A allowed')
        ok(r('sendrawtransaction',a.raw.hex())==a.txid,'A broadcast')
        block_a=r('generatetoaddress',1,miner)[0]
        r('generatetoaddress',2,miner)
        old=scan_active(r)
        ar=old.record(a.txid,3)
        ok(ar.tx.raw==a.raw and ar.blockhash==block_a,'A exact confirmed bytes and depth')
        ok(old.status(parent,vout)['spender']==a.txid,'A canonical spender')
        ok(r('gettxout',parent,vout,False) is None,'Core confirms parent spent')
        ok(not r('testmempoolaccept',[b.raw.hex()])[0]['allowed'],'competing B rejected while A confirmed')
        ok(verify_inclusion(a.txid,ar.pos,ar.count,ar.branch,old.blocks[ar.height].header[36:68]),'A independent merkle inclusion')
        ok(not verify_inclusion(b.txid,ar.pos,ar.count,ar.branch,old.blocks[ar.height].header[36:68]),'wrong txid proof rejected')
        rejects(lambda:old.record(a.txid,4),Unavailable,'insufficient depth')
        require_current(r,old)
        exported=old.export([parent,a.txid],1)
        ok(exported['network']=='regtest' and exported['tip']==old.tip and len(exported['records'])==2,'local export scope')
        # A real selected-chain rollback. Core may return A to mempool, but
        # the local scanner only treats active blocks as confirmation evidence.
        r('invalidateblock',block_a)
        rolled=scan_active(r)
        ok(rolled.height==initial.height and rolled.tip==initial.tip,'rollback to common ancestor')
        rejects(lambda:require_current(r,old),Unavailable,'stale snapshot rejected')
        rejects(lambda:rolled.record(a.txid),Unavailable,'orphaned A unavailable')
        ok(rolled.status(parent,vout)['state']=='unspent','rollback restores confirmed parent')
        # Core's confirmed-only UTXO query ignores resurrected mempool spends.
        ok(r('gettxout',parent,vout,False) is not None,'Core confirms rollback unspent')
        ok(old.status(parent,vout)['spender']==a.txid,'old immutable snapshot retains historical facts')
        # Mine B explicitly on the new active branch; its higher fee also
        # permits replacement of resurrected A under isolated mempool policy.
        accepted=r('testmempoolaccept',[b.raw.hex()])[0]
        ok(accepted['allowed'],'B allowed on replacement branch')
        ok(r('sendrawtransaction',b.raw.hex())==b.txid,'B broadcast')
        block_b=r('generatetoaddress',1,miner)[0]
        r('generatetoaddress',2,miner)
        new=scan_active(r)
        br=new.record(b.txid,3)
        ok(new.height==old.height and new.tip!=old.tip and new.digest!=old.digest,'same-height distinct canonical views')
        ok(br.tx.raw==b.raw and br.blockhash==block_b,'B exact confirmed bytes')
        ok(new.status(parent,vout)['spender']==b.txid,'B canonical spender')
        rejects(lambda:new.record(a.txid),Unavailable,'old conflicting spend absent in new view')
        rejects(lambda:require_current(r,old),Unavailable,'equal-height stale snapshot rejected')
        ok(r('gettxout',parent,vout,False) is None,'Core confirms B consumed parent')
        # A tip extension creates a fresh evidence identity even with unchanged
        # relevant historical facts; local consumers must revalidate.
        r('generatetoaddress',1,miner)
        extended=scan_active(r)
        ok(extended.tip!=new.tip and extended.status(parent,vout)['spender']==b.txid,'tip extension preserves relevant facts')
        rejects(lambda:require_current(r,new),Unavailable,'previous tip refused for current claim')
        require_current(r,extended)
        ok(r('getconnectioncount')==0,'no external peers')
        receipt={'status':'REGTEST_CHAIN_GYM_SMOKE_PASS','core_version':r('getnetworkinfo')['version'],
                 'genesis':GENESIS,'checks':checks,'passed':len(checks),
                 'heights':{'initial':initial.height,'A':old.height,'rollback':rolled.height,
                            'B':new.height,'extended':extended.height},
                 'same_height_reorg':True,'old_new_distinct':old.digest!=new.digest,
                 'full_node_trust':True,'real_core_regtest':True,
                 'dag_v2_integrated':False,'upstream_regtest_receipts':False,
                 'native_pq_settlement':False,'keys_retained':False}
    print(json.dumps(receipt,sort_keys=True,indent=2))


if __name__=='__main__':
    main()
