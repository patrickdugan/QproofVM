#!/usr/bin/env python3
"""Native SLH-DSA checks over synthetic manifests; no real Bitcoin data."""
import dataclasses as d
import hashlib as h
import json
import pathlib
import struct
import subprocess
import tempfile

DOMAIN = b'QPROOFVM/TRANSITION/synthetic-v1\x00'
SPKI = bytes.fromhex('3030300b0609608648016503040315032100')
MAX = 21_000_000 * 100_000_000
ZERO = bytes(48)


def need(cond, why):
    if not cond:
        raise ValueError(why)


def digest(label):
    return h.sha256(label.encode('ascii')).digest()


def fixed(b, n):
    need(isinstance(b, bytes) and len(b) == n, 'invalid fixed field')
    return b


def u32(n):
    need(type(n) is int and 0 <= n < 2**32, 'bad u32')
    return struct.pack('>I', n)


def money(n):
    need(type(n) is int and 0 <= n <= MAX, 'bad money')
    return struct.pack('>Q', n)


def keyid(der):
    need(len(der) == 50 and der.startswith(SPKI), 'not SLH-DSA-SHA2-128f SPKI')
    return h.sha384(der).digest()


@d.dataclass(frozen=True)
class Input:
    txid: bytes
    vout: int
    value: int
    standing: int
    owner: bytes
    resolution: bytes  # Digest of externally validated predecessor or explicit zero evidence.


@d.dataclass(frozen=True)
class Output:
    value: int
    script: bytes
    owner: bytes  # Externally validated recipient binding when standing > 0.


@d.dataclass(frozen=True)
class Scope:
    chain: bytes
    policy: bytes
    view: bytes


def derive(scope, txid, inputs, outputs):
    need(0 < len(inputs) <= 64 and 0 < len(outputs) <= 256, 'count')
    need(len({(i.txid, i.vout) for i in inputs}) == len(inputs), 'duplicate input')
    parts = [DOMAIN, fixed(scope.chain, 32), fixed(scope.policy, 32),
             fixed(scope.view, 32), fixed(txid, 32), u32(len(inputs))]
    for i in inputs:
        need(0 <= i.standing <= i.value, 'standing bound')
        need((i.owner == ZERO) == (i.standing == 0), 'owner/standing mismatch')
        need(i.resolution != bytes(32), 'unresolved input')
        parts += [fixed(i.txid, 32), u32(i.vout), money(i.value), money(i.standing),
                  fixed(i.owner, 48), fixed(i.resolution, 32)]
    iv, sv, ov = sum(i.value for i in inputs), sum(i.standing for i in inputs), sum(o.value for o in outputs)
    need(0 <= sv <= iv <= MAX and 0 <= ov <= iv, 'amount conservation')
    parts.append(u32(len(outputs)))
    left = sv
    shares = []
    for o in outputs:
        money(o.value)
        share = min(o.value, left)
        left -= share
        shares.append(share)
        need(isinstance(o.script, bytes) and 0 < len(o.script) <= 10_000, 'script length')
        need((o.owner == ZERO) == (share == 0), 'recipient/standing mismatch')
        parts += [money(o.value), money(share), u32(len(o.script)), o.script, fixed(o.owner, 48)]
    parts += [money(iv - ov), money(left)]
    return b''.join(parts), tuple(shares), frozenset(i.owner for i in inputs if i.standing)


def call(*args, check=True):
    return subprocess.run(['openssl', *map(str, args)], check=check,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def main():
    tests = {}
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td)
        def key(n):
            sk, pk = p / f'private{n}.pem', p / f'public{n}.der'
            call('genpkey', '-algorithm', 'SLH-DSA-SHA2-128f', '-out', sk)
            call('pkey', '-in', sk, '-pubout', '-outform', 'DER', '-out', pk)
            der = pk.read_bytes()
            return sk, der, keyid(der)
        a, b, outsider = (key(n) for n in range(3))
        msg, sig, pub = (p / n for n in ['manifest.bin', 'sig.bin', 'public.der'])
        def sign(k, m):
            msg.write_bytes(m)
            call('pkeyutl', '-sign', '-rawin', '-inkey', k[0], '-in', msg, '-out', sig)
            return k[1], sig.read_bytes()
        def check(der, signature, m):
            if len(signature) != 17088:
                return False
            msg.write_bytes(m); pub.write_bytes(der); sig.write_bytes(signature)
            return call('pkeyutl', '-verify', '-rawin', '-pubin', '-keyform', 'DER', '-inkey', pub,
                        '-in', msg, '-sigfile', sig, check=False) == 0
        def verify(expected, presented, auth):
            try:
                canonical, _, required = expected
                if presented != canonical:
                    return False
                ids = [keyid(der) for der, _ in auth]
                return len(ids) == len(required) and frozenset(ids) == required and all(
                    check(der, signature, canonical) for der, signature in auth)
            except ValueError:
                return False
        def record(name, condition):
            if not condition:
                raise AssertionError(name)
            tests[name] = True
        scope = Scope(digest('synthetic-chain'), digest('policy-A'), digest('view-A'))
        txid = digest('tx-A')
        inputs = [Input(digest('input-A'), 0, 100, 100, a[2], digest('proof-A')),
                  Input(digest('input-B'), 1, 100, 100, b[2], digest('proof-B'))]
        outputs = [Output(100, b'\x51', a[2]), Output(100, b'\x52', b[2])]
        exp = derive(scope, txid, inputs, outputs)
        m, shares, _ = exp
        auth = [sign(a, m), sign(b, m)]
        record('both_real_signatures', verify(exp, m, auth))
        record('joint_coverage_100_100', shares == (100, 100))
        record('signature_order_independent', verify(exp, m, auth[::-1]))
        record('missing_owner_rejected', not verify(exp, m, auth[:1]))
        record('duplicate_owner_rejected', not verify(exp, m, [auth[0], auth[0]]))
        record('outside_owner_rejected', not verify(exp, m, [auth[0], sign(outsider, m)]))
        bad = bytes([auth[0][1][0] ^ 1]) + auth[0][1][1:]
        record('bitflip_rejected', not verify(exp, m, [(auth[0][0], bad), auth[1]]))
        record('truncated_signature_rejected', not verify(exp, m, [(auth[0][0], bad[:-1]), auth[1]]))
        record('wrong_manifest_rejected_before_crypto', not verify(exp, m + b'!', auth))
        variants = {
            'chain': derive(d.replace(scope, chain=digest('chain-B')), txid, inputs, outputs),
            'policy': derive(d.replace(scope, policy=digest('policy-B')), txid, inputs, outputs),
            'view': derive(d.replace(scope, view=digest('view-B')), txid, inputs, outputs),
            'txid': derive(scope, digest('tx-B'), inputs, outputs),
            'prior_digest': derive(scope, txid, [d.replace(inputs[0], resolution=digest('other-proof')), inputs[1]], outputs),
            'script': derive(scope, txid, inputs, [d.replace(outputs[0], script=b'\x53'), outputs[1]]),
            'recipient': derive(scope, txid, inputs, [d.replace(outputs[0], owner=outsider[2]), outputs[1]]),
            'amount_fee': derive(scope, txid, inputs, [d.replace(outputs[0], value=99), outputs[1]]),
            'input_order': derive(scope, txid, inputs[::-1], outputs),
            'output_order': derive(scope, txid, inputs, outputs[::-1]),
        }
        for name, variant in variants.items():
            record('signed_' + name + '_mutation_rejected', variant[0] != m and not verify(variant, variant[0], auth))
        for name, bad_inputs in [('duplicate_outpoint', [inputs[0], inputs[0]]),
                                 ('overclaim', [d.replace(inputs[0], standing=101), inputs[1]]),
                                 ('unresolved_zero', [inputs[0], d.replace(inputs[1], standing=0, owner=ZERO, resolution=bytes(32))])]:
            try:
                derive(scope, txid, bad_inputs, outputs)
            except ValueError:
                record(name + '_rejected', True)
            else:
                record(name + '_rejected', False)
        # Negative result: independently selected incomplete contexts are not resolved by crypto.
        reduced_inputs = [inputs[0], d.replace(inputs[1], standing=0, owner=ZERO, resolution=digest('asserted-zero'))]
        reduced = derive(d.replace(scope, view=digest('incomplete-view')), txid, reduced_inputs,
                         [outputs[0], d.replace(outputs[1], owner=ZERO)])
        reduced_auth = [sign(a, reduced[0])]
        record('reduced_view_accepts_own_manifest', reduced[1] == (100, 0) and verify(reduced, reduced[0], reduced_auth))
        record('full_view_rejects_reduced_manifest', not verify(exp, reduced[0], reduced_auth))
        return {'status': 'PASS_SYNTHETIC_NATIVE_CRYPTO_ONLY',
                'openssl': subprocess.check_output(['openssl', 'version'], text=True).strip(),
                'tests': tests, 'passed': len(tests), 'raw_signature_bytes': len(auth[0][1]),
                'manifest_bytes': len(m), 'full_view_shares': list(shares), 'reduced_view_shares': list(reduced[1]),
                'key_material_retained': False, 'bitcoin_or_upstream_verifier_run': False}


if __name__ == '__main__':
    print(json.dumps(main(), indent=2, sort_keys=True))
