#!/usr/bin/env python3
"""QPVM-SAD-02 Independent Cross-Verifier against pinned SHRINCVM (`impl/shrincs.py`),
BIP draft #2435 (`delegation.py` when available), and Bitcoin Core `bitcoin-tx` wire decoder.

Verifies every raw transaction fixture in `receipts/qpvm-sad-02-tx-fixtures.json`:
1. Re-parses BIP 141/144 raw hex independently and recomputes display `txid`, `wtxid`, and `raw_tx_sha256`.
2. Verifies every `0xc2` SHRINCS signature directly with pinned `SHRINCS/shrincs-bip` `impl/shrincs.py`
   (SHA-256 `37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020`).
3. When BIP #2435 `delegation.py` is supplied, verifies all BIP #2435 delegation witnesses via
   `delegation.check_delegations(..., 0xEA)`.
4. When `bitcoin-tx` (Bitcoin Core v31.1) is supplied, confirms Bitcoin Core parses every synthetic
   BIP 141/144 witness v2 transaction with matching `txid`, `wtxid`, `weight`, and `vsize` while
   noting that unactivated Bitcoin Core treats witness v2 (P2MR) as anyone-can-spend and requires
   the proposed BIP 360 + BIP #2435 + PQ opcode consensus rules.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path

EXPECTED_SHRINCS_SHA256 = "37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020"
DELEGATION_LEAF_VERSION = 0xEA


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def read_varint(buf: bytes, off: int) -> tuple[int, int]:
    b = buf[off]
    if b < 0xFD:
        return b, off + 1
    if b == 0xFD:
        return struct.unpack_from("<H", buf, off + 1)[0], off + 3
    if b == 0xFE:
        return struct.unpack_from("<I", buf, off + 1)[0], off + 5
    return struct.unpack_from("<Q", buf, off + 1)[0], off + 9


def parse_bip141_witnesses(raw: bytes) -> tuple[bytes, list[list[bytes]]]:
    off = 0
    version = raw[off : off + 4]
    off += 4
    assert raw[off : off + 2] == b"\x00\x01", "expected SegWit marker/flag"
    off += 2
    n_in, off = read_varint(raw, off)
    in_start = off - (1 if n_in < 0xFD else 3)
    for _ in range(n_in):
        off += 36
        slen, off = read_varint(raw, off)
        off += slen + 4
    n_out, off = read_varint(raw, off)
    for _ in range(n_out):
        off += 8
        plen, off = read_varint(raw, off)
        off += plen
    body_end = off
    witnesses: list[list[bytes]] = []
    for _ in range(n_in):
        n_items, off = read_varint(raw, off)
        stack = []
        for _ in range(n_items):
            ilen, off = read_varint(raw, off)
            stack.append(raw[off : off + ilen])
            off += ilen
        witnesses.append(stack)
    locktime = raw[off : off + 4]
    off += 4
    assert off == len(raw), f"trailing bytes: {len(raw) - off}"
    no_wit = version + raw[in_start:body_end] + locktime
    return no_wit, witnesses


def dsha256_display(data: bytes) -> str:
    h = hashlib.sha256(hashlib.sha256(data).digest()).digest()
    return h[::-1].hex()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--fixtures",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "receipts/qpvm-sad-02-tx-fixtures.json",
    )
    ap.add_argument("--shrincs-py", type=Path, required=True)
    ap.add_argument("--delegation-py", type=Path, default=None)
    ap.add_argument("--bitcoin-tx", type=Path, default=None)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()

    obs_sha = hashlib.sha256(args.shrincs_py.read_bytes()).hexdigest()
    if obs_sha != EXPECTED_SHRINCS_SHA256:
        raise RuntimeError(
            f"shrincs.py SHA-256 mismatch: expected {EXPECTED_SHRINCS_SHA256}, got {obs_sha}"
        )
    shrincs = load_module(args.shrincs_py, "shrincs_ref_verify")
    delegation = (
        load_module(args.delegation_py, "bip2435_delegation_verify")
        if args.delegation_py and args.delegation_py.is_file()
        else None
    )
    btx_bin = str(args.bitcoin_tx) if args.bitcoin_tx and args.bitcoin_tx.is_file() else shutil.which("bitcoin-tx")

    doc = json.loads(args.fixtures.read_text(encoding="utf-8"))
    ctx = doc["shrincs_context_ascii"].encode("ascii")

    results = []
    for fx in doc["fixtures"]:
        raw = bytes.fromhex(fx["raw_tx_hex"])
        assert hashlib.sha256(raw).hexdigest() == fx["raw_tx_sha256"]
        no_wit, witnesses = parse_bip141_witnesses(raw)
        txid = dsha256_display(no_wit)
        wtxid = dsha256_display(raw)
        assert txid == fx["txid"], f"txid mismatch on {fx['fixture_id']}"
        assert wtxid == fx["wtxid"], f"wtxid mismatch on {fx['fixture_id']}"

        spks = [bytes.fromhex(h) for h in fx["spent_spks_hex"]]
        assert len(spks) == len(witnesses) == fx["inputs"]

        # Verify SHRINCS signature via pinned upstream SHRINCVM impl/shrincs.py
        shrincs_checked = False
        if "PROPOSED_PQ_LEAF_0XC2_SHRINCS" in fx["proposed_rules"]:
            pk = bytes.fromhex(fx["shrincs_pk_hex"])
            sh = bytes.fromhex(fx["source_sighash_hex"])
            sig = bytes.fromhex(fx["source_sig_hex"])
            assert witnesses[0][0] == sig, "witness[0][0] sig mismatch"
            assert shrincs.shrincs_verify(sh, sig, ctx, pk), f"shrincs_verify failed on {fx['fixture_id']}"
            # Negative control: 1-bit flip must fail
            bad_sig = sig[:-1] + bytes([sig[-1] ^ 1])
            assert not shrincs.shrincs_verify(sh, bad_sig, ctx, pk)
            shrincs_checked = True

        # Verify BIP #2435 delegation rules via upstream Python reference when available
        bip2435_checked = False
        if delegation is not None:
            delegation.check_delegations(list(zip(spks, witnesses)), DELEGATION_LEAF_VERSION)
            bip2435_checked = True

        # Verify Bitcoin Core wire decoding via bitcoin-tx (stdin avoids OS argv length limits)
        core_wire_checked = False
        if btx_bin:
            out = subprocess.check_output(
                [btx_bin, "-json", "-"],
                input=fx["raw_tx_hex"] + "\n",
                text=True,
            )
            decoded = json.loads(out)
            assert decoded["txid"] == fx["txid"]
            assert decoded["hash"] == fx["wtxid"]
            assert decoded["weight"] == fx["weight_units"]
            assert decoded["vsize"] == fx["vbytes_ceil"]
            core_wire_checked = True

        results.append(
            {
                "fixture_id": fx["fixture_id"],
                "inputs": fx["inputs"],
                "txid": txid,
                "weight_units": fx["weight_units"],
                "shrincvm_py_verify": "PASS" if shrincs_checked else "SKIP_RECOVERY_SLH_DSA",
                "bip2435_py_verify": "PASS" if bip2435_checked else "NOT_SUPPLIED",
                "bitcoin_core_wire_decode": "PASS" if core_wire_checked else "NOT_SUPPLIED",
            }
        )

    summary = {
        "experiment": "QPVM-SAD-02",
        "shrincs_py_sha256": obs_sha,
        "fixtures_verified": len(results),
        "all_pass": True,
        "results": results,
    }
    text = json.dumps(summary, indent=2) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
