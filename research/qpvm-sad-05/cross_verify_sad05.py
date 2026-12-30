#!/usr/bin/env python3
"""QPVM-SAD-05 Independent Cross-Verifier:
Verifies all simulated proposed-SAD collateral consolidation fixtures emitted during the
QPVM-SAD-05 multi-batch / missing-proof-retry / post-reorg run against:
  1. Bitcoin Core `bitcoin-tx` (BIP 141/144 wire syntax only — does NOT establish proposed consensus),
  2. Pinned BIP #2435 `delegation.py` (`880dfafb...`), and
  3. Pinned SHRINCVM `impl/shrincs.py` (`sha256: 37fd6d8a...13020`).
Also asserts exact structural invariants of `receipts/qpvm-sad-05-proof-availability-recovery.json`.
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
    assert raw[off : off + 2] == b"\x00\x01"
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
    assert off == len(raw)
    return version + raw[in_start:body_end] + locktime, witnesses


def dsha256_display(data: bytes) -> str:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()[::-1].hex()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--fixtures",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "receipts/qpvm-sad-05-sad-fixtures.json",
    )
    ap.add_argument(
        "--receipt",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "receipts/qpvm-sad-05-proof-availability-recovery.json",
    )
    ap.add_argument("--shrincs-py", type=Path, required=True)
    ap.add_argument("--delegation-py", type=Path, required=True)
    ap.add_argument("--bitcoin-tx", type=Path, default=None)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()

    obs_sha = hashlib.sha256(args.shrincs_py.read_bytes()).hexdigest()
    assert obs_sha == EXPECTED_SHRINCS_SHA256, f"shrincs.py sha256 mismatch: {obs_sha}"
    shrincs = load_module(args.shrincs_py, "shrincs_sad05_ref")
    delegation = load_module(args.delegation_py, "bip2435_sad05_ref")
    btx = str(args.bitcoin_tx) if args.bitcoin_tx and args.bitcoin_tx.is_file() else shutil.which("bitcoin-tx")

    # Audit main receipt invariants
    rec = json.loads(args.receipt.read_text(encoding="utf-8"))
    assert rec["status"] == "PASS"
    assert rec["scenario2_delayed_proof_and_hol_stall"]["asymmetric_main_hash_divergence_observed"] is True
    assert rec["scenario2_delayed_proof_and_hol_stall"]["converged_main_hash_with_node_a"] is True
    assert rec["scenario3_corrupt_and_partial_sidecar_4_faults"]["zero_drift_across_all_4_faults"] is True
    assert rec["scenario3_corrupt_and_partial_sidecar_4_faults"]["node_c_healed_and_converged"] is True
    assert rec["scenario4_consensus_wide_miss_forward_retry"]["forward_retry_settled_without_rollback"] is True
    assert rec["scenario6_live_invalidateblock_reorg_and_4node_convergence"]["four_nodes_identical_main_hash_a_b_c_d"] is True

    doc = json.loads(args.fixtures.read_text(encoding="utf-8"))
    ctx = doc["shrincs_context_ascii"].encode("ascii")

    seen_leaves: set[int] = set()
    results = []
    for fx in doc["fixtures"]:
        leaf = int(fx["stateful_leaf_index"])
        assert leaf not in seen_leaves, f"duplicate SHRINCS stateful leaf {leaf}"
        seen_leaves.add(leaf)

        raw = bytes.fromhex(fx["raw_tx_hex"])
        assert hashlib.sha256(raw).hexdigest() == fx["raw_tx_sha256"]
        no_wit, witnesses = parse_bip141_witnesses(raw)
        assert dsha256_display(no_wit) == fx["txid"]
        assert dsha256_display(raw) == fx["wtxid"]
        spks = [bytes.fromhex(h) for h in fx["spent_spks_hex"]]

        core_wire_status = "NOT_SUPPLIED"
        if btx:
            out = subprocess.check_output([btx, "-json", "-"], input=fx["raw_tx_hex"] + "\n", text=True)
            dec = json.loads(out)
            assert dec["txid"] == fx["txid"]
            assert dec["hash"] == fx["wtxid"]
            assert dec["weight"] == fx["weight_units"]
            assert dec["vsize"] == fx["vbytes_ceil"]
            core_wire_status = "BIP141_WIRE_SYNTAX_PASS_ONLY"

        delegation.check_delegations(list(zip(spks, witnesses)), DELEGATION_LEAF_VERSION)
        pk = bytes.fromhex(fx["shrincs_pk_hex"])
        sh = bytes.fromhex(fx["source_sighash_hex"])
        sig = bytes.fromhex(fx["source_sig_hex"])
        assert witnesses[0][0] == sig
        assert shrincs.shrincs_verify(sh, sig, ctx, pk)
        assert not shrincs.shrincs_verify(sh, sig[:-1] + bytes([sig[-1] ^ 1]), ctx, pk)

        results.append(
            {
                "fixture_id": fx["fixture_id"],
                "inputs": fx["inputs"],
                "stateful_leaf_index": leaf,
                "sad_consensus_status": fx["sad_consensus_status"],
                "bitcoin_core_wire_decode": core_wire_status,
                "bip2435_proposed_consensus": "PASS",
                "shrincvm_py_verify": "PASS",
            }
        )

    summary = {
        "experiment": "QPVM-SAD-05",
        "shrincs_py_sha256": obs_sha,
        "receipt_audit_pass": True,
        "distinct_monotonic_leaves_verified": sorted(seen_leaves),
        "fixtures_checked": len(results),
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
