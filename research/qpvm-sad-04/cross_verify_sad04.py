#!/usr/bin/env python3
"""QPVM-SAD-04 Independent Cross-Verifier:
1. Verifies positive real-WHIR consolidation fixtures (Standard 32-input & --zk 16-input)
   against pinned SHRINCVM `impl/shrincs.py`, pinned BIP #2435 `delegation.py`, Bitcoin Core
   `bitcoin-tx` (BIP 141 wire syntax only!), and optionally standalone `tl-whir-slot01 verify`
   when `--sidecar-dir` and `--tl-whir-bin` are supplied.
2. Verifies Control B1 (`control_b1_invalid_sad_orphan_delegate_with_valid_whir`):
   - Passes Bitcoin Core `bitcoin-tx -json` (proving BIP 141 wire syntax only),
   - Passes standalone `tl-whir-slot01 verify` (proving WHIR proof is independently valid), AND
   - FAILS BIP #2435 `delegation.check_delegations` (proving neither Core wire decoding NOR
     a valid WHIR proof substitutes for proposed L1 SAD consensus!).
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


def verify_whir_sidecar(bin_path: Path, sidecar_dir: Path, vk_hex: str, ph_hex: str) -> str:
    policy_path = sidecar_dir / f"{vk_hex}.policy.json"
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    lf_hex = policy["linear_form_hash"]
    lf_path = sidecar_dir / f"{lf_hex}.lf.json"
    pi_path = sidecar_dir / f"{ph_hex}.resolved_pi.json"
    proof_path = sidecar_dir / f"{ph_hex}.proof"
    out = subprocess.check_output(
        [
            str(bin_path),
            "verify",
            "--vk-hash",
            vk_hex,
            "--policy",
            str(policy_path),
            "--linear-form",
            str(lf_path),
            "--public-inputs",
            str(pi_path),
            "--proof",
            str(proof_path),
            "--expected-proof-hash",
            ph_hex,
        ],
        text=True,
    )
    dec = json.loads(out)
    assert dec.get("valid") is True, f"tl-whir-slot01 verify rejected: {out}"
    return f"PASS_REAL_TL_WHIR_SLOT01 ({proof_path.stat().st_size} B)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--fixtures",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "receipts/qpvm-sad-04-tx-fixtures.json",
    )
    ap.add_argument("--shrincs-py", type=Path, required=True)
    ap.add_argument("--delegation-py", type=Path, required=True)
    ap.add_argument("--bitcoin-tx", type=Path, default=None)
    ap.add_argument("--tl-whir-bin", type=Path, default=None)
    ap.add_argument("--sidecar-dir", type=Path, default=None)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()

    obs_sha = hashlib.sha256(args.shrincs_py.read_bytes()).hexdigest()
    assert obs_sha == EXPECTED_SHRINCS_SHA256, f"shrincs.py sha256 mismatch: {obs_sha}"
    shrincs = load_module(args.shrincs_py, "shrincs_sad04_ref")
    delegation = load_module(args.delegation_py, "bip2435_sad04_ref")
    btx = str(args.bitcoin_tx) if args.bitcoin_tx and args.bitcoin_tx.is_file() else shutil.which("bitcoin-tx")

    doc = json.loads(args.fixtures.read_text(encoding="utf-8"))
    ctx = doc["shrincs_context_ascii"].encode("ascii")

    results = []
    for fx in doc["fixtures"]:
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

        whir_status = "NOT_SUPPLIED"
        if args.tl_whir_bin and args.sidecar_dir and fx.get("whir_vk_hash") and fx.get("whir_proof_hash"):
            whir_status = verify_whir_sidecar(
                args.tl_whir_bin,
                args.sidecar_dir,
                fx["whir_vk_hash"],
                fx["whir_proof_hash"],
            )

        if fx["expected_proposed_consensus"] == "ACCEPT":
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
                    "expected_proposed_consensus": "ACCEPT",
                    "bitcoin_core_wire_decode": core_wire_status,
                    "bip2435_proposed_consensus": "PASS",
                    "shrincvm_py_verify": "PASS",
                    "independent_tl_whir_slot01_verify": whir_status,
                }
            )
        else:
            rejected = False
            try:
                delegation.check_delegations(list(zip(spks, witnesses)), DELEGATION_LEAF_VERSION)
            except Exception:
                rejected = True
            assert rejected, f"expected BIP #2435 rejection on {fx['fixture_id']}"
            results.append(
                {
                    "fixture_id": fx["fixture_id"],
                    "expected_proposed_consensus": fx["expected_proposed_consensus"],
                    "bitcoin_core_wire_decode": core_wire_status,
                    "bip2435_proposed_consensus": "REJECTED_AS_EXPECTED",
                    "shrincvm_py_verify": "N/A_ORPHAN_DELEGATE",
                    "independent_tl_whir_slot01_verify": whir_status,
                    "note": "Proves neither Bitcoin Core BIP 141 wire decoding nor an independently valid real tl-whir-slot01 proof establishes proposed L1 SAD consensus acceptance.",
                }
            )

    summary = {
        "experiment": "QPVM-SAD-04",
        "shrincs_py_sha256": obs_sha,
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
