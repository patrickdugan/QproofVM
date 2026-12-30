//! QPVM-SAD-01 Disposable Regtest-Style Batch Simulator & Receipt Generator (CPU-only).
//! Runs real FIPS 205 SLH-DSA-SHA2-128f signing & verification across N in {1, 2, 8, 10, 32, 128}
//! eligible P2MR inputs sharing a signing policy, comparing independently signed inputs against
//! BIP draft #2435 Scoped Authorization Delegation (36-byte minimum depth-1 delegation witness).
//! Also validates externally supplied raw transactions (e.g. from the SHRINCS Python harness)
//! through both `check_delegations_backward` and `check_delegations_declarative`.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use qpvm_sad::p2mr::{
    make_control_block, p2mr_script_pubkey, serialized_witness_bytes, Transaction, TxIn, TxOut,
    P2A_SCRIPT_PUBKEY, SIGHASH_DEFAULT,
};
use qpvm_sad::sad::{
    check_delegations_backward, check_delegations_declarative, SpendInput,
    TEST_DELEGATION_LEAF_VERSION as VER,
};
use qpvm_sad::sha256::{decode_hex, encode_hex, sha256, tapbranch_hash, tapleaf_hash};
use qpvm_sad::slh_dsa::{self, SlhStats};

const PQ_LEAF_VERSION: u8 = 0xc2;
const SLH_CTX: &[u8] = b"QPVM-SAD-01:P2MR:SLH-DSA-128f";

fn make_slh_script(pk: &[u8; 32]) -> Vec<u8> {
    let mut s = Vec::with_capacity(34);
    s.push(0x20);
    s.extend_from_slice(pk);
    s.push(0xac);
    s
}

fn synth_prev_txid(scheme_tag: u8, n: usize, idx: usize) -> [u8; 32] {
    let mut pre = Vec::with_capacity(24);
    pre.extend_from_slice(b"QPVM-SAD-UTXO-");
    pre.push(scheme_tag);
    pre.extend_from_slice(&(n as u32).to_be_bytes());
    pre.extend_from_slice(&(idx as u32).to_be_bytes());
    sha256(&pre)
}

fn build_batch_tx_shell(
    scheme_tag: u8,
    n: usize,
    source_spk: &[u8],
    delegate_spk: &[u8],
    dest_spk: &[u8],
    include_p2a: bool,
) -> (Transaction, Vec<TxOut>) {
    let value_per_input = 100_000u64;
    let total_in = value_per_input * (n as u64);
    let fee = 1_000u64;
    let mut inputs = Vec::with_capacity(n);
    let mut spent = Vec::with_capacity(n);
    for i in 0..n {
        inputs.push(TxIn {
            prev_txid: synth_prev_txid(scheme_tag, n, i),
            prev_vout: 0,
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            witness: Vec::new(),
        });
        spent.push(TxOut {
            value: value_per_input,
            script_pubkey: if i == 0 {
                source_spk.to_vec()
            } else {
                delegate_spk.to_vec()
            },
        });
    }
    let mut outputs = vec![TxOut {
        value: total_in.saturating_sub(fee),
        script_pubkey: dest_spk.to_vec(),
    }];
    if include_p2a {
        outputs.push(TxOut {
            value: 0,
            script_pubkey: P2A_SCRIPT_PUBKEY.to_vec(),
        });
    }
    (
        Transaction {
            version: 2,
            inputs,
            outputs,
            lock_time: 0,
        },
        spent,
    )
}

struct SimRow {
    n: usize,
    mode: &'static str,
    txid: String,
    wtxid: String,
    base_bytes: usize,
    witness_bytes: usize,
    total_bytes: usize,
    weight_units: usize,
    vbytes_ceil: usize,
    sig_and_delegation_bytes: usize,
    script_and_control_bytes: usize,
    witness_framing_bytes: usize,
    delegate_witness_bytes_each: usize,
    sign_ops: usize,
    verify_ops: usize,
    sign_ms: f64,
    verify_ms: f64,
    sign_hash_calls: u64,
    verify_hash_calls: u64,
    verify_sha256_blocks: u64,
    sad_set_ops: usize,
    sad_max_pending_keys: usize,
    raw_tx_sha256: String,
    raw_tx_sample_hex_prefix: String,
}

fn run_slh_dsa_sim(n: usize, sk: &slh_dsa::SlhSecretKey) -> (SimRow, SimRow) {
    let pk = sk.public_key_bytes();
    let leaf_script = make_slh_script(&pk);
    let leaf_b = tapleaf_hash(PQ_LEAF_VERSION, &leaf_script);
    let del_empty = tapleaf_hash(VER, &[]);
    let root_del = tapbranch_hash(&leaf_b, &del_empty);

    // Baseline: N independently signed depth-0 P2MR inputs (no delegation leaf overhead).
    let spk_depth0 = p2mr_script_pubkey(&leaf_b);
    let spk_del_depth1 = p2mr_script_pubkey(&root_del);
    let dest_spk = p2mr_script_pubkey(&sha256(b"QPVM-SAD-01:settlement-dest"));

    // --- 1. Independent signing baseline ---
    let (mut tx_ind, spent_ind) =
        build_batch_tx_shell(1, n, &spk_depth0, &spk_depth0, &dest_spk, true);
    let cb_d0 = make_control_block(PQ_LEAF_VERSION, &[]).unwrap();

    let t_sign0 = Instant::now();
    let mut ind_sign_hashes = 0u64;
    for i in 0..n {
        let sh = tx_ind
            .p2mr_tap_sighash(i, &spent_ind, &leaf_b, SIGHASH_DEFAULT, None, 0xffff_ffff)
            .unwrap();
        let (sig, sstats) = slh_dsa::sign(sk, &sh, SLH_CTX).unwrap();
        ind_sign_hashes += sstats.hash_calls;
        tx_ind.inputs[i].witness = vec![sig, leaf_script.clone(), cb_d0.clone()];
    }
    let ind_sign_ms = t_sign0.elapsed().as_secs_f64() * 1e3;

    let t_ver0 = Instant::now();
    let mut ind_vstats = SlhStats::default();
    let spend_ind: Vec<SpendInput<'_>> = spent_ind
        .iter()
        .zip(tx_ind.inputs.iter())
        .map(|(o, i)| SpendInput {
            spent_script_pubkey: o.script_pubkey.as_slice(),
            witness: i.witness.as_slice(),
        })
        .collect();
    let ind_tel = check_delegations_backward(&spend_ind, VER, None).unwrap();
    let _ = check_delegations_declarative(&spend_ind, VER).unwrap();
    for i in 0..n {
        let sh = tx_ind
            .p2mr_tap_sighash(i, &spent_ind, &leaf_b, SIGHASH_DEFAULT, None, 0xffff_ffff)
            .unwrap();
        let st = slh_dsa::verify(&pk, &sh, SLH_CTX, &tx_ind.inputs[i].witness[0]).unwrap();
        ind_vstats.hash_calls += st.hash_calls;
        ind_vstats.padded_sha256_blocks += st.padded_sha256_blocks;
    }
    let ind_verify_ms = t_ver0.elapsed().as_secs_f64() * 1e3;
    let raw_ind = tx_ind.serialize_bip141();
    let wb_ind = tx_ind.weight_breakdown(VER);

    let ind_row = SimRow {
        n,
        mode: "independent",
        txid: encode_hex(&tx_ind.txid_display()),
        wtxid: encode_hex(&tx_ind.wtxid_display()),
        base_bytes: wb_ind.base_bytes,
        witness_bytes: wb_ind.witness_bytes,
        total_bytes: wb_ind.total_bytes,
        weight_units: wb_ind.weight_units,
        vbytes_ceil: wb_ind.vbytes_ceil,
        sig_and_delegation_bytes: wb_ind.sig_and_delegation_bytes,
        script_and_control_bytes: wb_ind.script_and_control_bytes,
        witness_framing_bytes: wb_ind.witness_framing_bytes,
        delegate_witness_bytes_each: 0,
        sign_ops: n,
        verify_ops: n,
        sign_ms: ind_sign_ms,
        verify_ms: ind_verify_ms,
        sign_hash_calls: ind_sign_hashes,
        verify_hash_calls: ind_vstats.hash_calls,
        verify_sha256_blocks: ind_vstats.padded_sha256_blocks,
        sad_set_ops: ind_tel.set_operations,
        sad_max_pending_keys: ind_tel.max_pending_keys,
        raw_tx_sha256: encode_hex(&sha256(&raw_ind)),
        raw_tx_sample_hex_prefix: encode_hex(&raw_ind[..raw_ind.len().min(64)]),
    };

    // --- 2. Scoped Authorization Delegation (SAD): Input 0 depth-0 source, inputs 1..N depth-1 36 B delegates ---
    let (mut tx_sad, spent_sad) =
        build_batch_tx_shell(2, n, &spk_depth0, &spk_del_depth1, &dest_spk, true);
    let cb_del = make_control_block(VER, &[leaf_b]).unwrap();
    let del_witness = vec![Vec::new(), cb_del];
    let del_wit_bytes = serialized_witness_bytes(&del_witness);
    assert_eq!(del_wit_bytes, 36);

    let t_s1 = Instant::now();
    let sh0 = tx_sad
        .p2mr_tap_sighash(0, &spent_sad, &leaf_b, SIGHASH_DEFAULT, None, 0xffff_ffff)
        .unwrap();
    let (sig0, sad_sstats) = slh_dsa::sign(sk, &sh0, SLH_CTX).unwrap();
    tx_sad.inputs[0].witness = vec![sig0, leaf_script, cb_d0];
    for input in tx_sad.inputs.iter_mut().skip(1) {
        input.witness = del_witness.clone();
    }
    let sad_sign_ms = t_s1.elapsed().as_secs_f64() * 1e3;

    let raw_sad = tx_sad.serialize_bip141();
    let wb_sad = tx_sad.weight_breakdown(VER);

    let t_v1 = Instant::now();
    let spend_sad: Vec<SpendInput<'_>> = spent_sad
        .iter()
        .zip(tx_sad.inputs.iter())
        .map(|(o, i)| SpendInput {
            spent_script_pubkey: o.script_pubkey.as_slice(),
            witness: i.witness.as_slice(),
        })
        .collect();
    let sad_tel = check_delegations_backward(&spend_sad, VER, Some(wb_sad.weight_units)).unwrap();
    let _ = check_delegations_declarative(&spend_sad, VER).unwrap();
    let sh0_v = tx_sad
        .p2mr_tap_sighash(0, &spent_sad, &leaf_b, SIGHASH_DEFAULT, None, 0xffff_ffff)
        .unwrap();
    let sad_vstats = slh_dsa::verify(&pk, &sh0_v, SLH_CTX, &tx_sad.inputs[0].witness[0]).unwrap();
    let sad_verify_ms = t_v1.elapsed().as_secs_f64() * 1e3;

    let sad_row = SimRow {
        n,
        mode: "sad_delegated",
        txid: encode_hex(&tx_sad.txid_display()),
        wtxid: encode_hex(&tx_sad.wtxid_display()),
        base_bytes: wb_sad.base_bytes,
        witness_bytes: wb_sad.witness_bytes,
        total_bytes: wb_sad.total_bytes,
        weight_units: wb_sad.weight_units,
        vbytes_ceil: wb_sad.vbytes_ceil,
        sig_and_delegation_bytes: wb_sad.sig_and_delegation_bytes,
        script_and_control_bytes: wb_sad.script_and_control_bytes,
        witness_framing_bytes: wb_sad.witness_framing_bytes,
        delegate_witness_bytes_each: if n > 1 { del_wit_bytes } else { 0 },
        sign_ops: 1,
        verify_ops: 1,
        sign_ms: sad_sign_ms,
        verify_ms: sad_verify_ms,
        sign_hash_calls: sad_sstats.hash_calls,
        verify_hash_calls: sad_vstats.hash_calls,
        verify_sha256_blocks: sad_vstats.padded_sha256_blocks,
        sad_set_ops: sad_tel.set_operations,
        sad_max_pending_keys: sad_tel.max_pending_keys,
        raw_tx_sha256: encode_hex(&sha256(&raw_sad)),
        raw_tx_sample_hex_prefix: encode_hex(&raw_sad[..raw_sad.len().min(64)]),
    };

    (ind_row, sad_row)
}

fn row_to_json(r: &SimRow) -> String {
    format!(
        concat!(
            "{{\"inputs\":{},\"mode\":\"{}\",\"txid\":\"{}\",\"wtxid\":\"{}\",",
            "\"base_bytes\":{},\"witness_bytes\":{},\"total_bytes\":{},\"weight_units\":{},\"vbytes_ceil\":{},",
            "\"sig_and_delegation_bytes\":{},\"script_and_control_bytes\":{},\"witness_framing_bytes\":{},",
            "\"delegate_witness_bytes_each\":{},\"sign_ops\":{},\"verify_ops\":{},",
            "\"sign_ms\":{:.3},\"verify_ms\":{:.3},\"sign_hash_calls\":{},\"verify_hash_calls\":{},",
            "\"verify_sha256_blocks\":{},\"sad_set_ops\":{},\"sad_max_pending_keys\":{},",
            "\"raw_tx_sha256\":\"{}\",\"raw_tx_sample_hex_prefix\":\"{}\"}}"
        ),
        r.n,
        r.mode,
        r.txid,
        r.wtxid,
        r.base_bytes,
        r.witness_bytes,
        r.total_bytes,
        r.weight_units,
        r.vbytes_ceil,
        r.sig_and_delegation_bytes,
        r.script_and_control_bytes,
        r.witness_framing_bytes,
        r.delegate_witness_bytes_each,
        r.sign_ops,
        r.verify_ops,
        r.sign_ms,
        r.verify_ms,
        r.sign_hash_calls,
        r.verify_hash_calls,
        r.verify_sha256_blocks,
        r.sad_set_ops,
        r.sad_max_pending_keys,
        r.raw_tx_sha256,
        r.raw_tx_sample_hex_prefix,
    )
}

fn cmd_verify_raw(raw_tx_hex_path: &str, spent_spks_path: &str) -> Result<(), String> {
    let raw_hex = fs::read_to_string(raw_tx_hex_path).map_err(|e| e.to_string())?;
    let spks_txt = fs::read_to_string(spent_spks_path).map_err(|e| e.to_string())?;
    let raw = decode_hex(raw_hex.trim()).map_err(|e| e.to_owned())?;
    let tx = Transaction::deserialize_bip141(&raw).map_err(|e| e.to_owned())?;
    let spks: Vec<Vec<u8>> = spks_txt
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| decode_hex(l.trim()).map_err(|e| e.to_owned()))
        .collect::<Result<_, _>>()?;
    if spks.len() != tx.inputs.len() {
        return Err("spent spks count mismatch".to_owned());
    }
    let wb = tx.weight_breakdown(VER);
    let spend_inputs: Vec<SpendInput<'_>> = spks
        .iter()
        .zip(tx.inputs.iter())
        .map(|(s, i)| SpendInput {
            spent_script_pubkey: s.as_slice(),
            witness: i.witness.as_slice(),
        })
        .collect();
    let t0 = Instant::now();
    let tel = check_delegations_backward(&spend_inputs, VER, Some(wb.weight_units))
        .map_err(|e| format!("backward reject: {e:?}"))?;
    let _ = check_delegations_declarative(&spend_inputs, VER)
        .map_err(|e| format!("declarative reject: {e:?}"))?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1e3;
    println!(
        "{{\"valid\":true,\"txid\":\"{}\",\"wtxid\":\"{}\",\"base_bytes\":{},\"witness_bytes\":{},\"total_bytes\":{},\"weight_units\":{},\"vbytes_ceil\":{},\"sig_and_delegation_bytes\":{},\"script_and_control_bytes\":{},\"witness_framing_bytes\":{},\"sad_set_ops\":{},\"sad_max_pending_keys\":{},\"rust_resolver_ms\":{:.4}}}",
        encode_hex(&tx.txid_display()),
        encode_hex(&tx.wtxid_display()),
        wb.base_bytes,
        wb.witness_bytes,
        wb.total_bytes,
        wb.weight_units,
        wb.vbytes_ceil,
        wb.sig_and_delegation_bytes,
        wb.script_and_control_bytes,
        wb.witness_framing_bytes,
        tel.set_operations,
        tel.max_pending_keys,
        elapsed_ms
    );
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("verify-raw") {
        let tx_file = args.get(2).expect("missing raw_tx_hex file");
        let spk_file = args.get(3).expect("missing spks file");
        if let Err(e) = cmd_verify_raw(tx_file, spk_file) {
            eprintln!("{{\"valid\":false,\"error\":\"{e}\"}}");
            std::process::exit(1);
        }
        return;
    }

    let out_path = args.get(1).map(PathBuf::from);
    let mut seed48 = [0u8; 48];
    for (i, b) in seed48.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(13).wrapping_add(5);
    }
    let t_kg = Instant::now();
    let (sk, kg_stats) = slh_dsa::keygen(&seed48);
    let keygen_ms = t_kg.elapsed().as_secs_f64() * 1e3;

    let sizes = [1usize, 2, 8, 10, 32, 128];
    let mut entries = Vec::new();
    for &n in &sizes {
        let (ind, sad) = run_slh_dsa_sim(n, &sk);
        let sig_red_pct =
            100.0 * (1.0 - (sad.sig_and_delegation_bytes as f64) / (ind.sig_and_delegation_bytes as f64));
        let full_wt_red_pct =
            100.0 * (1.0 - (sad.weight_units as f64) / (ind.weight_units as f64));
        let ver_speedup = ind.verify_ms / sad.verify_ms.max(0.001);
        entries.push(format!(
            "{{\"inputs\":{},\"sig_delegation_reduction_pct\":{:.2},\"full_weight_reduction_pct\":{:.2},\"verify_speedup_x\":{:.2},\"independent\":{},\"sad_delegated\":{}}}",
            n,
            sig_red_pct,
            full_wt_red_pct,
            ver_speedup,
            row_to_json(&ind),
            row_to_json(&sad),
        ));
    }

    let json = format!(
        "{{\"scheme\":\"SLH-DSA-SHA2-128f\",\"fips\":\"FIPS-205\",\"pk_bytes\":32,\"sig_bytes\":17088,\"public_key_hex\":\"{}\",\"keygen_ms\":{:.3},\"keygen_hash_calls\":{},\"delegation_leaf_version_hex\":\"ea\",\"bip_draft_commit\":\"880dfabfb7a50ed905bbbdebfbd82330d74f616e\",\"batches\":[{}]}}\n",
        encode_hex(&sk.public_key_bytes()),
        keygen_ms,
        kg_stats.hash_calls,
        entries.join(",")
    );

    if let Some(p) = out_path {
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(&p, &json).expect("write slh benchmark json");
    }
    print!("{json}");
}
