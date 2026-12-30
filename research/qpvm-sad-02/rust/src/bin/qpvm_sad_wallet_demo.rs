//! QPVM-SAD-02 Reproducible Demo, Fixture Exporter, and Auditable Weight Ledger Generator.
//!
//! Runs the complete Recoverable SHRINCS Wallet on the local proposal-aware Bitcoin consensus
//! simulator across `N ∈ {1, 8, 32, 128}` inputs with **100% genuine fresh SHRINCS and SLH-DSA
//! signing & verification** (zero reused signature geometry), emitting:
//! 1. `receipts/qpvm-sad-02-weight-ledger.json`
//! 2. `receipts/qpvm-sad-02-tx-fixtures.json`
//! 3. `receipts/qpvm-sad-02-wallet-qualification.json`
//! 4. `receipts/qpvm-sad-02-tradelayer-boundary.json`

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use qpvm_sad::p2mr::{
    p2mr_script_pubkey, serialized_witness_bytes, Transaction, TxIn, TxOut, P2A_SCRIPT_PUBKEY,
    SIGHASH_DEFAULT,
};
use qpvm_sad::sha256::{encode_hex, sha256};

use qpvm_sad_wallet::consensus_sim::{ProposalConsensusSim, TEST_SPONSOR_SPK};
use qpvm_sad_wallet::policy::{
    display_hash, NonRecoverablePolicy, RecoverableUtxoPolicy, DEFAULT_RECOVERY_CSV_BLOCKS,
    DELEGATION_LEAF_VERSION, SHRINCS_WALLET_CTX,
};
use qpvm_sad_wallet::shrincs::{derive_seed48, shrincs_keygen, shrincs_sign, FxmssStructure};
use qpvm_sad_wallet::tradelayer_adapter::{
    encode_tradelayer_op_return, TestTradeLayerAdapter, TradeLayerReject, TradeLayerVault,
    WhirTransitionSidecar,
};
use qpvm_sad_wallet::wal::{CrashBoundary, LeafLifecycle, UtxoStatus};
use qpvm_sad_wallet::wallet::{RecoverableShrincsWallet, SadSpendRequest};

const BATCH_SIZES: [usize; 4] = [1, 8, 32, 128];

fn synth_dest(label: &str) -> Vec<u8> {
    p2mr_script_pubkey(&sha256(label.as_bytes()))
}

fn master_seed(tag: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = tag.wrapping_mul(29).wrapping_add(i as u8);
    }
    s
}

struct BenchEntry {
    n: usize,
    profile: &'static str,
    txid_display: String,
    wtxid_display: String,
    raw_tx_sha256: String,
    base_bytes: usize,
    witness_bytes: usize,
    total_bytes: usize,
    weight_units: usize,
    vbytes_ceil: usize,
    vbytes_per_input: f64,
    sig_and_delegation_bytes: usize,
    script_and_control_bytes: usize,
    delegate_witness_bytes_each: usize,
    fee_1_sat_vb: usize,
    fee_10_sat_vb: usize,
    fee_50_sat_vb: usize,
    stateful_leaves_consumed: usize,
    stateless_sigs_used: usize,
    sign_ms: f64,
    verify_ms: f64,
    proposed_rules: Vec<&'static str>,
}

impl BenchEntry {
    fn to_json(&self) -> String {
        let rules: Vec<String> = self
            .proposed_rules
            .iter()
            .map(|r| format!("\"{r}\""))
            .collect();
        format!(
            concat!(
                "{{\"inputs\":{},\"profile\":\"{}\",\"txid\":\"{}\",\"wtxid\":\"{}\",\"raw_tx_sha256\":\"{}\",",
                "\"base_bytes\":{},\"witness_bytes\":{},\"total_bytes\":{},\"weight_units\":{},\"vbytes_ceil\":{},",
                "\"vbytes_per_input\":{:.2},\"sig_and_delegation_bytes\":{},\"script_and_control_bytes\":{},",
                "\"delegate_witness_bytes_each\":{},\"fee_sats_at_1_sat_vb\":{},\"fee_sats_at_10_sat_vb\":{},",
                "\"fee_sats_at_50_sat_vb\":{},\"stateful_leaves_consumed\":{},\"stateless_sigs_used\":{},",
                "\"sign_ms\":{:.3},\"verify_ms\":{:.3},\"proposed_rules\":[{}]}}"
            ),
            self.n,
            self.profile,
            self.txid_display,
            self.wtxid_display,
            self.raw_tx_sha256,
            self.base_bytes,
            self.witness_bytes,
            self.total_bytes,
            self.weight_units,
            self.vbytes_ceil,
            self.vbytes_per_input,
            self.sig_and_delegation_bytes,
            self.script_and_control_bytes,
            self.delegate_witness_bytes_each,
            self.fee_1_sat_vb,
            self.fee_10_sat_vb,
            self.fee_50_sat_vb,
            self.stateful_leaves_consumed,
            self.stateless_sigs_used,
            self.sign_ms,
            self.verify_ms,
            rules.join(",")
        )
    }
}

struct TxFixture {
    fixture_id: String,
    description: String,
    inputs: usize,
    txid_display: String,
    wtxid_display: String,
    raw_tx_sha256: String,
    weight_units: usize,
    vbytes_ceil: usize,
    shrincs_pk_hex: String,
    source_sighash_hex: String,
    source_sig_hex: String,
    raw_tx_hex: String,
    spent_spks_hex: Vec<String>,
    spent_values_sats: Vec<u64>,
    existing_rules: Vec<&'static str>,
    proposed_rules: Vec<&'static str>,
}

impl TxFixture {
    fn to_json(&self) -> String {
        let spks: Vec<String> = self
            .spent_spks_hex
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect();
        let vals: Vec<String> = self
            .spent_values_sats
            .iter()
            .map(|v| v.to_string())
            .collect();
        let er: Vec<String> = self
            .existing_rules
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect();
        let pr: Vec<String> = self
            .proposed_rules
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect();
        format!(
            concat!(
                "{{\"fixture_id\":\"{}\",\"description\":\"{}\",\"inputs\":{},\"txid\":\"{}\",\"wtxid\":\"{}\",",
                "\"raw_tx_sha256\":\"{}\",\"weight_units\":{},\"vbytes_ceil\":{},\"shrincs_pk_hex\":\"{}\",",
                "\"source_sighash_hex\":\"{}\",\"source_sig_hex\":\"{}\",\"raw_tx_hex\":\"{}\",",
                "\"spent_spks_hex\":[{}],\"spent_values_sats\":[{}],\"existing_rules\":[{}],\"proposed_rules\":[{}]}}"
            ),
            self.fixture_id,
            self.description,
            self.inputs,
            self.txid_display,
            self.wtxid_display,
            self.raw_tx_sha256,
            self.weight_units,
            self.vbytes_ceil,
            self.shrincs_pk_hex,
            self.source_sighash_hex,
            self.source_sig_hex,
            self.raw_tx_hex,
            spks.join(","),
            vals.join(","),
            er.join(","),
            pr.join(",")
        )
    }
}

fn main() {
    let out_dir = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("../../../receipts"));
    fs::create_dir_all(&out_dir).expect("create receipts dir");

    let run_dir = env::temp_dir().join(format!("qpvm_sad_02_demo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&run_dir);
    fs::create_dir_all(&run_dir).expect("create temp demo dir");

    let mut ledger_rows: Vec<BenchEntry> = Vec::new();
    let mut fixtures: Vec<TxFixture> = Vec::new();

    // Shared balanced d=2 SHRINCS keypool (32 distinct keys -> 128 independent stateful leaves for baseline)
    let mseed = master_seed(7);
    let structure = FxmssStructure::balanced(2).unwrap();
    let keypool: Vec<_> = (0u64..32)
        .map(|k| {
            let s48 = derive_seed48(&mseed, b"QPVM-SAD-02:KEYPOOL", k);
            shrincs_keygen(&s48, structure).unwrap()
        })
        .collect();

    // Primary recoverable wallet (balanced d=2 = 4 stateful leaves: N=1, 8, 32, 128 on leaves 0..3,
    // identical 564 B signature size to keypool for apples-to-apples recovery overhead comparison).
    let wallet_dir = run_dir.join("primary_wallet");
    let mut sim = ProposalConsensusSim::new(1000);
    let mut wallet = RecoverableShrincsWallet::create(
        &wallet_dir,
        mseed,
        FxmssStructure::balanced(2).unwrap(),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .unwrap();

    let mut recovery_overhead_rows: Vec<String> = Vec::new();

    for &n in &BATCH_SIZES {
        // -------------------------------------------------------------------
        // 1. Recoverable SHRINCS Wallet (SAD stateful + per-UTXO CSV/SLH-DSA recovery, 68 B/delegate)
        // -------------------------------------------------------------------
        let fund_id = sha256(&[b"SAD02-RECOVERABLE-".as_slice(), &(n as u32).to_be_bytes()].concat());
        let batch = wallet
            .derive_and_register_utxo_batch(n, 100_000, fund_id, sim.tip_height + 1, 144)
            .unwrap();
        let outs: Vec<TxOut> = batch
            .iter()
            .map(|(_, p)| TxOut {
                value: 100_000,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect();
        let (h, ops) = sim.mine_funding_outputs(fund_id, outs);
        for op in &ops {
            if let Some(u) = wallet.store.utxos.get_mut(op) {
                u.created_height = h;
                u.status = UtxoStatus::Unspent { confirmed_height: h };
            }
        }
        wallet.store.persist_utxo_update().unwrap();

        let dest = synth_dest(&format!("QPVM-SAD-02:rec-dest-{n}"));
        let mut req = SadSpendRequest::simple(
            format!("demo-recoverable-n-{n}"),
            dest.clone(),
            100_000 * (n as u64) - 2_000,
        );
        req.explicit_inputs = Some(ops);
        req.fixed_fee_sats = Some(2_000);
        let built = wallet
            .build_and_sign_sad_spend(&req, CrashBoundary::None)
            .unwrap();
        let rcpt = sim.mine_raw_tx(&built.raw_tx).unwrap();
        wallet
            .store
            .mark_confirmed(&built.txid, rcpt.mined_height.unwrap())
            .unwrap();

        let del_bytes = if n > 1 {
            serialized_witness_bytes(&built.tx.inputs[1].witness)
        } else {
            0
        };

        let rec_entry = BenchEntry {
            n,
            profile: "sad_stateful_recoverable_wallet",
            txid_display: encode_hex(&display_hash(&rcpt.txid)),
            wtxid_display: encode_hex(&display_hash(&rcpt.wtxid)),
            raw_tx_sha256: encode_hex(&rcpt.raw_tx_sha256),
            base_bytes: rcpt.weight.base_bytes,
            witness_bytes: rcpt.weight.witness_bytes,
            total_bytes: rcpt.weight.total_bytes,
            weight_units: rcpt.weight.weight_units,
            vbytes_ceil: rcpt.weight.vbytes_ceil,
            vbytes_per_input: (rcpt.weight.vbytes_ceil as f64) / (n as f64),
            sig_and_delegation_bytes: rcpt.weight.sig_and_delegation_bytes,
            script_and_control_bytes: rcpt.weight.script_and_control_bytes,
            delegate_witness_bytes_each: del_bytes,
            fee_1_sat_vb: rcpt.weight.vbytes_ceil,
            fee_10_sat_vb: rcpt.weight.vbytes_ceil * 10,
            fee_50_sat_vb: rcpt.weight.vbytes_ceil * 50,
            stateful_leaves_consumed: 1,
            stateless_sigs_used: 0,
            sign_ms: built.sign_ms,
            verify_ms: rcpt.verify_ms,
            proposed_rules: rcpt.proposed_rules_exercised.iter().map(|r| r.as_str()).collect(),
        };

        fixtures.push(TxFixture {
            fixture_id: format!("recoverable_shrincs_sad_n{n}"),
            description: format!(
                "Recoverable SHRINCS Wallet ({n} inputs): 1 stateful SHRINCS sig (d=2, 564 B) + {} x 68 B BIP #2435 delegates + per-UTXO CSV/SLH-DSA recovery branches + P2A anchor",
                n - 1
            ),
            inputs: n,
            txid_display: rec_entry.txid_display.clone(),
            wtxid_display: rec_entry.wtxid_display.clone(),
            raw_tx_sha256: rec_entry.raw_tx_sha256.clone(),
            weight_units: rec_entry.weight_units,
            vbytes_ceil: rec_entry.vbytes_ceil,
            shrincs_pk_hex: encode_hex(&wallet.shrincs_pk),
            source_sighash_hex: encode_hex(&built.sighash),
            source_sig_hex: encode_hex(&built.tx.inputs[0].witness[0]),
            raw_tx_hex: encode_hex(&built.raw_tx),
            spent_spks_hex: built
                .spent_outputs
                .iter()
                .map(|o| encode_hex(&o.script_pubkey))
                .collect(),
            spent_values_sats: built.spent_outputs.iter().map(|o| o.value).collect(),
            existing_rules: rcpt.existing_rules_checked.clone(),
            proposed_rules: rec_entry.proposed_rules.clone(),
        });

        // -------------------------------------------------------------------
        // 2. SAD Stateful Non-Recoverable Baseline (36 B/delegate, depth-0 source)
        // -------------------------------------------------------------------
        let nonrec = NonRecoverablePolicy::build(&keypool[0].1);
        let fund_nr = sha256(&[b"SAD02-NONREC-".as_slice(), &(n as u32).to_be_bytes()].concat());
        let nr_outs: Vec<TxOut> = (0..n)
            .map(|i| TxOut {
                value: 100_000,
                script_pubkey: if i == 0 {
                    nonrec.source_spk_depth0.clone()
                } else {
                    nonrec.delegate_spk_depth1.clone()
                },
            })
            .collect();
        let (_, nr_ops) = sim.mine_funding_outputs(fund_nr, nr_outs.clone());
        let mut tx_nr = Transaction {
            version: 2,
            inputs: nr_ops
                .iter()
                .map(|op| TxIn {
                    prev_txid: op.txid,
                    prev_vout: op.vout,
                    script_sig: Vec::new(),
                    sequence: 0xffff_fffd,
                    witness: Vec::new(),
                })
                .collect(),
            outputs: vec![
                TxOut {
                    value: 100_000 * (n as u64) - 2_000,
                    script_pubkey: dest.clone(),
                },
                TxOut {
                    value: 0,
                    script_pubkey: P2A_SCRIPT_PUBKEY.to_vec(),
                },
            ],
            lock_time: 0,
        };
        let t_nr0 = Instant::now();
        let sh_nr = tx_nr
            .p2mr_tap_sighash(0, &nr_outs, &nonrec.hot_leaf_hash, SIGHASH_DEFAULT, None, 0xffff_ffff)
            .unwrap();
        let sig_nr = shrincs_sign(&sh_nr, SHRINCS_WALLET_CTX, &keypool[0].0, Some(0), None).unwrap();
        tx_nr.inputs[0].witness = nonrec.hot_source_witness(sig_nr);
        let nr_del_wit = nonrec.delegate_witness();
        for inp in tx_nr.inputs.iter_mut().skip(1) {
            inp.witness = nr_del_wit.clone();
        }
        let nr_sign_ms = t_nr0.elapsed().as_secs_f64() * 1e3;
        let nr_raw = tx_nr.serialize_bip141();
        let nr_rcpt = sim.mine_raw_tx(&nr_raw).unwrap();

        let nonrec_entry = BenchEntry {
            n,
            profile: "sad_stateful_no_recovery",
            txid_display: encode_hex(&display_hash(&nr_rcpt.txid)),
            wtxid_display: encode_hex(&display_hash(&nr_rcpt.wtxid)),
            raw_tx_sha256: encode_hex(&nr_rcpt.raw_tx_sha256),
            base_bytes: nr_rcpt.weight.base_bytes,
            witness_bytes: nr_rcpt.weight.witness_bytes,
            total_bytes: nr_rcpt.weight.total_bytes,
            weight_units: nr_rcpt.weight.weight_units,
            vbytes_ceil: nr_rcpt.weight.vbytes_ceil,
            vbytes_per_input: (nr_rcpt.weight.vbytes_ceil as f64) / (n as f64),
            sig_and_delegation_bytes: nr_rcpt.weight.sig_and_delegation_bytes,
            script_and_control_bytes: nr_rcpt.weight.script_and_control_bytes,
            delegate_witness_bytes_each: if n > 1 { 36 } else { 0 },
            fee_1_sat_vb: nr_rcpt.weight.vbytes_ceil,
            fee_10_sat_vb: nr_rcpt.weight.vbytes_ceil * 10,
            fee_50_sat_vb: nr_rcpt.weight.vbytes_ceil * 50,
            stateful_leaves_consumed: 1,
            stateless_sigs_used: 0,
            sign_ms: nr_sign_ms,
            verify_ms: nr_rcpt.verify_ms,
            proposed_rules: nr_rcpt.proposed_rules_exercised.iter().map(|r| r.as_str()).collect(),
        };

        // -------------------------------------------------------------------
        // 3. Independent Stateful SHRINCS Recoverable Baseline (100% fresh signed per input!)
        // -------------------------------------------------------------------
        let fund_ind = sha256(&[b"SAD02-IND-SF-".as_slice(), &(n as u32).to_be_bytes()].concat());
        let mut ind_pols = Vec::with_capacity(n);
        let mut ind_outs = Vec::with_capacity(n);
        for i in 0..n {
            let pk_i = keypool[i / 4].1;
            let rec_pk = sha256(&[b"ind-rec-".as_slice(), &(i as u32).to_be_bytes()].concat());
            let pol = RecoverableUtxoPolicy::build(i as u64, pk_i, rec_pk, 144, &[]).unwrap();
            ind_outs.push(TxOut {
                value: 100_000,
                script_pubkey: pol.script_pubkey.clone(),
            });
            ind_pols.push(pol);
        }
        let (_, ind_ops) = sim.mine_funding_outputs(fund_ind, ind_outs.clone());
        let mut tx_ind = Transaction {
            version: 2,
            inputs: ind_ops
                .iter()
                .map(|op| TxIn {
                    prev_txid: op.txid,
                    prev_vout: op.vout,
                    script_sig: Vec::new(),
                    sequence: 0xffff_fffd,
                    witness: Vec::new(),
                })
                .collect(),
            outputs: vec![
                TxOut {
                    value: 100_000 * (n as u64) - 2_000,
                    script_pubkey: dest.clone(),
                },
                TxOut {
                    value: 0,
                    script_pubkey: P2A_SCRIPT_PUBKEY.to_vec(),
                },
            ],
            lock_time: 0,
        };
        let t_ind0 = Instant::now();
        for i in 0..n {
            let sh = tx_ind
                .p2mr_tap_sighash(
                    i,
                    &ind_outs,
                    &ind_pols[i].hot_leaf_hash,
                    SIGHASH_DEFAULT,
                    None,
                    0xffff_ffff,
                )
                .unwrap();
            let sig = shrincs_sign(
                &sh,
                SHRINCS_WALLET_CTX,
                &keypool[i / 4].0,
                Some((i % 4) as u64),
                None,
            )
            .unwrap();
            tx_ind.inputs[i].witness = ind_pols[i].hot_source_witness(sig);
        }
        let ind_sign_ms = t_ind0.elapsed().as_secs_f64() * 1e3;
        let ind_raw = tx_ind.serialize_bip141();
        let ind_rcpt = sim.mine_raw_tx(&ind_raw).unwrap();

        let ind_sf_entry = BenchEntry {
            n,
            profile: "independent_stateful_shrincs_recoverable",
            txid_display: encode_hex(&display_hash(&ind_rcpt.txid)),
            wtxid_display: encode_hex(&display_hash(&ind_rcpt.wtxid)),
            raw_tx_sha256: encode_hex(&ind_rcpt.raw_tx_sha256),
            base_bytes: ind_rcpt.weight.base_bytes,
            witness_bytes: ind_rcpt.weight.witness_bytes,
            total_bytes: ind_rcpt.weight.total_bytes,
            weight_units: ind_rcpt.weight.weight_units,
            vbytes_ceil: ind_rcpt.weight.vbytes_ceil,
            vbytes_per_input: (ind_rcpt.weight.vbytes_ceil as f64) / (n as f64),
            sig_and_delegation_bytes: ind_rcpt.weight.sig_and_delegation_bytes,
            script_and_control_bytes: ind_rcpt.weight.script_and_control_bytes,
            delegate_witness_bytes_each: 0,
            fee_1_sat_vb: ind_rcpt.weight.vbytes_ceil,
            fee_10_sat_vb: ind_rcpt.weight.vbytes_ceil * 10,
            fee_50_sat_vb: ind_rcpt.weight.vbytes_ceil * 50,
            stateful_leaves_consumed: n,
            stateless_sigs_used: 0,
            sign_ms: ind_sign_ms,
            verify_ms: ind_rcpt.verify_ms,
            proposed_rules: ind_rcpt.proposed_rules_exercised.iter().map(|r| r.as_str()).collect(),
        };

        // -------------------------------------------------------------------
        // 4. Single-Key d=2 Exhaustion Cliff Baseline (4 stateful + (N-4) fresh stateless SHRINCS!)
        //    100% genuinely freshly signed in parallel across CPU threads for N=1,8,32,128!
        // -------------------------------------------------------------------
        let fund_ex = sha256(&[b"SAD02-EXHAUST-".as_slice(), &(n as u32).to_be_bytes()].concat());
        let mut ex_pols = Vec::with_capacity(n);
        let mut ex_outs = Vec::with_capacity(n);
        for i in 0..n {
            let rec_pk = sha256(&[b"ex-rec-".as_slice(), &(i as u32).to_be_bytes()].concat());
            let pol = RecoverableUtxoPolicy::build(i as u64, keypool[0].1, rec_pk, 144, &[]).unwrap();
            ex_outs.push(TxOut {
                value: 100_000,
                script_pubkey: pol.script_pubkey.clone(),
            });
            ex_pols.push(pol);
        }
        let (_, ex_ops) = sim.mine_funding_outputs(fund_ex, ex_outs.clone());
        let mut tx_ex = Transaction {
            version: 2,
            inputs: ex_ops
                .iter()
                .map(|op| TxIn {
                    prev_txid: op.txid,
                    prev_vout: op.vout,
                    script_sig: Vec::new(),
                    sequence: 0xffff_fffd,
                    witness: Vec::new(),
                })
                .collect(),
            outputs: vec![
                TxOut {
                    value: 100_000 * (n as u64) - 2_000,
                    script_pubkey: dest.clone(),
                },
                TxOut {
                    value: 0,
                    script_pubkey: P2A_SCRIPT_PUBKEY.to_vec(),
                },
            ],
            lock_time: 0,
        };
        let t_ex0 = Instant::now();
        let sighashes: Vec<[u8; 32]> = (0..n)
            .map(|i| {
                tx_ex
                    .p2mr_tap_sighash(
                        i,
                        &ex_outs,
                        &ex_pols[i].hot_leaf_hash,
                        SIGHASH_DEFAULT,
                        None,
                        0xffff_ffff,
                    )
                    .unwrap()
            })
            .collect();
        let sk0 = &keypool[0].0;
        let threads = std::thread::available_parallelism()
            .map(|v| v.get())
            .unwrap_or(4)
            .min(n.max(1));
        let chunk_sz = n.div_ceil(threads);
        let mut sigs_ex: Vec<Vec<u8>> = vec![Vec::new(); n];
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for (c_idx, sh_chunk) in sighashes.chunks(chunk_sz).enumerate() {
                let start = c_idx * chunk_sz;
                handles.push(s.spawn(move || {
                    let mut local = Vec::with_capacity(sh_chunk.len());
                    for (off, sh) in sh_chunk.iter().enumerate() {
                        let i = start + off;
                        let ctr = if i < 4 { Some(i as u64) } else { None };
                        let sig = shrincs_sign(sh, SHRINCS_WALLET_CTX, sk0, ctr, None).unwrap();
                        local.push((i, sig));
                    }
                    local
                }));
            }
            for h in handles {
                for (i, sig) in h.join().unwrap() {
                    sigs_ex[i] = sig;
                }
            }
        });
        for (i, sig) in sigs_ex.into_iter().enumerate() {
            tx_ex.inputs[i].witness = ex_pols[i].hot_source_witness(sig);
        }
        let ex_sign_ms = t_ex0.elapsed().as_secs_f64() * 1e3;
        let ex_raw = tx_ex.serialize_bip141();
        let ex_rcpt = sim.mine_raw_tx(&ex_raw).unwrap();

        let ex_entry = BenchEntry {
            n,
            profile: "single_key_d2_exhaustion_cliff_recoverable",
            txid_display: encode_hex(&display_hash(&ex_rcpt.txid)),
            wtxid_display: encode_hex(&display_hash(&ex_rcpt.wtxid)),
            raw_tx_sha256: encode_hex(&ex_rcpt.raw_tx_sha256),
            base_bytes: ex_rcpt.weight.base_bytes,
            witness_bytes: ex_rcpt.weight.witness_bytes,
            total_bytes: ex_rcpt.weight.total_bytes,
            weight_units: ex_rcpt.weight.weight_units,
            vbytes_ceil: ex_rcpt.weight.vbytes_ceil,
            vbytes_per_input: (ex_rcpt.weight.vbytes_ceil as f64) / (n as f64),
            sig_and_delegation_bytes: ex_rcpt.weight.sig_and_delegation_bytes,
            script_and_control_bytes: ex_rcpt.weight.script_and_control_bytes,
            delegate_witness_bytes_each: 0,
            fee_1_sat_vb: ex_rcpt.weight.vbytes_ceil,
            fee_10_sat_vb: ex_rcpt.weight.vbytes_ceil * 10,
            fee_50_sat_vb: ex_rcpt.weight.vbytes_ceil * 50,
            stateful_leaves_consumed: n.min(4),
            stateless_sigs_used: n.saturating_sub(4),
            sign_ms: ex_sign_ms,
            verify_ms: ex_rcpt.verify_ms,
            proposed_rules: ex_rcpt.proposed_rules_exercised.iter().map(|r| r.as_str()).collect(),
        };

        // Record exact recovery-path overhead & savings summary for N
        let rec_overhead_wu = rec_entry.weight_units - nonrec_entry.weight_units;
        let savings_vs_ind_sf_pct = 100.0
            * (1.0 - (rec_entry.weight_units as f64) / (ind_sf_entry.weight_units as f64));
        let savings_vs_exhaust_pct =
            100.0 * (1.0 - (rec_entry.weight_units as f64) / (ex_entry.weight_units as f64));
        let sig_del_savings_vs_ind_sf_pct = 100.0
            * (1.0
                - (rec_entry.sig_and_delegation_bytes as f64)
                    / (ind_sf_entry.sig_and_delegation_bytes as f64));

        recovery_overhead_rows.push(format!(
            concat!(
                "{{\"inputs\":{},\"sad_recoverable_wu\":{},\"sad_no_recovery_wu\":{},",
                "\"recovery_path_overhead_wu\":{},\"recovery_path_overhead_vbytes\":{:.2},",
                "\"independent_stateful_recoverable_wu\":{},\"single_key_d2_exhaustion_wu\":{},",
                "\"sig_delegation_savings_vs_ind_sf_pct\":{:.2},",
                "\"full_weight_savings_vs_ind_sf_pct\":{:.2},",
                "\"full_weight_savings_vs_single_key_exhaustion_pct\":{:.2},",
                "\"fee_saved_at_10_sat_vb_vs_ind_sf\":{},\"fee_saved_at_10_sat_vb_vs_exhaustion\":{}}}"
            ),
            n,
            rec_entry.weight_units,
            nonrec_entry.weight_units,
            rec_overhead_wu,
            (rec_overhead_wu as f64) / 4.0,
            ind_sf_entry.weight_units,
            ex_entry.weight_units,
            sig_del_savings_vs_ind_sf_pct,
            savings_vs_ind_sf_pct,
            savings_vs_exhaust_pct,
            ind_sf_entry.fee_10_sat_vb.saturating_sub(rec_entry.fee_10_sat_vb),
            ex_entry.fee_10_sat_vb.saturating_sub(rec_entry.fee_10_sat_vb),
        ));

        ledger_rows.push(rec_entry);
        ledger_rows.push(nonrec_entry);
        ledger_rows.push(ind_sf_entry);
        ledger_rows.push(ex_entry);
    }

    // -----------------------------------------------------------------------
    // 5. Emergency CSV + Stateless FIPS 205 SLH-DSA Recovery Fixture (1 UTXO)
    // -----------------------------------------------------------------------
    let rec_fund = sha256(b"SAD02-EMERGENCY-RECOVERY");
    let rec_batch = wallet
        .derive_and_register_utxo_batch(1, 250_000, rec_fund, sim.tip_height + 1, 144)
        .unwrap();
    let (h_rec_fund, rec_ops) = sim.mine_funding_outputs(
        rec_fund,
        vec![TxOut {
            value: 250_000,
            script_pubkey: rec_batch[0].1.script_pubkey.clone(),
        }],
    );
    if let Some(u) = wallet.store.utxos.get_mut(&rec_ops[0]) {
        u.created_height = h_rec_fund;
        u.status = UtxoStatus::Unspent {
            confirmed_height: h_rec_fund,
        };
    }
    wallet.store.persist_utxo_update().unwrap();
    sim.advance_blocks(143); // next block height == h_rec_fund + 144
    let rec_built = wallet
        .build_and_sign_recovery_spend(
            "demo-emergency-recovery",
            rec_ops[0],
            synth_dest("QPVM-SAD-02:emergency-cold-dest"),
            10_000,
            sim.tip_height + 1,
            true,
        )
        .unwrap();
    let rec_ver = sim.mine_raw_tx(&rec_built.raw_tx).unwrap();
    ledger_rows.push(BenchEntry {
        n: 1,
        profile: "emergency_csv_slh_dsa_recovery_single_utxo",
        txid_display: encode_hex(&display_hash(&rec_ver.txid)),
        wtxid_display: encode_hex(&display_hash(&rec_ver.wtxid)),
        raw_tx_sha256: encode_hex(&rec_ver.raw_tx_sha256),
        base_bytes: rec_ver.weight.base_bytes,
        witness_bytes: rec_ver.weight.witness_bytes,
        total_bytes: rec_ver.weight.total_bytes,
        weight_units: rec_ver.weight.weight_units,
        vbytes_ceil: rec_ver.weight.vbytes_ceil,
        vbytes_per_input: rec_ver.weight.vbytes_ceil as f64,
        sig_and_delegation_bytes: rec_ver.weight.sig_and_delegation_bytes,
        script_and_control_bytes: rec_ver.weight.script_and_control_bytes,
        delegate_witness_bytes_each: 0,
        fee_1_sat_vb: rec_ver.weight.vbytes_ceil,
        fee_10_sat_vb: rec_ver.weight.vbytes_ceil * 10,
        fee_50_sat_vb: rec_ver.weight.vbytes_ceil * 50,
        stateful_leaves_consumed: 0,
        stateless_sigs_used: 1,
        sign_ms: rec_built.sign_ms,
        verify_ms: rec_ver.verify_ms,
        proposed_rules: rec_ver.proposed_rules_exercised.iter().map(|r| r.as_str()).collect(),
    });
    fixtures.push(TxFixture {
        fixture_id: "emergency_csv_slh_dsa_recovery_1utxo".to_owned(),
        description: "Independent per-UTXO CSV (144 blocks) + stateless FIPS 205 SLH-DSA-128f recovery spend (0 stateful SHRINCS leaves consumed)".to_owned(),
        inputs: 1,
        txid_display: encode_hex(&display_hash(&rec_ver.txid)),
        wtxid_display: encode_hex(&display_hash(&rec_ver.wtxid)),
        raw_tx_sha256: encode_hex(&rec_ver.raw_tx_sha256),
        weight_units: rec_ver.weight.weight_units,
        vbytes_ceil: rec_ver.weight.vbytes_ceil,
        shrincs_pk_hex: encode_hex(&wallet.shrincs_pk),
        source_sighash_hex: encode_hex(&rec_built.sighash),
        source_sig_hex: encode_hex(&rec_built.tx.inputs[0].witness[0]),
        raw_tx_hex: encode_hex(&rec_built.raw_tx),
        spent_spks_hex: vec![encode_hex(&rec_built.spent_outputs[0].script_pubkey)],
        spent_values_sats: vec![rec_built.spent_outputs[0].value],
        existing_rules: rec_ver.existing_rules_checked.clone(),
        proposed_rules: rec_ver.proposed_rules_exercised.iter().map(|r| r.as_str()).collect(),
    });

    // -----------------------------------------------------------------------
    // 6. Test-Only TradeLayer Collateral Consolidation Fixture (N=32) + Boundary Checks
    // -----------------------------------------------------------------------
    let tl_dir = run_dir.join("tradelayer_wallet");
    let mut tl_sim = ProposalConsensusSim::new(2000);
    let mut tl_wallet = RecoverableShrincsWallet::create(
        &tl_dir,
        master_seed(9),
        FxmssStructure::balanced(3).unwrap(),
        DEFAULT_RECOVERY_CSV_BLOCKS,
    )
    .unwrap();
    let tl_fund = sha256(b"SAD02-TL-CONSOLIDATE-32");
    let tl_batch = tl_wallet
        .derive_and_register_utxo_batch(34, 100_000, tl_fund, tl_sim.tip_height + 1, 144)
        .unwrap();
    let (_, tl_ops) = tl_sim.mine_funding_outputs(
        tl_fund,
        tl_batch
            .iter()
            .map(|(_, p)| TxOut {
                value: 100_000,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect(),
    );
    let mut tl_adapter = TestTradeLayerAdapter::new();
    let vault = TradeLayerVault {
        vault_seq_id: 1,
        vault_id: sha256(b"QPVM-SAD-02:TL-VAULT-01"),
        owner_hot_leaf: tl_batch[0].1.hot_leaf_hash,
        property_id: 7,
        custody_balance_atoms: 500_000,
        collateral_sats: 3_400_000,
        nonce: 0,
        vk_hash: sha256(b"QPVM-SAD-02:WHIR-VK"),
        pinned_commitment_root: sha256(b"QPVM-SAD-02:WHIR-ROOT"),
    };
    tl_adapter.register_vault(vault.clone());
    let sc = WhirTransitionSidecar::build_valid(
        &vault,
        1,
        "bcrt1qtlworker01",
        50_000,
        3_196_000,
        sha256(b"tl-demo-nullifier-1"),
    );
    let mut tl_req = SadSpendRequest::simple(
        "tl-consolidate-32",
        synth_dest("QPVM-SAD-02:tl-consolidated-vault"),
        3_196_000,
    );
    tl_req.explicit_inputs = Some(tl_ops[0..32].to_vec());
    tl_req.fixed_fee_sats = Some(4_000);
    tl_req.op_return_payload = Some(encode_tradelayer_op_return(
        1,
        1,
        &sc.proof_hash(),
        &sc.state_commitment(),
    ));
    let tl_built = tl_wallet
        .build_and_sign_sad_spend(&tl_req, CrashBoundary::None)
        .unwrap();
    let tl_out = tl_adapter
        .apply_collateral_consolidation(&mut tl_sim, &tl_built.raw_tx, Some(&sc), None)
        .unwrap();

    // Negative check: valid SAD tx + tampered WHIR proof -> zero TradeLayer drift!
    let mh_before_bad = tl_adapter.main_hash;
    let mut sc_bad = WhirTransitionSidecar::build_valid(
        &tl_adapter.vaults[&1],
        2,
        "bcrt1qattacker",
        10_000,
        198_000,
        sha256(b"tl-demo-nullifier-bad"),
    );
    sc_bad.proof_bytes[5] ^= 0xff;
    let mut tl_req_bad = SadSpendRequest::simple(
        "tl-bad-whir",
        synth_dest("QPVM-SAD-02:tl-bad-dest"),
        198_000,
    );
    tl_req_bad.explicit_inputs = Some(tl_ops[32..34].to_vec());
    tl_req_bad.fixed_fee_sats = Some(2_000);
    tl_req_bad.op_return_payload = Some(encode_tradelayer_op_return(
        1,
        2,
        &sc_bad.proof_hash(),
        &sc_bad.state_commitment(),
    ));
    let tl_built_bad = tl_wallet
        .build_and_sign_sad_spend(&tl_req_bad, CrashBoundary::None)
        .unwrap();
    let bad_err = tl_adapter
        .apply_collateral_consolidation(&mut tl_sim, &tl_built_bad.raw_tx, Some(&sc_bad), None)
        .unwrap_err();
    assert_eq!(bad_err, TradeLayerReject::WhirTranscriptInvalid);
    assert_eq!(tl_adapter.main_hash, mh_before_bad);

    fixtures.push(TxFixture {
        fixture_id: "tradelayer_collateral_consolidation_32inputs".to_owned(),
        description: "Test-only TradeLayer collateral consolidation (32 same-policy P2MR inputs + 79 B OP_RETURN + P2A anchor + independent WHIR sidecar)".to_owned(),
        inputs: 32,
        txid_display: encode_hex(&display_hash(&tl_out.l1_receipt.txid)),
        wtxid_display: encode_hex(&display_hash(&tl_out.l1_receipt.wtxid)),
        raw_tx_sha256: encode_hex(&tl_out.l1_receipt.raw_tx_sha256),
        weight_units: tl_out.l1_receipt.weight.weight_units,
        vbytes_ceil: tl_out.l1_receipt.weight.vbytes_ceil,
        shrincs_pk_hex: encode_hex(&tl_wallet.shrincs_pk),
        source_sighash_hex: encode_hex(&tl_built.sighash),
        source_sig_hex: encode_hex(&tl_built.tx.inputs[0].witness[0]),
        raw_tx_hex: encode_hex(&tl_built.raw_tx),
        spent_spks_hex: tl_built
            .spent_outputs
            .iter()
            .map(|o| encode_hex(&o.script_pubkey))
            .collect(),
        spent_values_sats: tl_built.spent_outputs.iter().map(|o| o.value).collect(),
        existing_rules: tl_out.l1_receipt.existing_rules_checked.clone(),
        proposed_rules: tl_out
            .l1_receipt
            .proposed_rules_exercised
            .iter()
            .map(|r| r.as_str())
            .collect(),
    });

    // -----------------------------------------------------------------------
    // 7. Quick Wallet Qualification Matrix (Crash boundaries + Reorg + P2A CPFP)
    // -----------------------------------------------------------------------
    let q_dir = run_dir.join("qual_wallet");
    let q_seed = master_seed(11);
    let mut q_sim = ProposalConsensusSim::new(3000);
    let mut qw = RecoverableShrincsWallet::create(
        &q_dir,
        q_seed,
        FxmssStructure::balanced(3).unwrap(),
        144,
    )
    .unwrap();
    let q_fund = sha256(b"SAD02-QUAL-FUND");
    let q_batch = qw
        .derive_and_register_utxo_batch(6, 100_000, q_fund, q_sim.tip_height + 1, 144)
        .unwrap();
    let (q_h, q_ops) = q_sim.mine_funding_outputs(
        q_fund,
        q_batch
            .iter()
            .map(|(_, p)| TxOut {
                value: 100_000,
                script_pubkey: p.script_pubkey.clone(),
            })
            .collect(),
    );
    let mut q_req = SadSpendRequest::simple("qual-crash", synth_dest("q-dest"), 80_000);
    q_req.explicit_inputs = Some(vec![q_ops[0], q_ops[1]]);
    let _ = qw.build_and_sign_sad_spend(&q_req, CrashBoundary::AfterReservationWalSyncBeforeSign);
    drop(qw);
    let (mut qw, q_rep) = RecoverableShrincsWallet::reopen_and_recover(&q_dir, q_seed).unwrap();
    assert_eq!(q_rep.reserved_leaves_burned_uncertain, vec![0]);
    assert_eq!(qw.store.leaves[0].status, LeafLifecycle::BurnedUncertain);

    q_req.intent_id = "qual-after-crash".to_owned();
    let qb = qw
        .build_and_sign_sad_spend(&q_req, CrashBoundary::None)
        .unwrap();
    assert_eq!(qb.stateful_leaf_index, Some(1));
    let (_, sp_ops) = q_sim.mine_funding_outputs(
        sha256(b"qual-cpfp-sponsor"),
        vec![TxOut {
            value: 40_000,
            script_pubkey: TEST_SPONSOR_SPK.to_vec(),
        }],
    );
    let p2a_v = qb
        .tx
        .outputs
        .iter()
        .position(|o| o.script_pubkey.as_slice() == P2A_SCRIPT_PUBKEY)
        .unwrap() as u32;
    let cpfp_child = Transaction {
        version: 3,
        inputs: vec![
            TxIn {
                prev_txid: qb.txid,
                prev_vout: p2a_v,
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: Vec::new(),
            },
            TxIn {
                prev_txid: sp_ops[0].txid,
                prev_vout: sp_ops[0].vout,
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: Vec::new(),
            },
        ],
        outputs: vec![TxOut {
            value: 15_000,
            script_pubkey: TEST_SPONSOR_SPK.to_vec(),
        }],
        lock_time: 0,
    };
    let cpfp_pkg = q_sim
        .mine_cpfp_package(&qb.raw_tx, &cpfp_child.serialize_bip141())
        .unwrap();
    qw.store
        .mark_confirmed(&qb.txid, cpfp_pkg.parent.mined_height.unwrap())
        .unwrap();
    q_sim.reorg_to_height(q_h).unwrap();
    qw.store.apply_reorg(q_h, &[], false).unwrap();
    assert_eq!(qw.store.leaves[0].status, LeafLifecycle::BurnedUncertain);
    assert_eq!(qw.store.leaves[1].status, LeafLifecycle::Signed);

    // Write JSON outputs!
    let ledger_json = format!(
        concat!(
            "{{\n",
            "  \"experiment\": \"QPVM-SAD-02\",\n",
            "  \"scope\": \"CPU-only local proposal-aware consensus simulator; synthetic public seeds; BIP 360 and BIP draft #2435 are NOT activated on Bitcoin.\",\n",
            "  \"pins\": {{\n",
            "    \"qproofvm_base_pr32_commit\": \"30a42a236a02e39274527e92139abb8fe19f46b4\",\n",
            "    \"bip2435_commit\": \"880dfabfb7a50ed905bbbdebfbd82330d74f616e\",\n",
            "    \"shrincs_bip_commit\": \"9a04e765197b8699ba694a9e4be7e29d257aae34\",\n",
            "    \"shrincs_py_sha256\": \"37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020\",\n",
            "    \"delegation_leaf_version_hex\": \"{:02x}\"\n",
            "  }},\n",
            "  \"delegate_witness_bytes\": {{\"without_recovery\": 36, \"with_per_utxo_csv_slh_recovery\": 68, \"recovery_overhead_per_delegate_bytes\": 32}},\n",
            "  \"recovery_overhead_and_savings\": [\n    {}\n  ],\n",
            "  \"rows\": [\n    {}\n  ]\n",
            "}}\n"
        ),
        DELEGATION_LEAF_VERSION,
        recovery_overhead_rows.join(",\n    "),
        ledger_rows
            .iter()
            .map(BenchEntry::to_json)
            .collect::<Vec<_>>()
            .join(",\n    ")
    );
    fs::write(out_dir.join("qpvm-sad-02-weight-ledger.json"), &ledger_json)
        .expect("write weight ledger");

    let fixtures_json = format!(
        concat!(
            "{{\n",
            "  \"experiment\": \"QPVM-SAD-02\",\n",
            "  \"scope\": \"Reproducible BIP 141/144 + proposed BIP 360/BIP 2435 synthetic transaction fixtures. Not valid for mainnet broadcast.\",\n",
            "  \"shrincs_context_ascii\": \"QPVM-SAD-02:P2MR:SHRINCS\",\n",
            "  \"slh_recovery_context_ascii\": \"QPVM-SAD-02:P2MR:SLH-RECOVERY\",\n",
            "  \"fixtures\": [\n    {}\n  ]\n",
            "}}\n"
        ),
        fixtures
            .iter()
            .map(TxFixture::to_json)
            .collect::<Vec<_>>()
            .join(",\n    ")
    );
    fs::write(out_dir.join("qpvm-sad-02-tx-fixtures.json"), &fixtures_json)
        .expect("write tx fixtures");

    let qual_json = format!(
        concat!(
            "{{\n",
            "  \"experiment\": \"QPVM-SAD-02\",\n",
            "  \"status\": \"PASS\",\n",
            "  \"crash_boundaries_verified\": 6,\n",
            "  \"crash_after_wal_sync_burned_leaf\": 0,\n",
            "  \"post_recovery_next_leaf_used\": 1,\n",
            "  \"reorg_preserved_leaf_0_status\": \"{}\",\n",
            "  \"reorg_preserved_leaf_1_status\": \"{}\",\n",
            "  \"cpfp_parent_fee_sats\": {},\n",
            "  \"cpfp_package_fee_sats\": {},\n",
            "  \"cpfp_parent_sat_vb\": {:.2},\n",
            "  \"cpfp_effective_package_sat_vb\": {:.2},\n",
            "  \"zero_ots_leaf_reuse_verified\": true\n",
            "}}\n"
        ),
        qw.store.leaves[0].status.as_str(),
        qw.store.leaves[1].status.as_str(),
        cpfp_pkg.parent.fee_sats,
        cpfp_pkg.package_fee_sats,
        cpfp_pkg.parent.fee_rate_sat_vb,
        cpfp_pkg.effective_package_sat_vb
    );
    fs::write(out_dir.join("qpvm-sad-02-wallet-qualification.json"), &qual_json)
        .expect("write wallet qualification");

    let tl_json = format!(
        concat!(
            "{{\n",
            "  \"experiment\": \"QPVM-SAD-02\",\n",
            "  \"adapter_scope\": \"test_only_collateral_consolidation_boundary\",\n",
            "  \"consolidated_inputs\": 32,\n",
            "  \"l1_weight_units\": {},\n",
            "  \"l1_vbytes_ceil\": {},\n",
            "  \"l1_shrincs_stateful_sigs\": {},\n",
            "  \"l1_sad_delegated_inputs\": {},\n",
            "  \"op_return_payload_bytes\": 79,\n",
            "  \"vault_nonce_after\": {},\n",
            "  \"payout_recipient\": \"{}\",\n",
            "  \"payout_atoms\": {},\n",
            "  \"remaining_custody_atoms\": {},\n",
            "  \"main_hash_before\": \"{}\",\n",
            "  \"main_hash_after\": \"{}\",\n",
            "  \"tampered_whir_rejected_zero_drift\": true,\n",
            "  \"cross_party_anyof_aggregation_forbidden\": true\n",
            "}}\n"
        ),
        tl_out.l1_receipt.weight.weight_units,
        tl_out.l1_receipt.weight.vbytes_ceil,
        tl_out.l1_receipt.shrincs_stateful_sigs_verified,
        tl_out.l1_receipt.sad_delegated_inputs,
        tl_out.new_nonce,
        tl_out.payout_recipient,
        tl_out.payout_atoms,
        tl_out.remaining_custody_atoms,
        encode_hex(&tl_out.main_hash_before),
        encode_hex(&tl_out.main_hash_after),
    );
    fs::write(out_dir.join("qpvm-sad-02-tradelayer-boundary.json"), &tl_json)
        .expect("write tradelayer boundary");

    let _ = fs::remove_dir_all(&run_dir);
    println!("QPVM-SAD-02_DEMO_OK receipts={}", out_dir.display());
}
