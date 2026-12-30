//! QPVM-SAD-01: Independent Rust resolver, BIP #2435 reference vector replay, FIPS 205
//! SLH-DSA-SHA2-128f signer/verifier, and one-time-key lifecycle qualification crate.

#![forbid(unsafe_code)]

pub mod bip340;
pub mod lifecycle;
pub mod p2mr;
pub mod sad;
pub mod sha256;
pub mod slh_dsa;

#[cfg(test)]
mod tests {
    use super::bip340::bip340_verify;
    use super::lifecycle::{
        build_p2a_cpfp_fee_bump, DurableOtsKeyStore, FaultPoint, LeafStatus, LifecycleError,
        RecoverableP2mrPolicy, PQ_LEAF_VERSION,
    };
    use super::p2mr::{
        make_control_block, p2mr_script_pubkey, serialized_witness_bytes, Transaction, TxIn, TxOut,
        P2A_SCRIPT_PUBKEY, SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_DEFAULT, SIGHASH_NONE,
        SIGHASH_SINGLE,
    };
    use super::sad::{
        audit_source_sighash_coverage, check_delegations_backward, check_delegations_declarative,
        SadError, SighashCoverageVerdict, SpendInput, TEST_DELEGATION_LEAF_VERSION as VER,
    };
    use super::sha256::{
        decode_hex, decode_hex_32, encode_hex, sha256, tapbranch_hash, tapleaf_hash,
    };
    use super::slh_dsa;

    /// Helper creating `(p2mr_spk, witness)` matching `selected(version, script, *siblings)` from
    /// BIP draft #2435 `test_delegation.py`.
    fn selected(version: u8, script: &[u8], siblings: &[[u8; 32]]) -> (Vec<u8>, Vec<Vec<u8>>) {
        let mut root = tapleaf_hash(version, script);
        for s in siblings {
            root = tapbranch_hash(&root, s);
        }
        let cb = make_control_block(version, siblings).unwrap();
        (p2mr_script_pubkey(&root), vec![script.to_vec(), cb])
    }

    fn check_both(pairs: &[(Vec<u8>, Vec<Vec<u8>>)]) -> Result<(), SadError> {
        let inputs: Vec<SpendInput<'_>> = pairs
            .iter()
            .map(|(spk, w)| SpendInput {
                spent_script_pubkey: spk.as_slice(),
                witness: w.as_slice(),
            })
            .collect();
        let back = check_delegations_backward(&inputs, VER, None);
        let decl = check_delegations_declarative(&inputs, VER);
        assert_eq!(
            back.is_ok(),
            decl.is_ok(),
            "backward vs declarative mismatch!\nback={back:?}\ndecl={decl:?}"
        );
        back.map(|_| ())
    }

    #[test]
    fn replay_bip2435_published_signed_transaction_and_mutations() {
        // Exact published hex vector from BIP draft #2435 at 880dfabfb7a50ed905bbbdebfbd82330d74f616e
        let raw_tx_hex = concat!(
            "02000000000102",
            "11111111111111111111111111111111111111111111111111111111111111110000000000fdffffff",
            "22222222222222222222222222222222222222222222222222222222222222220000000000fdffffff",
            "01f88f040000000000225220a5f4dd9bd9e8664ec5d1b97819e523b297ea9c7f8daa0b2e96e6460060333e5f",
            "0340758a1126ec0ef21dbe9bb9179b28b6135ce2aed34be5d8f7501ef74a2b203a026089c1735c60b234c455cec47c2f79b17f06c12afe222483eb4b3448217dc72a",
            "2220f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac01c1",
            "02010021eba5f4dd9bd9e8664ec5d1b97819e523b297ea9c7f8daa0b2e96e6460060333e5f",
            "00000000"
        );
        let raw_tx = decode_hex(raw_tx_hex).unwrap();
        let tx = Transaction::deserialize_bip141(&raw_tx).unwrap();
        assert_eq!(tx.serialize_bip141(), raw_tx);
        assert_eq!(tx.inputs.len(), 2);
        assert_eq!(tx.outputs.len(), 1);

        let expected_leaf_b =
            decode_hex_32("a5f4dd9bd9e8664ec5d1b97819e523b297ea9c7f8daa0b2e96e6460060333e5f")
                .unwrap();
        let expected_del_leaf =
            decode_hex_32("b58431e333cf42a25b6553a03d24810f55ea57e60851252b622c259d664e0d7a")
                .unwrap();
        let expected_del_root =
            decode_hex_32("60ef6909899ae6aa3aee8924889b7032203ba48eae7d8082b154065eb4bb3828")
                .unwrap();
        let expected_sighash =
            decode_hex_32("26d98c30aa4ccd67f3cf948cd122a341da9942a96fd19c66782b5dfa25b89e76")
                .unwrap();

        let spent0_bytes = decode_hex(
            "a086010000000000225220a5f4dd9bd9e8664ec5d1b97819e523b297ea9c7f8daa0b2e96e6460060333e5f",
        )
        .unwrap();
        let spent1_bytes = decode_hex(
            "400d03000000000022522060ef6909899ae6aa3aee8924889b7032203ba48eae7d8082b154065eb4bb3828",
        )
        .unwrap();
        let spent = vec![
            TxOut {
                value: u64::from_le_bytes(spent0_bytes[0..8].try_into().unwrap()),
                script_pubkey: spent0_bytes[9..].to_vec(),
            },
            TxOut {
                value: u64::from_le_bytes(spent1_bytes[0..8].try_into().unwrap()),
                script_pubkey: spent1_bytes[9..].to_vec(),
            },
        ];

        // Verify leaf hashes & root match the draft table verbatim!
        let src_script = &tx.inputs[0].witness[1];
        assert_eq!(tapleaf_hash(0xc0, src_script), expected_leaf_b);
        assert_eq!(tapleaf_hash(VER, &[0x00]), expected_del_leaf);
        assert_eq!(
            tapbranch_hash(&expected_leaf_b, &expected_del_leaf),
            expected_del_root
        );

        // Verify TapSighash and BIP 340 Schnorr signature on input 0!
        let sighash = tx
            .p2mr_tap_sighash(0, &spent, &expected_leaf_b, SIGHASH_DEFAULT, None, 0xffff_ffff)
            .unwrap();
        assert_eq!(sighash, expected_sighash);
        let pubkey: [u8; 32] = src_script[1..33].try_into().unwrap();
        let sig: [u8; 64] = tx.inputs[0].witness[0].as_slice().try_into().unwrap();
        assert!(bip340_verify(&sighash, &pubkey, &sig));

        // Verify delegation witness is 37 bytes for 1-byte selector `00` (36 bytes for empty shorthand).
        assert_eq!(serialized_witness_bytes(&tx.inputs[1].witness), 37);

        // Verify BOTH backward scan and declarative specification accept!
        let base_pairs = vec![
            (spent[0].script_pubkey.clone(), tx.inputs[0].witness.clone()),
            (spent[1].script_pubkey.clone(), tx.inputs[1].witness.clone()),
        ];
        assert!(check_both(&base_pairs).is_ok());

        // Mutation 1: Flip first byte of source signature (0x75 -> 0x74) -> invalid Schnorr sig!
        let mut bad_sig = sig;
        bad_sig[0] ^= 1;
        assert!(!bip340_verify(&sighash, &pubkey, &bad_sig));

        // Mutation 2: Extra empty witness argument on active delegation -> REJECT!
        let mut m2 = base_pairs.clone();
        m2[1].1.insert(0, vec![]);
        assert_eq!(
            check_both(&m2),
            Err(SadError::ActiveDelegationWitnessShape(1))
        );

        // Mutation 3: Annex item [0x50] appended to active delegation -> REJECT!
        let mut m3 = base_pairs.clone();
        m3[1].1.push(vec![0x50]);
        assert_eq!(
            check_both(&m3),
            Err(SadError::ActiveDelegationWitnessShape(1))
        );

        // Mutation 4: Flip last byte of delegate control block (0x5f -> 0x5e) -> Root mismatch!
        let mut m4 = base_pairs.clone();
        let last = m4[1].1[1].len() - 1;
        m4[1].1[1][last] ^= 1;
        assert_eq!(check_both(&m4), Err(SadError::RootMismatch(1)));
    }

    #[test]
    fn replay_all_bip2435_scope_vectors_and_edge_cases() {
        // Replays every single case from BIP draft #2435 `test_delegation.py`!
        let src_script = decode_hex(
            "20f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac",
        )
        .unwrap();
        let b = tapleaf_hash(0xc0, &src_script);
        let d = tapleaf_hash(VER, &[0x00]);
        let a = tapleaf_hash(VER, &[0x01]);
        let e = tapleaf_hash(VER, &[]);
        let f = tapleaf_hash(VER, &[0xff, 0x42]);
        let t = tapleaf_hash(0xc0, &[0x51]);
        let r = tapbranch_hash(&d, &b);

        // 1. All 12 table cases from BIP draft #2435 §Scope-resolution vectors:
        assert!(check_both(&[selected(0xc0, &src_script, &[]), selected(VER, &[0x00], &[r])]).is_err());
        assert!(check_both(&[
            selected(0xc0, &src_script, &[]),
            selected(VER, &[0x00], &[b]),
            selected(VER, &[0x00], &[r]),
        ])
        .is_ok());
        assert!(check_both(&[selected(VER, &[0x00], &[b]), selected(0xc0, &src_script, &[])]).is_err());
        assert!(check_both(&[selected(0xc0, &[0x51], &[b]), selected(VER, &[0x00], &[b])]).is_err());
        assert!(check_both(&[
            selected(0xc0, &src_script, &[]),
            selected(VER, &[0x00], &[b]),
            selected(VER, &[0x00], &[d]),
        ])
        .is_err());
        assert!(check_both(&[selected(0xc0, &src_script, &[a]), selected(VER, &[0x01], &[b, t])]).is_ok());
        assert!(check_both(&[selected(0xc0, &src_script, &[e]), selected(VER, &[], &[b, t])]).is_ok());
        assert!(check_both(&[selected(0xc0, &[0x51], &[b]), selected(VER, &[], &[b, t])]).is_err());
        assert!(check_both(&[selected(0xc0, &src_script, &[f]), selected(VER, &[0xff, 0x42], &[b, t])]).is_err());
        assert!(check_both(&[
            selected(0xc0, &src_script, &[f, t]),
            selected(VER, &[0xff, 0x42], &[b, t]),
        ])
        .is_ok());
        assert!(check_both(&[selected(VER, &[], &[])]).is_err());
        assert!(check_both(&[selected(VER, &[0xff, 0x42], &[])]).is_err());

        // 2. Interleaved 6-input reverse-scan diagram (`5 -> 3 -> 1` and `4 -> 2 -> 0`):
        let x = tapleaf_hash(0xc0, &[0x52]);
        let y = tapleaf_hash(0xc0, &[0x53]);
        let z = tapleaf_hash(0xc0, &[0x54]);
        let h = tapleaf_hash(0xc0, &[0x55]);
        let mut g_script = vec![0x61];
        g_script.extend_from_slice(&src_script);
        let g = tapleaf_hash(0xc0, &g_script);
        let c = tapbranch_hash(&g, &a);
        let j = tapbranch_hash(&tapleaf_hash(VER, &[0xff]), &h);
        let diagram = vec![
            selected(0xc0, &src_script, &[x, y]),
            selected(0xc0, &g_script, &[a, y]),
            selected(VER, &[0x00], &[b, z]),
            selected(VER, &[0x01], &[g, j]),
            selected(VER, &[], &[r, t]),
            selected(VER, &[0xff], &[h, c]),
        ];
        assert!(check_both(&diagram).is_ok());
        // Removing either source 0 or source 1 MUST fail!
        for missing in [0usize, 1] {
            let mut pruned = diagram.clone();
            pruned.remove(missing);
            assert!(check_both(&pruned).is_err());
        }

        // 3. Depth 128 ancestor below distinct roots (`test_ancestor_below_distinct_roots`):
        let common: Vec<[u8; 32]> = (0u8..126).map(|i| [i; 32]).collect();
        let mut src_sibs = vec![tapleaf_hash(VER, &[0x7f])];
        src_sibs.extend_from_slice(&common);
        src_sibs.push([b'S'; 32]);
        let mut del_sibs = vec![tapleaf_hash(0xc0, &[0x51])];
        del_sibs.extend_from_slice(&common);
        del_sibs.push([b'D'; 32]);
        assert!(check_both(&[
            selected(0xc0, &[0x51], &src_sibs),
            selected(VER, &[0x7f], &del_sibs),
        ])
        .is_ok());
        assert!(check_both(&[selected(VER, &[0x7f], &del_sibs)]).is_err());

        // 4. Nested sibling delegation (`R2 = TapBranch(R1, D)`, `R1 = TapBranch(D, T)`):
        let r1 = tapbranch_hash(&d, &t);
        let src_t = selected(0xc0, &[0x51], &[]);
        let inner = selected(VER, &[0x00], &[t, d]);
        let outer = selected(VER, &[0x00], &[r1]);
        assert_eq!(inner.0, outer.0);
        assert!(check_both(&[src_t.clone(), inner.clone(), outer.clone()]).is_ok());
        assert!(check_both(&[inner.clone(), outer.clone()]).is_err());
        assert!(check_both(&[src_t.clone(), outer.clone(), inner.clone()]).is_err());
        assert!(check_both(&[src_t, inner, outer, selected(VER, &[0x00], &[d])]).is_err());

        // 5. Provisional removal MUST fail if earlier input has root mismatch:
        let (_, bad_w) = selected(0xc0, &[0x51], &[[0u8; 32]]);
        assert_eq!(
            check_both(&[
                (p2mr_script_pubkey(&[0u8; 32]), bad_w),
                selected(VER, &[0x00], &[t]),
            ]),
            Err(SadError::RootMismatch(0))
        );

        // 6. Reserved selectors `0x81..=0xfe`: succeed unconditionally with annex/args & export leaf!
        let reserved = b"\x81reserved";
        let rh = tapleaf_hash(VER, reserved);
        let reserved_source = (
            p2mr_script_pubkey(&rh),
            vec![
                b"argument".to_vec(),
                reserved.to_vec(),
                vec![VER | 1],
                vec![0x50],
            ],
        );
        assert!(check_both(&[reserved_source, selected(VER, &[0x00], &[rh])]).is_ok());
        assert!(check_both(&[selected(VER, &[0xfe], &[])]).is_ok());
        assert_eq!(
            check_both(&[(p2mr_script_pubkey(&b), vec![reserved.to_vec(), vec![VER | 1]])]),
            Err(SadError::RootMismatch(0))
        );

        // 7. Depth-1 empty shorthand delegation witness is EXACTLY 36 bytes!
        let min_del = selected(VER, &[], &[b]);
        assert_eq!(serialized_witness_bytes(&min_del.1), 36);
    }

    #[test]
    fn fuzzed_equivalence_backward_vs_declarative_200_cases() {
        let leaves: Vec<(u8, Vec<u8>)> = vec![
            (0xc0, b"\x51".to_vec()),
            (0xc0, b"\x52".to_vec()),
            (VER, vec![]),
            (VER, vec![0x00]),
            (VER, vec![0x00, 0x99]),
            (VER, vec![0x01]),
            (VER, vec![0x02]),
            (VER, vec![0x81]),
            (VER, vec![0xfe]),
            (VER, vec![0xff]),
        ];
        let leaf_hashes: Vec<[u8; 32]> = leaves.iter().map(|(v, p)| tapleaf_hash(*v, p)).collect();
        let mut seed = 0x5ad0_2435_u64;
        let mut next = || -> usize {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        let mut accepted = 0usize;
        let mut rejected = 0usize;
        for _ in 0..200 {
            let n = 1 + (next() % 7);
            let mut pairs = Vec::with_capacity(n);
            for _ in 0..n {
                let (v, ref prog) = leaves[next() % leaves.len()];
                let d = next() % 4;
                let mut sibs = Vec::with_capacity(d);
                for _ in 0..d {
                    let h1 = leaf_hashes[next() % leaf_hashes.len()];
                    if next() % 3 == 0 {
                        let h2 = leaf_hashes[next() % leaf_hashes.len()];
                        sibs.push(tapbranch_hash(&h1, &h2));
                    } else {
                        sibs.push(h1);
                    }
                }
                pairs.push(selected(v, prog, &sibs));
            }
            if check_both(&pairs).is_ok() {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
        assert!(accepted > 0 && rejected > 0);
    }

    #[test]
    fn slh_dsa_128f_real_sign_verify_and_negative_controls() {
        let mut seed48 = [0u8; 48];
        for (i, b) in seed48.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let (sk, _) = slh_dsa::keygen(&seed48);
        let pk = sk.public_key_bytes();
        let msg = sha256(b"QPVM-SAD-01/TapSighash/test-vector");
        let ctx = b"QPVM-SAD-01";
        let (sig, _sstats) = slh_dsa::sign(&sk, &msg, ctx).unwrap();
        assert_eq!(sig.len(), slh_dsa::SIG_BYTES);
        let vstats = slh_dsa::verify(&pk, &msg, ctx, &sig).unwrap();
        assert_eq!(vstats.fors_leaves, 33);
        assert_eq!(vstats.fors_auth, 198);
        assert_eq!(vstats.wots_chains, 770);
        assert_eq!(vstats.xmss_auth, 66);
        assert_eq!(vstats.layers, 22);

        // Negative controls: sig flip, message flip, context flip, pk flip, truncation.
        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 1;
        assert!(slh_dsa::verify(&pk, &msg, ctx, &bad_sig).is_err());
        let mut bad_msg = msg;
        bad_msg[0] ^= 1;
        assert!(slh_dsa::verify(&pk, &bad_msg, ctx, &sig).is_err());
        assert!(slh_dsa::verify(&pk, &msg, b"OTHER-CTX", &sig).is_err());
        let mut bad_pk = pk;
        bad_pk[31] ^= 1;
        assert!(slh_dsa::verify(&bad_pk, &msg, ctx, &sig).is_err());
        assert!(slh_dsa::verify(&pk, &msg, ctx, &sig[..sig.len() - 1]).is_err());
    }

    #[test]
    fn ots_lifecycle_atomic_batch_retirement_recovery_rbf_and_fee_sponsorship() {
        let tmp = std::env::temp_dir().join(format!(
            "qpvm_sad_ots_test_{}.journal",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);

        let (hot_sk, _) = slh_dsa::keygen(&[0x11; 48]);
        let (backup_sk, _) = slh_dsa::keygen(&[0x22; 48]);
        let hot_pk = hot_sk.public_key_bytes();
        let backup_pk = backup_sk.public_key_bytes();
        let key_id = sha256(&hot_pk);

        // 1. Sighash coverage audit: SIGHASH_DEFAULT/ALL pass; ANYONECANPAY/NONE/SINGLE rejected!
        assert_eq!(
            audit_source_sighash_coverage(SIGHASH_DEFAULT),
            SighashCoverageVerdict::FullBatchCovered
        );
        assert_eq!(
            audit_source_sighash_coverage(SIGHASH_ALL),
            SighashCoverageVerdict::FullBatchCovered
        );
        assert_eq!(
            audit_source_sighash_coverage(SIGHASH_ALL | SIGHASH_ANYONECANPAY),
            SighashCoverageVerdict::UnsafeAnyoneCanPay
        );
        assert_eq!(
            audit_source_sighash_coverage(SIGHASH_NONE),
            SighashCoverageVerdict::UnsafeOutputsUnbound
        );
        assert_eq!(
            audit_source_sighash_coverage(SIGHASH_SINGLE),
            SighashCoverageVerdict::UnsafePartialOutputsSingle
        );

        // 2. Premature key retirement refused when unspent batch inputs remain!
        let mut store = DurableOtsKeyStore::initialize(&tmp, key_id, 1).unwrap();
        assert_eq!(
            store.retire_key(8, false, "premature"),
            Err(LifecycleError::PrematureRetirementAttempt {
                unspent_batch_inputs: 8
            })
        );

        // 3. Unsafe ANYONECANPAY batch spend rejected BEFORE burning OTS leaf!
        let fake_sh = sha256(b"batch-sighash");
        let fake_txid = sha256(b"batch-txid");
        assert_eq!(
            store.burn_and_sign_batch(
                0,
                fake_sh,
                fake_txid,
                SIGHASH_ALL | SIGHASH_ANYONECANPAY,
                8,
                FaultPoint::None,
                |_, _| Ok(vec![0u8; 64]),
            ),
            Err(LifecycleError::InsufficientSighashCoverage(
                SighashCoverageVerdict::UnsafeAnyoneCanPay
            ))
        );
        assert_eq!(store.leaves[0].status, LeafStatus::Unused);

        // 4. Crash after durable burn leaves leaf permanently BurnedUncertain across restart!
        assert_eq!(
            store.burn_and_sign_batch(
                0,
                fake_sh,
                fake_txid,
                SIGHASH_DEFAULT,
                8,
                FaultPoint::CrashAfterDurableBurn,
                |_, _| unreachable!(),
            ),
            Err(LifecycleError::SimulatedCrashAfterBurn { burned_leaf: 0 })
        );
        let mut reloaded = DurableOtsKeyStore::load(&tmp).unwrap();
        assert_eq!(reloaded.leaves[0].status, LeafStatus::BurnedUncertain);
        assert_eq!(
            reloaded.authorize_rbf_leaf(0),
            Err(LifecycleError::RbfReusesOneTimeLeaf { attempted_leaf: 0 })
        );
        assert_eq!(
            reloaded.burn_and_sign_batch(
                0,
                sha256(b"different-tx"),
                sha256(b"diff-txid"),
                SIGHASH_DEFAULT,
                8,
                FaultPoint::None,
                |_, _| Ok(vec![0u8; 64]),
            ),
            Err(LifecycleError::LeafAlreadyConsumed {
                index: 0,
                status: LeafStatus::BurnedUncertain
            })
        );

        // 5. Multi-leaf (2-leaf SHRINCS-style) atomic batch + safe leaf-1 RBF + P2A CPFP bump +
        //    independent SLH-DSA recovery path after forced emergency retirement!
        let _ = std::fs::remove_file(&tmp);
        let mut store2 = DurableOtsKeyStore::initialize(&tmp, key_id, 2).unwrap();
        let policy = RecoverableP2mrPolicy::build(&hot_pk, &backup_pk, 144, b"utxo-salt-0");
        let spent = vec![
            TxOut {
                value: 100_000,
                script_pubkey: policy.script_pubkey(),
            },
            TxOut {
                value: 100_000,
                script_pubkey: policy.script_pubkey(),
            },
        ];
        let mut parent = Transaction {
            version: 2,
            inputs: vec![
                TxIn {
                    prev_txid: [0x01; 32],
                    prev_vout: 0,
                    script_sig: vec![],
                    sequence: 0xffff_fffd,
                    witness: vec![],
                },
                TxIn {
                    prev_txid: [0x02; 32],
                    prev_vout: 0,
                    script_sig: vec![],
                    sequence: 0xffff_fffd,
                    witness: vec![],
                },
            ],
            outputs: vec![
                TxOut {
                    value: 199_000,
                    script_pubkey: p2mr_script_pubkey(&sha256(b"dest")),
                },
                // Zero-value BIP-433 P2A ephemeral anchor for third-party CPFP fee sponsorship!
                TxOut {
                    value: 0,
                    script_pubkey: P2A_SCRIPT_PUBKEY.to_vec(),
                },
            ],
            lock_time: 0,
        };
        let sh = parent
            .p2mr_tap_sighash(0, &spent, &policy.hot_leaf_hash, SIGHASH_DEFAULT, None, 0xffff_ffff)
            .unwrap();
        let sig0 = store2
            .burn_and_sign_batch(
                0,
                sh,
                parent.txid_display(),
                SIGHASH_DEFAULT,
                2,
                FaultPoint::None,
                |_, digest| {
                    slh_dsa::sign(&hot_sk, digest, b"QPVM-SAD-BATCH")
                        .map(|(s, _)| s)
                        .map_err(|_| "sign err")
                },
            )
            .unwrap();
        let src_cb = make_control_block(
            PQ_LEAF_VERSION,
            &[policy.delegate_leaf_hash, policy.recovery_leaf_hash],
        )
        .unwrap();
        let del_cb = make_control_block(
            VER,
            &[policy.hot_leaf_hash, policy.recovery_leaf_hash],
        )
        .unwrap();
        parent.inputs[0].witness = vec![sig0, policy.hot_leaf_script.clone(), src_cb];
        parent.inputs[1].witness = vec![policy.delegate_program.clone(), del_cb];

        // Verify SAD delegation passes BOTH backward & declarative resolvers!
        let pairs: Vec<(Vec<u8>, Vec<Vec<u8>>)> = spent
            .iter()
            .zip(parent.inputs.iter())
            .map(|(o, i)| (o.script_pubkey.clone(), i.witness.clone()))
            .collect();
        assert!(check_both(&pairs).is_ok());

        // Safe CPFP fee sponsorship via P2A anchor: parent txid & sighash untouched!
        let child = build_p2a_cpfp_fee_bump(
            &parent,
            1,
            [0x99; 32],
            0,
            50_000,
            2_500,
            p2mr_script_pubkey(&sha256(b"sponsor-change")),
        )
        .unwrap();
        assert_eq!(child.version, 3);
        assert_eq!(child.inputs[0].witness.len(), 0); // P2A empty witness

        // Safe multi-leaf RBF allowed on leaf 1 (not leaf 0!):
        assert_eq!(
            store2.authorize_rbf_leaf(0),
            Err(LifecycleError::RbfReusesOneTimeLeaf { attempted_leaf: 0 })
        );
        assert!(store2.authorize_rbf_leaf(1).is_ok());

        // Emergency retirement permanently blocks hot OTS key, while independent recovery path succeeds!
        store2
            .retire_key(1, true, "emergency_compromise_simulation")
            .unwrap();
        assert_eq!(store2.authorize_rbf_leaf(1), Err(LifecycleError::KeyRetired));

        let (rec_tx, rec_spent) = policy
            .build_independent_recovery_tx(
                [0x03; 32],
                0,
                100_000,
                144,
                p2mr_script_pubkey(&sha256(b"safe-vault")),
                1_000,
                &backup_sk,
            )
            .unwrap();
        let rec_sh = rec_tx
            .p2mr_tap_sighash(
                0,
                &rec_spent,
                &policy.recovery_leaf_hash,
                SIGHASH_DEFAULT,
                None,
                0xffff_ffff,
            )
            .unwrap();
        assert!(slh_dsa::verify(
            &backup_pk,
            &rec_sh,
            b"QPVM-SAD-RECOVERY-V1",
            &rec_tx.inputs[0].witness[0],
        )
        .is_ok());
        assert!(check_both(&[(
            rec_spent[0].script_pubkey.clone(),
            rec_tx.inputs[0].witness.clone()
        )])
        .is_ok());
        let _ = (encode_hex(&key_id), std::fs::remove_file(&tmp));
    }
}
