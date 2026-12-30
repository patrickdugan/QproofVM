//! TradeLayer Slot 0x01 Hardened CLI (`tl-whir-slot01`): `commit`, `prove`, and `verify`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde_json::json;
use tl_whir_slot01::{
    commit_slot01, decode_hex_32, encode_ext_field, ext_field_to_limbs, prove_slot01,
    verify_slot01, FieldElemJson, LinearFormSpec, PolicyJson, PublicInputsJson, Slot01Config,
    Slot01Error, Slot01Predicate, Slot01ProverState, Slot01PublicInputs, WitnessJson,
    SLOT01_DEFAULT_POW_BITS, SLOT01_DEFAULT_RATE, SLOT01_ID, SLOT01_VERSION,
};

#[derive(Parser, Debug)]
#[command(
    name = "tl-whir-slot01",
    version,
    about = "TradeLayer Slot 0x01 Hardened Keccak-WHIR (Johnson, 128-bit) Policy-Pinned Prover & Verifier CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Commit once to a power-of-2 witness + fixed LinearForm + evaluation predicate, emitting
    /// `policy.json` (with pinned commitment root & hardened `vk_hash`), `lf.json`, and prover-only `state.bin`.
    Commit {
        /// Path to witness JSON (`witness`, optional `linear_form`).
        #[arg(long)]
        witness: PathBuf,
        /// Path to predicate JSON file (or inline JSON object).
        #[arg(long)]
        predicate: String,
        /// Optional path to fixed LinearForm JSON (overrides `linear_form` inside `--witness`).
        #[arg(long = "linear-form")]
        linear_form: Option<PathBuf>,
        /// Enable Mode::ZeroKnowledge (also uses Johnson decoding).
        #[arg(long)]
        zk: bool,
        /// PoW grinding bits (default 20).
        #[arg(long = "pow-bits", default_value_t = SLOT01_DEFAULT_POW_BITS)]
        pow_bits: u32,
        /// Starting log2 inverse rate r (default 4).
        #[arg(long = "rate", default_value_t = SLOT01_DEFAULT_RATE)]
        rate: u32,
        /// Output path for public `policy.json` (contains `Slot01Policy` + hardened `vk_hash`).
        #[arg(long = "out-policy")]
        out_policy: PathBuf,
        /// Output path for canonical fixed `lf.json`.
        #[arg(long = "out-linear-form")]
        out_linear_form: PathBuf,
        /// Output path for local prover-only commitment state `state.bin`.
        #[arg(long = "out-prover-state")]
        out_prover_state: PathBuf,
    },

    /// Generate a Keccak-WHIR proof against a pinned policy, fixed linear form, and prover state.
    Prove {
        /// Path to public `policy.json`.
        #[arg(long)]
        policy: PathBuf,
        /// Path to fixed `lf.json`.
        #[arg(long = "linear-form")]
        linear_form: PathBuf,
        /// Path to local prover-only `state.bin` produced by `commit`.
        #[arg(long = "prover-state")]
        prover_state: PathBuf,
        /// Path to public-inputs JSON (`chain_id`, `vault_id`, `nonce`, `payouts`/`payout_commitment`).
        #[arg(long = "public-inputs")]
        public_inputs: PathBuf,
        /// Output path for raw binary Slot 0x01 proof bytes.
        #[arg(long = "out-proof")]
        out_proof: PathBuf,
        /// Output path for JSON metadata (`vk_hash`, `proof_hash`, timings, etc.).
        #[arg(long = "out-meta")]
        out_meta: PathBuf,
        /// Optional output path for resolved public-inputs JSON (with `vk_hash`, `payout_commitment`, `claimed_eval`).
        #[arg(long = "out-public-inputs")]
        out_public_inputs: Option<PathBuf>,
    },

    /// Deterministically verify a Slot 0x01 proof against on-chain `vk_hash`, `policy.json`,
    /// fixed `lf.json`, and `public-inputs` JSON. Zero panics on untrusted proof input.
    Verify {
        /// Expected 32-byte hardened `vk_hash` (64 hex chars, sourced from on-chain vault state).
        #[arg(long = "vk-hash")]
        vk_hash: String,
        /// Path to `policy.json`.
        #[arg(long)]
        policy: PathBuf,
        /// Path to fixed `lf.json` (verifier constructs WHIR LinearForm strictly from this file).
        #[arg(long = "linear-form")]
        linear_form: PathBuf,
        /// Path to public-inputs JSON.
        #[arg(long = "public-inputs")]
        public_inputs: PathBuf,
        /// Path to raw binary Slot 0x01 proof file.
        #[arg(long)]
        proof: PathBuf,
        /// Optional expected Keccak-256 hex digest of raw proof bytes.
        #[arg(long = "expected-proof-hash")]
        expected_proof_hash: Option<String>,
    },
}

fn ensure_parent_dir(path: &Path) -> Result<(), Slot01Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| Slot01Error::Serialization(format!("mkdir {}: {e}", parent.display())))?;
        }
    }
    Ok(())
}

fn parse_predicate_arg(arg: &str) -> Result<Slot01Predicate, Slot01Error> {
    let trimmed = arg.trim();
    let json_text = if trimmed.starts_with('{') {
        trimmed.to_owned()
    } else {
        fs::read_to_string(trimmed)
            .map_err(|e| Slot01Error::Serialization(format!("read predicate: {e}")))?
    };
    let pred: Slot01Predicate = serde_json::from_str(&json_text)
        .map_err(|e| Slot01Error::Serialization(format!("parse predicate JSON: {e}")))?;
    pred.validate()?;
    Ok(pred)
}

#[allow(clippy::too_many_arguments)]
fn run_commit(
    witness_path: PathBuf,
    predicate_arg: String,
    linear_form_path: Option<PathBuf>,
    zk: bool,
    pow_bits: u32,
    rate: u32,
    out_policy: PathBuf,
    out_linear_form: PathBuf,
    out_prover_state: PathBuf,
) -> Result<(), Slot01Error> {
    let witness_str = fs::read_to_string(&witness_path)
        .map_err(|e| Slot01Error::Serialization(format!("read witness: {e}")))?;
    let witness_json: WitnessJson = serde_json::from_str(&witness_str)
        .map_err(|e| Slot01Error::Serialization(format!("parse witness JSON: {e}")))?;

    let predicate = parse_predicate_arg(&predicate_arg)?;

    let linear_form = if let Some(lf_path) = linear_form_path {
        let lf_str = fs::read_to_string(&lf_path)
            .map_err(|e| Slot01Error::Serialization(format!("read linear-form: {e}")))?;
        serde_json::from_str::<LinearFormSpec>(&lf_str)
            .map_err(|e| Slot01Error::Serialization(format!("parse linear-form JSON: {e}")))?
    } else {
        witness_json
            .linear_form
            .ok_or(Slot01Error::MissingField("linear_form"))?
    };

    let config = Slot01Config {
        witness_size: witness_json.witness.len(),
        pow_bits,
        starting_rate: rate,
        zk,
    };

    let committed = commit_slot01(&config, &witness_json.witness, &linear_form, predicate)?;
    let policy_json = PolicyJson::from_policy(&committed.policy)?;
    let policy_str = serde_json::to_string_pretty(&policy_json)
        .map_err(|e| Slot01Error::Serialization(e.to_string()))?;
    ensure_parent_dir(&out_policy)?;
    fs::write(&out_policy, &policy_str)
        .map_err(|e| Slot01Error::Serialization(format!("write policy: {e}")))?;

    let lf_str = serde_json::to_string(&committed.canonical_linear_form)
        .map_err(|e| Slot01Error::Serialization(e.to_string()))?;
    ensure_parent_dir(&out_linear_form)?;
    fs::write(&out_linear_form, &lf_str)
        .map_err(|e| Slot01Error::Serialization(format!("write linear-form: {e}")))?;

    let state_bytes = committed.prover_state.to_bytes()?;
    ensure_parent_dir(&out_prover_state)?;
    fs::write(&out_prover_state, &state_bytes)
        .map_err(|e| Slot01Error::Serialization(format!("write prover-state: {e}")))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&out_prover_state, fs::Permissions::from_mode(0o600));
    }

    let [c0, c1, c2] = ext_field_to_limbs(&committed.eval_preview);
    let summary = json!({
        "version": SLOT01_VERSION,
        "slot_id": SLOT01_ID,
        "policy_version": committed.policy.policy_version,
        "mode": policy_json.mode,
        "hash_primitive": policy_json.hash_primitive,
        "decoding_regime": policy_json.decoding_regime,
        "security_bits": policy_json.security_bits,
        "witness_size": policy_json.witness_size,
        "pinned_commitment_root": policy_json.pinned_commitment_root,
        "linear_form_hash": policy_json.linear_form_hash,
        "vk_hash": policy_json.vk_hash,
        "eval_preview_limbs": [c0, c1, c2],
        "predicate": policy_json.predicate,
    });
    println!("{}", serde_json::to_string_pretty(&summary).expect("json"));
    Ok(())
}

fn run_prove(
    policy_path: PathBuf,
    linear_form_path: PathBuf,
    prover_state_path: PathBuf,
    public_inputs_path: PathBuf,
    out_proof: PathBuf,
    out_meta: PathBuf,
    out_public_inputs: Option<PathBuf>,
) -> Result<(), Slot01Error> {
    let policy_str = fs::read_to_string(&policy_path)
        .map_err(|e| Slot01Error::Serialization(format!("read policy: {e}")))?;
    let policy_json: PolicyJson = serde_json::from_str(&policy_str)
        .map_err(|e| Slot01Error::Serialization(format!("parse policy JSON: {e}")))?;
    let (policy, policy_vk_hash) = policy_json.to_policy()?;

    let lf_str = fs::read_to_string(&linear_form_path)
        .map_err(|e| Slot01Error::Serialization(format!("read linear-form: {e}")))?;
    let linear_form: LinearFormSpec = serde_json::from_str(&lf_str)
        .map_err(|e| Slot01Error::Serialization(format!("parse linear-form JSON: {e}")))?;

    let state_raw = fs::read(&prover_state_path)
        .map_err(|e| Slot01Error::Serialization(format!("read prover-state: {e}")))?;
    let prover_state = Slot01ProverState::from_bytes(&state_raw)?;

    let pi_str = fs::read_to_string(&public_inputs_path)
        .map_err(|e| Slot01Error::Serialization(format!("read public-inputs: {e}")))?;
    let mut pi_json: PublicInputsJson = serde_json::from_str(&pi_str)
        .map_err(|e| Slot01Error::Serialization(format!("parse public-inputs JSON: {e}")))?;

    if pi_json.version != SLOT01_VERSION {
        return Err(Slot01Error::InvalidVersion(pi_json.version));
    }
    if pi_json.slot_id != SLOT01_ID {
        return Err(Slot01Error::InvalidSlotId(pi_json.slot_id));
    }
    if let Some(ref pi_vk_hex) = pi_json.vk_hash {
        let pi_vk = decode_hex_32("public_inputs.vk_hash", pi_vk_hex)?;
        if pi_vk != policy_vk_hash {
            return Err(Slot01Error::VkHashMismatch {
                expected: hex::encode(policy_vk_hash),
                computed: hex::encode(pi_vk),
            });
        }
    }

    let chain_id = pi_json.parse_chain_id()?;
    let vault_id = decode_hex_32("vault_id", &pi_json.vault_id)?;
    let payout_commitment = pi_json.resolve_payout_commitment()?;

    let out = prove_slot01(
        &policy,
        &linear_form,
        &prover_state,
        chain_id,
        vault_id,
        pi_json.nonce,
        payout_commitment,
    )?;

    if let Some(ref provided_eval) = pi_json.claimed_eval {
        let parsed = provided_eval.to_ext_field()?;
        if parsed != out.public_inputs.claimed_eval {
            return Err(Slot01Error::ClaimedEvalMismatch);
        }
    }

    ensure_parent_dir(&out_proof)?;
    fs::write(&out_proof, &out.proof_bytes)
        .map_err(|e| Slot01Error::Serialization(format!("write proof: {e}")))?;

    let meta_json = serde_json::to_string_pretty(&out.metadata)
        .map_err(|e| Slot01Error::Serialization(e.to_string()))?;
    ensure_parent_dir(&out_meta)?;
    fs::write(&out_meta, &meta_json)
        .map_err(|e| Slot01Error::Serialization(format!("write meta: {e}")))?;

    if let Some(out_pi_path) = out_public_inputs {
        pi_json.vk_hash = Some(hex::encode(out.public_inputs.vk_hash));
        pi_json.payout_commitment = Some(hex::encode(out.public_inputs.payout_commitment));
        pi_json.claimed_eval = Some(FieldElemJson::Hex(hex::encode(encode_ext_field(
            &out.public_inputs.claimed_eval,
        ))));
        let resolved_str = serde_json::to_string_pretty(&pi_json)
            .map_err(|e| Slot01Error::Serialization(e.to_string()))?;
        ensure_parent_dir(&out_pi_path)?;
        fs::write(&out_pi_path, resolved_str)
            .map_err(|e| Slot01Error::Serialization(format!("write resolved public-inputs: {e}")))?;
    }

    println!("{meta_json}");
    Ok(())
}

fn run_verify(
    vk_hash_hex: String,
    policy_path: PathBuf,
    linear_form_path: PathBuf,
    public_inputs_path: PathBuf,
    proof_path: PathBuf,
    expected_proof_hash: Option<String>,
) -> Result<f64, Slot01Error> {
    let expected_vk = decode_hex_32("vk_hash", &vk_hash_hex)?;
    let expected_ph = match expected_proof_hash {
        Some(h) => Some(decode_hex_32("expected_proof_hash", &h)?),
        None => None,
    };

    let policy_str = fs::read_to_string(&policy_path)
        .map_err(|e| Slot01Error::Serialization(format!("read policy: {e}")))?;
    let policy_json: PolicyJson = serde_json::from_str(&policy_str)
        .map_err(|e| Slot01Error::Serialization(format!("parse policy JSON: {e}")))?;
    let (policy, _policy_vk) = policy_json.to_policy()?;

    let lf_str = fs::read_to_string(&linear_form_path)
        .map_err(|e| Slot01Error::Serialization(format!("read linear-form: {e}")))?;
    let linear_form: LinearFormSpec = serde_json::from_str(&lf_str)
        .map_err(|e| Slot01Error::Serialization(format!("parse linear-form JSON: {e}")))?;

    let pi_str = fs::read_to_string(&public_inputs_path)
        .map_err(|e| Slot01Error::Serialization(format!("read public-inputs: {e}")))?;
    let pi_json: PublicInputsJson = serde_json::from_str(&pi_str)
        .map_err(|e| Slot01Error::Serialization(format!("parse public-inputs JSON: {e}")))?;

    if pi_json.version != SLOT01_VERSION {
        return Err(Slot01Error::InvalidVersion(pi_json.version));
    }
    if pi_json.slot_id != SLOT01_ID {
        return Err(Slot01Error::InvalidSlotId(pi_json.slot_id));
    }

    let chain_id = pi_json.parse_chain_id()?;
    let vault_id = decode_hex_32("vault_id", &pi_json.vault_id)?;
    let payout_commitment = pi_json.resolve_payout_commitment()?;
    let claimed_eval = pi_json
        .claimed_eval
        .as_ref()
        .ok_or(Slot01Error::MissingField("claimed_eval"))?
        .to_ext_field()?;

    let pi_vk = match &pi_json.vk_hash {
        Some(h) => decode_hex_32("public_inputs.vk_hash", h)?,
        None => expected_vk,
    };

    let public_inputs = Slot01PublicInputs {
        version: pi_json.version,
        slot_id: pi_json.slot_id,
        chain_id,
        vault_id,
        nonce: pi_json.nonce,
        vk_hash: pi_vk,
        payout_commitment,
        claimed_eval,
    };

    let proof_bytes = fs::read(&proof_path)
        .map_err(|e| Slot01Error::Serialization(format!("read proof: {e}")))?;

    verify_slot01(
        &policy,
        &expected_vk,
        &linear_form,
        &public_inputs,
        &proof_bytes,
        expected_ph.as_ref(),
    )
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Commit {
            witness,
            predicate,
            linear_form,
            zk,
            pow_bits,
            rate,
            out_policy,
            out_linear_form,
            out_prover_state,
        } => match run_commit(
            witness,
            predicate,
            linear_form,
            zk,
            pow_bits,
            rate,
            out_policy,
            out_linear_form,
            out_prover_state,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                let err = json!({"ok": false, "error": e.to_string()});
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        },
        Commands::Prove {
            policy,
            linear_form,
            prover_state,
            public_inputs,
            out_proof,
            out_meta,
            out_public_inputs,
        } => match run_prove(
            policy,
            linear_form,
            prover_state,
            public_inputs,
            out_proof,
            out_meta,
            out_public_inputs,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                let err = json!({"ok": false, "error": e.to_string()});
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        },
        Commands::Verify {
            vk_hash,
            policy,
            linear_form,
            public_inputs,
            proof,
            expected_proof_hash,
        } => match run_verify(
            vk_hash,
            policy,
            linear_form,
            public_inputs,
            proof,
            expected_proof_hash,
        ) {
            Ok(verifier_ms) => {
                let ok = json!({"valid": true, "verifier_ms": verifier_ms});
                println!("{ok}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                let err = json!({"valid": false, "error": e.to_string()});
                println!("{err}");
                ExitCode::FAILURE
            }
        },
    }
}
