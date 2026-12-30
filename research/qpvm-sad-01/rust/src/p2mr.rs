//! BIP 360 Pay-to-Merkle-Root (P2MR) primitives, BIP 141/144 transaction serialization/weight
//! accounting, and BIP 341/342 TapSighash digest construction.

#![forbid(unsafe_code)]

use crate::sha256::{
    compact_size_len, read_compact_size, sha256, sha256d, tagged_hash, tapbranch_hash,
    tapleaf_hash, write_compact_size,
};

/// Witness v2 32-byte native P2MR scriptPubKey prefix: `OP_2 OP_PUSHBYTES_32`.
pub const P2MR_SPK_PREFIX: [u8; 2] = [0x52, 0x20];
/// Maximum P2MR Merkle depth (BIP 360 / BIP 341).
pub const MAX_P2MR_DEPTH: usize = 128;
/// Maximum control block length: `1 + 32 * 128 = 4097` bytes.
pub const MAX_CONTROL_BLOCK_LEN: usize = 1 + 32 * MAX_P2MR_DEPTH;

/// BIP 341 sighash types.
pub const SIGHASH_DEFAULT: u8 = 0x00;
pub const SIGHASH_ALL: u8 = 0x01;
pub const SIGHASH_NONE: u8 = 0x02;
pub const SIGHASH_SINGLE: u8 = 0x03;
pub const SIGHASH_ANYONECANPAY: u8 = 0x80;

/// BIP-433 Pay-to-Anchor (P2A) scriptPubKey (`OP_1 OP_PUSHBYTES_2 0x4e73`).
pub const P2A_SCRIPT_PUBKEY: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];

pub fn p2mr_script_pubkey(merkle_root: &[u8; 32]) -> Vec<u8> {
    let mut spk = Vec::with_capacity(34);
    spk.extend_from_slice(&P2MR_SPK_PREFIX);
    spk.extend_from_slice(merkle_root);
    spk
}

pub fn is_native_p2mr(spk: &[u8]) -> bool {
    spk.len() == 34 && spk[0] == P2MR_SPK_PREFIX[0] && spk[1] == P2MR_SPK_PREFIX[1]
}

pub fn p2mr_root_from_spk(spk: &[u8]) -> Option<[u8; 32]> {
    if !is_native_p2mr(spk) {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&spk[2..34]);
    Some(out)
}

/// Construct a BIP 360 control block: `[leaf_version | 1] || sibling_0 || ... || sibling_{m-1}`.
pub fn make_control_block(leaf_version: u8, siblings: &[[u8; 32]]) -> Result<Vec<u8>, &'static str> {
    if leaf_version & 1 != 0 {
        return Err("P2MR leaf_version must be even");
    }
    if siblings.len() > MAX_P2MR_DEPTH {
        return Err("P2MR depth exceeds 128");
    }
    let mut cb = Vec::with_capacity(1 + 32 * siblings.len());
    cb.push(leaf_version | 1);
    for s in siblings {
        cb.extend_from_slice(s);
    }
    Ok(cb)
}

/// Compute the full P2MR selected path `[path[0], path[1], ..., path[depth]]`.
pub fn compute_selected_path(
    leaf_version: u8,
    leaf_program: &[u8],
    siblings: &[[u8; 32]],
) -> Vec<[u8; 32]> {
    let mut path = Vec::with_capacity(siblings.len() + 1);
    let mut cur = tapleaf_hash(leaf_version, leaf_program);
    path.push(cur);
    for s in siblings {
        cur = tapbranch_hash(&cur, s);
        path.push(cur);
    }
    path
}

/// Parsed BIP 360 P2MR witness components (before root check).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedP2mrWitness<'a> {
    pub leaf_version: u8,
    pub leaf_program: &'a [u8],
    pub siblings: Vec<[u8; 32]>,
    pub has_annex: bool,
    pub stack_args_len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P2mrParseError {
    MissingWitness,
    AnnexWithoutControlBlock,
    InvalidControlBlockLength,
    InvalidControlByteParity,
}

pub fn parse_p2mr_witness<'a>(
    witness: &'a [Vec<u8>],
) -> Result<ParsedP2mrWitness<'a>, P2mrParseError> {
    if witness.len() < 2 {
        return Err(P2mrParseError::MissingWitness);
    }
    let has_annex = witness
        .last()
        .and_then(|item| item.first())
        .is_some_and(|&b| b == 0x50);
    if has_annex && witness.len() < 3 {
        return Err(P2mrParseError::AnnexWithoutControlBlock);
    }
    let witness_end = witness.len() - usize::from(has_annex);
    let leaf_program = witness[witness_end - 2].as_slice();
    let control_block = witness[witness_end - 1].as_slice();
    if control_block.is_empty()
        || control_block.len() > MAX_CONTROL_BLOCK_LEN
        || control_block.len() % 32 != 1
    {
        return Err(P2mrParseError::InvalidControlBlockLength);
    }
    if (control_block[0] & 1) == 0 {
        return Err(P2mrParseError::InvalidControlByteParity);
    }
    let leaf_version = control_block[0] & 0xfe;
    let depth = (control_block.len() - 1) / 32;
    let mut siblings = Vec::with_capacity(depth);
    for i in 0..depth {
        let mut s = [0u8; 32];
        s.copy_from_slice(&control_block[1 + 32 * i..1 + 32 * (i + 1)]);
        siblings.push(s);
    }
    Ok(ParsedP2mrWitness {
        leaf_version,
        leaf_program,
        siblings,
        has_annex,
        stack_args_len: witness_end - 2,
    })
}

/// Exact serialized byte length of a witness stack (including item count & per-item CompactSize).
pub fn serialized_witness_bytes(witness: &[Vec<u8>]) -> usize {
    let mut total = compact_size_len(witness.len() as u64);
    for item in witness {
        total += compact_size_len(item.len() as u64) + item.len();
    }
    total
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

impl TxOut {
    pub fn serialize(&self, dst: &mut Vec<u8>) {
        dst.extend_from_slice(&self.value.to_le_bytes());
        write_compact_size(dst, self.script_pubkey.len() as u64);
        dst.extend_from_slice(&self.script_pubkey);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.script_pubkey.len());
        self.serialize(&mut out);
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    pub prev_txid: [u8; 32],
    pub prev_vout: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub version: i32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub lock_time: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxWeightBreakdown {
    pub base_bytes: usize,
    pub witness_marker_and_flag_bytes: usize,
    pub witness_bytes: usize,
    pub total_bytes: usize,
    pub weight_units: usize,
    pub vbytes_ceil: usize,
    pub sig_and_delegation_bytes: usize,
    pub script_and_control_bytes: usize,
    pub witness_framing_bytes: usize,
}

impl Transaction {
    pub fn serialize_no_witness(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        write_compact_size(&mut out, self.inputs.len() as u64);
        for inp in &self.inputs {
            out.extend_from_slice(&inp.prev_txid);
            out.extend_from_slice(&inp.prev_vout.to_le_bytes());
            write_compact_size(&mut out, inp.script_sig.len() as u64);
            out.extend_from_slice(&inp.script_sig);
            out.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        write_compact_size(&mut out, self.outputs.len() as u64);
        for o in &self.outputs {
            o.serialize(&mut out);
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        out
    }

    pub fn has_witness(&self) -> bool {
        self.inputs.iter().any(|i| !i.witness.is_empty())
    }

    pub fn serialize_bip141(&self) -> Vec<u8> {
        if !self.has_witness() {
            return self.serialize_no_witness();
        }
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(0x00);
        out.push(0x01);
        write_compact_size(&mut out, self.inputs.len() as u64);
        for inp in &self.inputs {
            out.extend_from_slice(&inp.prev_txid);
            out.extend_from_slice(&inp.prev_vout.to_le_bytes());
            write_compact_size(&mut out, inp.script_sig.len() as u64);
            out.extend_from_slice(&inp.script_sig);
            out.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        write_compact_size(&mut out, self.outputs.len() as u64);
        for o in &self.outputs {
            o.serialize(&mut out);
        }
        for inp in &self.inputs {
            write_compact_size(&mut out, inp.witness.len() as u64);
            for item in &inp.witness {
                write_compact_size(&mut out, item.len() as u64);
                out.extend_from_slice(item);
            }
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        out
    }

    /// Display-order txid (byte-reversed double-SHA256 of non-witness serialization).
    pub fn txid_display(&self) -> [u8; 32] {
        let mut h = sha256d(&self.serialize_no_witness());
        h.reverse();
        h
    }

    /// Display-order wtxid (byte-reversed double-SHA256 of full BIP 141 serialization).
    pub fn wtxid_display(&self) -> [u8; 32] {
        let mut h = sha256d(&self.serialize_bip141());
        h.reverse();
        h
    }

    /// Exact BIP 141 weight breakdown, separating script/control-block overhead from
    /// signature/delegation witness bytes.
    pub fn weight_breakdown(&self, delegation_version: u8) -> TxWeightBreakdown {
        let base_bytes = self.serialize_no_witness().len();
        let total_bytes = self.serialize_bip141().len();
        let has_w = self.has_witness();
        let marker_flag = if has_w { 2 } else { 0 };
        let witness_bytes = total_bytes.saturating_sub(base_bytes + marker_flag);
        let weight_units = base_bytes * 4 + marker_flag + witness_bytes;
        let vbytes_ceil = weight_units.div_ceil(4);

        let mut sig_and_delegation_bytes = 0usize;
        let mut script_and_control_bytes = 0usize;
        let mut witness_framing_bytes = 0usize;

        for inp in &self.inputs {
            if inp.witness.is_empty() {
                if has_w {
                    witness_framing_bytes += 1;
                }
                continue;
            }
            if let Ok(parsed) = parse_p2mr_witness(&inp.witness) {
                let selector = parsed.leaf_program.first().copied().unwrap_or(0x00);
                let is_active_del = parsed.leaf_version == delegation_version
                    && !(0x81..=0xfe).contains(&selector)
                    && !parsed.has_annex
                    && inp.witness.len() == 2;
                if is_active_del {
                    // Entire delegating witness (min 36 B at depth 1) is the delegation component.
                    sig_and_delegation_bytes += serialized_witness_bytes(&inp.witness);
                } else {
                    witness_framing_bytes += compact_size_len(inp.witness.len() as u64);
                    let w_end = inp.witness.len() - usize::from(parsed.has_annex);
                    // Stack arguments (PQ signature / pubkey args)
                    for arg in &inp.witness[..w_end - 2] {
                        sig_and_delegation_bytes += compact_size_len(arg.len() as u64) + arg.len();
                    }
                    // Leaf script + control block (+ optional annex)
                    for meta in &inp.witness[w_end - 2..] {
                        script_and_control_bytes +=
                            compact_size_len(meta.len() as u64) + meta.len();
                    }
                }
            } else {
                // Non-P2MR witness (e.g. fee sponsor P2WPKH)
                sig_and_delegation_bytes += serialized_witness_bytes(&inp.witness);
            }
        }

        TxWeightBreakdown {
            base_bytes,
            witness_marker_and_flag_bytes: marker_flag,
            witness_bytes,
            total_bytes,
            weight_units,
            vbytes_ceil,
            sig_and_delegation_bytes,
            script_and_control_bytes,
            witness_framing_bytes,
        }
    }

    /// Parse a BIP 141/144 raw transaction (including SegWit witness stacks).
    pub fn deserialize_bip141(raw: &[u8]) -> Result<Self, &'static str> {
        let mut pos = 0usize;
        if raw.len() < 10 {
            return Err("truncated transaction");
        }
        let version = i32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        let is_segwit = pos + 2 <= raw.len() && raw[pos] == 0x00 && raw[pos + 1] == 0x01;
        if is_segwit {
            pos += 2;
        }
        let n_in = read_compact_size(raw, &mut pos)? as usize;
        let mut inputs = Vec::with_capacity(n_in);
        for _ in 0..n_in {
            if pos + 36 > raw.len() {
                return Err("truncated prevout");
            }
            let mut prev_txid = [0u8; 32];
            prev_txid.copy_from_slice(&raw[pos..pos + 32]);
            pos += 32;
            let prev_vout = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let ss_len = read_compact_size(raw, &mut pos)? as usize;
            if pos + ss_len + 4 > raw.len() {
                return Err("truncated scriptSig/sequence");
            }
            let script_sig = raw[pos..pos + ss_len].to_vec();
            pos += ss_len;
            let sequence = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
            pos += 4;
            inputs.push(TxIn {
                prev_txid,
                prev_vout,
                script_sig,
                sequence,
                witness: Vec::new(),
            });
        }
        let n_out = read_compact_size(raw, &mut pos)? as usize;
        let mut outputs = Vec::with_capacity(n_out);
        for _ in 0..n_out {
            if pos + 8 > raw.len() {
                return Err("truncated output value");
            }
            let value = u64::from_le_bytes(raw[pos..pos + 8].try_into().unwrap());
            pos += 8;
            let spk_len = read_compact_size(raw, &mut pos)? as usize;
            if pos + spk_len > raw.len() {
                return Err("truncated output scriptPubKey");
            }
            let script_pubkey = raw[pos..pos + spk_len].to_vec();
            pos += spk_len;
            outputs.push(TxOut {
                value,
                script_pubkey,
            });
        }
        if is_segwit {
            for inp in &mut inputs {
                let n_items = read_compact_size(raw, &mut pos)? as usize;
                let mut wit = Vec::with_capacity(n_items);
                for _ in 0..n_items {
                    let ilen = read_compact_size(raw, &mut pos)? as usize;
                    if pos + ilen > raw.len() {
                        return Err("truncated witness item");
                    }
                    wit.push(raw[pos..pos + ilen].to_vec());
                    pos += ilen;
                }
                inp.witness = wit;
            }
        }
        if pos + 4 != raw.len() {
            return Err("truncated or trailing lock_time");
        }
        let lock_time = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        Ok(Self {
            version,
            inputs,
            outputs,
            lock_time,
        })
    }

    /// Compute the exact BIP 341/342 TapSighash (used verbatim by BIP 360 P2MR script path).
    pub fn p2mr_tap_sighash(
        &self,
        input_index: usize,
        spent_outputs: &[TxOut],
        leaf_hash: &[u8; 32],
        hash_type: u8,
        annex: Option<&[u8]>,
        code_separator_pos: u32,
    ) -> Result<[u8; 32], &'static str> {
        if self.inputs.len() != spent_outputs.len() || input_index >= self.inputs.len() {
            return Err("input/spent_outputs mismatch");
        }
        let output_type = if hash_type == SIGHASH_DEFAULT {
            SIGHASH_ALL
        } else {
            hash_type & 0x03
        };
        let valid_ht = hash_type == SIGHASH_DEFAULT
            || matches!(
                hash_type,
                0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83
            );
        if !valid_ht {
            return Err("invalid BIP 341 hash_type");
        }
        let acp = (hash_type & SIGHASH_ANYONECANPAY) != 0;

        let mut msg = Vec::with_capacity(256);
        msg.push(0x00); // epoch
        msg.push(hash_type);
        msg.extend_from_slice(&self.version.to_le_bytes());
        msg.extend_from_slice(&self.lock_time.to_le_bytes());

        if !acp {
            let mut prevouts = Vec::with_capacity(36 * self.inputs.len());
            let mut amounts = Vec::with_capacity(8 * self.inputs.len());
            let mut spks = Vec::new();
            let mut seqs = Vec::with_capacity(4 * self.inputs.len());
            for (inp, spent) in self.inputs.iter().zip(spent_outputs.iter()) {
                prevouts.extend_from_slice(&inp.prev_txid);
                prevouts.extend_from_slice(&inp.prev_vout.to_le_bytes());
                amounts.extend_from_slice(&spent.value.to_le_bytes());
                write_compact_size(&mut spks, spent.script_pubkey.len() as u64);
                spks.extend_from_slice(&spent.script_pubkey);
                seqs.extend_from_slice(&inp.sequence.to_le_bytes());
            }
            msg.extend_from_slice(&sha256(&prevouts));
            msg.extend_from_slice(&sha256(&amounts));
            msg.extend_from_slice(&sha256(&spks));
            msg.extend_from_slice(&sha256(&seqs));
        }

        if output_type != SIGHASH_NONE && output_type != SIGHASH_SINGLE {
            let mut outs = Vec::new();
            for o in &self.outputs {
                o.serialize(&mut outs);
            }
            msg.extend_from_slice(&sha256(&outs));
        }

        // ext_flag = 1 (tapscript / P2MR script path), annex_present = bit 0
        let spend_type = 0x02 | u8::from(annex.is_some());
        msg.push(spend_type);

        if acp {
            let inp = &self.inputs[input_index];
            let spent = &spent_outputs[input_index];
            msg.extend_from_slice(&inp.prev_txid);
            msg.extend_from_slice(&inp.prev_vout.to_le_bytes());
            msg.extend_from_slice(&spent.value.to_le_bytes());
            write_compact_size(&mut msg, spent.script_pubkey.len() as u64);
            msg.extend_from_slice(&spent.script_pubkey);
            msg.extend_from_slice(&inp.sequence.to_le_bytes());
        } else {
            msg.extend_from_slice(&(input_index as u32).to_le_bytes());
        }

        if let Some(a) = annex {
            let mut ab = Vec::with_capacity(9 + a.len());
            write_compact_size(&mut ab, a.len() as u64);
            ab.extend_from_slice(a);
            msg.extend_from_slice(&sha256(&ab));
        }

        if output_type == SIGHASH_SINGLE {
            if input_index >= self.outputs.len() {
                return Err("SIGHASH_SINGLE missing corresponding output");
            }
            msg.extend_from_slice(&sha256(&self.outputs[input_index].to_bytes()));
        }

        // Tapscript common extension
        msg.extend_from_slice(leaf_hash);
        msg.push(0x00); // key_version
        msg.extend_from_slice(&code_separator_pos.to_le_bytes());

        Ok(tagged_hash(b"TapSighash", &[&msg]))
    }
}
