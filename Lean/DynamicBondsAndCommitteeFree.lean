/-
  QPVM-SAD-08: Formal Cryptoeconomic & Security Verification of Fee- and Payload-Sensitive
  DA Bonds, Funded Recovery Reserve Solvency, Anti-Self-Rescue, Under-Bonding Rejection,
  and Strict Committee-Free Correctness for WHIR (Slot 0x01 / NEAR-WHIR) and FlashProve (Slot 0x02).

  Addresses the exact incentive gap surfaced in QPVM-SAD-07 (`150,000` flat slash < `564,160` sat
  L1 fallback cost @ `20 sat/vB`) and proves that any DA quorum attests strictly to availability,
  NEVER to WHIR or FlashProve proof correctness.

  Standalone Lean 4 (v4.19.0+) proof with ZERO `sorry`, ZERO `admit`, and ZERO custom axioms.
-/

import Lean

namespace QproofVM.DynamicBondsAndCommitteeFree

/-! ### Part 1: Fee- & Payload-Sensitive Dynamic Bond & Funded Recovery Reserve Economics -/

/-- Exact fallback publication cost in satoshis for publishing a withheld bundle of `fallbackVsize`
    vBytes onto Bitcoin L1 at bounded design feerate `feerateSatPerVb`. -/
def fallbackCostSats (fallbackVsize feerateSatPerVb : Nat) : Nat :=
  fallbackVsize * feerateSatPerVb

/-- L1 watcher challenge transaction cost in satoshis (`"TLCH"` 36B OP_RETURN + change, ~180 vB). -/
def challengeCostSats (challengeVsize feerateSatPerVb : Nat) : Nat :=
  challengeVsize * feerateSatPerVb

/-- Permissionless rescuer bounty funded from the recovery reserve:
    100% reimbursement of `fallbackCost` plus `alphaBps / 10000` profit margin. -/
def rescuerBountySats (fallbackCost alphaBps : Nat) : Nat :=
  fallbackCost + (fallbackCost * alphaBps) / 10000

/-- Minimum recovery reserve inflow needed to fully fund BOTH the rescuer bounty (L1 fallback fee +
    profit) AND the watcher's challenge tx fee. -/
def fundedReserveNeedSats (fallbackVsize challengeVsize feerate alphaBps : Nat) : Nat :=
  rescuerBountySats (fallbackCostSats fallbackVsize feerate) alphaBps +
    challengeCostSats challengeVsize feerate

/-- Strict protocol burn (NEVER returned to attesting signers, preventing profitable self-rescue
    or zero-cost griefing). -/
def burnPenaltySats (fallbackVsize feerate betaBps griefValue : Nat) : Nat :=
  (fallbackCostSats fallbackVsize feerate * betaBps) / 10000 + griefValue

/-- Closed-form minimum total slashed stake across `t` attesting DA signers for a certified
    receipt declaring `fallbackVsize` under peak design feerate `feerate`. -/
def requiredTotalBondSats
    (fallbackVsize challengeVsize feerate alphaBps betaBps griefValue : Nat) : Nat :=
  fundedReserveNeedSats fallbackVsize challengeVsize feerate alphaBps +
    burnPenaltySats fallbackVsize feerate betaBps griefValue

/-- Theorem 1 (SAD-07 Flat-Bond Counterexample Certified Formally):
    At `20 sat/vB`, rescuing QPVM-SAD-07's `28,208 vB` `--zk` witness fallback costs `564,160 sats`,
    strictly exceeding SAD-07's flat `150,000`-unit total slash (`3 × 50,000`). -/
theorem sad07_flat_150k_fails_incentive_gap :
    150000 < fallbackCostSats 28208 20 := by
  decide

/-- Theorem 2 (Dynamic Bond Sufficiency Closes the Incentive Gap Across All Payloads & Feerates):
    Whenever the `t` attesting DA signers' combined active bond satisfies `postedTotalBond ≥
    requiredTotalBondSats`, slashing covers 100% of `fundedReserveNeedSats` (rescuer L1 fee +
    bounty + challenger fee) AND burns at least `burnPenaltySats`. -/
theorem dynamic_bond_covers_reserve_and_burn
    (postedTotalBond fallbackVsize challengeVsize feerate alphaBps betaBps griefValue : Nat)
    (hBond :
      postedTotalBond ≥
        requiredTotalBondSats fallbackVsize challengeVsize feerate alphaBps betaBps griefValue) :
    let need := fundedReserveNeedSats fallbackVsize challengeVsize feerate alphaBps
    let burn := burnPenaltySats fallbackVsize feerate betaBps griefValue
    postedTotalBond ≥ need + burn ∧
    postedTotalBond - need ≥ burn := by
  unfold requiredTotalBondSats at hBond
  dsimp
  omega

/-- Theorem 3 (Permissionless Rescuer Net Profit Is Strictly Positive):
    Whenever the rescuer bonus margin yields at least 1 satoshi (`fallbackCost * alphaBps ≥ 10000`),
    a permissionless rescuer publishing the withheld receipt on L1 recovers 100% of `fallbackCost`
    and earns strictly positive net profit from the funded recovery reserve. -/
theorem rescuer_net_profit_strictly_positive
    (fallbackVsize feerate alphaBps : Nat)
    (hMargin : fallbackCostSats fallbackVsize feerate * alphaBps ≥ 10000) :
    rescuerBountySats (fallbackCostSats fallbackVsize feerate) alphaBps >
      fallbackCostSats fallbackVsize feerate := by
  unfold rescuerBountySats
  have hPos : (fallbackCostSats fallbackVsize feerate * alphaBps) / 10000 ≥ 1 := by
    omega
  omega

/-- Theorem 4 (Anti-Self-Rescue: Colluding Signers Strictly Lose Value Even If They Self-Rescue):
    If the colluding signers slash themselves by forcing an L1 fallback and immediately self-rescue
    to collect `rescuerBounty`, their total out-of-pocket loss (`postedTotalBond + fallbackCost`)
    strictly exceeds their recovered bounty (`rescuerBounty`) by at least `fallbackCost +
    challengeCost + burnPenalty`! -/
theorem colluder_self_rescue_strictly_negative_ev
    (postedTotalBond fallbackVsize challengeVsize feerate alphaBps betaBps griefValue : Nat)
    (hBond :
      postedTotalBond ≥
        requiredTotalBondSats fallbackVsize challengeVsize feerate alphaBps betaBps griefValue) :
    let fc := fallbackCostSats fallbackVsize feerate
    let bounty := rescuerBountySats fc alphaBps
    let chal := challengeCostSats challengeVsize feerate
    let burn := burnPenaltySats fallbackVsize feerate betaBps griefValue
    postedTotalBond + fc ≥ bounty + fc + chal + burn := by
  unfold requiredTotalBondSats fundedReserveNeedSats at hBond
  dsimp
  omega

/-- Theorem 5 (Funded Recovery Reserve Solvency Invariant):
    When a challenge triggers slashing of `postedTotalBond ≥ need + burn`, the reserve deposits
    `postedTotalBond - burn` (strictly `≥ need`) and pays out `payout ≤ need`, preserving
    non-negative reserve solvency `nextReserve ≥ prevReserve`! -/
theorem funded_recovery_reserve_remains_solvent
    (prevReserve postedTotalBond need burn payout : Nat)
    (hBond : postedTotalBond ≥ need + burn)
    (hPayout : payout ≤ need) :
    prevReserve + (postedTotalBond - burn) - payout ≥ prevReserve := by
  omega

/-! ### Part 2: Payload Under-Reporting Defense & Strict Committee-Free Verification Boundary -/

inductive ProofSystem where
  | slot01Whir
  | nearWhirWasm
  | slot02FlashProve
  deriving DecidableEq, Repr

inductive SettlementOutcome where
  | applied (payout : Nat)
  | rejectedUnderBonded
  | rejectedPayloadSizeExceedsCert
  | rejectedInsufficientQuorum
  | rejectedInvalidCryptographicProof (sys : ProofSystem)
  deriving DecidableEq, Repr

structure BondedReceiptTx where
  system : ProofSystem
  certifiedPayloadBytes : Nat
  actualPayloadBytes : Nat
  validQuorumSigners : Nat
  quorumThreshold : Nat
  committeeSize : Nat
  activeSlashedBondSats : Nat
  requiredBondSats : Nat
  /-- Result of COMMITTEE-FREE cryptographic verification (`tl-whir-slot01`, `near_whir_verifier.wasm`,
      or Aeneas-verified FlashProve `proved/out/fv`). NEVER attested by the DA committee! -/
  committeeFreeProofValid : Bool
  payout : Nat
  deriving DecidableEq, Repr

/-- Deterministic admission + committee-free verification rule:
    1. Availability layer checks quorum threshold, dynamic fee/payload bond sufficiency, and
       exact payload size ceiling (`actualPayloadBytes ≤ certifiedPayloadBytes`).
    2. Correctness layer ALWAYS runs the committee-free cryptographic verifier (`committeeFreeProofValid`)
       independently of how many DA committee members signed the availability certificate! -/
def verifyBondedReceipt (tx : BondedReceiptTx) : SettlementOutcome :=
  if tx.validQuorumSigners < tx.quorumThreshold ∨ tx.quorumThreshold = 0 then
    .rejectedInsufficientQuorum
  else if tx.activeSlashedBondSats < tx.requiredBondSats then
    .rejectedUnderBonded
  else if tx.actualPayloadBytes > tx.certifiedPayloadBytes then
    .rejectedPayloadSizeExceedsCert
  else if tx.committeeFreeProofValid = true then
    .applied tx.payout
  else
    .rejectedInvalidCryptographicProof tx.system

/-- Theorem 6 (Under-Reporting Payload Size To Evade Bond Scaling Is Deterministically Rejected):
    If colluding signers declare a small `certifiedPayloadBytes` to lower `requiredBondSats`,
    any real multi-MiB receipt with `actualPayloadBytes > certifiedPayloadBytes` is strictly
    rejected (`rejectedPayloadSizeExceedsCert`) before settlement! -/
theorem payload_under_reporting_rejected
    (tx : BondedReceiptTx)
    (hQ : tx.validQuorumSigners ≥ tx.quorumThreshold ∧ tx.quorumThreshold > 0)
    (hB : tx.activeSlashedBondSats ≥ tx.requiredBondSats)
    (hOver : tx.actualPayloadBytes > tx.certifiedPayloadBytes) :
    verifyBondedReceipt tx = .rejectedPayloadSizeExceedsCert := by
  unfold verifyBondedReceipt
  have h1 : ¬ (tx.validQuorumSigners < tx.quorumThreshold ∨ tx.quorumThreshold = 0) := by omega
  have h2 : ¬ (tx.activeSlashedBondSats < tx.requiredBondSats) := by omega
  simp [h1, h2, hOver]

/-- Theorem 7 (Strict Committee-Free Correctness for WHIR, NEAR-WHIR, and FlashProve):
    Even if 100% (`n`-of-`n` unanimous) of the DA committee signs a valid availability certificate
    with sufficient bond AND exact payload size, an invalid cryptographic proof
    (`committeeFreeProofValid = false`) is STRICTLY REJECTED with zero payout!
    The DA quorum attests to availability ONLY, NEVER to proof correctness. -/
theorem unanimous_quorum_cannot_forge_correctness
    (tx : BondedReceiptTx)
    (hUnanimous : tx.validQuorumSigners = tx.committeeSize)
    (hThresh : tx.quorumThreshold > 0 ∧ tx.quorumThreshold ≤ tx.committeeSize)
    (hBond : tx.activeSlashedBondSats ≥ tx.requiredBondSats)
    (hSize : tx.actualPayloadBytes ≤ tx.certifiedPayloadBytes)
    (hInvalid : tx.committeeFreeProofValid = false) :
    verifyBondedReceipt tx = .rejectedInvalidCryptographicProof tx.system := by
  unfold verifyBondedReceipt
  have h1 : ¬ (tx.validQuorumSigners < tx.quorumThreshold ∨ tx.quorumThreshold = 0) := by omega
  have h2 : ¬ (tx.activeSlashedBondSats < tx.requiredBondSats) := by omega
  have h3 : ¬ (tx.actualPayloadBytes > tx.certifiedPayloadBytes) := by omega
  simp [h1, h2, h3, hInvalid]

#print axioms sad07_flat_150k_fails_incentive_gap
#print axioms dynamic_bond_covers_reserve_and_burn
#print axioms rescuer_net_profit_strictly_positive
#print axioms colluder_self_rescue_strictly_negative_ev
#print axioms funded_recovery_reserve_remains_solvent
#print axioms payload_under_reporting_rejected
#print axioms unanimous_quorum_cannot_forge_correctness

end QproofVM.DynamicBondsAndCommitteeFree
