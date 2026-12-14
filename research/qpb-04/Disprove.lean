import Lean
namespace QPB04

/-- A native fraud result can coexist with multiple potential payouts.
The expected grant is the receiver-selected exact authenticated statement,
including raw witness digest and recipient. Authentication and Core validity
are assumptions of interpretation. -/
structure Grant where
  tx : Nat
  witness : Nat
  outcome : Nat
  recipient : Nat
  policy : Nat
  deriving DecidableEq

def Accept (expected presented : Grant) (native authority : Prop) : Prop :=
  native ∧ authority ∧ expected = presented

theorem same_tx_different_witness (a b : Grant) (n p : Prop)
    (h : a.witness ≠ b.witness) : ¬ Accept a b n p := by
  intro hA
  exact h (congrArg Grant.witness hA.2.2)

theorem different_recipient (a b : Grant) (n p : Prop)
    (h : a.recipient ≠ b.recipient) : ¬ Accept a b n p := by
  intro hA
  exact h (congrArg Grant.recipient hA.2.2)

theorem no_authority (a b : Grant) : ¬ Accept a b True False := by
  simp [Accept]

theorem admitted (a : Grant) (n p : Prop) (hn : n) (hp : p) :
    Accept a a n p := ⟨hn,hp,rfl⟩

/-- Policy destruction for the first designated sink in a two-output edge. -/
theorem accounting (s b r : Nat) :
    let d := min s b
    let k := min (s-d) r
    d + k + (s-d-k) = s := by
  dsimp
  have h1 := Nat.min_le_left s b
  have h2 := Nat.min_le_left (s-min s b) r
  omega

theorem partial_all_destroyed (s b r : Nat) (h : s ≤ b) :
    min (s-min s b) r = 0 := by simp [Nat.min_eq_left h]

theorem fee_bound (s v b r : Nat) (hs : s ≤ v) (hv : b+r ≤ v) :
    s-min s b-min (s-min s b) r ≤ v-b-r := by
  by_cases h : s ≤ b
  · simp [Nat.min_eq_left h]
  · rw [Nat.min_eq_right (show b ≤ s by omega)]
    by_cases hh : s-b ≤ r
    · simp [Nat.min_eq_left hh]
    · rw [Nat.min_eq_right (show r ≤ s-b by omega)]
      omega

end QPB04
#print axioms QPB04.same_tx_different_witness
#print axioms QPB04.different_recipient
#print axioms QPB04.no_authority
#print axioms QPB04.admitted
#print axioms QPB04.accounting
#print axioms QPB04.partial_all_destroyed
#print axioms QPB04.fee_bound
