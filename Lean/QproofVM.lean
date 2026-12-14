import Lean

namespace QproofVM

def total : List Nat → Nat
  | [] => 0
  | x :: xs => x + total xs

def allocate (s : Nat) : List Nat → List Nat
  | [] => []
  | v :: vs => min s v :: allocate (s - v) vs

inductive Fits : List Nat → List Nat → Prop where
  | nil : Fits [] []
  | cons {x y : Nat} {xs ys : List Nat} :
      x ≤ y → Fits xs ys → Fits (x :: xs) (y :: ys)

theorem allocation_sum (s : Nat) (vs : List Nat) :
    total (allocate s vs) = min s (total vs) := by
  induction vs generalizing s with
  | nil => simp [total, allocate]
  | cons v vs ih =>
    simp only [allocate, total]
    rw [ih]
    by_cases h : s ≤ v
    · have hs : s ≤ v + total vs := by omega
      simp [Nat.min_eq_left h, Nat.sub_eq_zero_of_le h, Nat.min_eq_left hs]
    · have hv : v ≤ s := by omega
      by_cases ht : s - v ≤ total vs
      · have hs : s ≤ v + total vs := by omega
        rw [Nat.min_eq_right hv, Nat.min_eq_left ht, Nat.min_eq_left hs] <;> omega
      · have ht' : total vs ≤ s - v := by omega
        have hs : v + total vs ≤ s := by omega
        rw [Nat.min_eq_right hv, Nat.min_eq_right ht', Nat.min_eq_right hs]

theorem allocation_fits (s : Nat) (vs : List Nat) :
    Fits (allocate s vs) vs := by
  induction vs generalizing s with
  | nil => exact Fits.nil
  | cons v vs ih =>
    exact Fits.cons (Nat.min_le_right _ _) (ih (s - v))

theorem fits_sum {xs ys : List Nat} (h : Fits xs ys) :
    total xs ≤ total ys := by
  induction h with
  | nil => simp [total]
  | cons h _ ih =>
    simp only [total]
    omega

private theorem min_mono (a b v : Nat) (h : a ≤ b) :
    min a v ≤ min b v := by
  by_cases hb : b ≤ v
  · have ha : a ≤ v := Nat.le_trans h hb
    simpa [Nat.min_eq_left ha, Nat.min_eq_left hb] using h
  · have hv : v ≤ b := by omega
    rw [Nat.min_eq_right hv]
    exact Nat.min_le_right _ _

theorem allocation_mono (vs : List Nat) (a b : Nat) (h : a ≤ b) :
    Fits (allocate a vs) (allocate b vs) := by
  induction vs generalizing a b with
  | nil => exact Fits.nil
  | cons v vs ih =>
    exact Fits.cons (min_mono a b v h) (ih (a - v) (b - v) (by omega))

theorem allocation_length (s : Nat) (vs : List Nat) :
    (allocate s vs).length = vs.length := by
  induction vs generalizing s with
  | nil => rfl
  | cons v vs ih => simp [allocate, ih]

theorem burn_bound (standing values outputs : List Nat)
    (hi : Fits standing values) (hf : total outputs ≤ total values) :
    total standing - total (allocate (total standing) outputs) ≤
      total values - total outputs := by
  rw [allocation_sum]
  have hs := fits_sum hi
  by_cases h : total standing ≤ total outputs
  · rw [Nat.min_eq_left h] <;> omega
  · rw [Nat.min_eq_right (show total outputs ≤ total standing by omega)] <;> omega

theorem burn_exact (standing values outputs : List Nat)
    (hi : Fits standing values) (hf : total outputs ≤ total values) :
    total standing - total (allocate (total standing) outputs) =
      (total values - total outputs) - (total values - total standing) := by
  rw [allocation_sum]
  have hs := fits_sum hi
  by_cases h : total standing ≤ total outputs
  · rw [Nat.min_eq_left h] <;> omega
  · rw [Nat.min_eq_right (show total outputs ≤ total standing by omega)] <;> omega

-- A ledger step with an independently established disjoint consumed/untouched split.
theorem step_accounting (untouched consumed outputs : List Nat) :
    total untouched + total (allocate (total consumed) outputs) +
      (total consumed - total (allocate (total consumed) outputs)) =
      total untouched + total consumed := by
  simp only [allocation_sum]
  have h := Nat.min_le_left (total consumed) (total outputs)
  omega

theorem step_nonincrease (untouched consumed outputs : List Nat) :
    total untouched + total (allocate (total consumed) outputs) ≤
      total untouched + total consumed := by
  rw [allocation_sum]
  have h := Nat.min_le_left (total consumed) (total outputs)
  omega

-- Symbolic manifest, with signature validity explicitly a premise.
structure Scope where
  network : Nat
  policy : Nat
  view : Nat
  deriving DecidableEq, Repr

structure Input where
  outpoint : Nat
  value : Nat
  standing : Nat
  owner : Nat
  proofId : Nat
  deriving DecidableEq, Repr

structure Output where
  value : Nat
  standing : Nat
  owner : Nat
  scriptId : Nat
  deriving DecidableEq, Repr

structure Manifest where
  scope : Scope
  txid : Nat
  inputs : List Input
  outputs : List Output
  fee : Nat
  burn : Nat
  deriving DecidableEq, Repr

def Accepted (expected presented : Manifest) (sigOK : Nat → Manifest → Prop) : Prop :=
  presented = expected ∧
  ∀ i ∈ expected.inputs, 0 < i.standing → sigOK i.owner presented

theorem accepted_scope {expected presented : Manifest}
    {sigOK : Nat → Manifest → Prop} (h : Accepted expected presented sigOK) :
    presented.scope = expected.scope := congrArg Manifest.scope h.1

theorem accepted_inputs {expected presented : Manifest}
    {sigOK : Nat → Manifest → Prop} (h : Accepted expected presented sigOK) :
    presented.inputs = expected.inputs := congrArg Manifest.inputs h.1

theorem accepted_outputs {expected presented : Manifest}
    {sigOK : Nat → Manifest → Prop} (h : Accepted expected presented sigOK) :
    presented.outputs = expected.outputs := congrArg Manifest.outputs h.1

theorem missing_authorization {expected presented : Manifest}
    {sigOK : Nat → Manifest → Prop} {i : Input}
    (hi : i ∈ expected.inputs) (hp : 0 < i.standing)
    (hn : ¬ sigOK i.owner presented) : ¬ Accepted expected presented sigOK := by
  intro ha
  exact hn (ha.2 i hi hp)

theorem changed_scope {expected presented : Manifest}
    {sigOK : Nat → Manifest → Prop} (h : presented.scope ≠ expected.scope) :
    ¬ Accepted expected presented sigOK := by
  intro ha
  exact h (accepted_scope ha)

-- Exact QPROOF-01 feasibility condition, conditional on the abstract acceptance rule.
theorem root_exact (h c q : Nat) (evidence : Prop) :
    (h ≤ q ∧ ∀ a : Nat, c < a → ¬ (a ≤ q ∧ ¬ evidence)) ↔
      h ≤ q ∧ (q ≤ c ∨ evidence) := by
  classical
  constructor
  · intro hp
    refine ⟨hp.1, ?_⟩
    by_cases hq : q ≤ c
    · exact Or.inl hq
    · by_cases he : evidence
      · exact Or.inr he
      · exact False.elim (hp.2 q (by omega) ⟨Nat.le_refl q, he⟩)
  · intro hp
    refine ⟨hp.1, ?_⟩
    intro a ha bad
    rcases hp.2 with hq | he
    · have haq := bad.1
      omega
    · exact bad.2 he

theorem two_root_cutoff (h1 c1 h2 c2 : Nat) :
    (∃ q : Nat, h1 ≤ q ∧ q ≤ c1 ∧ h2 ≤ q ∧ q ≤ c2) ↔
      max h1 h2 ≤ min c1 c2 := by
  constructor
  · rintro ⟨q, h1q, qc1, h2q, qc2⟩
    have hm : max h1 h2 ≤ q := by
      by_cases h : h1 ≤ h2
      · simpa [Nat.max_eq_right h] using h2q
      · have h' : h2 ≤ h1 := by omega
        simpa [Nat.max_eq_left h'] using h1q
    by_cases h : c1 ≤ c2
    · rw [Nat.min_eq_left h]
      omega
    · rw [Nat.min_eq_right (show c2 ≤ c1 by omega)]
      omega
  · intro h
    exact ⟨max h1 h2, Nat.le_max_left _ _,
      Nat.le_trans h (Nat.min_le_left _ _), Nat.le_max_right _ _,
      Nat.le_trans h (Nat.min_le_right _ _)⟩

theorem indistinguishable_decisions {Observation : Type} (decide : Observation → Bool)
    {a b : Observation} (h : a = b) : decide a = decide b := congrArg decide h

end QproofVM

#print axioms QproofVM.allocation_sum
#print axioms QproofVM.burn_exact
#print axioms QproofVM.step_accounting
#print axioms QproofVM.missing_authorization
#print axioms QproofVM.root_exact
#print axioms QproofVM.two_root_cutoff
