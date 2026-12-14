import Lean

namespace QproofVM.BoundedEvidence

def costTotal : List Nat → Nat
  | [] => 0
  | c :: cs => c + costTotal cs

def reserveAll : Nat → List Nat → Option Nat
  | remaining, [] => some remaining
  | remaining, c :: cs =>
    if c ≤ remaining then reserveAll (remaining - c) cs else none

theorem reserve_exact (budget : Nat) (charges : List Nat) (remaining : Nat)
    (h : reserveAll budget charges = some remaining) :
    remaining + costTotal charges = budget := by
  induction charges generalizing budget with
  | nil =>
    simp [reserveAll] at h
    simp [costTotal, h]
  | cons c cs ih =>
    by_cases hc : c ≤ budget
    · have htail : reserveAll (budget - c) cs = some remaining := by
        simpa [reserveAll, hc] using h
      have he := ih (budget - c) htail
      simp only [costTotal]
      omega
    · simp [reserveAll, hc] at h

theorem insufficient (budget : Nat) (charges : List Nat)
    (h : budget < costTotal charges) :
    reserveAll budget charges = none := by
  cases he : reserveAll budget charges with
  | none => rfl
  | some rem =>
    have hh := reserve_exact budget charges rem he
    omega

theorem sufficient (budget : Nat) (charges : List Nat)
    (h : costTotal charges ≤ budget) :
    reserveAll budget charges = some (budget - costTotal charges) := by
  induction charges generalizing budget with
  | nil => simp [reserveAll, costTotal]
  | cons c cs ih =>
    have hc : c ≤ budget := by
      simp only [costTotal] at h
      omega
    have ht : costTotal cs ≤ budget - c := by
      simp only [costTotal] at h
      omega
    simp only [reserveAll, if_pos hc, costTotal]
    rw [ih (budget - c) ht]
    congr 1
    omega

def Accepts {M : Type} (valid : M → Prop) (chosen : M) (observed : List M) : Prop :=
  valid chosen ∧ ∀ alt ∈ observed, valid alt → alt = chosen

theorem observed_conflict {M : Type} (valid : M → Prop) (chosen alt : M)
    (observed : List M) (hm : alt ∈ observed) (hv : valid alt) (hne : alt ≠ chosen) :
    ¬ Accepts valid chosen observed := by
  intro ha
  exact hne (ha.2 alt hm hv)

theorem invalid_irrelevant {M : Type} (valid : M → Prop) (chosen junk : M)
    (observed : List M) (hj : ¬ valid junk) :
    Accepts valid chosen (junk :: observed) ↔ Accepts valid chosen observed := by
  constructor
  · intro h
    exact ⟨h.1, fun alt hm hv => h.2 alt (List.mem_cons_of_mem _ hm) hv⟩
  · intro h
    refine ⟨h.1, ?_⟩
    intro alt hm hv
    rcases List.mem_cons.mp hm with he | ht
    · subst alt
      exact False.elim (hj hv)
    · exact h.2 alt ht hv

theorem order_independent {M : Type} (valid : M → Prop) (chosen : M)
    (a b : List M) (h : ∀ alt, alt ∈ a ↔ alt ∈ b) :
    Accepts valid chosen a ↔ Accepts valid chosen b := by
  constructor
  · intro ha
    exact ⟨ha.1, fun alt hm hv => ha.2 alt ((h alt).mpr hm) hv⟩
  · intro hb
    exact ⟨hb.1, fun alt hm hv => hb.2 alt ((h alt).mp hm) hv⟩

end QproofVM.BoundedEvidence

#print axioms QproofVM.BoundedEvidence.reserve_exact
#print axioms QproofVM.BoundedEvidence.insufficient
#print axioms QproofVM.BoundedEvidence.sufficient
#print axioms QproofVM.BoundedEvidence.observed_conflict
#print axioms QproofVM.BoundedEvidence.invalid_irrelevant
#print axioms QproofVM.BoundedEvidence.order_independent
