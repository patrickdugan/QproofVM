import Lean
namespace QPB01

/-- All fields are an exact abstract message. Cryptographic binding is a premise
    of interpretation, not a Lean proof of SHA or SLH security. -/
structure Enrollment where
  network : Nat
  version : Nat
  funding : Nat
  script : Nat
  contract : Nat
  graph : Nat
  conditions : Nat
  policy : Nat
  deriving DecidableEq

def Enrolled (expected presented : Enrollment) (ecc pq anchored : Prop) : Prop :=
  expected = presented ∧ ecc ∧ pq ∧ anchored

theorem enrollment_binding {e p : Enrollment} {ecc pq anchored : Prop}
    (h : Enrolled e p ecc pq anchored) :
    p.funding = e.funding ∧ p.script = e.script ∧ p.graph = e.graph ∧
    p.policy = e.policy ∧ p.conditions = e.conditions := by
  rcases h with ⟨h, _, _, _⟩
  subst p
  exact ⟨rfl, rfl, rfl, rfl, rfl⟩

structure Settlement where
  txid : Nat
  outputs : List Nat
  outcome : Nat
  deriving DecidableEq

def Authorized (graph : List Settlement) (s : Settlement)
    (pinOK nativePredicate confirmed : Prop) : Prop :=
  s ∈ graph ∧ pinOK ∧ nativePredicate ∧ confirmed

theorem unauthorized_outside_graph (graph : List Settlement) (s : Settlement)
    (pinOK nativePredicate confirmed : Prop) (h : s ∉ graph) :
    ¬ Authorized graph s pinOK nativePredicate confirmed := by
  intro ha
  exact h ha.1

theorem conditional_preservation (graph : List Settlement) (s : Settlement)
    (hp : s ∈ graph) (pinOK nativePredicate confirmed : Prop)
    (hpin : pinOK) (hn : nativePredicate) (hc : confirmed) :
    Authorized graph s pinOK nativePredicate confirmed :=
  ⟨hp,hpin,hn,hc⟩

/-- Conditional earliest-anchor exclusion. q is verifier cutoff; c is
    last uncompromised height. This does not identify c from timestamps. -/
theorem late_reenrollment (a c q : Nat) (h : c < a) (hq : q ≤ c) : ¬ a ≤ q := by omega

theorem observed_earlier (honest rival : Nat) (h : honest < rival) : ¬ rival ≤ honest := by omega

def total : List Nat → Nat
  | [] => 0
  | a :: xs => a + total xs

def allocate (s : Nat) : List Nat → List Nat
  | [] => []
  | v :: vs => min s v :: allocate (s-v) vs

theorem allocation_sum (s : Nat) (vs : List Nat) :
    total (allocate s vs) = min s (total vs) := by
  induction vs generalizing s with
  | nil => simp [allocate,total]
  | cons v vs ih =>
    simp only [allocate,total]
    rw [ih]
    by_cases h : s ≤ v
    · have hh : s ≤ v + total vs := by omega
      simp [Nat.min_eq_left h,Nat.sub_eq_zero_of_le h,Nat.min_eq_left hh]
    · have hv : v ≤ s := by omega
      by_cases ht : s-v ≤ total vs
      · have hs : s ≤ v+total vs := by omega
        rw [Nat.min_eq_right hv,Nat.min_eq_left ht,Nat.min_eq_left hs] <;> omega
      · have ht' : total vs ≤ s-v := by omega
        have hs : v+total vs ≤ s := by omega
        rw [Nat.min_eq_right hv,Nat.min_eq_right ht',Nat.min_eq_right hs]

theorem conservation (s : Nat) (vs : List Nat) :
    total (allocate s vs) + (s-total (allocate s vs)) = s := by
  rw [allocation_sum]
  have h := Nat.min_le_left s (total vs)
  omega

theorem fee_bound (s v o : Nat) (hs : s ≤ v) (ho : o ≤ v) :
    s-min s o ≤ v-o := by
  by_cases h : s ≤ o
  · rw [Nat.min_eq_left h] <;> omega
  · rw [Nat.min_eq_right (show o ≤ s by omega)] <;> omega

/-- Any two k-subsets of n members overlap in at least 2k-n.
    Here the bound is a supplied cardinality premise. -/
theorem honest_intersection (n k f overlap : Nat) (h : 2*k ≤ n+overlap)
    (hq : n+f < 2*k) : f < overlap := by omega

theorem live_threshold (n k f : Nat) (h : k+f ≤ n) : k ≤ n-f := by omega

def Accept (adopt recognized agreed chainValid standingAuthorized : Bool) : Bool :=
  chainValid && (!(adopt && recognized && agreed) || standingAuthorized)

theorem nonadoption_counterexample : Accept false true true true false = true := rfl
theorem recognized_adopter_blocks : Accept true true true true false = false := rfl
theorem disagreement_counterexample : Accept true true false true false = true := rfl
theorem missed_provenance_counterexample : Accept true false true true false = true := rfl

/-- Bitcoin validity is supplied independently. A legal native spend can
    be outside the committed graph even if a checking exchange refuses it. -/
theorem native_not_overlay :
    ∃ (native : Bool) (g : List Settlement) (s : Settlement),
      native = true ∧ ¬ Authorized g s True True True := by
  refine ⟨true, [], ⟨1,[2],3⟩, rfl, ?_⟩
  simp [Authorized]

example : allocate 190000 [120000,115000] = [120000,70000] := by decide
example : allocate 190000 [185000] = [185000] := by decide

end QPB01
#print axioms QPB01.enrollment_binding
#print axioms QPB01.unauthorized_outside_graph
#print axioms QPB01.conditional_preservation
#print axioms QPB01.late_reenrollment
#print axioms QPB01.allocation_sum
#print axioms QPB01.conservation
#print axioms QPB01.fee_bound
#print axioms QPB01.honest_intersection
#print axioms QPB01.nonadoption_counterexample
#print axioms QPB01.native_not_overlay
