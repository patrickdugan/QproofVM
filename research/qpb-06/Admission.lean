import Lean
namespace QPB06
def Antichain {O : Type} (a : O → O → Prop) (xs : List O) : Prop :=
  ∀ x ∈ xs, ∀ y ∈ xs, ¬ a x y

theorem retained_antichain {O : Type} {a : O → O → Prop} {old fresh : List O}
    (h : Antichain a (old ++ fresh)) : Antichain a old := by
  intro x hx y hy
  exact h x (List.mem_append.mpr (Or.inl hx)) y (List.mem_append.mpr (Or.inl hy))

theorem descendant_append_refused {O : Type} {a : O → O → Prop} {old fresh : List O}
    {x y : O} (hx : x ∈ old) (hy : y ∈ fresh) (ha : a x y) :
    ¬ Antichain a (old ++ fresh) := by
  intro h
  exact h x (List.mem_append.mpr (Or.inl hx)) y (List.mem_append.mpr (Or.inr hy)) ha

theorem ancestor_append_refused {O : Type} {a : O → O → Prop} {old fresh : List O}
    {x y : O} (hx : x ∈ old) (hy : y ∈ fresh) (ha : a y x) :
    ¬ Antichain a (old ++ fresh) := by
  intro h
  exact h y (List.mem_append.mpr (Or.inr hy)) x (List.mem_append.mpr (Or.inl hx)) ha

/-- Namespace and exact admission entry are stable. Hash binding and local
    authenticated history selection are external cryptographic premises. -/
def admissionID {P E I : Type} (h : P → E → I) (policy : P) (entry : E) : I := h policy entry
def ids {P E I : Type} (h : P → E → I) (p : P) (es : List E) : List I :=
  es.map (admissionID h p)
theorem stable_prefix {P E I : Type} (h : P → E → I) (p : P) (old fresh : List E) :
    ids h p (old ++ fresh) = ids h p old ++ ids h p fresh := by
  simp [ids]

def Eligible (fund anchor cutoff tip depth : Nat) : Prop :=
  fund < anchor ∧ anchor ≤ cutoff ∧ depth ≤ tip + 1 - anchor
theorem late_anchor_refused (f a c t d : Nat) (h : c < a) : ¬ Eligible f a c t d := by
  intro ha
  exact (Nat.not_le_of_lt h) ha.2.1
theorem depth_loss_refused (f a c t d : Nat) (h : t + 1 - a < d) : ¬ Eligible f a c t d := by
  intro ha
  exact (Nat.not_le_of_lt h) ha.2.2

def Admitted (pinOk consent anchor ancestry : Prop) : Prop :=
  pinOk ∧ consent ∧ anchor ∧ ancestry
theorem absent_anchor (p c a : Prop) : ¬ Admitted p c False a := by simp [Admitted]
theorem absent_pin (c a r : Prop) : ¬ Admitted False c a r := by simp [Admitted]

end QPB06
#print axioms QPB06.retained_antichain
#print axioms QPB06.descendant_append_refused
#print axioms QPB06.ancestor_append_refused
#print axioms QPB06.stable_prefix
#print axioms QPB06.late_anchor_refused
#print axioms QPB06.depth_loss_refused
#print axioms QPB06.absent_anchor
#print axioms QPB06.absent_pin
