import Lean
namespace QPB01.Dynamic

/-- The native predicate and grant entitlement are deliberately distinct
    external predicates. The exact expected statement is selected locally. -/
def Accept {S : Type} (expected supplied : S) (nativeValid outcomeValid policyPinned authorized : Prop) : Prop :=
  expected = supplied ∧ nativeValid ∧ outcomeValid ∧ policyPinned ∧ authorized

theorem exact_statement {S : Type} {e s : S} {n o p a : Prop}
    (h : Accept e s n o p a) : e = s := h.1

theorem missing_authority {S : Type} {e s : S} {n o p a : Prop}
    (h : ¬ a) : ¬ Accept e s n o p a := by
  intro ha
  exact h ha.2.2.2.2

theorem native_without_entitlement {S : Type} (s : S) :
    ¬ Accept s s True True True False := by
  simp [Accept]

/-- If two histories are identical at the observer's interface, a deterministic
    classifier cannot accept one and reject the other. Applies to an unknown
    dynamic payout role only when all observed entitlement evidence coincides. -/
theorem observation_limit {O : Type} (decide : O → Bool) {honest diverted : O}
    (h : honest = diverted) :
    ¬ (decide honest = true ∧ decide diverted = false) := by
  subst diverted
  simp

theorem threshold_overlap_bound (n k f overlap : Nat)
    (h : 2*k ≤ n+overlap) (hq : n+f < 2*k) : f < overlap := by omega

theorem threshold_availability (n k f : Nat) (h : k+f ≤ n) : k ≤ n-f := by omega
end QPB01.Dynamic
#print axioms QPB01.Dynamic.exact_statement
#print axioms QPB01.Dynamic.missing_authority
#print axioms QPB01.Dynamic.native_without_entitlement
#print axioms QPB01.Dynamic.observation_limit
#print axioms QPB01.Dynamic.threshold_overlap_bound
#print axioms QPB01.Dynamic.threshold_availability
