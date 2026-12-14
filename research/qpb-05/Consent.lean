import Lean
namespace QPB05

/-- Local selection and exact authenticated membership are separate premises.
    Merkle and signature soundness are cryptographic assumptions. -/
def Approved {D : Type} (expected signed : List D) (allConsent : Prop) : Prop :=
  expected = signed ∧ allConsent

theorem individual_consent {D : Type} {e : D} {expected signed : List D} {consent : Prop}
    (h : Approved expected signed consent) (hm : e ∈ expected) :
    e ∈ signed ∧ consent := by
  rcases h with ⟨he,hc⟩
  rw [← he]
  exact ⟨hm,hc⟩

theorem outsider_refused {D : Type} {e : D} {expected signed : List D} {consent : Prop}
    (h : Approved expected signed consent) (hn : e ∉ expected) : e ∉ signed := by
  rw [← h.1]
  exact hn

def Accepted {D : Type} (expected signed : List D) (e : D)
    (consent anchor nativeOutcome entitlement : Prop) : Prop :=
  Approved expected signed consent ∧ e ∈ expected ∧ anchor ∧ nativeOutcome ∧ entitlement

theorem missing_native {D : Type} (x y : List D) (e : D) (c a r : Prop) :
    ¬ Accepted x y e c a False r := by simp [Accepted]

theorem missing_entitlement {D : Type} (x y : List D) (e : D) (c a n : Prop) :
    ¬ Accepted x y e c a n False := by simp [Accepted]

/-- Total number of signatures for identical all-member rosters. -/
theorem signature_count (n members : Nat) (hn : 1 ≤ n) :
    members ≤ n * members := by
  have h := Nat.mul_le_mul_right members hn
  simpa using h

theorem strict_saving (n members : Nat) (hn : 1 < n) (hm : 0 < members) :
    members < n * members := by
  have h := Nat.mul_lt_mul_of_pos_right hn hm
  simpa using h

end QPB05
#print axioms QPB05.individual_consent
#print axioms QPB05.outsider_refused
#print axioms QPB05.missing_native
#print axioms QPB05.missing_entitlement
#print axioms QPB05.signature_count
#print axioms QPB05.strict_saving
