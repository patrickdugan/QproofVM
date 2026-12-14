import Lean

namespace QproofVM.Regtest

-- Each observation concerns a distinct rival statement under the same parents.
inductive Rival where
  | invalidEvidence | authorized | unavailable | exhausted | internalError
  deriving DecidableEq

def canAccept : List Rival → Bool
  | [] => true
  | .invalidEvidence :: xs => canAccept xs
  | _ :: _ => false

theorem accepted_iff_invalid (xs : List Rival) :
    canAccept xs = true ↔ ∀ r ∈ xs, r = .invalidEvidence := by
  induction xs with
  | nil => simp [canAccept]
  | cons r xs ih => cases r <;> simp [canAccept, ih]

theorem fail_closed (xs : List Rival) (r : Rival)
    (seen : r ∈ xs) (stop : r ≠ .invalidEvidence) : canAccept xs ≠ true := by
  intro h
  exact stop ((accepted_iff_invalid xs).mp h r seen)

end QproofVM.Regtest

#print axioms QproofVM.Regtest.accepted_iff_invalid
#print axioms QproofVM.Regtest.fail_closed
