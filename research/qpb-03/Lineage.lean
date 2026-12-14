import Lean
namespace QPB03
/-- Root admission is an independently authenticated, closed local catalog.
    Ancestor is an external relation supplied by the validated chain. -/
def Antichain {O : Type} (ancestor : O → O → Prop) (roots : List O) : Prop :=
  ∀ a ∈ roots, ∀ b ∈ roots, ¬ ancestor a b

theorem descendant_not_root {O : Type} {ancestor : O → O → Prop} {roots : List O}
    (h : Antichain ancestor roots) {a b : O} (ha : a ∈ roots) (hab : ancestor a b) :
    b ∉ roots := by
  intro hb
  exact h a ha b hb hab

theorem append_descendant_invalid {O : Type} {ancestor : O → O → Prop} {roots : List O}
    {a b : O} (ha : a ∈ roots) (hab : ancestor a b) :
    ¬ Antichain ancestor (b :: roots) := by
  intro h
  exact h a (List.mem_cons_of_mem _ ha) b (by simp) hab

/-- Each verified edge accounts for every unit of input standing. The proof
    deliberately abstracts authentication and actual graph connectivity. -/
structure Accounting where
  input : Nat
  retained : Nat
  fee : Nat
  sink : Nat
  conserved : retained + fee + sink = input

theorem no_creation (a : Accounting) : a.retained ≤ a.input := by
  have h := a.conserved
  omega

theorem zero_no_creation (a : Accounting) (h : a.input = 0) :
    a.retained = 0 ∧ a.fee = 0 ∧ a.sink = 0 := by
  have hc := a.conserved
  omega

def run (s : Nat) : List Accounting → Prop
  | [] => True
  | a :: rest => a.input = s ∧ run a.retained rest
def final (s : Nat) : List Accounting → Nat
  | [] => s
  | a :: rest => final a.retained rest
theorem history_nonincrease (s : Nat) (xs : List Accounting) (h : run s xs) :
    final s xs ≤ s := by
  induction xs generalizing s with
  | nil => simp [final]
  | cons a rest ih =>
    rcases h with ⟨hin,hr⟩
    have h1 := ih a.retained hr
    have h2 := no_creation a
    simp only [final]
    omega

theorem zero_history (xs : List Accounting) (h : run 0 xs) : final 0 xs = 0 := by
  have hh := history_nonincrease 0 xs h
  omega

def Auth (native validPolicy matchingGrant : Prop) : Prop :=
  native ∧ validPolicy ∧ matchingGrant
theorem missing_entitlement (n p : Prop) : ¬ Auth n p False := by simp [Auth]
end QPB03
#print axioms QPB03.descendant_not_root
#print axioms QPB03.append_descendant_invalid
#print axioms QPB03.no_creation
#print axioms QPB03.zero_no_creation
#print axioms QPB03.history_nonincrease
#print axioms QPB03.zero_history
#print axioms QPB03.missing_entitlement
