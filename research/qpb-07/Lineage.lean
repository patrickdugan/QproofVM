import Lean
namespace QPB07
/-- A deterministic lookup over a retained catalog prefix. -/
def lookup {K V : Type} [DecidableEq K] (k : K) : List (K × V) → Option V
  | [] => none
  | (x,v) :: xs => if k = x then some v else lookup k xs

theorem retained_lookup {K V : Type} [DecidableEq K] (k : K) (v : V)
    (old fresh : List (K × V)) (h : lookup k old = some v) :
    lookup k (old ++ fresh) = some v := by
  induction old with
  | nil => simp [lookup] at h
  | cons x xs ih =>
    rcases x with ⟨a,b⟩
    by_cases he : k = a
    · simpa [lookup,he] using h
    · have ht : lookup k xs = some v := by simpa [lookup,he] using h
      simpa [lookup,he] using ih ht

def gather {K V : Type} [DecidableEq K] (ks : List K) (rows : List (K × V)) : List (Option V) :=
  ks.map (fun k => lookup k rows)

theorem retained_inputs {K V : Type} [DecidableEq K]
    (ks : List K) (old fresh : List (K × V))
    (h : ∀ k ∈ ks, ∃ v, lookup k old = some v) :
    gather ks (old ++ fresh) = gather ks old := by
  induction ks with
  | nil => rfl
  | cons k ks ih =>
    obtain ⟨v,hv⟩ := h k (by simp)
    have hf := retained_lookup k v old fresh hv
    have ht : ∀ x ∈ ks, ∃ v, lookup x old = some v := by
      intro x hx
      exact h x (List.mem_cons_of_mem _ hx)
    change lookup k (old ++ fresh) :: gather ks (old ++ fresh) = lookup k old :: gather ks old
    rw [hf, hv, ih ht]

/-- The manifest relation uses a stable policy and resolved exact inputs.
    Collision resistance, catalog authorization and local event selection
    are separate premises. -/
theorem retained_manifest {K V P E M : Type} [DecidableEq K]
    (make : P → E → List (Option V) → M) (p : P) (e : E)
    (ks : List K) (old fresh : List (K × V))
    (h : ∀ k ∈ ks, ∃ v, lookup k old = some v) :
    make p e (gather ks (old ++ fresh)) = make p e (gather ks old) := by
  rw [retained_inputs ks old fresh h]

theorem retained_verification {M S : Type}
    (verify : M → S → Bool) (m₁ m₂ : M) (sig : S) (h : m₁ = m₂) :
    verify m₁ sig = verify m₂ sig := by rw [h]

structure Accounting where
  input : Nat
  output : Nat
  sink : Nat
  fee : Nat
  conserved : output + sink + fee = input

theorem no_creation (a : Accounting) : a.output ≤ a.input := by
  have h := a.conserved
  omega

theorem zero_ancestry (a : Accounting) (h : a.input = 0) : a.output = 0 := by
  have hh := no_creation a
  omega

def Qualified (catalogOK eventOK signaturesOK : Prop) : Prop :=
  catalogOK ∧ eventOK ∧ signaturesOK
theorem missing_catalog (e s : Prop) : ¬ Qualified False e s := by simp [Qualified]
theorem missing_event (c s : Prop) : ¬ Qualified c False s := by simp [Qualified]
end QPB07
#print axioms QPB07.retained_lookup
#print axioms QPB07.retained_inputs
#print axioms QPB07.retained_manifest
#print axioms QPB07.retained_verification
#print axioms QPB07.no_creation
#print axioms QPB07.zero_ancestry
#print axioms QPB07.missing_catalog
#print axioms QPB07.missing_event
