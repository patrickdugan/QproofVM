import Lean

namespace QproofVM.Projection

inductive Ref where
  | root (id : Nat)
  | prior (index : Nat)
  deriving DecidableEq, Repr

structure Step (F : Type) where
  fact : F
  parents : List Ref

def readOne {V : Type} (roots : Nat → Option V) (prior : List V) :
    Ref → Option V
  | .root k => roots k
  | .prior i => prior[i]?

def readAll {V : Type} (roots : Nat → Option V) (prior : List V) :
    List Ref → Option (List V)
  | [] => some []
  | r :: rs =>
    match readOne roots prior r, readAll roots prior rs with
    | some v, some vs => some (v :: vs)
    | _, _ => none

def replay {F V : Type} (roots : Nat → Option V)
    (stepFn : F → List V → Option V) : List (Step F) → List V → Option (List V)
  | [], prior => some prior
  | s :: ss, prior =>
    match readAll roots prior s.parents with
    | none => none
    | some xs =>
      match stepFn s.fact xs with
      | none => none
      | some v => replay roots stepFn ss (prior ++ [v])

theorem readAll_eq {V : Type} (a b : Nat → Option V) (prior : List V)
    (refs : List Ref)
    (h : ∀ k, Ref.root k ∈ refs → a k = b k) :
    readAll a prior refs = readAll b prior refs := by
  induction refs with
  | nil => rfl
  | cons r rs ih =>
    have hh : readOne a prior r = readOne b prior r := by
      cases r with
      | root k => exact h k (by simp)
      | prior i => rfl
    have ht : readAll a prior rs = readAll b prior rs :=
      ih (by intro k hk; exact h k (by simp [hk]))
    simp only [readAll]
    rw [hh, ht]

/-- For a shared ordered transcript and deterministic transition relation,
    agreement on all its boundary reads implies identical replay. Unrelated
    catalog entries are outside the read set. The theorem does not prove that
    the chosen transcript or external root resolutions are authentic. -/
theorem replay_eq {F V : Type} (a b : Nat → Option V)
    (stepFn : F → List V → Option V) (steps : List (Step F)) (prior : List V)
    (h : ∀ s ∈ steps, ∀ k, Ref.root k ∈ s.parents → a k = b k) :
    replay a stepFn steps prior = replay b stepFn steps prior := by
  induction steps generalizing prior with
  | nil => rfl
  | cons s ss ih =>
    have hs : ∀ k, Ref.root k ∈ s.parents → a k = b k :=
      h s (by simp)
    have ht : ∀ t ∈ ss, ∀ k, Ref.root k ∈ t.parents → a k = b k := by
      intro t hm k hk
      exact h t (by simp [hm]) k hk
    simp only [replay]
    rw [readAll_eq a b prior s.parents hs]
    cases hr : readAll b prior s.parents with
    | none => rfl
    | some xs =>
      change (match stepFn s.fact xs with
        | none => none
        | some v => replay a stepFn ss (prior ++ [v])) =
        (match stepFn s.fact xs with
        | none => none
        | some v => replay b stepFn ss (prior ++ [v]))
      cases hv : stepFn s.fact xs with
      | none => rfl
      | some v => exact ih (prior ++ [v]) ht

theorem irrelevant_update {F V : Type} (roots : Nat → Option V)
    (stepFn : F → List V → Option V) (steps : List (Step F)) (prior : List V)
    (x : Nat) (value : Option V)
    (h : ∀ s ∈ steps, Ref.root x ∉ s.parents) :
    replay (fun k => if k = x then value else roots k) stepFn steps prior =
      replay roots stepFn steps prior := by
  apply replay_eq
  intro s hs k hk
  have hn : k ≠ x := by
    intro he
    subst k
    exact h s hs hk
  simp [hn]

theorem readAll_missing {V : Type} (roots : Nat → Option V)
    (prior : List V) (refs : List Ref) (k : Nat)
    (hm : Ref.root k ∈ refs) (ha : roots k = none) :
    readAll roots prior refs = none := by
  induction refs with
  | nil => simp at hm
  | cons r rs ih =>
    rcases List.mem_cons.mp hm with he | ht
    · subst r
      simp [readAll, readOne, ha]
    · have hh := ih ht
      simp only [readAll, hh]
      cases readOne roots prior r <;> rfl

theorem replay_missing_first {F V : Type} (roots : Nat → Option V)
    (stepFn : F → List V → Option V) (s : Step F) (ss : List (Step F))
    (prior : List V) (k : Nat)
    (hm : Ref.root k ∈ s.parents) (ha : roots k = none) :
    replay roots stepFn (s :: ss) prior = none := by
  simp [replay, readAll_missing roots prior s.parents k hm ha]

/-- Missing any required boundary root prevents successful replay of the
    entire transcript, even if the first few steps can be evaluated. -/
theorem replay_missing {F V : Type} (roots : Nat → Option V)
    (stepFn : F → List V → Option V) (steps : List (Step F))
    (prior : List V) (k : Nat)
    (hm : ∃ s ∈ steps, Ref.root k ∈ s.parents) (ha : roots k = none) :
    replay roots stepFn steps prior = none := by
  induction steps generalizing prior with
  | nil =>
    rcases hm with ⟨s, hs, _⟩
    simp at hs
  | cons s ss ih =>
    rcases hm with ⟨t, ht, hk⟩
    rcases List.mem_cons.mp ht with he | htail
    · subst t
      exact replay_missing_first roots stepFn s ss prior k hk ha
    · have tail : ∃ t ∈ ss, Ref.root k ∈ t.parents := ⟨t, htail, hk⟩
      cases hr : readAll roots prior s.parents with
      | none => simp [replay, hr]
      | some xs =>
        cases hv : stepFn s.fact xs with
        | none => simp [replay, hr, hv]
        | some v => simp [replay, hr, hv, ih (prior ++ [v]) tail]

end QproofVM.Projection

#print axioms QproofVM.Projection.readAll_eq
#print axioms QproofVM.Projection.replay_eq
#print axioms QproofVM.Projection.irrelevant_update
#print axioms QproofVM.Projection.readAll_missing
#print axioms QproofVM.Projection.replay_missing_first
#print axioms QproofVM.Projection.replay_missing
