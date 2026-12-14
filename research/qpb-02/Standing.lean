import Lean
namespace QPB02
def total : List Nat → Nat
  | [] => 0
  | x :: xs => x + total xs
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

-- Each pair holds an output's allocated amount and its authenticated sink flag.
def kept : List (Nat × Bool) → Nat
  | [] => 0
  | (v,b) :: xs => (if b then 0 else v) + kept xs
def destroyed : List (Nat × Bool) → Nat
  | [] => 0
  | (v,b) :: xs => (if b then v else 0) + destroyed xs

theorem partition (xs : List (Nat × Bool)) :
    kept xs + destroyed xs = total (xs.map Prod.fst) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    rcases x with ⟨v,b⟩
    cases b <;> simp [kept,destroyed,total] <;> omega

theorem conservation (s : Nat) (vs : List Nat) (xs : List (Nat × Bool))
    (h : xs.map Prod.fst = allocate s vs) :
    kept xs + destroyed xs + (s-min s (total vs)) = s := by
  rw [partition,h,allocation_sum]
  have hle := Nat.min_le_left s (total vs)
  omega

theorem fee_bound (s v o : Nat) (hs : s ≤ v) (ho : o ≤ v) :
    s-min s o ≤ v-o := by
  by_cases h : s ≤ o
  · rw [Nat.min_eq_left h] <;> omega
  · rw [Nat.min_eq_right (show o ≤ s by omega)] <;> omega

theorem sink_zero (v : Nat) : kept [(v,true)] = 0 := rfl

theorem zero_cannot_issue (vs : List Nat) : total (allocate 0 vs) = 0 := by
  rw [allocation_sum]; simp

-- Recipient entitlement is separate from native satisfaction, even when a
-- native branch and its original script were authenticated at setup.
def Authorized (nativeValid expectedGrant exactSettlement : Prop) : Prop :=
    nativeValid ∧ expectedGrant ∧ exactSettlement
theorem no_reward_entitlement (n e : Prop) : ¬ Authorized n False e := by
  simp [Authorized]

example : kept [(189827,true),(9991,false)] = 9991 := by decide
example : destroyed [(189827,true),(9991,false)] = 189827 := by decide

end QPB02
#print axioms QPB02.allocation_sum
#print axioms QPB02.partition
#print axioms QPB02.conservation
#print axioms QPB02.fee_bound
#print axioms QPB02.sink_zero
#print axioms QPB02.zero_cannot_issue
#print axioms QPB02.no_reward_entitlement
