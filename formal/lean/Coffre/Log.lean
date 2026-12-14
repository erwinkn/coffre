import Std

/-!
# The tiled Merkle log

A hash is a free term. Equal node hashes have equal children, and the empty,
leaf and node domains are disjoint. This idealises SHA-256 collision resistance.
The oracle interprets the terms using the real hashes in core/log.
-/

namespace Coffre.Log

inductive Hash where
  | empty
  | leaf (id : Nat)
  | node (left right : Hash)
  deriving DecidableEq

/-- Largest power of two strictly below n, for n ≥ 2. -/
def splitAtSize (n : Nat) := 2 ^ (n - 1).log2

theorem bounds {n : Nat} (h : 1 < n) :
    0 < splitAtSize n ∧ splitAtSize n < n := by
  have := Nat.log2_self_le (n := n - 1) (by omega)
  unfold splitAtSize
  exact ⟨Nat.pow_pos (by decide), by omega⟩

def treeHash (xs : List Nat) : Hash :=
  if h : 1 < xs.length then
    have := bounds h
    let k := splitAtSize xs.length
    .node (treeHash (xs.take k)) (treeHash (xs.drop k))
  else match xs with
    | [] => .empty
    | x :: _ => .leaf x
termination_by xs.length
decreasing_by all_goals simp; omega

@[simp] theorem empty_root : treeHash [] = .empty := by rw [treeHash]; rfl
@[simp] theorem single_root (x : Nat) : treeHash [x] = .leaf x := by rw [treeHash]; rfl

theorem join_root {xs ys : List Nat} {h : Nat}
    (full : xs.length = 2^h) (lo : 0 < ys.length) (hi : ys.length ≤ xs.length) :
    treeHash (xs ++ ys) = .node (treeHash xs) (treeHash ys) := by
  have k : splitAtSize (xs ++ ys).length = xs.length := by
    unfold splitAtSize
    rw [List.length_append, (Nat.log2_eq_iff (n := xs.length + ys.length - 1) (k := h) (by omega)).2 (by rw [Nat.pow_succ]; omega)]
    exact full.symm
  rw [treeHash, dite_eq_left (by rw [List.length_append]; omega)]
  simp only [k, List.take_left, List.drop_left]

/-! Each edge tile contains up to 255 hashes. We keep its eight binary
digits, the roots of the complete subtrees they cover, low to high. Carry
through all eight digits hashes a full tile into the next tile's low digit. -/

abbrev Edge := List (Option Hash)

def carry (x : Hash) : Edge → Edge
  | [] => [some x]
  | none :: rest => some x :: rest
  | some y :: rest => none :: carry (.node y x) rest

def append (edge : Edge) (xs : List Nat) := xs.foldl (fun e x => carry (.leaf x) e) edge

def finish : Edge → Hash → Hash
  | [], acc => acc
  | none :: rest, acc => finish rest acc
  | some x :: rest, acc => finish rest (if acc = .empty then x else .node x acc)

inductive Represents : Nat → Edge → List Nat → Prop where
  | nil : Represents h [] []
  | zero : Represents (h+1) e xs → Represents h (none :: e) xs
  | one : Represents (h+1) e xs → ys.length = 2^h →
      Represents h (some (treeHash ys) :: e) (xs ++ ys)

theorem carry_ok {h e xs} (r : Represents h e xs) {ys} (size : ys.length = 2^h) :
    Represents h (carry (treeHash ys) e) (xs ++ ys) := by
  induction r generalizing ys with
  | nil => exact .one .nil size
  | zero rest => exact .one rest size
  | @one i edge left block rest full ih =>
    rw [carry, List.append_assoc, ← join_root full (by rw [size]; exact Nat.pow_pos (by decide)) (by omega)]
    exact .zero (ih (by rw [List.length_append, Nat.pow_succ]; omega))

theorem append_ok {e xs} (r : Represents 0 e xs) (ys) :
    Represents 0 (append e ys) (xs ++ ys) := by
  induction ys generalizing e xs with
  | nil => simpa [append] using r
  | cons y ys ih =>
    have step := carry_ok r (ys := [y]) rfl
    rw [single_root] at step
    simpa [append] using ih step

theorem finish_ok {h e xs} (r : Represents h e xs) {ys : List Nat} (size : ys.length < 2^h) :
    finish e (treeHash ys) = treeHash (xs ++ ys) := by
  induction r generalizing ys with
  | nil => simp [finish]
  | zero _ ih => exact ih (by rw [Nat.pow_succ]; omega)
  | @one i edge left block rest full ih =>
    rw [finish, List.append_assoc, ← ih (by rw [List.length_append, Nat.pow_succ]; omega)]
    cases ys with
    | nil => simp
    | cons y ys =>
      rw [join_root full (by simp) (by omega), ite_eq_right]
      rw [treeHash]
      split <;> simp

/-- Any batch on a previously valid edge gives the full recomputation,
including when a carry crosses several tile levels. -/
theorem append_root {e xs} (r : Represents 0 e xs) (ys) :
    finish (append e ys) .empty = treeHash (xs ++ ys) := by
  simpa using finish_ok (append_ok r ys) (ys := []) (by decide)

/-! Both proofs follow the split containing leaf m-1. Reconstruct the two
hashes bottom up. For inclusion keep the leaf, for consistency extend the
old root only when the sibling is on the left. The first subtree comes
from the proof iff a prefix path has gone right. The path is consumed
outside in, so reverse the wire order once at the boundary. -/
def seed (provided : Bool) (start : Hash) (path : List Hash) : Option Hash :=
  match provided, path with
  | true, [x] => some x
  | false, [] => some start
  | _, _ => none

def rebuild (consistent : Bool) (start : Hash) (whole : Bool) (m n : Nat)
    (path : List Hash) : Option (Hash × Hash) :=
  if m = n ∧ (consistent = true ∨ n = 1) then
    (seed (consistent && !whole) start path).map fun x => (x, x)
  else
    match path with
    | [] => none
    | p :: ps =>
      let k := splitAtSize n
      if m ≤ k then
        (rebuild consistent start whole m k ps).map fun (a, b) => (a, .node b p)
      else
        (rebuild consistent start false (m-k) (n-k) ps).map fun (a, b) =>
          (if consistent then .node p a else a, .node p b)

def verifyInclusion (leaf : Hash) (i n : Nat) (proof : List Hash) (root : Hash) : Bool :=
  decide (i < n ∧ rebuild false leaf true (i+1) n proof.reverse = some (leaf, root))

def verifyConsistency (m n : Nat) (first second : Hash) (proof : List Hash) : Bool :=
  if m = 0 then decide (proof = [] ∧ first = .empty ∧ (0 < n ∨ second = .empty))
  else decide (m ≤ n ∧ rebuild true first true m n proof.reverse = some (first, second))

theorem rebuild_sound {xs : List Nat} {m : Nat} {path : List Hash}
    {c whole : Bool} {start a : Hash} (lo : 0 < m) (hi : m ≤ xs.length)
    (ok : rebuild c start whole m xs.length path = some (a, treeHash xs)) :
    a = if c then treeHash (xs.take m) else .leaf xs[m-1] := by
  induction path generalizing m xs whole a with
  | _ =>
    rw [rebuild] at ok
    split at ok
    · rename_i stop
      obtain ⟨_, _, eq⟩ := Option.map_eq_some_iff.mp ok
      cases eq
      rw [List.take_of_length_le (show xs.length ≤ m by omega)]
      split
      · rfl
      · have onlyOne : xs.length = 1 := by grind
        have : m = 1 := by omega
        subst m
        match xs with
        | [x] => simp
        | [] | _ :: _ :: _ => simp at onlyOne
    · rename_i more
      have big : 1 < xs.length := by omega
      rw [treeHash, dite_eq_left big] at ok
      first
      | contradiction
      | rename_i p ps ih
        let k := splitAtSize xs.length
        have kb : 0 < k ∧ k < xs.length := bounds big
        by_cases left : m ≤ k
        · simp only [k, ite_eq_left left, Option.map_eq_some_iff, Prod.exists, Prod.mk.injEq, Hash.node.injEq] at ok
          obtain ⟨_, _, sub, rfl, rfl, rfl⟩ := ok
          have len : (xs.take k).length = k := by simp; omega
          have step := ih (xs := xs.take k) lo (by omega) (by rw [len]; exact sub)
          simpa [List.take_take, Nat.min_eq_left left, List.getElem_take] using step
        · simp only [k, ite_eq_right left, Option.map_eq_some_iff, Prod.exists, Prod.mk.injEq, Hash.node.injEq] at ok
          obtain ⟨u, v, sub, rfl, rfl, rfl⟩ := ok
          have step := ih (xs := xs.drop k) (m := m-k) (a := u) (whole := false)
            (by omega) (by simp; omega) (by rw [List.length_drop]; exact sub)
          rw [step]
          cases c
          · simp only [Bool.false_eq_true, ↓reduceIte, List.getElem_drop]
            congr 2; omega
          · simp only [↓reduceIte, List.take_drop, show k + (m-k) = m by omega]
            have full : (xs.take k).length = 2 ^ (xs.length-1).log2 := by
              change (xs.take k).length = k
              simp; omega
            have bound : xs.length ≤ k * 2 := by
              have := Nat.lt_log2_self (n := xs.length - 1)
              rw [Nat.pow_succ] at this
              unfold k splitAtSize
              omega
            rw [← join_root full (by simp; omega) (by simp; omega)]
            exact congrArg treeHash (by
              simpa [List.take_take, Nat.min_eq_left (show k ≤ m by omega)] using List.take_append_drop k (xs.take m))

theorem inclusion_sound {xs : List Nat} {i leaf proof}
    (ok : verifyInclusion leaf i xs.length proof (treeHash xs)) :
    ∃ h : i < xs.length, leaf = .leaf xs[i] := by
  obtain ⟨lt, path⟩ := of_decide_eq_true ok
  exact ⟨lt, by simpa using rebuild_sound (by omega) (by omega) path⟩

theorem consistency_sound {xs : List Nat} {m first proof}
    (ok : verifyConsistency m xs.length first (treeHash xs) proof) :
    m ≤ xs.length ∧ first = treeHash (xs.take m) := by
  unfold verifyConsistency at ok
  split at ok
  · obtain ⟨_, eq, _⟩ := of_decide_eq_true ok
    simp_all
  · obtain ⟨le, path⟩ := of_decide_eq_true ok
    exact ⟨le, by simpa using rebuild_sound (by omega) le path⟩

def leaves : Hash → List Nat
  | .empty => []
  | .leaf x => [x]
  | .node a b => leaves a ++ leaves b

theorem leaves_root (xs : List Nat) : leaves (treeHash xs) = xs := by
  induction xs using treeHash.induct with
  | _ => rw [treeHash]; split <;> simp_all [leaves] <;> grind [List.take_append_drop]

theorem root_injective {xs ys} (same : treeHash xs = treeHash ys) : xs = ys := by
  simpa [leaves_root] using congrArg leaves same

/-- An accepted proof between two logs binds all the old leaves, in order. -/
theorem append_only {old new : List Nat} {proof}
    (ok : verifyConsistency old.length new.length (treeHash old) (treeHash new) proof) :
    old ++ new.drop old.length = new := by
  have eq := root_injective (consistency_sound ok).2
  exact (congrArg (· ++ new.drop old.length) eq).trans (List.take_append_drop _ _)

/-- The edge digit at each height counts complete subtrees. -/
def digits : Edge → Nat
  | [] => 0
  | none :: rest => 2 * digits rest
  | some _ :: rest => 2 * digits rest + 1

theorem edge_size {h e xs} (r : Represents h e xs) : xs.length = 2^h * digits e := by
  induction r with
  | nil => simp [digits]
  | zero _ ih => rw [ih, Nat.pow_succ, Nat.mul_assoc, digits]
  | one _ size ih =>
    rw [List.length_append, ih, size, digits, Nat.pow_succ, Nat.mul_add, Nat.mul_one, Nat.mul_assoc]

theorem digits_drop (e : Edge) (h : Nat) : digits (e.drop h) = digits e / 2^h := by
  induction h generalizing e with
  | zero => simp
  | succ h ih =>
    rw [Nat.pow_succ, Nat.mul_comm, ← Nat.div_div_eq_div_mul]
    cases e with
    | nil => simp [digits]
    | cons x rest =>
      rw [List.drop_succ_cons, ih]
      have : digits (x :: rest) / 2 = digits rest := by cases x <;> simp [digits] <;> omega
      rw [this]

/-- At every tile level, edgeOf's index and width are the high digits
and the low eight digits of the remaining frontier respectively. -/
theorem edge_tile {e xs} (r : Represents 0 e xs) (t : Nat) :
    let remaining := digits (e.drop (8*t))
    remaining / 256 = xs.length / 2^(8*(t+1)) ∧
    remaining % 256 = xs.length / 2^(8*t) % 256 := by
  have size : xs.length = digits e := by simpa using edge_size r
  simp [digits_drop, size, Nat.mul_add, Nat.pow_add, Nat.div_div_eq_div_mul]

/-- Height eight, width 256. Offsets and lengths are in hashes. -/
structure Address where
  level : Nat
  index : Nat
  offset : Nat
  count : Nat

def tileOf (level index : Nat) : Address :=
  let count := 2 ^ (level % 8)
  let first := index * count
  ⟨level / 8, first / 256, first % 256, count⟩

theorem tile_address (level index : Nat) :
    let a := tileOf level index
    2 ^ (8 * a.level) * a.count = 2 ^ level ∧
    256 * a.index + a.offset = index * a.count := by
  simp only [tileOf, ← Nat.pow_add, Nat.div_add_mod, and_self]

theorem tile_fits (level index : Nat) :
    let a := tileOf level index
    0 < a.count ∧ a.offset + a.count ≤ 256 := by
  let c := 2 ^ (level % 8)
  let d := 2 ^ (8 - level % 8)
  have size : c * d = 256 := by
    unfold c d
    rw [← Nat.pow_add, Nat.add_sub_of_le (by omega)]
  have lt : index % d < d := Nat.mod_lt _ (Nat.pow_pos (by decide))
  change 0 < c ∧ index * c % 256 + c ≤ 256
  refine ⟨Nat.pow_pos (by decide), ?_⟩
  rw [← size, Nat.mul_comm index, Nat.mul_mod_mul_left, ← Nat.mul_succ]
  exact Nat.mul_le_mul_left c lt

end Coffre.Log
