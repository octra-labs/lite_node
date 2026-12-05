(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Coq Require Import List Lia Arith Bool.
Import ListNotations.

Inductive kind := Num | Small | Medium | Wide | Flag | Text | Bytes | Word
  | Address | Cipher | Key | Unknown.

Definition kind_eq (a b : kind) : {a = b} + {a <> b}.
Proof. decide equality. Defined.

Definition numeric k :=
  match k with Num | Small | Medium | Wide => true | _ => false end.

Definition cell := option kind.

Definition join (old seen : cell) : cell :=
  match old, seen with
  | None, None => None
  | Some a, Some b => if kind_eq a b then Some a
    else if numeric a && numeric b then Some Num else Some Unknown
  | _, _ => Some Unknown
  end.

Definition credit (value : cell) :=
  match value with Some Unknown => 0 | Some Num => 1 | _ => 2 end.

Definition cell_eq (a b : cell) : {a = b} + {a <> b}.
Proof. decide equality. apply kind_eq. Defined.

Definition changed (old fresh : cell) := if cell_eq old fresh then 0 else 1.

Lemma join_cost old seen :
  changed old (join old seen) + credit (join old seen) <= credit old.
Proof.
  destruct old as [a|], seen as [b|]; try destruct a; try destruct b;
    cbv; lia.
Qed.

Fixpoint moves (old : cell) (inputs : list cell) :=
  match inputs with
  | [] => 0
  | seen :: rest => changed old (join old seen) + moves (join old seen) rest
  end.

Theorem memory_changes old inputs : moves old inputs <= credit old.
Proof.
  revert old. induction inputs as [|seen rest IH]; intros old.
  - simpl. lia.
  - simpl. specialize (IH (join old seen)). pose proof (join_cost old seen). lia.
Qed.

Theorem two_changes old inputs : moves old inputs <= 2.
Proof.
  pose proof (memory_changes old inputs).
  destruct old as [k|]; try destruct k; simpl in *; lia.
Qed.