(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import List Bool PeanoNat Lia.
Import ListNotations.

Section Sender.
Variable key : Type.

Definition record_key (stored : option key) (row : bool * option key) :=
  match fst row, stored, snd row with
  | true, None, Some value => Some value
  | _, _, _ => stored
  end.

Definition eligible (row : bool * option key) : list key :=
  match row with (true, Some value) => [value] | _ => [] end.

Theorem first_key : forall rows stored,
  fold_left record_key rows stored =
  match stored with
  | Some value => Some value
  | None => hd_error (flat_map eligible rows)
  end.
Proof.
  induction rows as [|[mode carried] rest next]; intros stored.
  - destruct stored; reflexivity.
  - destruct mode, carried, stored; simpl; rewrite next; reflexivity.
Qed.
End Sender.

Theorem opening_epoch : forall head prior chosen : nat,
  prior <= S head -> chosen <= S head ->
  (0 < chosen -> Nat.leb prior (Nat.pred chosen) = false) ->
  (chosen <= head -> Nat.leb prior chosen = true) ->
  prior = chosen.
Proof.
  intros head prior chosen old_max new_max before after.
  destruct (Nat.lt_trichotomy prior chosen) as [early | [same | late]].
  - assert (0 < chosen) as positive by lia.
    specialize (before positive). apply Nat.leb_gt in before. lia.
  - exact same.
  - assert (chosen <= head) as visible by lia.
    specialize (after visible). apply Nat.leb_le in after. lia.
Qed.