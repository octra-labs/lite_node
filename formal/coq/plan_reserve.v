(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import List Arith Lia.
Import ListNotations.

Module PlanReserve.

Fixpoint keep (rows : list (option nat)) (slots bytes : nat) : list nat :=
  match rows, slots with
  | [], _ | _, 0 => []
  | None :: rest, _ => keep rest slots bytes
  | Some n :: rest, S free =>
    if n <=? bytes then n :: keep rest free (bytes - n)
    else keep rest slots bytes
  end.

Theorem limits : forall rows slots bytes,
  length (keep rows slots bytes) <= slots /\
  list_sum (keep rows slots bytes) <= bytes.
Proof.
  induction rows as [|[n|] rest ih]; intros slots bytes; destruct slots as [|s]; cbn; try (split; lia).
  all: try apply ih.
  destruct (n <=? bytes) eqn:fit; [|apply ih].
  apply Nat.leb_le in fit. specialize (ih s (bytes - n)) as [count cost].
  unfold list_sum in *. cbn in *. split; lia.
Qed.

Theorem all_fit : forall costs slots bytes,
  length costs <= slots -> list_sum costs <= bytes ->
  keep (map (@Some nat) costs) slots bytes = costs.
Proof.
  induction costs as [|n rest ih]; intros slots bytes count cost; destruct slots as [|s];
    unfold list_sum in *; cbn in *; try lia; auto.
  rewrite (proj2 (Nat.leb_le n bytes) ltac:(lia)).
  f_equal. apply ih; lia.
Qed.

Example skip_large : keep [None; Some 9; Some 6; Some 4; Some 2] 3 8 = [6; 2].
Proof. reflexivity. Qed.

End PlanReserve.