(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import Arith Bool List Lia.
Import ListNotations.

Section History.
Variable root : nat -> nat.

Fixpoint retain (parent count : nat) : list nat :=
  match count with
  | 0 => []
  | S k => root parent :: retain (Nat.pred parent) k
  end.

Definition recent parent depth height :=
  (height <=? parent) && (parent - height <=? depth).

Definition archive parent depth height claim :=
  if recent parent depth height then Some (Nat.eqb (root height) claim)
  else Some false.

Definition inspect rows parent depth height claim :=
  if recent parent depth height then
    option_map (fun r => Nat.eqb r claim) (nth_error rows (parent - height))
  else Some false.

Lemma retain_index count parent lag :
  lag < count -> lag <= parent ->
  nth_error (retain parent count) lag = Some (root (parent - lag)).
Proof.
  revert parent lag. induction count as [|count ih]; intros parent lag limit valid.
  - lia.
  - destruct lag as [|lag].
    + simpl. now rewrite Nat.sub_0_r.
    + destruct parent as [|parent]; [lia|]. simpl. apply ih; lia.
Qed.

Theorem same_decision parent depth height claim :
  inspect (retain parent (S (Nat.min depth parent))) parent depth height claim =
  archive parent depth height claim.
Proof.
  unfold inspect, archive. destruct (recent parent depth height) eqn:valid; [|reflexivity].
  unfold recent in valid. apply andb_true_iff in valid as [past covered].
  apply Nat.leb_le in past. apply Nat.leb_le in covered.
  rewrite retain_index; [|lia|lia].
  replace (parent - (parent - height)) with height by lia. reflexivity.
Qed.

Theorem missing_is_not_refusal rows parent depth height claim :
  recent parent depth height = true -> length rows <= parent - height ->
  inspect rows parent depth height claim = None.
Proof.
  intros inside short. unfold inspect. rewrite inside.
  apply nth_error_None in short. now rewrite short.
Qed.

Theorem archive_does_not_extend parent depth height claim :
  height <= parent -> depth < parent - height ->
  archive parent depth height claim = Some false.
Proof.
  intros past old. unfold archive, recent.
  apply Nat.leb_le in past. apply Nat.leb_gt in old.
  now rewrite past, old.
Qed.
End History.

Print Assumptions same_decision.
Print Assumptions missing_is_not_refusal.
Print Assumptions archive_does_not_extend.