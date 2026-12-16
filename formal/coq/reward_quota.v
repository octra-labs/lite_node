(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import ZArith Lia.
Open Scope Z_scope.

Definition available scale r c := scale * r - c.
Definition restored scale r c earned := available scale r c + earned.

Example partial_credit : restored 10 16 0 35 = 195.
Proof. reflexivity. Qed.

Section SavedPeriod.
Variables scale windows capital credit stake cap_num cap_den stake_num stake_den : Z.
Hypotheses (S : 0 < scale) (W : 0 < windows).
Hypotheses (Cn : 0 <= cap_num) (Cd : 0 < cap_den).

Definition allowed f := Z.min (stake * scale * stake_num / stake_den) (f * cap_num / cap_den).
Definition opened := allowed (available scale capital credit).
Definition prefix active := opened * active / windows.

Inductive saved : Z -> Z -> Z -> Z -> Prop :=
| begin_period : saved capital credit 0 0
| burn_paid r c a b n : saved r c a b -> 0 <= n -> saved (r + n) c a (b + n)
| close_work r c a b k : saved r c a b -> a <= k <= windows ->
    let due := c + (prefix k - prefix a) in
    saved (r - due / scale) (due mod scale) k b.

Lemma funds_saved r c a b : saved r c a b ->
  restored scale r c (prefix a) = available scale capital credit + scale * b /\ 0 <= b.
Proof.
  intros h. induction h as [|r c a b n h IH N|r c a b k h IH K].
  - unfold restored, prefix. rewrite Z.mul_0_r, Z.div_0_l by lia. lia.
  - unfold restored, available in *. nia.
  - unfold restored, available in *. unfold due.
    pose proof (Z.div_mod (c + (prefix k - prefix a)) scale ltac:(lia)). nia.
Qed.

Theorem quota_resumes r c a b : saved r c a b ->
  opened <= allowed (restored scale r c (prefix a)).
Proof.
  intros h. destruct (funds_saved _ _ _ _ h) as [E B]. rewrite E.
  unfold opened, allowed. apply Z.min_le_compat; [lia|].
  apply Z.div_le_mono; [exact Cd|]. nia.
Qed.

End SavedPeriod.

Print Assumptions funds_saved.
Print Assumptions quota_resumes.

Section FirstBacking.
Variables elapsed width windows : Z.
Hypotheses (E : 0 <= elapsed) (W : 0 < width) (N : 0 < windows).

Definition funded_edge := - ((- elapsed) / width).

Theorem first_backed_window slot :
  elapsed <= slot * width <-> funded_edge <= slot.
Proof.
  unfold funded_edge.
  pose proof (Z.div_mod (- elapsed) width ltac:(lia)).
  pose proof (Z_mod_lt (- elapsed) width (Z.lt_gt _ _ W)).
  split; intros; nia.
Qed.

Theorem first_backed_period :
  let period := funded_edge / windows in
  let skipped := funded_edge mod windows in
  0 <= period /\ 0 <= skipped < windows /\
  forall window, elapsed <= (period * windows + window) * width <-> skipped <= window.
Proof.
  cbn zeta.
  assert (A : 0 <= funded_edge).
  { unfold funded_edge.
    pose proof (Z.div_mod (- elapsed) width ltac:(lia)).
    pose proof (Z_mod_lt (- elapsed) width (Z.lt_gt _ _ W)). nia. }
  split; [apply Z.div_pos; lia|].
  split; [apply Z_mod_lt; lia|].
  intros window. rewrite first_backed_window.
  pose proof (Z.div_mod funded_edge windows ltac:(lia)). nia.
Qed.

End FirstBacking.

Print Assumptions first_backed_window.
Print Assumptions first_backed_period.