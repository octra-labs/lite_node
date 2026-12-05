(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import List ZArith Lia.
Import ListNotations.
Open Scope Z_scope.

Definition reservation := (nat * Z)%type.
Definition held := list reservation.
Definition used (jobs : held) := fold_right (fun j n => snd j + n) 0 jobs.
Definition free (cap : Z) (jobs : held) :=
  fold_left (fun n j => n - snd j) jobs cap.
Definition valid cap jobs :=
  Forall (fun j : reservation => 0 < snd j) jobs /\ used jobs <= cap.

Inductive event :=
| Acquire (key : nat) (bytes : Z)
| Finish (key : nat).

Definition step cap jobs op : held :=
  match op with
  | Acquire key bytes =>
    if ((0 <? bytes) && (bytes <=? free cap jobs))%bool
    then (key, bytes) :: jobs else jobs
  | Finish key => filter (fun j => negb (Nat.eqb key (fst j))) jobs
  end.

Example simultaneous_limit :
  let ops := [Acquire 1 6; Acquire 2 5; Acquire 3 4] in
  fold_left (step 10) ops [] = [(3%nat, 4); (1%nat, 6)].
Proof. reflexivity. Qed.

Lemma free_exact cap jobs : free cap jobs = cap - used jobs.
Proof.
  revert cap. induction jobs as [|[key bytes] jobs IH]; intros cap.
  - unfold free, used. cbn. lia.
  - change (free (cap - bytes) jobs = cap - (bytes + used jobs)).
    rewrite IH. lia.
Qed.

Lemma kept_cost (keep : reservation -> bool) jobs :
  Forall (fun j : reservation => 0 < snd j) jobs ->
  used (filter keep jobs) <= used jobs.
Proof.
  intros H. induction H as [|j jobs Hpos _ IH].
  - cbn. lia.
  - cbn [filter]. destruct (keep j).
    + change (snd j + used (filter keep jobs) <= snd j + used jobs). lia.
    + change (used (filter keep jobs) <= snd j + used jobs). lia.
Qed.

Lemma step_valid cap jobs op : valid cap jobs -> valid cap (step cap jobs op).
Proof.
  intros [Hpos Hcap]. destruct op as [key bytes|key]; cbn [step].
  - destruct ((0 <? bytes) && (bytes <=? free cap jobs))%bool eqn:E.
    + apply Bool.andb_true_iff in E as [P B]. apply Z.ltb_lt in P.
      apply Z.leb_le in B. rewrite free_exact in B. split.
      * constructor; assumption.
      * change (bytes + used jobs <= cap). lia.
    + split; assumption.
  - split.
    + rewrite Forall_forall in *. intros j H.
      apply filter_In in H as [H _]. exact (Hpos j H).
    + eapply Z.le_trans; [apply kept_cost; exact Hpos | exact Hcap].
Qed.

Theorem trace_capacity cap ops : 0 <= cap ->
  valid cap (fold_left (step cap) ops []).
Proof.
  intros H. enough (B : forall jobs, valid cap jobs ->
    valid cap (fold_left (step cap) ops jobs)).
  { apply B. split; [constructor | exact H]. }
  induction ops as [|op ops IH]; intros jobs Hjobs.
  - exact Hjobs.
  - cbn [fold_left]. apply IH, step_valid, Hjobs.
Qed.

Theorem exact_fit cap jobs key bytes : 0 < bytes -> bytes = free cap jobs ->
  step cap jobs (Acquire key bytes) = (key, bytes) :: jobs.
Proof.
  intros P ->. cbn [step]. rewrite Z.leb_refl.
  apply Z.ltb_lt in P. rewrite P. reflexivity.
Qed.