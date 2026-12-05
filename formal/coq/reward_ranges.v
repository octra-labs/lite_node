(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import List Arith Lia.
Import ListNotations.

Definition ballot := (nat * nat)%type.

Fixpoint ordered (rows : list ballot) : Prop :=
  match rows with
  | [] => True
  | (cut, _) :: rest => Forall (fun row => fst row <= cut) rest /\ ordered rest
  end.

Fixpoint supporting (k : nat) (rows : list ballot) : nat :=
  match rows with
  | [] => 0
  | (cut, weight) :: rest =>
    (if k <=? cut then weight else 0) + supporting k rest
  end.

Fixpoint select (q acc : nat) (rows : list ballot) : option nat :=
  match rows with
  | [] => None
  | (cut, weight) :: rest =>
    if q <=? acc + weight then Some cut else select q (acc + weight) rest
  end.

Lemma above_all : forall rows cut k,
  Forall (fun row : ballot => fst row <= cut) rows ->
  cut < k -> supporting k rows = 0.
Proof.
  intros rows cut k sorted higher. induction sorted as [|[t w] rest low _ ih].
  - reflexivity.
  - simpl in low. simpl. destruct (k <=? t) eqn:E.
    + apply Nat.leb_le in E. lia.
    + exact ih.
Qed.

Theorem select_spec : forall rows q acc k,
  ordered rows -> acc < q ->
  (match select q acc rows with Some cut => k <= cut | None => False end <->
   q <= acc + supporting k rows).
Proof.
  induction rows as [|[cut weight] rest ih]; intros q acc k sorted prior.
  - simpl. lia.
  - destruct sorted as [low sorted]. simpl.
    destruct (q <=? acc + weight) eqn:E.
    + apply Nat.leb_le in E. destruct (k <=? cut) eqn:K.
      * apply Nat.leb_le in K. lia.
      * apply Nat.leb_gt in K. rewrite (above_all rest cut k low K). lia.
    + apply Nat.leb_gt in E. rewrite (ih q (acc + weight) k sorted E).
      destruct (k <=? cut) eqn:K.
      * lia.
      * apply Nat.leb_gt in K. rewrite (above_all rest cut k low K). lia.
Qed.

Theorem kept_support : forall rows closed k,
  closed < k ->
  supporting k (filter (fun row : ballot => closed <? fst row) rows) = supporting k rows.
Proof.
  induction rows as [|[cut weight] rest ih]; intros closed k higher.
  - reflexivity.
  - simpl. destruct (closed <? cut) eqn:E.
    + simpl. now rewrite ih by assumption.
    + apply Nat.ltb_ge in E. destruct (k <=? cut) eqn:K.
      * apply Nat.leb_le in K. lia.
      * simpl. apply ih. assumption.
Qed.

Print Assumptions select_spec.
Print Assumptions kept_support.