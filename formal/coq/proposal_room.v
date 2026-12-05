(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import List Arith Bool Lia.
Import ListNotations.

Record item := Item { owner : nat; bytes : nat; work : nat }.
Record room := Room { count_left : nat; byte_left : nat; work_left : nat }.

Definition take r t :=
  match count_left r with
  | O => None
  | S n => if (bytes t <=? byte_left r) && (work t <=? work_left r)
    then Some (Room n (byte_left r - bytes t) (work_left r - work t)) else None
  end.

Definition omit (held : nat -> bool) who k := (Nat.eqb who k) || held k.

Fixpoint choose xs r (held : nat -> bool) :=
  match xs with
  | [] => []
  | t :: more =>
    if held (owner t) then choose more r held else
    match take r t with
    | Some next => t :: choose more next held
    | None => choose more r (omit held (owner t))
    end
  end.

Definition owned k := filter (fun t => Nat.eqb (owner t) k).
Definition sum (f : item -> nat) := fold_right (fun t acc => f t + acc) 0.

Lemma held_empty xs : forall r held k, held k = true -> owned k (choose xs r held) = [].
Proof.
  induction xs as [|t more ih]; intros r held k hk; [reflexivity|].
  cbn [choose]. destruct (held (owner t)) eqn:h; [apply ih; exact hk|].
  destruct (take r t) as [next|].
  - unfold owned. simpl. destruct (Nat.eqb (owner t) k) eqn:e.
    + apply Nat.eqb_eq in e. rewrite e, hk in h. discriminate.
    + apply ih. exact hk.
  - apply ih. unfold omit. rewrite hk, Bool.orb_true_r. reflexivity.
Qed.

Theorem sender_prefix xs : forall r held k, exists suffix,
  owned k xs = owned k (choose xs r held) ++ suffix.
Proof.
  induction xs as [|t more ih]; intros r held k; [exists []; reflexivity|].
  cbn [choose]. destruct (held (owner t)) eqn:h.
  - destruct (Nat.eqb (owner t) k) eqn:e.
    + apply Nat.eqb_eq in e. rewrite e in h. rewrite (held_empty more r held k h).
      eexists. reflexivity.
    + unfold owned at 1. simpl. rewrite e. apply ih.
  - destruct (take r t) as [next|].
    + destruct (ih next held k) as [s hs]. exists s. unfold owned in *.
      simpl. destruct (Nat.eqb (owner t) k); simpl; congruence.
    + destruct (Nat.eqb (owner t) k) eqn:e.
      * assert (hk : omit held (owner t) k = true) by (unfold omit; rewrite e; reflexivity).
        rewrite (held_empty more r _ k hk). eexists. reflexivity.
      * unfold owned at 1. simpl. rewrite e. apply ih.
Qed.

Theorem independent_after miss fit more r held next :
  held (owner miss) = false -> held (owner fit) = false ->
  owner miss <> owner fit -> take r miss = None -> take r fit = Some next ->
  exists later, choose (miss :: fit :: more) r held = fit :: later.
Proof.
  intros hm hf distinct cannot can.
  cbn [choose]. rewrite hm, cannot. unfold omit at 1.
  apply Nat.eqb_neq in distinct. rewrite distinct. cbn. rewrite hf, can.
  eexists. reflexivity.
Qed.

Theorem within_room xs : forall r held, let ys := choose xs r held in
  length ys <= count_left r /\ sum bytes ys <= byte_left r /\ sum work ys <= work_left r.
Proof.
  induction xs as [|t more ih]; intros r held; cbn [choose]; [cbn; lia|].
  destruct (held (owner t)); [apply ih|].
  destruct r as [n b w]. unfold take. cbn. destruct n as [|n]; [apply ih|].
  destruct ((bytes t <=? b) && (work t <=? w)) eqn:h; [|apply ih].
  apply andb_true_iff in h as [hb hw]. apply Nat.leb_le in hb. apply Nat.leb_le in hw.
  specialize (ih (Room n (b - bytes t) (w - work t)) held).
  cbn [length sum fold_right count_left byte_left work_left] in *. lia.
Qed.

Print Assumptions sender_prefix.
Print Assumptions independent_after.
Print Assumptions within_room.