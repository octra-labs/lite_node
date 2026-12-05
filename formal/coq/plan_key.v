(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import PeanoNat.

Module PlanKey.

Inductive slot :=
  | Empty
  | Stored (key : nat) (file : option nat).

Definition read (digest : nat -> nat) (s : slot) : option (option (nat * nat)) :=
  match s with
  | Empty => Some None
  | Stored key None => None
  | Stored key (Some bytes) =>
    if Nat.eqb (digest bytes) key then Some (Some (key, bytes)) else None
  end.

Definition pick (field : nat * nat -> nat) (value : option (option (nat * nat))) :=
  option_map (option_map field) value.

Lemma checked_pair : forall digest s k x,
  read digest s = Some (Some (k, x)) -> digest x = k.
Proof.
  intros digest [|key [bytes|]] k x; cbn; try discriminate.
  destruct (Nat.eqb (digest bytes) key) eqn:check; try discriminate.
  intros ok. inversion ok; subst. now apply Nat.eqb_eq.
Qed.

Theorem same_bytes : forall digest s bytes,
  pick snd (read digest s) = Some (Some bytes) ->
  pick fst (read digest s) = Some (Some (digest bytes)).
Proof.
  intros digest s bytes.
  destruct (read digest s) as [[[k x]|]|] eqn:found; cbn; try discriminate.
  intros ok. inversion ok; subst. now rewrite (checked_pair _ _ _ _ found).
Qed.

Theorem shared_key : forall digest left right k,
  pick fst (read digest left) = Some (Some k) ->
  pick fst (read digest right) = Some (Some k) ->
  pick snd (read digest left) = pick snd (read digest right) \/
  exists x y, pick snd (read digest left) = Some (Some x) /\
    pick snd (read digest right) = Some (Some y) /\ x <> y /\ digest x = digest y.
Proof.
  intros digest left right k.
  destruct (read digest left) as [[[a x]|]|] eqn:first; cbn; try discriminate.
  destruct (read digest right) as [[[b y]|]|] eqn:second; cbn; try discriminate.
  intros ha hb. inversion ha; inversion hb; subst.
  destruct (Nat.eq_dec x y) as [same|different].
  - now subst; left.
  - right. exists x, y. repeat split; auto.
    rewrite (checked_pair _ _ _ _ first), (checked_pair _ _ _ _ second). reflexivity.
Qed.

Theorem missing_file : forall digest key, read digest (Stored key None) <> read digest Empty.
Proof. discriminate. Qed.

Theorem wrong_file : forall digest key bytes, digest bytes <> key ->
  read digest (Stored key (Some bytes)) = None.
Proof.
  intros digest key bytes different. cbn. apply Nat.eqb_neq in different. now rewrite different.
Qed.

Example shared_digest :
  let digest := fun _ : nat => 7 in
  let a := read digest (Stored 7 (Some 2)) in
  let b := read digest (Stored 7 (Some 3)) in
  pick fst a = pick fst b /\ pick snd a <> pick snd b.
Proof. split; [reflexivity|discriminate]. Qed.

End PlanKey.