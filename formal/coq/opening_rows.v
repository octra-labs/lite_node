(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Coq Require Import Arith List Bool Lia.

Section Opening.
Variable A : Type.
Definition rows := nat -> option A.

Definition fill (old funded tree : rows) (name key : nat) :=
  if Nat.eqb key name then
    match old key, funded key with
    | None, Some v => Some v
    | _, _ => tree key
    end
  else tree key.

Lemma fill_lookup names old funded tree key :
  fold_left (fill old funded) names tree key =
  if existsb (Nat.eqb key) names then
    match old key, funded key with
    | None, Some v => Some v
    | _, _ => tree key
    end
  else tree key.
Proof.
  revert tree. induction names as [|name rest IH]; intros tree; simpl.
  - reflexivity.
  - rewrite IH. unfold fill.
    destruct (Nat.eqb key name), (existsb (Nat.eqb key) rest),
      (old key), (funded key); reflexivity.
Qed.

Theorem opening_exact names old funded key :
  fold_left (fill old funded) names old key =
  match old key with
  | Some v => Some v
  | None => if existsb (Nat.eqb key) names then funded key else None
  end.
Proof.
  rewrite fill_lookup.
  destruct (existsb (Nat.eqb key) names), (old key), (funded key); reflexivity.
Qed.

Theorem opening_order left right old funded :
  (forall k, In k left <-> In k right) ->
  forall k, fold_left (fill old funded) left old k = fold_left (fill old funded) right old k.
Proof.
  intros H k. rewrite !opening_exact. destruct (old k); [reflexivity|].
  assert (E : forall xs, existsb (Nat.eqb k) xs = true <-> In k xs).
  { intro xs. rewrite existsb_exists. split.
    - intros [x [Hx EQ]]. apply Nat.eqb_eq in EQ. now subst.
    - intro Hx. exists k. split; [exact Hx|apply Nat.eqb_refl]. }
  specialize (H k).
  destruct (existsb (Nat.eqb k) left) eqn:L, (existsb (Nat.eqb k) right) eqn:R; auto;
    exfalso; [apply E in L; apply H in L; apply E in L; congruence|
    apply E in R; apply H in R; apply E in R; congruence].
Qed.
End Opening.

Fixpoint completed_sum (missing : nat -> nat) (xs : list (option nat)) :=
  match xs with
  | nil => 0
  | row :: rest => (match row with Some n => n | None => missing 0 end)
    + completed_sum (fun i => missing (S i)) rest
  end.

Fixpoint checked_sum (xs : list (option nat)) : option nat :=
  match xs with
  | nil => Some 0
  | Some n :: rest => option_map (Nat.add n) (checked_sum rest)
  | None :: _ => None
  end.

Lemma account_sums xs :
  match checked_sum xs with
  | Some n => forall d, completed_sum d xs = n
  | None => completed_sum (fun _ => 0) xs < completed_sum (fun _ => 1) xs
  end.
Proof.
  induction xs as [|[v|] rest IH]; simpl.
  - reflexivity.
  - destruct (checked_sum rest); simpl in *; [intro d; now rewrite IH|lia].
  - destruct (checked_sum rest); simpl in IH; [rewrite !IH; lia|lia].
Qed.

Theorem public_sum_exact xs n :
  checked_sum xs = Some n <-> forall d, completed_sum d xs = n.
Proof.
  pose proof (account_sums xs) as H. destruct (checked_sum xs) as [a|].
  - split; [intros E; inversion E; subst; exact H|].
    intros E. specialize (H (fun _ => 0)). specialize (E (fun _ => 0)). congruence.
  - split; [discriminate|]. intros E.
    pose proof (E (fun _ => 0)). pose proof (E (fun _ => 1)). lia.
Qed.

Definition opening_pair xs (encrypted notes cap : nat) :=
  match checked_sum xs with
  | None => None
  | Some public =>
    let issued := public + encrypted + notes in
    if Nat.leb issued cap then Some (issued, cap - issued) else None
  end.

Theorem opening_pair_exact xs c u cap s r :
  opening_pair xs c u cap = Some (s, r) <->
  (forall d, completed_sum d xs + c + u = s) /\ s + r = cap.
Proof.
  unfold opening_pair. pose proof (account_sums xs) as H.
  destruct (checked_sum xs) as [p|].
  - destruct (p + c + u <=? cap) eqn:E.
    + apply Nat.leb_le in E. split.
      * intro F. inversion F; subst. split; [intro d; rewrite H; reflexivity|lia].
      * intros [F G]. specialize (F (fun _ => 0)). rewrite H in F.
        f_equal. f_equal; lia.
    + apply Nat.leb_gt in E. split; [discriminate|].
      intros [F G]. specialize (F (fun _ => 0)). rewrite H in F. lia.
  - split; [discriminate|]. intros [F _].
    pose proof (F (fun _ => 0)). pose proof (F (fun _ => 1)). lia.
Qed.

Fixpoint held (rows : list bool) (amount : nat -> nat) :=
  match rows with
  | nil => 0
  | row :: rest => (if row then amount 0 else 0) + held rest (fun i => amount (S i))
  end.

Lemma held_zero rows : held rows (fun _ => 0) = 0.
Proof.
  induction rows as [|[|] rest IH]; simpl; auto.
Qed.

Theorem held_possible rows value :
  (exists amount, held rows amount = value) <-> In true rows \/ value = 0.
Proof.
  induction rows as [|[|] rest IH]; simpl.
  - split; [intros [f E]; auto|intros [F|E]; [contradiction|exists (fun _ => 0); auto]].
  - split; [auto|intros _]. exists (fun i => match i with 0 => value | S _ => 0 end).
    simpl. rewrite held_zero. lia.
  - split.
    + intros [f E]. assert (H : exists g, held rest g = value) by now exists (fun i => f (S i)).
      apply IH in H. tauto.
    + intros [[F|H]|E]; [discriminate| |].
      * destruct (proj2 IH (or_introl H)) as [g K].
        now exists (fun i => match i with 0 => 0 | S n => g n end).
      * subst. exists (fun _ => 0). apply held_zero.
Qed.