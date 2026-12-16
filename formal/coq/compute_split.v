(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import ZArith List Lia.
Import ListNotations.
Open Scope Z_scope.

Fixpoint shares (q : Z) (r : nat) (owned : list bool) : Z :=
  match owned with
  | [] => 0
  | take :: rest =>
    let extra := match r with O => 0 | S _ => 1 end in
    (if take then q + extra else 0) + shares q (Nat.pred r) rest
  end.

Lemma part_sum : forall owned q r, 0 <= q ->
  0 <= shares q r owned <= q * Z.of_nat (length owned) + Z.of_nat r.
Proof.
  induction owned as [|take rest IH]; intros q r pos.
  - simpl. lia.
  - change (0 <= shares q r (take :: rest) <= q * Z.of_nat (S (length rest)) + Z.of_nat r).
    rewrite Nat2Z.inj_succ. specialize (IH q (Nat.pred r) pos).
    destruct r as [|r]; destruct take; cbn [shares Nat.pred] in *;
      try rewrite Nat2Z.inj_succ; nia.
Qed.

Lemma full_sum : forall n r q, (r <= n)%nat ->
  shares q r (repeat true n) = q * Z.of_nat n + Z.of_nat r.
Proof.
  induction n as [|n IH]; intros r q fits.
  - assert (r = O) by lia. subst. simpl. lia.
  - rewrite Nat2Z.inj_succ. destruct r as [|r]; cbn [repeat shares Nat.pred];
      rewrite IH by lia; try rewrite Nat2Z.inj_succ; ring.
Qed.

Definition earned (amount : Z) (owned : list bool) :=
  let n := Z.of_nat (length owned) in
  shares (amount / n) (Z.to_nat (amount mod n)) owned.

Theorem signer_group : forall amount owned,
  0 <= amount -> owned <> [] -> 0 <= earned amount owned <= amount.
Proof.
  intros amount owned pos present. unfold earned.
  set (n := Z.of_nat (length owned)).
  assert (size : 0 < n) by (unfold n; destruct owned; simpl; lia || congruence).
  pose proof (Z_mod_lt amount n (Z.lt_gt _ _ size)) as rem.
  pose proof (Z.div_mod amount n ltac:(lia)) as split.
  pose proof (part_sum owned (amount / n) (Z.to_nat (amount mod n))
    (Z.div_pos amount n pos size)) as paid.
  fold n in paid. rewrite Z2Nat.id in paid by lia. nia.
Qed.

Theorem whole_charge : forall amount n,
  0 <= amount -> (0 < n)%nat -> earned amount (repeat true n) = amount.
Proof.
  intros amount n pos size. unfold earned. rewrite repeat_length.
  assert (nz : 0 < Z.of_nat n) by lia.
  pose proof (Z_mod_lt amount (Z.of_nat n) (Z.lt_gt _ _ nz)) as rem.
  pose proof (Z.div_mod amount (Z.of_nat n) ltac:(lia)) as split.
  rewrite full_sum by lia. rewrite Z2Nat.id by lia. nia.
Qed.

Theorem order_cost : forall cap charge fee rebate owned,
  0 <= charge <= cap -> 0 <= rebate <= fee -> owned <> [] ->
  (cap - charge) + earned charge owned + rebate - (cap + fee) <= -(fee - rebate).
Proof.
  intros cap charge fee rebate owned fits cost present.
  pose proof (signer_group charge owned ltac:(lia) present). lia.
Qed.

Example first_extra : earned 202 [true; false; false] = 68.
Proof. reflexivity. Qed.

Print Assumptions signer_group.
Print Assumptions whole_charge.
Print Assumptions order_cost.