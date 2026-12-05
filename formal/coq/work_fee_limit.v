(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import ZArith List Lia.
Require Import compute_split reward_receipts.
Import ListNotations.
Open Scope Z_scope.

Definition total (fees : list Z) := fee_sum (fun fee => fee) fees.

Definition order_net cap charge fees owned leader_pay pool_pay :=
  (cap - charge) + earned charge owned + leader_pay + pool_pay - (cap + total fees).

Example two_small_fees : order_net 200000 756 [1; 1] [true] 0 0 = -2.
Proof. reflexivity. Qed.

Example shared_charge : order_net 200000 7 [10] [true; false] 0 8 = -5.
Proof. reflexivity. Qed.

Example no_fee : order_net 7 7 [] [true] 0 0 = 0.
Proof. reflexivity. Qed.

Theorem order_receipts cap charge fees owned leader_pay pool_pay :
  0 <= charge <= cap -> owned <> [] ->
  0 <= leader_pay <= fee_sum proposer fees ->
  0 <= pool_pay <= fee_sum security fees ->
  let net := order_net cap charge fees owned leader_pay pool_pay in
  net <= - fee_sum burned fees /\
  (net = - fee_sum burned fees <->
    earned charge owned = charge /\ leader_pay = fee_sum proposer fees /\
    pool_pay = fee_sum security fees).
Proof.
  intros fits present leader pool net. unfold net, order_net, total.
  pose proof (signer_group charge owned ltac:(lia) present).
  pose proof (receipts_conserved fees). split; [lia|].
  split; [intro; repeat split; lia | intros [? [? ?]]; lia].
Qed.

Lemma burn_sum_nonnegative fees :
  Forall (fun f => 0 <= f) fees -> 0 <= fee_sum burned fees.
Proof.
  intro amounts. induction amounts as [|fee rest pos _ IH].
  - reflexivity.
  - cbn [fee_sum]. pose proof (burn_range fee pos). lia.
Qed.

Lemma paid_receipt_sum fees :
  Forall (fun f => 0 <= f) fees -> Exists (fun f => 0 < f) fees ->
  0 < fee_sum burned fees.
Proof.
  intros amounts paid. revert amounts.
  induction paid as [fee rest pos | fee rest later IH]; intro amounts;
    inversion amounts as [|x xs first others]; subst; cbn [fee_sum].
  - pose proof (paid_burns fee pos). pose proof (burn_sum_nonnegative rest others). lia.
  - specialize (IH others). pose proof (burn_range fee first). lia.
Qed.

Theorem self_order_loss cap charge fees owned leader_pay pool_pay :
  0 <= charge <= cap -> owned <> [] ->
  0 <= leader_pay <= fee_sum proposer fees ->
  0 <= pool_pay <= fee_sum security fees ->
  Forall (fun f => 0 <= f) fees -> Exists (fun f => 0 < f) fees ->
  order_net cap charge fees owned leader_pay pool_pay < 0.
Proof.
  intros fits present leader pool amounts paid.
  destruct (order_receipts cap charge fees owned leader_pay pool_pay
    fits present leader pool) as [net _].
  pose proof (paid_receipt_sum fees amounts paid). lia.
Qed.

Lemma receipt_floor : forall fees, burned (total fees) <= fee_sum burned fees.
Proof.
  induction fees as [|fee rest IH].
  - reflexivity.
  - change (burned (fee + total rest) <= burned fee + fee_sum burned rest).
    pose proof (split_fee fee (total rest)). lia.
Qed.

Theorem funded_order : forall cap charge fees owned leader_pay pool_pay,
  0 <= charge <= cap -> owned <> [] ->
  0 <= leader_pay <= fee_sum proposer fees ->
  0 <= pool_pay <= fee_sum security fees ->
  (cap - charge) + earned charge owned + leader_pay + pool_pay
    - (cap + total fees) <= - burned (total fees).
Proof.
  intros cap charge fees owned leader_pay pool_pay fits present leader pool.
  destruct (order_receipts cap charge fees owned leader_pay pool_pay
    fits present leader pool) as [net _]. unfold order_net in net.
  pose proof (receipt_floor fees). lia.
Qed.

Example split_units : fee_sum burned [1; 1] = 2 /\ burned (total [1; 1]) = 1.
Proof. split; reflexivity. Qed.

Print Assumptions receipt_floor.
Print Assumptions funded_order.
Print Assumptions order_receipts.
Print Assumptions self_order_loss.

Definition settle_cost (fuel wire : Z) := 67108864 / 16 + 10000 + fuel + 2 * wire.

Definition relay_price (usage base : Z) :=
  if usage <? 80 then base else if usage <? 95 then 2 * base else 5 * base.

Definition advised_price (usage base : Z) :=
  if usage <? 50 then base else if usage <? 80 then 2 * base else 5 * base.

Theorem settle_prices fuel wire usage :
  1 <= fuel <= 5000000 -> 0 <= wire <= 262144 ->
  let base := settle_cost fuel wire in
  4204305 <= base <= 9728592 /\
  relay_price usage base <= relay_price usage 10000000 /\
  relay_price usage base <= advised_price usage base.
Proof.
  intros fuel_ok size_ok. unfold settle_cost, relay_price, advised_price.
  change (67108864 / 16) with 4194304.
  destruct (Z.ltb_spec usage 50), (Z.ltb_spec usage 80), (Z.ltb_spec usage 95); cbn zeta; lia.
Qed.

Print Assumptions settle_prices.

Definition quoted_fee (heavy : bool) usage base floor :=
  if heavy then Z.max (relay_price usage base) floor else relay_price usage base.

Example quiet_and_busy_prices :
  quoted_fee true 0 3000 5000 = 5000 /\
  quoted_fee true 95 3000 5000 = 15000 /\
  quoted_fee false 0 1000 5000 = 1000.
Proof. repeat split; reflexivity. Qed.

Theorem quote_matches_payment heavy usage base floor offer :
  0 <= base ->
  (quoted_fee heavy usage base floor <= offer <->
   base <= offer /\ relay_price usage base <= offer /\ (heavy = true -> floor <= offer)).
Proof.
  intros pos. assert (base <= relay_price usage base) as minimum.
  { unfold relay_price. destruct (Z.ltb_spec usage 80), (Z.ltb_spec usage 95); lia. }
  unfold quoted_fee. destruct heavy.
  - rewrite Z.max_lub_iff. split.
    + intros [load price]. repeat split; auto; lia.
    + intros [_ [load price]]. split; auto.
  - split.
    + intro load. split; [lia|]. split; [exact load|discriminate].
    + intros [_ [load _]]. exact load.
Qed.

Print Assumptions quote_matches_payment.