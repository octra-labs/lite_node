(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import ZArith List Lia.
Import ListNotations.
Open Scope Z_scope.

Definition burned (fee : Z) := (fee + 4) / 5.
Definition proposer (fee : Z) := (fee - burned fee) / 10.
Definition security (fee : Z) := fee - burned fee - proposer fee.

Lemma burn_range : forall fee,
  0 <= fee -> 0 <= burned fee <= fee.
Proof.
  intros fee positive. unfold burned.
  pose proof (Z.div_mod (fee + 4) 5 ltac:(lia)).
  pose proof (Z.mod_pos_bound (fee + 4) 5 ltac:(lia)).
  lia.
Qed.

Theorem fee_conserved : forall fee,
  burned fee + proposer fee + security fee = fee.
Proof.
  intros fee. unfold security. lia.
Qed.

Theorem shares_nonnegative : forall fee,
  0 <= fee -> 0 <= proposer fee /\ 0 <= security fee.
Proof.
  intros fee positive.
  pose proof (burn_range fee positive).
  pose proof (Z.div_mod (fee - burned fee) 10 ltac:(lia)).
  pose proof (Z.mod_pos_bound (fee - burned fee) 10 ltac:(lia)).
  unfold security, proposer. lia.
Qed.

Theorem paid_burns : forall fee,
  0 < fee -> 0 < burned fee.
Proof.
  intros fee positive. unfold burned.
  pose proof (Z.div_mod (fee + 4) 5 ltac:(lia)).
  pose proof (Z.mod_pos_bound (fee + 4) 5 ltac:(lia)).
  lia.
Qed.

Theorem split_fee : forall left right,
  burned (left + right) <= burned left + burned right.
Proof.
  intros left right. unfold burned.
  pose proof (Z.div_mod (left + 4) 5 ltac:(lia)).
  pose proof (Z.mod_pos_bound (left + 4) 5 ltac:(lia)).
  pose proof (Z.div_mod (right + 4) 5 ltac:(lia)).
  pose proof (Z.mod_pos_bound (right + 4) 5 ltac:(lia)).
  pose proof (Z.div_mod (left + right + 4) 5 ltac:(lia)).
  pose proof (Z.mod_pos_bound (left + right + 4) 5 ltac:(lia)).
  lia.
Qed.

Fixpoint fee_sum (part : Z -> Z) (fees : list Z) : Z :=
  match fees with
  | [] => 0
  | fee :: rest => part fee + fee_sum part rest
  end.

Theorem receipts_conserved : forall fees,
  fee_sum burned fees + fee_sum proposer fees + fee_sum security fees =
  fee_sum (fun fee => fee) fees.
Proof.
  induction fees as [|fee rest IH]; simpl; [lia|].
  pose proof (fee_conserved fee). lia.
Qed.

Lemma receipts_append : forall part left right,
  fee_sum part (left ++ right) = fee_sum part left + fee_sum part right.
Proof.
  intros part left. induction left as [|fee rest IH]; intros right; simpl; [lia|].
  rewrite IH. lia.
Qed.

Theorem receipts_grouped : forall part (blocks : list (list Z)),
  fee_sum part (concat blocks) = fold_right (fun fees sum => fee_sum part fees + sum) 0 blocks.
Proof.
  intros part blocks. induction blocks as [|fees rest IH]; simpl; [reflexivity|].
  rewrite receipts_append, IH. reflexivity.
Qed.

Example fee_rounding : fee_sum burned [1001; 1001] = 402 /\ burned (1001 + 1001) = 401.
Proof. vm_compute. auto. Qed.

Theorem zero_service : forall count fees part,
  part 0 = 0 -> fee_sum part (repeat 0 count ++ fees) = fee_sum part fees.
Proof.
  induction count as [|count IH]; intros fees part zero; simpl; [reflexivity|].
  rewrite zero, IH; auto.
Qed.

Theorem zero_shares : burned 0 = 0 /\ proposer 0 = 0 /\ security 0 = 0.
Proof.
  vm_compute. auto.
Qed.

Theorem self_payment_cost : forall fee,
  0 < fee -> proposer fee + security fee < fee.
Proof.
  intros fee positive.
  pose proof (fee_conserved fee).
  pose proof (paid_burns fee positive). lia.
Qed.

Print Assumptions burn_range.
Print Assumptions fee_conserved.
Print Assumptions shares_nonnegative.
Print Assumptions paid_burns.
Print Assumptions split_fee.
Print Assumptions receipts_conserved.
Print Assumptions receipts_grouped.
Print Assumptions zero_service.
Print Assumptions zero_shares.
Print Assumptions self_payment_cost.

Definition escrow_ticks balance deposits fees scale pending :=
  (balance - deposits - fees) * scale + pending.

Theorem escrow_postings balance deposits fees scale pending claims gift fee issued
    fee_paid issue_paid earned pending_next :
  escrow_ticks balance deposits fees scale pending = claims ->
  earned + pending = issued * scale + pending_next ->
  escrow_ticks (balance + gift + fee + issued - fee_paid - issue_paid)
    (deposits + gift) (fees + fee - fee_paid) scale pending_next =
    claims + earned - issue_paid * scale.
Proof. unfold escrow_ticks. intros. nia. Qed.

Theorem escrow_unique left right deposits fees scale pending claims :
  0 < scale ->
  escrow_ticks left deposits fees scale pending = claims ->
  escrow_ticks right deposits fees scale pending = claims ->
  left = right.
Proof. unfold escrow_ticks. intros. nia. Qed.

Print Assumptions escrow_postings.
Print Assumptions escrow_unique.

Fixpoint open_blocks (blocks : list (list Z)) (supply reserve : Z) : Z * Z :=
  match blocks with
  | [] => (supply, reserve)
  | fees :: rest =>
    open_blocks rest
      (supply - fee_sum (fun x => x) fees + fee_sum proposer fees + fee_sum security fees)
      (reserve + fee_sum burned fees)
  end.

Theorem open_balances : forall blocks supply reserve,
  open_blocks blocks supply reserve =
    (supply - fee_sum burned (concat blocks), reserve + fee_sum burned (concat blocks)).
Proof.
  induction blocks as [|fees rest IH]; intros supply reserve; simpl.
  - f_equal; lia.
  - rewrite IH, receipts_append. pose proof (receipts_conserved fees). f_equal; lia.
Qed.

Corollary open_partition left right supply reserve :
  concat left = concat right ->
  open_blocks left supply reserve = open_blocks right supply reserve.
Proof. intros same. rewrite !open_balances, same. reflexivity. Qed.

Print Assumptions open_balances.
Print Assumptions open_partition.

Definition posting who amount name := if Z.eq_dec name who then amount else 0.

Lemma posting_count names who amount :
  fee_sum (posting who amount) names = Z.of_nat (count_occ Z.eq_dec names who) * amount.
Proof.
  induction names as [|a names IH]; [reflexivity|].
  simpl. unfold posting at 1. destruct (Z.eq_dec a who); rewrite IH; lia.
Qed.

Lemma fee_sum_add names f g :
  fee_sum (fun a => f a + g a) names = fee_sum f names + fee_sum g names.
Proof. induction names as [|a names IH]; simpl; lia. Qed.

Definition call_change (success : bool) payer recipient leader pool principal fee name :=
  let moved := if success then principal else 0 in
  posting payer (-fee - moved) name + posting recipient moved name +
  posting leader (proposer fee) name + posting pool (security fee) name.

Theorem call_burn names success payer recipient leader pool principal fee :
  NoDup names -> In payer names -> In recipient names -> In leader names -> In pool names ->
  fee_sum (call_change success payer recipient leader pool principal fee) names = - burned fee.
Proof.
  intros unique hp hr hl hs.
  pose proof (proj1 (NoDup_count_occ' Z.eq_dec names) unique) as count.
  unfold call_change. rewrite !fee_sum_add, !posting_count.
  rewrite (count payer hp), (count recipient hr), (count leader hl), (count pool hs).
  pose proof (fee_conserved fee). lia.
Qed.

Print Assumptions call_burn.

Definition fee_part (fee : Z) := if fee mod 5 =? 0 then 0 else 1.

Lemma fifth_error fee : 0 <= 5 * burned fee - fee <= 4 * fee_part fee.
Proof.
  unfold burned, fee_part.
  pose proof (Z.div_mod fee 5 ltac:(lia)).
  pose proof (Z.div_mod (fee + 4) 5 ltac:(lia)).
  pose proof (Z.mod_pos_bound (fee + 4) 5 ltac:(lia)).
  destruct (fee mod 5 =? 0) eqn:whole; [apply Z.eqb_eq in whole|]; lia.
Qed.

Lemma fifth_sum fees :
  0 <= 5 * fee_sum burned fees - fee_sum (fun x => x) fees <= 4 * fee_sum fee_part fees.
Proof.
  induction fees as [|fee rest IH]; cbn [fee_sum]; [lia|].
  pose proof (fifth_error fee). lia.
Qed.

Theorem receipt_rounding fees :
  0 <= fee_sum burned fees - burned (fee_sum (fun x => x) fees) <= (4 * fee_sum fee_part fees) / 5.
Proof.
  pose proof (fifth_sum fees).
  set (s := fee_sum (fun x : Z => x) fees) in *.
  pose proof (fifth_error s).
  assert (fee_part s <= 1) by (unfold fee_part; destruct (s mod 5 =? 0); lia).
  pose proof (Z.div_mod (4 * fee_sum fee_part fees) 5 ltac:(lia)).
  pose proof (Z.mod_pos_bound (4 * fee_sum fee_part fees) 5 ltac:(lia)). lia.
Qed.

Lemma repeated_fee count fee part :
  fee_sum part (repeat fee count) = Z.of_nat count * part fee.
Proof.
  induction count as [|n IH]; [reflexivity|].
  cbn [repeat fee_sum]. rewrite IH, Nat2Z.inj_succ. lia.
Qed.

Theorem receipt_rounding_tight count whole :
  let fees := repeat 1 count ++ repeat 5 whole in
  fee_sum fee_part fees = Z.of_nat count /\
  fee_sum burned fees - burned (fee_sum (fun x => x) fees) = (4 * Z.of_nat count) / 5.
Proof.
  intros fees. unfold fees. rewrite !receipts_append, !repeated_fee.
  change (Z.of_nat count * 1 + Z.of_nat whole * 0 = Z.of_nat count /\
    Z.of_nat count * 1 + Z.of_nat whole * 1 - (Z.of_nat count * 1 + Z.of_nat whole * 5 + 4) / 5 =
    (4 * Z.of_nat count) / 5).
  set (a := Z.of_nat count). set (b := Z.of_nat whole).
  pose proof (Z.div_mod (a * 1 + b * 5 + 4) 5 ltac:(lia)).
  pose proof (Z.mod_pos_bound (a * 1 + b * 5 + 4) 5 ltac:(lia)).
  pose proof (Z.div_mod (4 * a) 5 ltac:(lia)).
  pose proof (Z.mod_pos_bound (4 * a) 5 ltac:(lia)). split; lia.
Qed.

Print Assumptions receipt_rounding.
Print Assumptions receipt_rounding_tight.

Definition hold_receipts supply reserve held (excluded : bool) fees :=
  let author := fee_sum proposer fees in
  let lost := fee_sum burned fees + if excluded then author else 0 in
  (supply - lost, reserve + lost, held + fee_sum security fees, if excluded then 0 else author).

Lemma positive_receipts fees :
  Forall (fun f => 0 <= f) fees ->
  0 <= fee_sum burned fees /\ 0 <= fee_sum proposer fees /\ 0 <= fee_sum security fees.
Proof.
  induction 1 as [|f fs hf hfs IH]; cbn [fee_sum]; [lia|].
  pose proof (burn_range f hf). pose proof (shares_nonnegative f hf). lia.
Qed.

Theorem held_custody supply reserve held excluded fees :
  Forall (fun f => 0 <= f) fees -> 0 <= held ->
  held + fee_sum (fun f => f) fees <= supply ->
  let '(live, free, keep, author) := hold_receipts supply reserve held excluded fees in
  live + free = supply + reserve /\ live <= supply /\ held <= keep /\
  keep + author <= live /\ live - keep - author = supply - held - fee_sum (fun f => f) fees.
Proof.
  intros valid hheld available. pose proof (receipts_conserved fees).
  pose proof (positive_receipts fees valid). destruct excluded; cbn [hold_receipts]; lia.
Qed.

Print Assumptions held_custody.

Lemma waiting_author fee : proposer fee = (2 * fee) / 25.
Proof.
  unfold proposer, burned.
  pose proof (Z.div_mod (fee + 4) 5 ltac:(lia)).
  pose proof (Z.mod_pos_bound (fee + 4) 5 ltac:(lia)).
  pose proof (Z.div_mod (fee - (fee + 4) / 5) 10 ltac:(lia)).
  pose proof (Z.mod_pos_bound (fee - (fee + 4) / 5) 10 ltac:(lia)).
  pose proof (Z.div_mod (2 * fee) 25 ltac:(lia)).
  pose proof (Z.mod_pos_bound (2 * fee) 25 ltac:(lia)). lia.
Qed.

Theorem waiting_receipts_exact (excluded : bool) fees :
  fee_sum burned fees + fee_sum security fees + (if excluded then fee_sum proposer fees else 0) =
  fee_sum (fun f => if excluded then f else (23 * f + 24) / 25) fees.
Proof.
  induction fees as [|f fs IH]; cbn [fee_sum]; [destruct excluded; lia|].
  pose proof (fee_conserved f). pose proof (waiting_author f).
  pose proof (Z.div_mod (2 * f) 25 ltac:(lia)).
  pose proof (Z.mod_pos_bound (2 * f) 25 ltac:(lia)).
  pose proof (Z.div_mod (23 * f + 24) 25 ltac:(lia)).
  pose proof (Z.mod_pos_bound (23 * f + 24) 25 ltac:(lia)).
  destruct excluded; lia.
Qed.

Print Assumptions waiting_receipts_exact.

Definition principal_at (height : nat) (rows : list (nat * Z)) :=
  fold_right (fun row total => if Nat.eq_dec (fst row) height then snd row + total else total) 0 rows.

Definition principal_across (heights : list nat) rows :=
  fold_right (fun height total => principal_at height rows + total) 0 heights.

Lemma one_height heights epoch amount rows : NoDup heights ->
  principal_across heights ((epoch, amount) :: rows) = principal_across heights rows +
    (if in_dec Nat.eq_dec epoch heights then amount else 0).
Proof.
  induction 1 as [|h hs absent unique IH].
  - simpl. lia.
  - change (principal_at h ((epoch, amount) :: rows) + principal_across hs ((epoch, amount) :: rows) =
      principal_at h rows + principal_across hs rows + (if in_dec Nat.eq_dec epoch (h :: hs) then amount else 0)).
    rewrite IH. unfold principal_at at 1. cbn [fold_right fst snd].
    fold (principal_at h rows).
    destruct (Nat.eq_dec epoch h), (in_dec Nat.eq_dec epoch hs), (in_dec Nat.eq_dec epoch (h :: hs));
      subst; simpl in *; intuition lia.
Qed.

Theorem retired_principal_once heights rows : NoDup heights ->
  principal_across heights rows =
    fold_right (fun row total => if in_dec Nat.eq_dec (fst row) heights then snd row + total else total) 0 rows.
Proof.
  intros unique. induction rows as [|[e a] rs IH].
  - clear unique. induction heights as [|h hs step]; [reflexivity|].
    change (0 + principal_across hs [] = 0). exact step.
  - rewrite one_height by exact unique. rewrite IH. cbn [fold_right fst snd].
    destruct (in_dec Nat.eq_dec e heights); lia.
Qed.

Print Assumptions retired_principal_once.