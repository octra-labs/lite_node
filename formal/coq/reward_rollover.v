(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import ZArith Lia List.
Import ListNotations.
Open Scope Z_scope.

Definition close_at (g e c : Z) := g <= c - e.
Definition work_at (h e c : Z) := e <= c < h - e.
Definition accurate (e d : Z) := -e <= d <= e.

Lemma common_close g e t : 0 <= e ->
  (forall d, accurate e d -> close_at g e (t + d)) <-> g + 2 * e <= t.
Proof.
  unfold accurate, close_at. intros E. split.
  - intro C. specialize (C (-e) ltac:(lia)). lia.
  - intros C d D. lia.
Qed.

Lemma common_work h e t : 0 <= e ->
  (forall d, accurate e d -> work_at h e (t + d)) <-> 2 * e <= t < h - 2 * e.
Proof.
  unfold accurate, work_at. intros E. split.
  - intro W. pose proof (W (-e) ltac:(lia)). pose proof (W e ltac:(lia)). lia.
  - intros W d D. lia.
Qed.

Theorem first_window g e r h : 0 <= g -> 0 <= e -> 0 <= r ->
  (exists t, (forall d, accurate e d -> close_at g e (t - r + d)) /\
    (forall d, accurate e d -> work_at h e (t + d))) <-> g + 4 * e + r < h.
Proof.
  intros G E R. split.
  - intros [t [C W]]. apply (common_close g e (t-r) E) in C.
    apply (common_work h e t E) in W. lia.
  - intro H. exists (g + 2 * e + r). split.
    + apply (common_close g e _ E). lia.
    + apply (common_work h e _ E). lia.
Qed.

Theorem signing_room h e g r m wait i a b :
  0 <= g -> 0 <= m <= e -> 0 <= wait <= r ->
  accurate m a -> accurate m b -> 0 <= i < h - g - 4 * e - r ->
  let t := g + 2 * e + r + i in
  close_at g e (t - wait + a) /\ work_at h e (t + b).
Proof. unfold accurate, close_at, work_at. cbv zeta. intros. lia. Qed.

Print Assumptions signing_room.

Theorem lost_prefix h e g j t a b : 0 <= e -> 0 < h -> 0 <= j ->
  accurate e a -> accurate e b -> close_at g e (t + a) ->
  (j + 1) * h <= g -> ~work_at h e (t + b - j * h).
Proof. unfold accurate, close_at, work_at. intros. nia. Qed.

Example room_differs : 150 + 2 * 100 + 450 < 1000 /\
  ~ (exists t, (forall d, accurate 100 d -> close_at 150 100 (t - 450 + d)) /\
    (forall d, accurate 100 d -> work_at 1000 100 (t + d))).
Proof.
  split; [lia|]. intro S.
  apply (first_window 150 100 450 1000 ltac:(lia) ltac:(lia) ltac:(lia)) in S. lia.
Qed.

Theorem whole_periods slots width :
  0 < width <= slots ->
  let cut := slots - slots mod width in
  width <= cut <= slots /\ slots < cut + width /\ cut = (slots / width) * width.
Proof.
  intros H cut. unfold cut.
  pose proof (Z.div_mod slots width ltac:(lia)).
  pose proof (Z.mod_pos_bound slots width ltac:(lia)).
  assert (0 < slots / width) by (apply Z.div_str_pos; lia).
  nia.
Qed.

Theorem work_index origin period width slot span stamp :
  0 < span ->
  (origin + (period * width + slot) * span <= stamp <->
    period * width + slot <= (stamp - origin) / span).
Proof.
  intros H. set (index := period * width + slot).
  pose proof (Z.div_mod (stamp - origin) span ltac:(lia)).
  pose proof (Z.mod_pos_bound (stamp - origin) span H).
  split; intro G.
  - apply Z.le_ngt. intro N.
    assert (((stamp - origin) / span + 1) * span <= index * span)
      by (apply Z.mul_le_mono_nonneg_r; lia). nia.
  - assert (index * span <= ((stamp - origin) / span) * span)
      by (apply Z.mul_le_mono_nonneg_r; lia). nia.
Qed.

Theorem witnessed_end origin period span width h g e delta now :
  accurate e delta -> 0 < h -> 0 < width -> 0 < span ->
  origin + (period * width + span * width) * h + g <= now + delta - e ->
  origin + ((period + span) * width) * h + g <= now.
Proof. unfold accurate. intros. nia. Qed.

Fixpoint payouts (scale credit : Z) (periods : list (Z * Z * Z)) : Z * Z :=
  match periods with
  | [] => (0, credit)
  | (quota, width, marked) :: rest =>
    let balance := credit + quota * marked / width in
    let '(paid, left_over) := payouts scale (balance mod scale) rest in
    (balance / scale + paid, left_over)
  end.

Theorem skip_unmarked scale credit empty rest :
  0 <= credit < scale ->
  Forall (fun row : Z * Z * Z => let '(_, width, marked) := row in
    0 < width /\ marked = 0) empty ->
  payouts scale credit (empty ++ rest) = payouts scale credit rest.
Proof.
  intros C H. induction H as [|[[q w] m] rows H Hs IH].
  - reflexivity.
  - cbn in H. destruct H as [W ->]. cbn [app payouts].
    rewrite Z.mul_0_r, Z.div_0_l by lia. rewrite Z.add_0_r.
    rewrite Z.mod_small, Z.div_small by lia. rewrite IH.
    destruct (payouts scale credit rest). reflexivity.
Qed.

Print Assumptions whole_periods.
Print Assumptions work_index.
Print Assumptions witnessed_end.
Print Assumptions skip_unmarked.

Definition opening_ms (origin width slot : Z) := origin + slot * width.
Definition first_edge (origin width stamp : Z) :=
  Z.max 0 (- ((origin - stamp) / width)).

Theorem first_edge_eligible origin width stamp slot :
  0 < width ->
  (first_edge origin width stamp <= slot <->
    0 <= slot /\ stamp <= opening_ms origin width slot).
Proof.
  intro W. unfold first_edge, opening_ms. rewrite Z.max_lub_iff.
  split; intros [S H]; split; try assumption.
  - pose proof (Z.mul_div_le (origin - stamp) width W). nia.
  - assert (L : (-slot) * width <= origin - stamp) by nia.
    pose proof (Z.div_le_mono _ _ width W L) as D.
    rewrite Z.div_mul in D by lia. lia.
Qed.

Corollary first_edge_zero origin width stamp :
  0 < width -> (first_edge origin width stamp = 0 <-> stamp <= origin).
Proof.
  intro W. pose proof (first_edge_eligible origin width stamp 0 W).
  pose proof (Z.le_max_l 0 (- ((origin - stamp) / width))).
  unfold first_edge, opening_ms in *. lia.
Qed.

Corollary first_edge_successor origin width stamp slot :
  0 < width -> 0 <= slot ->
  (first_edge origin width stamp = slot + 1 <->
    opening_ms origin width slot < stamp <= opening_ms origin width (slot + 1)).
Proof.
  intros W S. pose proof (first_edge_eligible origin width stamp slot W).
  pose proof (first_edge_eligible origin width stamp (slot + 1) W). lia.
Qed.

Corollary first_edge_at_opening origin width slot :
  0 < width -> 0 <= slot ->
  first_edge origin width (opening_ms origin width slot) = slot.
Proof.
  intros W S. unfold opening_ms, first_edge.
  replace (origin - (origin + slot * width)) with ((-slot) * width) by ring.
  rewrite Z.div_mul by lia. lia.
Qed.

Corollary first_edge_monotone origin width earlier later :
  0 < width -> earlier <= later ->
  first_edge origin width earlier <= first_edge origin width later.
Proof.
  intros W H. set (slot := first_edge origin width later).
  apply (proj2 (first_edge_eligible origin width earlier slot W)).
  destruct (proj1 (first_edge_eligible origin width later slot W) (Z.le_refl slot)).
  split; lia.
Qed.

Theorem opening_sealed origin width slot tip :
  0 < width -> 0 <= slot ->
  (opening_ms origin width slot < tip <->
    forall stamp, tip <= stamp -> slot < first_edge origin width stamp).
Proof.
  intros W S. split.
  - intros Past stamp Later.
    pose proof (first_edge_eligible origin width stamp slot W). lia.
  - intro H. specialize (H tip ltac:(lia)).
    pose proof (first_edge_eligible origin width tip slot W). lia.
Qed.

Print Assumptions first_edge_eligible.
Print Assumptions first_edge_zero.
Print Assumptions first_edge_successor.
Print Assumptions first_edge_at_opening.
Print Assumptions first_edge_monotone.
Print Assumptions opening_sealed.

Module RosterCarry.

Record seat := Seat { owner : nat; weight : Z; marked : bool }.
Record window := Window { ticks : Z; seats : list seat }.

Definition sum_by {A : Type} (f : A -> Z) :=
  fold_right (fun x acc => f x + acc) 0.
Definition total w := sum_by weight (seats w).
Definition rate w := ticks w / total w.
Definition dust w := ticks w mod total w.
Definition present a s := Nat.eqb a (owner s).
Definition earns a s := andb (present a s) (marked s).
Definition personal a w :=
  rate w * sum_by (fun s => if earns a s then weight s else 0) (seats w).
Definition other a w :=
  rate w * sum_by (fun s => if earns a s then 0 else weight s) (seats w).
Definition in_group a := existsb (fun w => existsb (present a) (seats w)).

Lemma sum_append {A} (f : A -> Z) xs ys :
  sum_by f (xs ++ ys) = sum_by f xs + sum_by f ys.
Proof. induction xs; cbn [app sum_by fold_right] in *; lia. Qed.

Lemma split_weight (p : seat -> bool) rows :
  sum_by weight rows = sum_by (fun s => if p s then weight s else 0) rows +
    sum_by (fun s => if p s then 0 else weight s) rows.
Proof.
  induction rows as [|s rows IH]; [reflexivity |].
  cbn [sum_by fold_right] in *. destruct (p s); lia.
Qed.

Theorem window_conservation a ws :
  Forall (fun w => 0 < total w) ws ->
  sum_by ticks ws = sum_by (personal a) ws + sum_by (other a) ws + sum_by dust ws.
Proof.
  induction 1 as [|w ws W H IH]; [reflexivity |].
  assert (E : ticks w = personal a w + other a w + dust w).
  { unfold personal, other. rewrite <- Z.mul_add_distr_l, <- split_weight.
    change (ticks w = rate w * total w + dust w). unfold rate, dust.
    rewrite Z.mul_comm. apply Z.div_mod. lia. }
  change (ticks w + sum_by ticks ws = personal a w + sum_by (personal a) ws +
    (other a w + sum_by (other a) ws) + (dust w + sum_by dust ws)). lia.
Qed.

Fixpoint fund (prefix : Z -> Z) i ws : list window :=
  match ws with
  | [] => []
  | w :: rest => Window (ticks w + prefix (i+1) - prefix i) (seats w) ::
      fund prefix (i+1) rest
  end.

Theorem funding_telescope prefix ws i :
  sum_by ticks (fund prefix i ws) =
    sum_by ticks ws + prefix (i + Z.of_nat (length ws)) - prefix i.
Proof.
  revert i. induction ws as [|w ws IH]; intro i.
  - cbn. rewrite Z.add_0_r. lia.
  - change (ticks w + prefix (i+1) - prefix i + sum_by ticks (fund prefix (i+1) ws) =
      ticks w + sum_by ticks ws + prefix (i + Z.of_nat (S (length ws))) - prefix i).
    rewrite IH, Nat2Z.inj_succ.
    replace (i + Z.succ (Z.of_nat (length ws))) with (i+1+Z.of_nat (length ws)) by lia. lia.
Qed.

Corollary funded_windows_conserve a prefix ws i :
  Forall (fun w => 0 < total w) ws ->
  let funded := fund prefix i ws in
  sum_by (personal a) funded + sum_by (other a) funded + sum_by dust funded =
    sum_by ticks ws + prefix (i + Z.of_nat (length ws)) - prefix i.
Proof.
  intros W funded. rewrite <- funding_telescope. symmetry. apply window_conservation.
  subst funded. revert i. induction W; intro i; cbn [fund]; constructor; auto.
Qed.

Lemma absent_personal a ws :
  in_group a ws = false -> sum_by (personal a) ws = 0.
Proof.
  assert (M : forall rows, existsb (present a) rows = false ->
    sum_by (fun s => if earns a s then weight s else 0) rows = 0).
  { induction rows as [|s rows IH]; [reflexivity |].
    cbn [existsb]. intros H. apply Bool.orb_false_iff in H as [S R].
    cbn [sum_by fold_right]. unfold earns at 1. rewrite S. exact (IH R). }
  induction ws as [|w ws IH]; [reflexivity |].
  cbn [in_group existsb]. intros H. apply Bool.orb_false_iff in H as [W R].
  change (personal a w + sum_by (personal a) ws = 0).
  unfold personal at 1. rewrite (M _ W), (IH R). ring.
Qed.

Fixpoint settle a scale credit (groups : list (list window)) : Z * Z :=
  match groups with
  | [] => (0, credit)
  | ws :: rest =>
    if in_group a ws then
      let due := credit + sum_by (personal a) ws in
      let '(paid, final) := settle a scale (due mod scale) rest in
      (due / scale + paid, final)
    else settle a scale credit rest
  end.

Definition first := [Seat 0 1 true; Seat 1 2 true].
Definition away := [Seat 1 4 true].
Definition last := [Seat 0 2 true; Seat 1 3 true].

Example exit_and_reentry :
  settle 0 6 1 [[Window 11 first]; [Window 11 away]; [Window 11 last]] = (1, 2).
Proof. vm_compute; reflexivity. Qed.

Example endpoint_weights_differ :
  let gain rows := sum_by (personal 0) (map (Window 11) rows) in
  (gain [first; away; last], gain [first; first; first], gain [last; last; last]) = (7, 9, 12).
Proof. reflexivity. Qed.

Theorem address_carry a scale groups credit :
  0 <= credit < scale ->
  let '(paid, final) := settle a scale credit groups in
  scale * paid + final = credit + sum_by (personal a) (concat groups) /\ 0 <= final < scale.
Proof.
  revert credit. induction groups as [|ws rest IH]; intros credit C.
  - cbn. lia.
  - cbn [settle concat]. rewrite sum_append. destruct (in_group a ws) eqn:E.
    + set (due := credit + sum_by (personal a) ws).
      pose proof (Z.div_mod due scale ltac:(lia)) as D.
      specialize (IH (due mod scale) (Z.mod_pos_bound due scale ltac:(lia))).
      destruct (settle a scale (due mod scale) rest) as [paid final].
      unfold due in *. nia.
    + rewrite (absent_personal a ws E), Z.add_0_l. apply IH. exact C.
Qed.

Theorem unmarked_periods a scale before gap after credit :
  0 <= credit < scale ->
  Forall (fun w => Forall (fun s => earns a s = false) (seats w)) (concat gap) ->
  settle a scale credit (before ++ gap ++ after) = settle a scale credit (before ++ after).
Proof.
  intros C silent.
  assert (zero : sum_by (personal a) (concat gap) = 0).
  { induction silent as [|w ws seats_ok rest IH]; [reflexivity |].
    change (personal a w + sum_by (personal a) ws = 0).
    rewrite IH. unfold personal.
    assert (S : sum_by (fun s => if earns a s then weight s else 0) (seats w) = 0).
    { induction seats_ok as [|s rows E R step]; [reflexivity |].
      cbn [sum_by fold_right] in *. rewrite E. lia. }
    rewrite S. ring. }
  pose proof (address_carry a scale (before ++ gap ++ after) credit C) as L.
  pose proof (address_carry a scale (before ++ after) credit C) as R.
  destruct (settle a scale credit (before ++ gap ++ after)) as [p u].
  destruct (settle a scale credit (before ++ after)) as [q v].
  repeat rewrite concat_app in L. repeat rewrite sum_append in L.
  rewrite concat_app, sum_append in R.
  rewrite zero in L. destruct L as [L U], R as [R V].
  assert (E : p = q) by (destruct (Z.lt_trichotomy p q) as [? | [? | ?]]; nia).
  subst q. f_equal; lia.
Qed.

Example marked_period_pays :
  settle 0 6 5 [[Window 4 first]] = (1, 0) /\ settle 0 6 5 [] = (0, 5).
Proof. vm_compute. split; reflexivity. Qed.

Theorem settlement_conservation a scale groups credit :
  0 <= credit < scale -> Forall (fun w => 0 < total w) (concat groups) ->
  let '(paid, final) := settle a scale credit groups in
  scale * paid + final + sum_by (other a) (concat groups) + sum_by dust (concat groups) =
    credit + sum_by ticks (concat groups).
Proof.
  intros C W. pose proof (address_carry a scale groups credit C) as A.
  pose proof (window_conservation a _ W).
  destruct (settle a scale credit groups). lia.
Qed.

Print Assumptions window_conservation.
Print Assumptions funding_telescope.
Print Assumptions funded_windows_conserve.
Print Assumptions address_carry.
Print Assumptions unmarked_periods.
Print Assumptions settlement_conservation.

End RosterCarry.

Module PeriodClaims.
Import RosterCarry.

Section Accounts.
Variables opening visited : nat -> bool.
Variables prior earned : nat -> Z.

Definition outside (book : nat -> Z) a := if opening a then 0 else book a.
Definition portion (book : nat -> Z) a := if visited a then book a else 0.
Definition closing a := if visited a then earned a else prior a.
Definition elsewhere accounts :=
  sum_by (outside prior) accounts - sum_by (portion (outside prior)) accounts.

End Accounts.

Example returning_credit :
  let book a := if Nat.eqb a 2 then 11 else 7 in
  let retained := elsewhere (Nat.eqb 0) (fun a => negb (Nat.eqb a 2)) book [0%nat; 1%nat; 2%nat] in
  retained = 11 /\ retained + 13 = 24.
Proof. vm_compute; split; reflexivity. Qed.

Section Coverage.
Variables opening visited : nat -> bool.
Variables prior earned : nat -> Z.
Local Notation rest_credit := (elsewhere opening visited prior).

Theorem outside_after accounts :
  rest_credit accounts + sum_by (portion visited (outside opening earned)) accounts =
    sum_by (outside opening (closing visited prior earned)) accounts.
Proof.
  unfold elsewhere, portion, outside, closing. induction accounts as [|a rest IH]; [reflexivity|].
  cbn [sum_by fold_right] in *. destruct (opening a), (visited a); lia.
Qed.

Theorem custody_after accounts :
  (forall a, opening a = true -> visited a = true) ->
  rest_credit accounts + sum_by (portion visited earned) accounts = sum_by (closing visited prior earned) accounts.
Proof.
  intro contains. unfold elsewhere, portion, outside, closing. induction accounts as [|a rest IH]; [reflexivity|].
  cbn [sum_by fold_right] in *. specialize (contains a).
  destruct (opening a), (visited a); try congruence; lia.
Qed.

Theorem enough_credit accounts :
  Forall (fun a => 0 <= prior a) accounts -> 0 <= rest_credit accounts.
Proof.
  unfold elsewhere, portion, outside. induction 1 as [|a rest A R IH]; [cbn; lia|].
  cbn [sum_by fold_right] in *. destruct (opening a), (visited a); lia.
Qed.

End Coverage.
Print Assumptions outside_after.
Print Assumptions custody_after.
Print Assumptions enough_credit.
End PeriodClaims.

Section InitialStake.
Import RosterCarry.
Variables stake bond : nat -> Z.

Lemma funded_sum members accounts :
  NoDup members -> incl members accounts ->
  (forall a, In a members -> stake a <= bond a) ->
  (forall a, In a accounts -> 0 <= bond a) ->
  sum_by stake members <= sum_by bond accounts.
Proof.
  intros unique. revert accounts.
  induction unique as [|a rest fresh unique step]; intros accounts inside fits positive.
  - clear inside fits. induction accounts as [|b rs IH]; cbn [sum_by fold_right]; [lia|].
    pose proof (positive b (or_introl eq_refl)).
    specialize (IH (fun c C => positive c (or_intror C))). cbn [sum_by fold_right] in IH. lia.
  - destruct (in_split _ _ (inside a (or_introl eq_refl))) as [xs [ys ->]].
    assert (smaller : incl rest (xs ++ ys)).
    { intros b B. specialize (inside b (or_intror B)).
      apply in_app_iff in inside. apply in_app_iff. cbn in inside.
      destruct inside as [L | [E | R]]; [auto|subst; contradiction|auto]. }
    assert (larger : incl (xs ++ ys) (xs ++ a :: ys)).
    { intros b B. apply in_app_iff in B. apply in_app_iff. cbn. tauto. }
    specialize (step _ smaller (fun b B => fits b (or_intror B))
      (fun b B => positive b (larger b B))).
    pose proof (fits a (or_introl eq_refl)).
    rewrite sum_append in step |- *. cbn [sum_by fold_right] in *. lia.
Qed.

Theorem initial_escrow members accounts held :
  NoDup members -> incl members accounts ->
  (forall a, In a members -> stake a <= bond a) ->
  (forall a, In a accounts -> 0 <= bond a) ->
  sum_by bond accounts <= held -> sum_by stake members <= held.
Proof. intros U I F P H. pose proof (funded_sum _ _ U I F P). lia. Qed.

End InitialStake.
Print Assumptions initial_escrow.

Example shared_escrow :
  let seats := [0; 1; 2; 3]%nat in
  let accounts := [1; 2; 3]%nat in
  RosterCarry.sum_by (fun a => if Nat.eqb a 0 then 70000 else 60000) seats <=
    RosterCarry.sum_by (fun _ => 100000) accounts /\ ~ incl seats accounts.
Proof. cbn. split; [lia|]. intro I. specialize (I 0%nat (or_introl eq_refl)). cbn in I. lia. Qed.