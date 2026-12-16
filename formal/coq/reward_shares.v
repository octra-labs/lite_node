(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import ZArith Lia List.
Open Scope Z_scope.

Theorem split_quota : forall q a b total,
  0 <= q -> 0 <= a -> 0 <= b -> 0 < total ->
  q * a / total + q * b / total <= q * (a + b) / total.
Proof.
  intros q a b total Hq Ha Hb Ht.
  pose proof (Z.div_mod (q * a) total ltac:(lia)).
  pose proof (Z_mod_lt (q * a) total (Z.lt_gt _ _ Ht)).
  pose proof (Z.div_mod (q * b) total ltac:(lia)).
  pose proof (Z_mod_lt (q * b) total (Z.lt_gt _ _ Ht)).
  pose proof (Z.div_mod (q * (a + b)) total ltac:(lia)).
  pose proof (Z_mod_lt (q * (a + b)) total (Z.lt_gt _ _ Ht)).
  nia.
Qed.

Theorem prefix_partition : forall q n a b c,
  (q * b / n - q * a / n) + (q * c / n - q * b / n) =
  q * c / n - q * a / n.
Proof. intros. lia. Qed.

Theorem credit_conserved : forall credit earned scale,
  0 < scale ->
  scale * ((credit + earned) / scale) + (credit + earned) mod scale = credit + earned.
Proof.
  intros credit earned scale positive.
  pose proof (Z.div_mod (credit + earned) scale ltac:(lia)). nia.
Qed.

Theorem credit_partition : forall credit a b scale,
  0 < scale ->
  (credit + a) / scale + ((credit + a) mod scale + b) / scale =
  (credit + a + b) / scale.
Proof.
  intros credit a b scale positive.
  pose proof (Z.div_mod (credit + a) scale ltac:(lia)).
  pose proof (Z.div_mod ((credit + a) mod scale + b) scale ltac:(lia)).
  pose proof (Z_mod_lt ((credit + a) mod scale + b) scale (Z.lt_gt _ _ positive)).
  pose proof (Z.div_mod (credit + a + b) scale ltac:(lia)).
  pose proof (Z_mod_lt (credit + a + b) scale (Z.lt_gt _ _ positive)).
  nia.
Qed.

Theorem supply_preserved : forall supply reserve issued burned cap,
  supply + reserve = cap ->
  (supply + issued - burned) + (reserve - issued + burned) = cap.
Proof. intros. lia. Qed.

Theorem private_preserved : forall supply public issued burned,
  (supply + issued - burned) - (public + issued - burned) = supply - public.
Proof. intros. lia. Qed.

Print Assumptions split_quota.
Print Assumptions prefix_partition.
Print Assumptions credit_conserved.
Print Assumptions credit_partition.
Print Assumptions supply_preserved.
Print Assumptions private_preserved.

Theorem zero_rate_period stake free a b d e duration year windows marks credit scale :
  0 <= stake -> 0 <= free -> 0 <= a -> 0 <= b -> 0 < duration ->
  0 < d -> 0 < e -> 0 < year -> 0 < windows -> 0 <= credit < scale ->
  a = 0 \/ b = 0 ->
  let q := Z.min (stake * a * duration / (d * year)) (free * b * duration / (e * year)) in
  let balance := credit + q * marks / windows in
  q = 0 /\ balance / scale = 0 /\ balance mod scale = credit.
Proof.
  intros S R A B P D E Y W C H q balance.
  assert (Q : q = 0).
  { unfold q. destruct H as [-> | ->].
    - rewrite Z.mul_0_r, Z.mul_0_l, Z.div_0_l by nia.
      apply Z.min_l. apply Z.div_pos; nia.
    - rewrite Z.mul_0_r, Z.mul_0_l, Z.div_0_l by nia.
      apply Z.min_r. apply Z.div_pos; nia. }
  unfold balance. rewrite Q, Z.mul_0_l, Z.div_0_l, Z.add_0_r by lia.
  rewrite Z.div_small, Z.mod_small by lia. auto.
Qed.

Print Assumptions zero_rate_period.

Theorem quota_threshold stake reserve credit scale a b d e duration year k :
  0 < d -> 0 < e -> 0 < year ->
  let backed := scale * stake * a * duration in
  let available := (scale * reserve - credit) * b * duration in
  k <= Z.min (backed / (d * year)) (available / (e * year)) <->
  (d * year) * k <= backed /\ (e * year) * k <= available.
Proof.
  intros D E Y backed available.
  assert (cut : forall x n, 0 < n -> (k <= x / n <-> n * k <= x)).
  { intros x n N. split.
    - intro H. eapply Z.le_trans.
      + apply Z.mul_le_mono_nonneg_l; [lia | exact H].
      + apply Z.mul_div_le. exact N.
    - intro enough. rewrite Z.mul_comm in enough.
      apply (Z.div_le_mono _ _ n N) in enough.
      now rewrite Z.div_mul in enough by lia. }
  rewrite Z.min_glb_iff, !cut by nia. reflexivity.
Qed.

Print Assumptions quota_threshold.

Theorem slash_reserve supply reserve public bond net total rest :
  total + rest = supply + reserve ->
  total - (public - bond + net) = supply - public ->
  total = supply - bond + net /\ rest = reserve + bond - net.
Proof. intros. lia. Qed.

Print Assumptions slash_reserve.

Theorem vested_window origin stamp width through window :
  0 < width -> 0 <= window < through ->
  (window < Z.max 0 (Z.min through ((stamp - origin) / width)) <->
   origin + (window + 1) * width <= stamp).
Proof.
  intros Hw Hi.
  pose proof (Z.div_mod (stamp - origin) width ltac:(lia)) as Hdiv.
  pose proof (Z_mod_lt (stamp - origin) width (Z.lt_gt _ _ Hw)) as Hmod.
  destruct (Z.min_spec through ((stamp - origin) / width)) as [[? ->]|[? ->]];
  match goal with
  | |- context [Z.max 0 ?x] =>
    destruct (Z.max_spec 0 x) as [[? ->]|[? ->]]
  end; split; intro Hedge; nia.
Qed.

Print Assumptions vested_window.

Theorem fee_close_range origin stamp width first before through :
  0 < width ->
  (before <= (stamp - origin) / width - first < through <->
   origin + (first + before) * width <= stamp < origin + (first + through) * width).
Proof.
  intros Hw.
  pose proof (Z.div_mod (stamp - origin) width ltac:(lia)) as Hdiv.
  pose proof (Z_mod_lt (stamp - origin) width (Z.lt_gt _ _ Hw)) as Hmod.
  split; intros [Ha Hb]; split; nia.
Qed.

Print Assumptions fee_close_range.

Theorem fee_escrow_close scale held fresh paid earned owned a b lost rest :
  0 < scale ->
  held * scale = owned + a + lost mod scale ->
  fresh * scale + a = earned + b + (rest - lost) ->
  (held + fresh - paid - (rest / scale - lost / scale)) * scale =
  (owned + earned - paid * scale) + b + rest mod scale.
Proof.
  intros Hs Hopen Hsplit.
  pose proof (Z.div_mod lost scale ltac:(lia)).
  pose proof (Z.div_mod rest scale ltac:(lia)).
  nia.
Qed.

Print Assumptions fee_escrow_close.

Definition share (budget total weight : Z) := (budget / total) * weight.

Theorem same_work budget total a b :
  share budget total a + share budget total b = share budget total (a + b).
Proof. unfold share. ring. Qed.

Theorem fee_columns budget total earned missed cut :
  0 < total -> total = earned + missed + cut ->
  share budget total earned + share budget total missed + share budget total cut +
    budget mod total = budget.
Proof.
  intros Hs Hparts.
  pose proof (Z.div_mod budget total ltac:(lia)).
  unfold share. nia.
Qed.

Definition carry (p : Z * Z) := fst p mod snd p.
Definition stake (cap : Z) (p : Z * Z) := 0 < snd p <= cap.

Theorem idle_slots base total (extras : list bool) :
  let high := Z.of_nat (length (filter (fun b => b) extras)) in
  fold_right (fun b sum => share (if b : bool then base + 1 else base) total total + sum) 0 extras =
    (Z.of_nat (length extras) - high) * share base total total + high * share (base + 1) total total.
Proof.
  induction extras as [|b xs IH]; [reflexivity | ].
  destruct b; cbn zeta in *; simpl length; simpl filter; simpl fold_right;
    rewrite ?Nat2Z.inj_succ; nia.
Qed.

Theorem idle_carry (windows : list (Z * Z)) :
  Forall (fun p => 0 <= fst p /\ 0 < snd p) windows ->
  fold_right (fun p sum => carry p + sum) 0 windows =
    fold_right (fun p sum => fst p + sum) 0 windows ->
  Forall (fun p => fst p < snd p) windows.
Proof.
  intros H.
  assert (forall rows : list (Z * Z), Forall (fun p => 0 <= fst p /\ 0 < snd p) rows ->
    fold_right (fun p sum => carry p + sum) 0 rows <= fold_right (fun p sum => fst p + sum) 0 rows) as sum_le.
  { intros rows valid. induction valid as [|[x w] xs Hx Hxs IH]; [reflexivity | ].
    cbn [fold_right fst snd] in *. change (carry (x, w)) with (x mod w).
    pose proof (Z.mod_le x w ltac:(lia) ltac:(lia)). lia. }
  induction H as [|[x w] xs Hx Hxs IH]; [constructor | ].
  specialize (sum_le xs Hxs). cbn [fold_right fst snd] in *. change (carry (x, w)) with (x mod w).
  intros Heq. pose proof (Z_mod_lt x w ltac:(lia)).
  pose proof (Z.mod_le x w ltac:(lia) ltac:(lia)).
  constructor; [simpl; lia | apply IH; lia].
Qed.

Print Assumptions idle_slots.
Print Assumptions idle_carry.

Theorem period_carry cap windows :
  Forall (stake cap) windows ->
  0 <= fold_right (fun p sum => carry p + sum) 0 windows <=
    Z.of_nat (length windows) * (cap - 1).
Proof.
  induction 1; simpl.
  - lia.
  - unfold stake in H. unfold carry at 1.
    pose proof (Z_mod_lt (fst x) (snd x) ltac:(lia)).
    change (0 <= fst x mod snd x + fold_right (fun p sum => carry p + sum) 0 l <=
      Z.of_nat (S (length l)) * (cap - 1)).
    rewrite Nat2Z.inj_succ. nia.
Qed.

Theorem fee_dust_unit cap windows :
  windows <> nil -> Forall (stake cap) windows ->
  fold_right (fun p sum => carry p + sum) 0 windows < Z.of_nat (length windows) * cap.
Proof.
  intros Hlist Hstake.
  pose proof (period_carry cap windows Hstake).
  assert (0 < Z.of_nat (length windows)).
  { destruct windows; [contradiction | simpl; lia]. }
  nia.
Qed.

Theorem fee_split_history (rows : list (Z * (Z * Z))) :
  fold_right (fun row sum => fst row * fst (snd row) + sum) 0 rows +
  fold_right (fun row sum => fst row * snd (snd row) + sum) 0 rows =
  fold_right (fun row sum => fst row * (fst (snd row) + snd (snd row)) + sum) 0 rows.
Proof.
  induction rows as [|[rate [a b]] rows IH]; [reflexivity | cbn in *; nia].
Qed.

Print Assumptions same_work.
Print Assumptions fee_columns.
Print Assumptions period_carry.
Print Assumptions fee_dust_unit.
Print Assumptions fee_split_history.

Definition issue_sum := fold_right Z.add 0.
Definition issue_cash scale := fold_right (fun due sum => due / scale + sum) 0.
Definition issue_credit scale := fold_right (fun due sum => due mod scale + sum) 0.

Theorem issue_personal_total scale rows :
  0 < scale -> scale * issue_cash scale rows + issue_credit scale rows = issue_sum rows.
Proof.
  intros Hs. induction rows as [|a rows IH]; [change (scale * 0 + 0 = 0); ring |].
  change (scale * (a / scale + issue_cash scale rows) + (a mod scale + issue_credit scale rows) =
    a + issue_sum rows).
  pose proof (Z.div_mod a scale ltac:(lia)). nia.
Qed.

Theorem issue_hold_cash scale held credit ticks :
  0 < scale ->
  scale * (held + (credit + ticks) / scale) + (credit + ticks) mod scale =
  scale * held + credit + ticks.
Proof.
  intros Hs. pose proof (Z.div_mod (credit + ticks) scale ltac:(lia)). nia.
Qed.

Theorem issue_period_cash scale held credit ticks loss gap rows :
  0 < scale -> scale * held + credit + ticks >= issue_sum rows + loss + gap ->
  scale * (held + (credit + ticks) / scale - issue_cash scale rows - (loss + gap) / scale) +
    (credit + ticks) mod scale >= issue_credit scale rows + (loss + gap) mod scale.
Proof.
  intros Hs Hfunds.
  pose proof (issue_personal_total scale rows Hs).
  pose proof (issue_hold_cash scale held credit ticks Hs).
  pose proof (Z.div_mod (loss + gap) scale ltac:(lia)). nia.
Qed.

Print Assumptions issue_personal_total.
Print Assumptions issue_hold_cash.
Print Assumptions issue_period_cash.

Theorem issue_funded_window unit fresh opening portion weight good absent cut :
  0 < weight -> weight = good + absent + cut ->
  let funds := fresh * unit + portion in
  opening + fresh * unit = opening - portion + funds mod weight +
    (funds / weight) * good + (funds / weight) * absent + (funds / weight) * cut.
Proof.
  intros Hw Hsum funds. pose proof (Z.div_mod funds weight ltac:(lia)).
  unfold funds in *. nia.
Qed.

Theorem issue_mint_carry unit scale credit fresh old :
  0 < scale ->
  unit * scale * ((credit + fresh) / scale) + unit * ((credit + fresh) mod scale) + old =
    unit * credit + unit * fresh + old.
Proof.
  intros Hs. pose proof (Z.div_mod (credit + fresh) scale ltac:(lia)). nia.
Qed.

Theorem issue_empty_slice c n w i :
  0 < n -> 0 < w -> 0 <= c <= n * (w - 1) -> 0 <= i ->
  let part := (c * (i + 1)) / n - (c * i) / n in
  part / w = 0 /\ part mod w = part.
Proof.
  intros Hn Hw Hc Hi part.
  assert (0 <= part) as Hlow.
  { unfold part. apply Z.le_0_sub. apply Z.div_le_mono; nia. }
  assert (c * (i + 1) / n <= (c * i + (w - 1) * n) / n) as Hup.
  { apply Z.div_le_mono; nia. }
  rewrite Z.div_add in Hup by lia.
  assert (0 <= part < w) by (unfold part in *; lia).
  split; [apply Z.div_small | apply Z.mod_small]; lia.
Qed.

Print Assumptions issue_funded_window.
Print Assumptions issue_mint_carry.
Print Assumptions issue_empty_slice.

Theorem issue_span_count c n i k :
  0 < n -> 0 <= c -> 0 <= i -> 0 <= k ->
  let q := c / n in
  let budget := c * (i + k) / n - c * i / n in
  let extra := budget - q * k in
  extra = (c mod n) * (i + k) / n - (c mod n) * i / n /\
  0 <= extra <= k.
Proof.
  intros Hn Hc Hi Hk q budget extra.
  pose proof (Z.div_mod c n ltac:(lia)) as D.
  pose proof (Z_mod_lt c n (Z.lt_gt _ _ Hn)) as M.
  assert (forall j, c * j / n = c mod n * j / n + (c / n) * j) as prefix.
  { intros j. replace (c * j) with (c mod n * j + (c / n * j) * n) by nia.
    now rewrite Z.div_add by lia. }
  unfold extra, budget, q. rewrite !prefix.
  assert (c mod n * i / n <= c mod n * (i + k) / n) by (apply Z.div_le_mono; nia).
  assert (c mod n * (i + k) / n <= (c mod n * i + k * n) / n) as Hup.
  { apply Z.div_le_mono; nia. }
  rewrite Z.div_add in Hup by lia. split; nia.
Qed.

Theorem issue_span_dust base stake len extra :
  0 <= base -> 0 < stake -> 0 <= extra <= len ->
  let dust := (len - extra) * (base mod stake) + extra * ((base + 1) mod stake) in
  let loss := ((len - extra) * (base / stake) + extra * ((base + 1) / stake)) * stake in
  dust + loss = len * base + extra /\ 0 <= dust <= len * (stake - 1).
Proof.
  intros Hb Hs Hn dust loss.
  pose proof (Z.div_mod base stake ltac:(lia)).
  pose proof (Z.div_mod (base + 1) stake ltac:(lia)).
  pose proof (Z_mod_lt base stake (Z.lt_gt _ _ Hs)).
  pose proof (Z_mod_lt (base + 1) stake (Z.lt_gt _ _ Hs)).
  unfold dust, loss. split; nia.
Qed.

Fixpoint issue_dust_steps (c n w i : Z) (k : nat) : Z :=
  match k with
  | O => 0
  | S m =>
    let j := i + Z.of_nat m in
    issue_dust_steps c n w i m + (c * (j + 1) / n - c * j / n) mod w
  end.

Theorem issue_dust_sum c n w i k :
  0 < n -> 0 < w -> 0 <= c -> 0 <= i ->
  let q := c / n in
  let extra := fun t => c * (i + t) / n - c * i / n - t * q in
  issue_dust_steps c n w i k =
    (Z.of_nat k - extra (Z.of_nat k)) * (q mod w) +
    extra (Z.of_nat k) * ((q + 1) mod w).
Proof.
  intros Hn Hw Hc Hi q extra. induction k as [|m IH].
  - change (0 = (0 - extra 0) * (q mod w) + extra 0 * ((q + 1) mod w)).
    assert (extra 0 = 0) as E by (unfold extra; rewrite Z.add_0_r; ring).
    rewrite E. ring.
  - cbn [issue_dust_steps]. rewrite Nat2Z.inj_succ, IH.
    set (t := Z.of_nat m). set (j := i + t).
    set (a := c * (j + 1) / n - c * j / n).
    assert (0 <= j) as Hj by (unfold j, t; lia).
    pose proof (issue_span_count c n j 1 Hn Hc Hj ltac:(lia)) as [_ H].
    change (0 <= a - q * 1 <= 1) in H.
    assert (extra (Z.succ t) = extra t + (a - q)) as E.
    { unfold extra, a, j. replace (i + Z.succ t) with (i + t + 1) by lia. ring. }
    rewrite E. destruct (Z.eq_dec a q) as [A|A].
    + rewrite A. ring.
    + assert (a = q + 1) as B by lia. rewrite B. ring.
Qed.

Print Assumptions issue_dust_sum.
Print Assumptions issue_span_count.
Print Assumptions issue_span_dust.

Module PeriodBurn.
Record money := Money { supply : Z; reserve : Z; credit : Z }.

Section OpenPeriod.
Variables quota windows scale : Z.
Definition prefix active := quota * active / windows.
Definition advance m active more burn :=
  let total := credit m + (prefix (active + more) - prefix active) in
  let paid := total / scale in
  Money (supply m + paid - burn) (reserve m - paid + burn) (total mod scale).

Fixpoint finish m active (events : list (Z * Z)) :=
  match events with
  | nil => m
  | (more, burn) :: rest => finish (advance m active more burn) (active + more) rest
  end.

Definition sum (f : Z * Z -> Z) := fold_right (fun e n => f e + n) 0.

Theorem trace_credit events active m : 0 < scale -> 0 <= credit m < scale ->
  let last := finish m active events in
  0 <= credit last < scale /\
  supply last + reserve last = supply m + reserve m /\
  scale * (supply last - supply m + sum snd events) + credit last =
    credit m + prefix (active + sum fst events) - prefix active.
Proof.
  revert active m. induction events as [|[more burn] rest IH]; intros active m S C.
  - cbn [finish sum fold_right]. rewrite !Z.add_0_r, Z.sub_diag, Z.mul_0_r. repeat split; lia.
  - cbn [finish]. set (next := advance m active more burn).
    set (total := credit m + (prefix (active + more) - prefix active)).
    assert (N : 0 <= credit next < scale).
    { unfold next, advance; simpl. apply Z_mod_lt; lia. }
    specialize (IH (active + more) next S N) as [R [V T]].
    replace (active + sum fst ((more,burn)::rest)) with
      (active + more + sum fst rest) by (cbn [sum fold_right fst]; lia).
    change (sum snd ((more,burn)::rest)) with (burn + sum snd rest).
    change (supply next) with (supply m + total / scale - burn) in *.
    change (reserve next) with (reserve m - total / scale + burn) in *.
    change (credit next) with (total mod scale) in T.
    pose proof (Z.div_mod total scale ltac:(lia)) as D.
    split; [exact R|]. split; [lia|]. unfold total in *. nia.
Qed.

Theorem same_period xs ys active m :
  0 < scale -> 0 <= credit m < scale ->
  sum fst xs = sum fst ys -> sum snd xs = sum snd ys ->
  finish m active xs = finish m active ys.
Proof.
  intros S C A B.
  pose proof (trace_credit xs active m S C) as X.
  pose proof (trace_credit ys active m S C) as Y.
  rewrite A, B in X.
  destruct (finish m active xs) as [sx rx cx], (finish m active ys) as [sy ry cy].
  cbn in X, Y. assert (sx = sy) by nia. f_equal; nia.
Qed.
End OpenPeriod.
End PeriodBurn.

Print Assumptions PeriodBurn.same_period.