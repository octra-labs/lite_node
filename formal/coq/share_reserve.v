(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import Bool List ZArith Lia.
Require Import share_history.
Import ListNotations.
Open Scope Z_scope.

Definition pos x := Z.max 0 x.
Definition frac x n d := x * n / d.

Lemma frac_step x y n d : 0 <= n <= d -> 0 < d -> x <= y ->
  0 <= frac y n d - frac x n d <= y - x.
Proof.
  intros Hn Hd Hxy. unfold frac.
  assert (x * n / d <= y * n / d) by (apply Z.div_le_mono; nia).
  assert (y * n / d <= (x * n + (y - x) * d) / d) by (apply Z.div_le_mono; nia).
  rewrite Z.div_add in H0 by lia. lia.
Qed.

Record period := {
  ceiling : Z; num : Z; den : Z; active : Z; count : Z; burn_a : Z; burn_b : Z
}.

Definition legal p := 0 <= num p <= den p /\ 0 < den p /\
  0 <= active p <= count p /\ 0 < count p.
Definition quota p f := Z.min (ceiling p) (frac f (num p) (den p)).
Definition accrual p f := frac (quota p f) (active p) (count p).

Lemma accrual_step p x y : legal p -> x <= y ->
  0 <= accrual p y - accrual p x <= y - x.
Proof.
  intros [Hn [Hd [Ha Hc]]] Hxy.
  pose proof (frac_step x y _ _ Hn Hd Hxy).
  assert (Hq : 0 <= quota p y - quota p x <= y - x) by (unfold quota; lia).
  unfold accrual. pose proof (frac_step (quota p x) (quota p y) _ _ Ha Hc ltac:(lia)). lia.
Qed.

Lemma reserve_pair p x y scale : legal p -> 0 < scale ->
  let a := accrual p x in let b := accrual p y in
  pos (a - b) + pos ((x - a + scale * burn_a p) - (y - b + scale * burn_b p))
  <= pos (x - y) + scale * pos (burn_a p - burn_b p).
Proof.
  intros Hp Hs. cbn zeta. unfold pos. destruct (Z_le_dec x y).
  - pose proof (accrual_step p x y Hp l). nia.
  - pose proof (accrual_step p y x Hp ltac:(lia)). nia.
Qed.

Fixpoint excess xs scale x y :=
  match xs with
  | [] => pos (x - y)
  | p :: rest =>
    let a := accrual p x in let b := accrual p y in
    pos (a - b) + excess rest scale (x - a + scale * burn_a p) (y - b + scale * burn_b p)
  end.

Theorem recycle_run xs scale x y : Forall legal xs -> 0 < scale ->
  excess xs scale x y <= pos (x - y) + scale * sumf xs (fun p => pos (burn_a p - burn_b p)).
Proof.
  intros Hl Hs. revert x y. induction Hl as [|p xs Hp Hl IH]; intros x y; cbn; [lia|].
  specialize (IH (x - accrual p x + scale * burn_a p) (y - accrual p y + scale * burn_b p)).
  pose proof (reserve_pair p x y scale Hp Hs). cbn zeta in H. nia.
Qed.

Theorem raw_step r c earned burn scale : 0 < scale ->
  scale * (r - (c + earned) / scale + burn) - ((c + earned) mod scale)
  = (scale * r - c) - earned + scale * burn.
Proof. intros. pose proof (Z.div_mod (c + earned) scale ltac:(lia)). nia. Qed.

Theorem raw_gap a b c scale extra : 0 < scale -> a - b <= extra * scale ->
  (c + a) / scale - (c + b) / scale <= extra.
Proof.
  intros Hs H.
  assert ((c + a) / scale <= ((c + b) + extra * scale) / scale) by (apply Z.div_le_mono; lia).
  rewrite Z.div_add in H0 by lia. lia.
Qed.

Lemma member_step a b w total seen n : 0 <= w <= total -> 0 < total ->
  0 <= seen <= n -> 0 < n -> a <= b ->
  0 <= frac (frac b w total) seen n - frac (frac a w total) seen n <= b - a.
Proof.
  intros Hw Ht Hs Hn Hab. pose proof (frac_step a b w total Hw Ht Hab).
  pose proof (frac_step (frac a w total) (frac b w total) seen n Hs Hn ltac:(lia)). lia.
Qed.

Definition priced p q := {| budget := q; total := total p; windows := windows p;
  seen := seen p; stake := stake p; marks := marks p |}.

Theorem split_gap ids p a b : valid ids (priced p a) ->
  0 <= sumf ids (stake p) <= total p -> seen p <= windows p ->
  sumf ids (part (priced p a)) - whole ids (priced p b) <= pos (a - b).
Proof.
  intros Hv Hw Hn. pose proof (split_slice ids (priced p a) Hv).
  destruct Hv as [_ [Ht [Hc [Hs _]]]]. cbn in Ht, Hc, Hs.
  unfold whole, earned in H |- *. cbn in H |- *. unfold pos.
  destruct (Z_le_dec a b).
  - pose proof (member_step a b _ _ (seen p) (windows p) Hw Ht ltac:(lia) Hc l). unfold frac in H0. lia.
  - pose proof (member_step b a _ _ (seen p) (windows p) Hw Ht ltac:(lia) Hc ltac:(lia)).
    unfold frac in H0. lia.
Qed.

Print Assumptions recycle_run.
Print Assumptions raw_step.
Print Assumptions raw_gap.
Print Assumptions split_gap.

Definition rounding a b k n :=
  if (b <? a) && (0 <? k) && (k <? n) then 1 else 0.

Lemma partial_step a b hi lo m k n :
  0 < n -> 0 <= m <= k -> 0 <= hi - lo <= a - b ->
  frac hi m n - frac lo m n <= frac a k n - frac b k n + 1.
Proof.
  intros Hn Hm Hq.
  assert ((hi - lo) * m <= (a - b) * k) by nia.
  unfold frac.
  pose proof (Z.div_mod (hi * m) n ltac:(lia)).
  pose proof (Z.div_mod (lo * m) n ltac:(lia)).
  pose proof (Z.div_mod (a * k) n ltac:(lia)).
  pose proof (Z.div_mod (b * k) n ltac:(lia)).
  pose proof (Z_mod_lt (hi * m) n (Z.lt_gt _ _ Hn)).
  pose proof (Z_mod_lt (lo * m) n (Z.lt_gt _ _ Hn)).
  pose proof (Z_mod_lt (a * k) n (Z.lt_gt _ _ Hn)).
  pose proof (Z_mod_lt (b * k) n (Z.lt_gt _ _ Hn)).
  nia.
Qed.

Theorem split_active ids p a b k :
  valid ids (priced p a) -> 0 <= sumf ids (stake p) <= total p ->
  seen p <= k <= windows p ->
  sumf ids (part (priced p a)) - whole ids (priced p b)
  <= pos (frac a k (windows p) - frac b k (windows p)) + rounding a b k (windows p).
Proof.
  intros Hv Hw Hk. pose proof (split_gap ids p a b Hv Hw ltac:(lia)) as Hgap.
  pose proof (split_slice ids (priced p a) Hv) as Ha.
  destruct Hv as [_ [Ht [Hn [Hs _]]]]. cbn in Ht, Hn, Hs.
  unfold pos, rounding in *. destruct (b <? a) eqn:Hab; cbn.
  2: { apply Z.ltb_ge in Hab. lia. }
  apply Z.ltb_lt in Hab. destruct (0 <? k) eqn:Hpos; cbn.
  2: { apply Z.ltb_ge in Hpos. assert (seen p = 0) by lia.
       unfold whole, earned in Ha |- *. cbn in Ha |- *. rewrite H in Ha |- *.
       rewrite !Z.mul_0_r, !Z.div_0_l in Ha |- * by lia. lia. }
  destruct (k <? windows p) eqn:Hlast; cbn.
  - pose proof (frac_step b a _ _ Hw Ht ltac:(lia)) as Hq.
    pose proof (partial_step a b _ _ (seen p) k (windows p) Hn ltac:(lia) Hq) as Hpart.
    unfold whole, earned in Ha |- *. cbn in Ha |- *. unfold frac in *. lia.
  - apply Z.ltb_ge in Hlast. replace k with (windows p) by lia.
    unfold frac. rewrite !Z.div_mul by lia. lia.
Qed.

Example partial_unit :
  frac (frac 7 2 7) 2 4 - frac (frac 6 2 7) 2 4 = 1 /\ frac 7 2 4 = frac 6 2 4.
Proof. split; reflexivity. Qed.

Print Assumptions split_active.

Record row := { parts : slice; joined : slice; extra_burn : Z; dust : Z }.

Inductive paired scale ids : Z -> Z -> list row -> Prop :=
| stopped x y : paired scale ids x y []
| closed p s x y rest :
  legal p -> windows s = count p -> valid ids (priced s (quota p x)) ->
  0 <= sumf ids (stake s) <= total s -> seen s <= active p ->
  paired scale ids (x - accrual p x + scale * burn_a p) (y - accrual p y + scale * burn_b p) rest ->
  paired scale ids x y ({| parts := priced s (quota p x); joined := priced s (quota p y);
    extra_burn := pos (burn_a p - burn_b p);
    dust := rounding (quota p x) (quota p y) (active p) (count p) |} :: rest).

Lemma history_gap scale ids x y rows : 0 < scale -> paired scale ids x y rows ->
  sumf rows (fun r => sumf ids (part (parts r))) - sumf rows (fun r => whole ids (joined r))
  <= pos (x - y) + scale * sumf rows extra_burn + sumf rows dust.
Proof.
  intros Hs H. induction H as [x y|p s x y rest Hp Hn Hv Hw Hseen Hr IH].
  - cbn. unfold pos. lia.
  - cbn. pose proof Hp as Hlegal. destruct Hlegal as [Hrate [Hd [Ha Hc]]].
    pose proof (split_active ids s (quota p x) (quota p y) (active p) Hv Hw ltac:(lia)) as Hsplit.
    rewrite Hn in Hsplit.
    pose proof (reserve_pair p x y scale Hp Hs). cbn zeta in H.
    unfold accrual in H, IH. nia.
Qed.

Theorem payout_gap scale ids free rows credit opening : 0 < scale -> paired scale ids free free rows ->
  0 <= opening < scale -> (forall i, In i ids -> 0 <= credit i < scale) -> sumf ids credit <= opening ->
  sumf ids (fun i => cash scale (credit i) (map (fun r => part (parts r) i) rows))
  - cash scale opening (map (fun r => whole ids (joined r)) rows)
  <= sumf rows extra_burn + (sumf rows dust + scale - 1) / scale.
Proof.
  intros Hs Hp Ho Hc Hi.
  assert (Hpaid : sumf ids (fun i => cash scale (credit i) (map (fun r => part (parts r) i) rows))
    <= (opening + sumf rows (fun r => sumf ids (part (parts r)))) / scale).
  { eapply Z.le_trans with (m := sumf ids (fun i => (credit i + sumf rows (fun r => part (parts r) i)) / scale)).
    - apply sum_le. intros i Hin. rewrite cash_sum, sum_map by auto. reflexivity.
    - eapply Z.le_trans; [apply sum_div; exact Hs|]. apply Z.div_le_mono; [exact Hs|].
      rewrite sum_add, swap_sums. apply Z.add_le_mono; [exact Hi|apply Z.le_refl]. }
  rewrite cash_sum, sum_map by assumption.
  pose proof (history_gap scale ids free free rows Hs Hp).
  rewrite Z.sub_diag in H. unfold pos in H. cbn in H.
  set (d := sumf rows dust) in *.
  pose proof (Z.div_mod (d + scale - 1) scale ltac:(lia)).
  pose proof (Z_mod_lt (d + scale - 1) scale (Z.lt_gt _ _ Hs)).
  pose proof (raw_gap (sumf rows (fun r => sumf ids (part (parts r))))
    (sumf rows (fun r => whole ids (joined r))) opening scale
    (sumf rows extra_burn + (d + scale - 1) / scale) Hs ltac:(nia)). lia.
Qed.

Print Assumptions payout_gap.