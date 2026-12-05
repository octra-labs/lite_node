(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import List ZArith Lia.
Import ListNotations.
Open Scope Z_scope.

Fixpoint sumf {A} (xs : list A) (f : A -> Z) : Z :=
  match xs with [] => 0 | x :: rest => f x + sumf rest f end.

Lemma sum_add {A} (xs : list A) (f g : A -> Z) :
  sumf xs (fun x => f x + g x) = sumf xs f + sumf xs g.
Proof. induction xs; cbn; lia. Qed.

Lemma sum_le {A} (xs : list A) (f g : A -> Z) :
  (forall x, In x xs -> f x <= g x) -> sumf xs f <= sumf xs g.
Proof.
  induction xs as [|x xs IH]; cbn; intros H; [lia|].
  apply Z.add_le_mono; [apply H; auto|apply IH; auto].
Qed.

Lemma sum_div {A} (xs : list A) (f : A -> Z) d :
  0 < d -> sumf xs (fun x => f x / d) <= sumf xs f / d.
Proof.
  intros Hd.
  assert (H : sumf xs (fun x => f x / d) * d <= sumf xs f).
  { induction xs as [|x xs IH]; cbn; [lia|].
    pose proof (Z.div_mod (f x) d ltac:(lia)).
    pose proof (Z.mod_pos_bound (f x) d Hd). nia. }
  apply (Z.div_le_mono _ _ d Hd) in H. rewrite Z.div_mul in H by lia. exact H.
Qed.

Lemma sum_factor {A} (xs : list A) (f : A -> Z) k :
  sumf xs (fun x => k * f x) = k * sumf xs f.
Proof. induction xs; cbn; nia. Qed.

Lemma swap_sums {A B} (xs : list A) (ys : list B) (f : A -> B -> Z) :
  sumf xs (fun x => sumf ys (f x)) = sumf ys (fun y => sumf xs (fun x => f x y)).
Proof.
  induction xs as [|x xs IH].
  - cbn. induction ys; cbn; lia.
  - cbn. rewrite sum_add, <- IH. reflexivity.
Qed.

Record slice := {
  budget : Z; total : Z; windows : Z; seen : Z;
  stake : nat -> Z; marks : nat -> Z
}.

Definition earned p w n := (p.(budget) * w / p.(total)) * n / p.(windows).
Definition part p i := earned p (p.(stake) i) (p.(marks) i).
Definition whole ids p := earned p (sumf ids p.(stake)) p.(seen).
Definition valid ids p := 0 <= p.(budget) /\ 0 < p.(total) /\ 0 < p.(windows)
  /\ 0 <= p.(seen) /\ (forall i, In i ids -> 0 <= p.(stake) i /\ 0 <= p.(marks) i <= p.(seen)).

Theorem split_slice ids p : valid ids p -> sumf ids (part p) <= whole ids p.
Proof.
  intros [Hb [Ht [Hn [Hs Hm]]]].
  set (q := fun i => budget p * stake p i / total p).
  change (sumf ids (fun i => q i * marks p i / windows p) <= whole ids p).
  eapply Z.le_trans; [apply sum_div; exact Hn|].
  unfold whole, earned. apply Z.div_le_mono; [exact Hn|].
  eapply Z.le_trans with (m := sumf ids (fun i => seen p * q i)).
  - apply sum_le. intros i Hi. destruct (Hm i Hi) as [Hw [_ Hm']].
    assert (0 <= q i) by (unfold q; apply Z.div_pos; nia). nia.
  - rewrite sum_factor, (Z.mul_comm (budget p * sumf ids (stake p) / total p) (seen p)).
    apply Z.mul_le_mono_nonneg_l; [exact Hs|].
    unfold q. eapply Z.le_trans; [apply sum_div; exact Ht|].
    rewrite sum_factor. reflexivity.
Qed.

Fixpoint cash scale credit (xs : list Z) :=
  match xs with
  | [] => 0
  | gain :: rest => (credit + gain) / scale + cash scale ((credit + gain) mod scale) rest
  end.

Lemma cash_sum scale xs credit :
  0 < scale -> 0 <= credit < scale ->
  cash scale credit xs = (credit + sumf xs (fun x => x)) / scale.
Proof.
  intros Hs. revert credit. induction xs as [|g xs IH]; intros credit Hc; cbn.
  - rewrite Z.add_0_r, Z.div_small by lia. reflexivity.
  - rewrite IH by (apply Z.mod_pos_bound; lia).
    pose proof (Z.div_mod (credit + g) scale ltac:(lia)) as H.
    replace (credit + (g + sumf xs (fun x => x))) with
      (((credit + g) / scale) * scale + ((credit + g) mod scale + sumf xs (fun x => x))) by nia.
    rewrite Z.div_add_l by lia. reflexivity.
Qed.

Lemma sum_map {A} (xs : list A) (f : A -> Z) :
  sumf (map f xs) (fun x => x) = sumf xs f.
Proof. induction xs; cbn; lia. Qed.

Theorem split_cash ids periods scale credit joined :
  0 < scale -> 0 <= joined < scale ->
  (forall i, In i ids -> 0 <= credit i < scale) -> sumf ids credit <= joined ->
  (forall p, In p periods -> valid ids p) ->
  sumf ids (fun i => cash scale (credit i) (map (fun p => part p i) periods))
  <= cash scale joined (map (whole ids) periods).
Proof.
  intros Hs Hj Hc Hi Hv. rewrite cash_sum, sum_map by assumption.
  eapply Z.le_trans with (m := sumf ids (fun i => (credit i + sumf periods (fun p => part p i)) / scale)).
  - apply sum_le. intros i Hin. rewrite cash_sum, sum_map by auto. reflexivity.
  - eapply Z.le_trans; [apply sum_div; exact Hs|]. apply Z.div_le_mono; [exact Hs|].
    rewrite sum_add, swap_sums. apply Z.add_le_mono; [exact Hi|].
    apply sum_le. intros p Hin. apply split_slice, Hv, Hin.
Qed.

Print Assumptions split_slice.
Print Assumptions cash_sum.
Print Assumptions split_cash.

Theorem fee_residue ids p :
  valid ids p -> sumf ids p.(stake) = p.(total) -> p.(seen) <= p.(windows) ->
  0 <= p.(budget) - sumf ids (part p).
Proof.
  intros Hv Ht Hs. pose proof (split_slice ids p Hv) as H.
  destruct Hv as [Hb [Hw [Hn _]]]. unfold whole, earned in H.
  rewrite Ht, Z.div_mul in H by lia.
  assert (budget p * seen p / windows p <= budget p).
  { rewrite <- (Z.div_mul (budget p) (windows p) ltac:(lia)) at 2.
    apply Z.div_le_mono; nia. }
  lia.
Qed.

Section FeeClose.
Variables (ids : list nat) (p : slice) (scale carry : Z).
Variables (credit : nat -> Z) (excluded : nat -> bool).

Let account i := credit i + part p i.
Let paid i := if excluded i then 0 else account i / scale.
Let kept i := if excluded i then 0 else account i mod scale.
Let lost i := if excluded i then scale * (account i / scale) + account i mod scale else 0.
Let retired := carry + (budget p - sumf ids (part p)) + sumf ids lost.

Theorem fee_close_cash :
  0 < scale ->
  scale * (sumf ids paid + retired / scale) + sumf ids kept + retired mod scale =
  budget p + sumf ids credit + carry.
Proof.
  intros Hs.
  assert (H : forall rows, scale * sumf rows paid + sumf rows kept + sumf rows lost =
    sumf rows credit + sumf rows (part p)).
  { induction rows as [|i rest IH]; [cbn; lia|].
    change (scale * (paid i + sumf rest paid) + (kept i + sumf rest kept) +
      (lost i + sumf rest lost) = credit i + sumf rest credit + (part p i + sumf rest (part p))).
    assert (Hi : scale * paid i + kept i + lost i = credit i + part p i).
    { pose proof (Z.div_mod (account i) scale ltac:(lia)).
      unfold paid, kept, lost. destruct (excluded i); unfold account in *; nia. }
    nia. }
  specialize (H ids). pose proof (Z.div_mod retired scale ltac:(lia)).
  unfold retired in *. nia.
Qed.
End FeeClose.

Print Assumptions fee_residue.
Print Assumptions fee_close_cash.