(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import ZArith Bool Lia.
Open Scope bool_scope.
Open Scope Z_scope.

Record ledger := Accounts {
  payer : Z; receiver : Z; wallet : Z; hidden : Z;
  kept : Z; reserve : Z; sent : Z; claimed : Z
}.

Definition charge amount fee burn := (0 <? amount) && (0 <=? burn) && (burn <=? fee).

Definition pay (s : ledger) nonce amount fee burn :=
  if (nonce =? sent s + 1) && (amount + fee <=? payer s) && charge amount fee burn
  then Some (Accounts (payer s - amount - fee) (receiver s + amount) (wallet s) (hidden s)
    (kept s + fee - burn) (reserve s + burn) nonce (claimed s))
  else None.

Definition redeem (s : ledger) nonce amount fee burn :=
  if (nonce =? claimed s + 1) && (amount <=? hidden s) && (fee <=? wallet s) && charge amount fee burn
  then Some (Accounts (payer s) (receiver s) (wallet s + amount - fee) (hidden s - amount)
    (kept s + fee - burn) (reserve s + burn) (sent s) nonce)
  else None.

Definition next (o : option ledger) (f : ledger -> option ledger) :=
  match o with Some s => f s | None => None end.

Definition mass s := payer s + receiver s + wallet s + hidden s + kept s + reserve s.

Theorem independent_order : forall s a x f b n y g d,
  next (pay s a x f b) (fun t => redeem t n y g d) =
  next (redeem s n y g d) (fun t => pay t a x f b).
Proof.
  intros [p r w h k v i j] a x f b n y g d.
  unfold next, pay, redeem. cbn.
  destruct ((a =? i + 1) && (x + f <=? p) && charge x f b)%bool eqn:send;
  destruct ((n =? j + 1) && (y <=? h) && (g <=? w) && charge y g d)%bool eqn:debit;
  cbn; rewrite ?send, ?debit; try reflexivity. f_equal. f_equal; lia.
Qed.

Example second_receipt :
  next (redeem (Accounts 0 0 30 25 0 0 0 4) 5 5 3 1) (fun t => redeem t 5 5 3 1) = None.
Proof. reflexivity. Qed.

Theorem once_paid : forall s t n y g d, redeem s n y g d = Some t ->
  redeem t n y g d = None /\ mass s = mass t.
Proof.
  intros [p r w h k v i j] t n y g d accepted.
  unfold redeem in accepted; cbn in accepted.
  destruct ((n =? j + 1) && (y <=? h) && (g <=? w) && charge y g d)%bool;
  inversion accepted; subst. split.
  - unfold redeem; cbn. assert ((n =? n + 1) = false) as different by (apply Z.eqb_neq; lia).
    rewrite different. reflexivity.
  - unfold mass; cbn; lia.
Qed.

Theorem ordinary_mass : forall s t a x f b, pay s a x f b = Some t -> mass s = mass t.
Proof.
  intros [p r w h k v i j] t a x f b accepted. unfold pay in accepted; cbn in accepted.
  destruct ((a =? i + 1) && (x + f <=? p) && charge x f b)%bool; inversion accepted; subst.
  unfold mass; cbn; lia.
Qed.

Definition post_credit (s : ledger) n x fee burn quoted :=
  Accounts (payer s) (receiver s) (wallet s - x - fee) quoted
    (kept s + fee - burn) (reserve s + burn) (sent s) n.

Theorem credit_after_redeem : forall s t n y g d x fee burn,
  redeem s n y g d = Some t ->
  let credit := post_credit t (n + 1) x fee burn in
  mass (credit (hidden s + x)) - mass s = y /\
  mass (credit (hidden t + x)) = mass s /\ hidden t < hidden s.
Proof.
  intros [p r w h k v i j] t n y g d x fee burn paid.
  unfold redeem in paid; cbn in paid.
  match type of paid with context [if ?guard then _ else _] => destruct guard eqn:valid end; [|discriminate].
  unfold charge in valid. repeat rewrite andb_true_iff in valid.
  destruct valid as [_ [[positive _] _]]. apply Z.ltb_lt in positive.
  inversion paid; subst. unfold post_credit, mass; cbn. repeat split; lia.
Qed.

Definition deposit (s : ledger) n x fee burn :=
  if Z.eqb n (claimed s + 1) && Z.leb (x + fee) (wallet s) && charge x fee burn
  then Some (post_credit s n x fee burn (hidden s + x))
  else None.

Definition range_value s y rest := Z.eqb (hidden s - y) rest.

Theorem debit_after_credit : forall s t u n x f b y g d,
  deposit s n x f b = Some t -> redeem t (n + 1) y g d = Some u ->
  range_value s y (hidden u) = false /\ range_value t y (hidden u) = true /\
  mass u = mass s /\ reserve u = reserve s + b + d.
Proof.
  intros [p r w h k v i j] t u n x f b y g d credit debit.
  unfold deposit in credit; cbn in credit.
  match type of credit with context [if ?test then _ else _] => destruct test eqn:valid end; [|discriminate].
  unfold charge in valid. repeat rewrite andb_true_iff in valid.
  destruct valid as [_ [[positive _] _]]. apply Z.ltb_lt in positive.
  inversion credit; subst t. unfold post_credit in *.
  unfold redeem in debit; cbn in debit.
  match type of debit with context [if ?test then _ else _] => destruct test end; [|discriminate].
  inversion debit; subst u. unfold range_value, mass; cbn.
  split; [apply Z.eqb_neq; lia|]. rewrite Z.eqb_refl. repeat split; lia.
Qed.

Definition refresh (s : ledger) n opened fee burn :=
  if (n =? claimed s + 1) && (0 <=? opened) && (0 <=? burn) && (burn <=? fee) && (fee <=? wallet s)
  then Some (Accounts (payer s) (receiver s) (wallet s - fee) opened
    (kept s + fee - burn) (reserve s + burn) (sent s) n)
  else None.

Theorem refresh_accounting : forall s t n opened fee burn,
  refresh s n opened fee burn = Some t ->
  mass t - mass s = opened - hidden s /\
  (mass t = mass s <-> opened = hidden s) /\
  reserve t = reserve s + burn /\ refresh t n opened fee burn = None.
Proof.
  intros [p r w h k v i j] t n opened fee burn paid.
  unfold refresh in paid; cbn in paid.
  match type of paid with context [if ?guard then _ else _] => destruct guard end; [|discriminate].
  inversion paid; subst t. unfold mass, refresh; cbn.
  assert ((n =? n + 1) = false) as other by (apply Z.eqb_neq; lia).
  rewrite other. cbn. repeat split; lia.
Qed.

Print Assumptions refresh_accounting.
Print Assumptions debit_after_credit.
Print Assumptions credit_after_redeem.
Print Assumptions independent_order.
Print Assumptions once_paid.
Print Assumptions ordinary_mass.