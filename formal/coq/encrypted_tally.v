(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import List ZArith Lia.
Import ListNotations.
Open Scope Z_scope.

Section Tally.
Variable cipher : Type.
Variable modulus : Z.
Variable decode : cipher -> Z.
Variable add : cipher -> cipher -> cipher.
Hypothesis modulus_positive : 0 < modulus.
Hypothesis decode_reduced : forall c, decode c mod modulus = decode c.
Hypothesis add_correct : forall a b,
  decode (add a b) = (decode a + decode b) mod modulus.

Record tally := {
  total : option cipher;
  contributions : nat
}.

Definition value (s : tally) :=
  match total s with None => 0 | Some c => decode c end.

Definition absorb (input : cipher) (s : tally) : tally :=
  {| total := Some (match total s with None => input | Some c => add c input end);
     contributions := S (contributions s) |}.

Definition step (input : option cipher) (s : tally) : tally :=
  match input with None => s | Some c => absorb c s end.

Fixpoint execute (inputs : list (option cipher)) (s : tally) : tally :=
  match inputs with [] => s | c :: rest => execute rest (step c s) end.

Fixpoint sum (inputs : list (option cipher)) : Z :=
  match inputs with
  | [] => 0
  | None :: rest => sum rest
  | Some c :: rest => decode c + sum rest
  end.

Fixpoint count (inputs : list (option cipher)) : nat :=
  match inputs with
  | [] => O
  | None :: rest => count rest
  | Some _ :: rest => S (count rest)
  end.

Lemma value_reduced : forall s, value s mod modulus = value s.
Proof.
  intros [stored n]. unfold value; simpl.
  destruct stored; [apply decode_reduced | apply Z.mod_0_l; lia].
Qed.

Lemma absorb_value : forall input s,
  value (absorb input s) = (value s + decode input) mod modulus.
Proof.
  intros input [stored n]. unfold value, absorb; simpl.
  destruct stored; simpl; [apply add_correct |].
  symmetry. apply decode_reduced.
Qed.

Theorem total_correct : forall inputs s,
  value (execute inputs s) = (value s + sum inputs) mod modulus.
Proof.
  induction inputs as [|input rest later]; intros s; simpl.
  - rewrite Z.add_0_r. symmetry. apply value_reduced.
  - destruct input; simpl; rewrite later; [|reflexivity].
    rewrite absorb_value, Z.add_mod_idemp_l by lia.
    f_equal. lia.
Qed.

Theorem count_correct : forall inputs s,
  contributions (execute inputs s) = (contributions s + count inputs)%nat.
Proof.
  induction inputs as [|input rest later]; intros s; simpl; [lia |].
  destruct input; simpl; rewrite later; simpl; lia.
Qed.

Theorem failure_unchanged : forall s, step None s = s.
Proof. reflexivity. Qed.

Theorem resumes : forall left right s,
  execute (left ++ right) s = execute right (execute left s).
Proof.
  induction left as [|input rest later]; intros right s; simpl; auto.
Qed.

End Tally.

Print Assumptions total_correct.
Print Assumptions count_correct.
Print Assumptions failure_unchanged.
Print Assumptions resumes.

Module FundedBatch.
Record payment := Pay { principal : Z; fee : Z }.
Record book := Book { public : Z; private : Z; remaining : Z }.

Definition burnt row := (fee row + 4) / 5.

Fixpoint apply rows slots s :=
  match rows, slots with
  | row :: more, S n =>
    apply more n (Book (public s - principal row - fee row + (fee row - burnt row))
      (private s + principal row) (remaining s + burnt row))
  | _, _ => s
  end.

Definition sumf (f : payment -> Z) rows := fold_right (fun row n => f row + n) 0 rows.

Theorem funded_prefix : forall rows slots s,
  let t := apply rows slots s in
  let paid := firstn slots rows in
  public t + private t + remaining t = public s + private s + remaining s /\
  private t = private s + sumf principal paid /\
  remaining t = remaining s + sumf burnt paid /\
  public t + private t = public s + private s - sumf burnt paid.
Proof.
  induction rows as [|row more ih]; intros [|n] s; cbn; try (repeat split; lia).
  specialize (ih n (Book (public s - principal row - fee row + (fee row - burnt row))
    (private s + principal row) (remaining s + burnt row))).
  cbn in ih. unfold sumf in ih. destruct ih as [mass [hidden [room supply]]]. repeat split; lia.
Qed.

Example full_deposits :
  apply (repeat (Pay 10 5001) 65) 64 (Book 8400000 600000 0) =
    Book 8335296 600640 64064.
Proof. vm_compute. reflexivity. Qed.

Fixpoint pages {A : Type} (charge : A -> payment) (space : list nat) rows s :=
  match space with
  | [] => (s, rows)
  | n :: rest => pages charge rest (skipn n rows) (apply (map charge rows) n s)
  end.

Example continued_deposits :
  pages id [64%nat; 0%nat; 1%nat] (repeat (Pay 10 5001) 65) (Book 8400000 600000 0) =
    (Book 8334285 600650 65065, []).
Proof. vm_compute. reflexivity. Qed.

Example pending_order :
  let charge (_ : nat) := Pay 10 5001 in
  pages charge [1%nat] [1%nat; 2%nat; 3%nat] (Book 30000 0 0) =
    (Book 28989 10 1001, [2%nat; 3%nat]).
Proof. vm_compute. reflexivity. Qed.

Lemma join_payments : forall n rows m s,
  apply (skipn n rows) m (apply rows n s) = apply rows (n + m) s.
Proof.
  induction n as [|n ih]; intros [|row rest] m s; cbn; try reflexivity.
  apply ih.
Qed.

Definition room := fold_right Nat.add 0%nat.

Theorem page_result : forall (A : Type) (charge : A -> payment) space rows s,
  pages charge space rows s = (apply (map charge rows) (room space) s, skipn (room space) rows).
Proof.
  intros A charge.
  induction space as [|n rest ih]; intros rows s.
  - destruct rows; reflexivity.
  - change (pages charge rest (skipn n rows) (apply (map charge rows) n s) =
      (apply (map charge rows) (n + room rest) s, skipn (n + room rest) rows)).
    rewrite ih, <- skipn_map, join_payments, skipn_skipn, (Nat.add_comm (room rest) n). reflexivity.
Qed.

End FundedBatch.
Print Assumptions FundedBatch.funded_prefix.
Print Assumptions FundedBatch.page_result.