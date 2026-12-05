(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import ZArith Ring List.
Open Scope Z_scope.

Record point := {
  xp : Z;
  yp : Z;
  zp : Z;
  tp : Z
}.

Definition add_ext d p q :=
  let a := (yp p - xp p) * (yp q - xp q) in
  let b := (yp p + xp p) * (yp q + xp q) in
  let c := tp p * tp q * (2 * d) in
  let v := 2 * zp p * zp q in
  {| xp := (b - a) * (v - c);
     yp := (v + c) * (b + a);
     zp := (v - c) * (v + c);
     tp := (b - a) * (b + a) |}.

Definition add_saved d p x y t :=
  let a := (yp p - xp p) * (y - x) in
  let b := (yp p + xp p) * (y + x) in
  let c := tp p * (t * (2 * d)) in
  let v := 2 * zp p in
  {| xp := (b - a) * (v - c);
     yp := (v + c) * (b + a);
     zp := (v - c) * (v + c);
     tp := (b - a) * (b + a) |}.

Theorem saved_exact : forall d p x y t,
  add_saved d p x y t =
  add_ext d p {| xp := x; yp := y; zp := 1; tp := t |}.
Proof.
  intros. unfold add_saved, add_ext. simpl. f_equal; ring.
Qed.

Print Assumptions saved_exact.

Record prepared := {
  minus : Z;
  plus : Z;
  product : Z
}.

Definition prepare d q :=
  {| minus := yp q - xp q;
     plus := yp q + xp q;
     product := tp q * (2 * d) |}.

Definition add_prepared p q :=
  let a := (yp p - xp p) * minus q in
  let b := (yp p + xp p) * plus q in
  let c := tp p * product q in
  let v := 2 * zp p in
  {| xp := (b - a) * (v - c);
     yp := (v + c) * (b + a);
     zp := (v - c) * (v + c);
     tp := (b - a) * (b + a) |}.

Theorem prepared_step : forall d p q,
  zp q = 1 -> add_prepared p (prepare d q) = add_ext d p q.
Proof.
  intros d p q H. unfold add_prepared, prepare, add_ext.
  simpl. rewrite H. f_equal; ring.
Qed.

Theorem prepared_sequence : forall d points p,
  Forall (fun q => zp q = 1) points ->
  fold_left add_prepared (map (prepare d) points) p =
  fold_left (add_ext d) points p.
Proof.
  intros d points. induction points as [|q rest IH]; intros p H.
  - reflexivity.
  - inversion H; subst. simpl. rewrite prepared_step by assumption.
    apply IH. assumption.
Qed.

Print Assumptions prepared_step.
Print Assumptions prepared_sequence.

Definition limbs (r a b c d e : Z) :=
  a + r * (b + r * (c + r * (d + r * e))).

Definition folded_square r a b c d e :=
  limbs r (a*a + 2*b*(19*e) + 2*c*(19*d))
          (2*a*b + 2*c*(19*e) + d*(19*d))
          (2*a*c + b*b + 2*d*(19*e))
          (2*a*d + 2*b*c + e*(19*e))
          (2*a*e + 2*b*d + c*c).

Theorem square_fold : forall r a b c d e,
  (limbs r a b c d e)^2 = folded_square r a b c d e +
    (2*b*e + 2*c*d + r*(2*c*e + d*d + r*(2*d*e + r*e*e))) * (r^5 - 19).
Proof. intros. unfold folded_square, limbs. ring. Qed.

Corollary square_residue : forall a b c d e,
  let r := 2^51 in
  (limbs r a b c d e)^2 mod (2^255-19) =
  folded_square r a b c d e mod (2^255-19).
Proof.
  intros. cbv zeta. rewrite square_fold.
  change ((2^51)^5 - 19) with (2^255-19).
  apply Z.mod_add. discriminate.
Qed.

Theorem square_word_range :
  let b := 2^52 in let radix := 2^51 in
  2*b < 2^64 /\ 19*b < 2^64 /\
  77*b*b + 2^60 < 2^128 /\ (77*b*b + 2^60)/radix < 2^60 /\
  radix + 19*((5*b*b + 2^60)/radix) < 2^64.
Proof. vm_compute. repeat split; reflexivity. Qed.

Print Assumptions square_fold.
Print Assumptions square_residue.
Print Assumptions square_word_range.