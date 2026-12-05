(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import List ZArith Ring.
Import ListNotations.
Open Scope Z_scope.

Definition inverse_mod p z v := exists k : Z, z * v - 1 = k * p.

Fixpoint distribute (prefix : Z) (scales : list Z) (seed : Z) : Z * list (Z * Z) :=
  match scales with
  | [] => (seed, [])
  | z :: rest =>
      let '(back, values) := distribute (prefix * z) rest seed in
      (back * z, (z, back * prefix) :: values)
  end.

Lemma split_inverse : forall p prefix z back,
  inverse_mod p (prefix * z) back ->
  inverse_mod p prefix (back * z) /\ inverse_mod p z (back * prefix).
Proof.
  intros p prefix z back [k H]. split; exists k; rewrite <- H; ring.
Qed.

Theorem batch_inverse : forall scales prefix seed p,
  inverse_mod p (fold_left Z.mul scales prefix) seed ->
  let '(back, values) := distribute prefix scales seed in
  inverse_mod p prefix back /\ map fst values = scales /\
  Forall (fun entry => inverse_mod p (fst entry) (snd entry)) values.
Proof.
  induction scales as [|z rest IH]; intros prefix seed p H; simpl in *.
  - repeat split; auto.
  - specialize (IH (prefix * z) seed p H).
    destruct (distribute (prefix * z) rest seed) as [back values].
    destruct IH as [I [order each]].
    apply split_inverse in I as [prev current].
    split; [exact prev|]. split.
    + simpl. now rewrite order.
    + constructor; assumption.
Qed.

Theorem rotate_product : forall p i x y,
  (p | i * i + 1) -> (p | (i * y) * (i * x) - -(x * y)).
Proof.
  intros p i x y [k H]. exists (k * x * y).
  replace ((i * y) * (i * x) - - (x * y)) with ((i * i + 1) * x * y) by ring.
  rewrite H. ring.
Qed.

Print Assumptions batch_inverse.
Print Assumptions rotate_product.