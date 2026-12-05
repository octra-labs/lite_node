(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Coq Require Import Bool List Arith Lia.
Import ListNotations.

Definition coefficient (a b : list bool) (degree : nat) : bool :=
  fold_right xorb false
    (map (fun i => nth i a false && nth (degree - i) b false) (seq 0 (S degree))).

Lemma first_bits : forall width bits i,
  i < width -> nth i (firstn width bits) false = nth i bits false.
Proof.
  induction width as [|width IH]; intros bits i H; [lia|].
  destruct bits as [|b bits]; destruct i; simpl; auto; apply IH; lia.
Qed.

Theorem low_product : forall a b width degree,
  degree < width ->
  coefficient (firstn width a) (firstn width b) degree = coefficient a b degree.
Proof.
  intros a b width degree H.
  unfold coefficient. f_equal.
  apply map_ext_in. intros i Hseq. apply in_seq in Hseq.
  rewrite !first_bits by lia. reflexivity.
Qed.

Example last_bit_needed :
  let a := repeat false 126 ++ [true] in
  coefficient a [true] 126 <> coefficient (firstn 126 a) [true] 126.
Proof. vm_compute. discriminate. Qed.