(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import ZArith Lia.
Open Scope Z_scope.

Definition spacing (ready : bool) : Z := if ready then 0 else 10000.

Definition wait_ms ready signed now :=
  let due := signed + spacing ready in
  if due <=? now then 0 else due - now.

Definition admits ready signed now stamp :=
  signed <= stamp /\ spacing ready <= stamp - signed /\ stamp - now <= 5000.

Lemma spacing_ge ready : 0 <= spacing ready.
Proof. destruct ready; unfold spacing; lia. Qed.

Theorem hold_left ready signed now elapsed :
  0 <= elapsed ->
  wait_ms ready signed (now + elapsed) = Z.max 0 (wait_ms ready signed now - elapsed).
Proof.
  intros. unfold wait_ms.
  destruct (signed + spacing ready <=? now + elapsed) eqn:a;
  destruct (signed + spacing ready <=? now) eqn:b;
  (apply Z.leb_le in a || apply Z.leb_gt in a);
  (apply Z.leb_le in b || apply Z.leb_gt in b); lia.
Qed.

Theorem first_local ready signed now :
  let first := now + wait_ms ready signed now in
  now <= first /\ admits ready signed first first /\
  forall t, now <= t -> admits ready signed t t -> first <= t.
Proof.
  pose proof (spacing_ge ready).
  unfold admits, wait_ms. destruct (signed + spacing ready <=? now) eqn:h;
  [apply Z.leb_le in h | apply Z.leb_gt in h]; cbn zeta; intuition lia.
Qed.

Example fast_parent :
  wait_ms true 1000 1125 = 0 /\ wait_ms false 1000 1125 = 9875 /\
  ~ admits true 1000 1125 999.
Proof. split; [reflexivity | split; [reflexivity | unfold admits; lia]]. Qed.

Print Assumptions hold_left.
Print Assumptions first_local.
Print Assumptions fast_parent.