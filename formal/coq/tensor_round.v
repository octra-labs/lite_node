(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import ZArith Lia.
Open Scope Z_scope.

Definition scale : Z := 16777216.
Definition half : Z := 8388608.
Definition word (x : Z) := -2147483648 <= x <= 2147483647.
Definition cpu p := Z.sgn p * ((Z.abs p + half) / scale).
Definition device p :=
  let q := Z.shiftr ((if p <? 0 then -p else p) + half) 24 in
  if p <? 0 then -q else q.

Theorem product_fits x y : word x -> word y ->
  Z.abs (x * y) + half < 9223372036854775808.
Proof.
  unfold word, half. intros Hx Hy. rewrite Z.abs_mul.
  assert (Ax : Z.abs x <= 2147483648) by (apply Z.abs_le; lia).
  assert (Ay : Z.abs y <= 2147483648) by (apply Z.abs_le; lia).
  pose proof (Z.mul_le_mono_nonneg _ _ _ _ (Z.abs_nonneg x) Ax (Z.abs_nonneg y) Ay).
  lia.
Qed.

Theorem device_matches p : device p = cpu p.
Proof.
  unfold device, cpu, scale. destruct (p <? 0) eqn:E.
  - apply Z.ltb_lt in E. rewrite Z.shiftr_div_pow2 by lia.
    change (2 ^ 24) with 16777216. rewrite Z.abs_neq, Z.sgn_neg by lia. ring.
  - apply Z.ltb_ge in E. rewrite Z.shiftr_div_pow2 by lia.
    change (2 ^ 24) with 16777216.
    destruct (Z.eq_dec p 0) as [->|H]; [reflexivity|].
    rewrite Z.abs_eq, Z.sgn_pos by lia. ring.
Qed.

Theorem half_away k : 0 <= k ->
  device (k * scale + half) = k + 1 /\ device (-(k * scale + half)) = -(k + 1).
Proof.
  intros H. rewrite !device_matches. unfold cpu, scale, half.
  rewrite Z.sgn_pos, Z.sgn_neg, Z.abs_eq, Z.abs_neq by lia.
  rewrite Z.opp_involutive.
  replace (k * 16777216 + 8388608 + 8388608) with ((k + 1) * 16777216) by ring.
  rewrite Z.div_mul by lia. lia.
Qed.

Print Assumptions product_fits.
Print Assumptions device_matches.
Print Assumptions half_away.