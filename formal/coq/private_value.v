(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

From Stdlib Require Import ZArith Lia List.
Import ListNotations.
Open Scope Z_scope.

Record book := Book { liquid : Z; hidden : Z; fees : Z; reserve : Z }.

Inductive movement : book -> book -> Prop :=
| deposit : forall p h c r x f b,
    0 < x -> 0 <= b <= f -> x + f <= p -> 0 <= h ->
    movement (Book p h c r) (Book (p - x - f) (h + x) (c + f - b) (r + b))
| withdraw : forall p h c r x f b,
    0 < x -> 0 <= b <= f -> x <= h -> f <= p ->
    movement (Book p h c r) (Book (p + x - f) (h - x) (c + f - b) (r + b)).

Definition worth (price : Z -> Z) (s : book) :=
  liquid s + price (hidden s) + fees s + reserve s.

Definition preserves price :=
  forall first last, movement first last -> worth price first = worth price last.

Theorem private_value : forall price, price 0 = 0 ->
  (preserves price <-> forall n, 0 <= n -> price n = n).
Proof.
  intros price empty. split.
  - intros keep n nonnegative. destruct (Z.eq_dec n 0) as [-> | positive]; [exact empty |].
    pose proof (keep _ _ (deposit (n + 1) 0 0 0 n 1 0 ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia))) as same.
    change (n + 1 + price 0 + 0 + 0 =
      n + 1 - n - 1 + price (0 + n) + (0 + 1 - 0) + (0 + 0)) in same.
    rewrite empty, Z.add_0_l in same. lia.
  - intros face first last step. destruct step; unfold worth; cbn [liquid hidden fees reserve];
      repeat rewrite face by lia; lia.
Qed.

Inductive history : book -> book -> Prop :=
| start : forall s, history s s
| next : forall s t u, movement s t -> history t u -> history s u.

Theorem history_total : forall first last, history first last ->
  worth (fun n => n) first = worth (fun n => n) last.
Proof.
  intros first last path. induction path as [s | s t u step rest equal].
  - reflexivity.
  - transitivity (worth (fun n => n) t); [|exact equal].
    exact (proj2 (private_value (fun n => n) eq_refl) (fun _ _ => eq_refl) _ _ step).
Qed.

Definition public s := liquid s + fees s.

Theorem read_reserve first last cap : history first last ->
  worth (fun n => n) first = cap ->
  cap - (public last + hidden last) = reserve last /\
  (cap - public last) - reserve last = hidden last.
Proof.
  intros path origin. pose proof (history_total first last path) as balance.
  unfold worth, public in *. lia.
Qed.

Theorem public_alone (read : Z -> Z) p r : 0 <= p -> 0 <= r ->
  exists last, movement (Book (p + 2) 0 0 r) last /\
    public last = p /\ read p <> reserve last.
Proof.
  intros cash capacity. destruct (Z.eq_dec (read p) r) as [same | other].
  - eexists. split.
    + apply (deposit (p + 2) 0 0 r 1 1 1); lia.
    + unfold public. cbn [liquid fees reserve]. lia.
  - eexists. split.
    + apply (deposit (p + 2) 0 0 r 2 0 0); lia.
    + unfold public. cbn [liquid fees reserve]. lia.
Qed.

Theorem paired_moves p h c r x y f g b d :
  0 < x -> 0 < y -> y <= h -> x + f + g <= p ->
  0 <= b <= f -> 0 <= d <= g ->
  let first := Book p h c r in
  let last := Book (p - x + y - f - g) (h + x - y) (c + f + g - b - d) (r + b + d) in
  let added := Book (p - x - f) (h + x) (c + f - b) (r + b) in
  let taken := Book (p + y - g) (h - y) (c + g - d) (r + d) in
  movement first added /\ movement added last /\
  movement first taken /\ movement taken last.
Proof.
  intros hx hy funds cash burn toll. cbv zeta.
  split; [apply deposit; lia|]. split.
  - replace (p - x + y - f - g) with (p - x - f + y - g) by lia.
    replace (c + f + g - b - d) with (c + f - b + g - d) by lia.
    apply withdraw; lia.
  - split; [apply withdraw; lia|].
    replace (p - x + y - f - g) with (p + y - g - x - f) by lia.
    replace (h + x - y) with (h - y + x) by lia.
    replace (c + f + g - b - d) with (c + g - d + f - b) by lia.
    replace (r + b + d) with (r + d + b) by lia.
    apply deposit; lia.
Qed.

Definition payout s x f b :=
  Book (liquid s + x - f) (hidden s - x) (fees s + f - b) (reserve s + b).

Lemma debit_funds s x f b : 0 < x -> 0 <= b <= f ->
  (movement s (payout s x f b) <-> x <= hidden s /\ f <= liquid s).
Proof.
  destruct s as [p h c r]. intros amount charges. unfold payout. cbn.
  split.
  - intros step. inversion step; subst; lia.
  - intros [funds cash]. apply withdraw; lia.
Qed.

Theorem receipt_spending p h c r x f g b d y :
  0 <= h -> 0 < x -> 0 < y -> 0 <= b <= f -> 0 <= d <= g -> f + g <= p ->
  let prior := Book p h c r in
  let received := Book (p - f) (h + x) (c + f - b) (r + b) in
  (~ movement prior (payout prior y g d) /\ movement received (payout received y g d)) <->
  h < y <= h + x.
Proof.
  intros funds note amount receipt debit cash. cbv zeta.
  rewrite !debit_funds by lia. cbn. lia.
Qed.

Theorem successive_debits s x y f g b d :
  0 < x -> 0 < y -> 0 <= b <= f -> 0 <= d <= g ->
  let mid := payout s x f b in
  (movement s mid /\ movement mid (payout mid y g d) <->
    x + y <= hidden s /\ f <= liquid s /\ g <= liquid s + x - f).
Proof.
  intros first second fee charge. cbv zeta.
  rewrite !debit_funds by lia. unfold payout. cbn. lia.
Qed.

Theorem public_difference h x cap field :
  0 <= h < cap -> 0 <= x < cap -> 2 * cap <= field ->
  ((h - x) mod field < cap <-> x <= h).
Proof.
  intros funds amount room. destruct (Z_le_gt_dec x h) as [enough | short].
  - rewrite Z.mod_small by lia. lia.
  - assert ((h - x) mod field = field + h - x) as wrap.
    { symmetry. apply Z.mod_unique with (q := -1); lia. }
    rewrite wrap. lia.
Qed.

Theorem debit_representative h x cap field :
  0 <= h < field -> 0 <= x < cap -> 2 * cap <= field ->
  (h - x) mod field < cap -> h = x + (h - x) mod field.
Proof.
  intros old amount room accepted. destruct (Z_le_gt_dec x h).
  - rewrite Z.mod_small by lia. lia.
  - assert ((h - x) mod field = field + h - x) as wrap.
    { symmetry. apply Z.mod_unique with (q := -1); lia. }
    rewrite wrap in accepted. lia.
Qed.

Definition output_book := list (nat * Z).

Fixpoint unclaimed (rows : output_book) : Z :=
  match rows with [] => 0 | (_, x) :: rest => x + unclaimed rest end.

Definition distinct_outputs (rows : output_book) :=
  NoDup (map fst rows) /\ Forall (fun r => 0 <= snd r) rows.

Definition prices_sends (price : output_book -> Z) :=
  forall rows id x h, distinct_outputs rows -> ~ In id (map fst rows) -> 0 <= x <= h ->
    h + price rows = h - x + price ((id, x) :: rows).

Theorem output_value price : price [] = 0 ->
  (prices_sends price <-> forall rows, distinct_outputs rows -> price rows = unclaimed rows).
Proof.
  intros empty. split.
  - intros keep rows. induction rows as [|[id x] rest ih].
    + intros _. exact empty.
    + intros [ids amounts]. inversion ids as [|i keys absent unique]; subst.
      inversion amounts as [|row rows positive later]; subst.
      assert (distinct_outputs rest) as valid by (split; assumption).
      specialize (ih valid). change (0 <= x) in positive.
      specialize (keep rest id x x valid absent ltac:(lia)). cbn. lia.
  - intros face rows id x h [ids amounts] absent enough.
    assert (distinct_outputs ((id, x) :: rows)) as added.
    { split; constructor; simpl; intuition lia. }
    rewrite (face _ added), (face rows ltac:(split; assumption)). cbn. lia.
Qed.

Theorem receive_once (before after : output_book) id x h :
  distinct_outputs (before ++ (id, x) :: after) ->
  ~ In id (map fst (before ++ after)) /\
  h + unclaimed (before ++ (id, x) :: after) = (h + x) + unclaimed (before ++ after).
Proof.
  intros [ids amounts]. split.
  - rewrite map_app in *. exact (NoDup_remove_2 _ _ _ ids).
  - clear ids amounts. induction before as [|[i n] rest ih]; cbn in *; lia.
Qed.

Theorem count_cannot_price (read : Z -> Z -> nat -> Z) cap p h :
  0 <= p -> 0 <= h -> p + h + 2 <= cap ->
  exists rows : output_book, distinct_outputs rows /\ length rows = 1%nat /\
    0 <= cap - (p + h + unclaimed rows) /\
    read p h (length rows) <> cap - (p + h + unclaimed rows).
Proof.
  intros cash funds room.
  assert (forall x, 0 <= x -> distinct_outputs [(0%nat, x)]) as single.
  { intros x pos. split; constructor; simpl; auto; constructor. }
  destruct (Z.eq_dec (read p h 1%nat) (cap - (p + h + 1))) as [same | other].
  - exists [(0%nat, 2)]. split; [apply single; lia|]. cbn. lia.
  - exists [(0%nat, 1)]. split; [apply single; lia|]. cbn. lia.
Qed.

Fixpoint first_output (ids : list nat) : nat :=
  match ids with [] => O | id :: rest => Nat.max (S id) (first_output rest) end.

Theorem output_cut ids cut :
  (first_output ids <= cut)%nat <-> forall id, In id ids -> (id < cut)%nat.
Proof.
  induction ids as [|x rest ih].
  - simpl. intuition lia.
  - change ((Nat.max (S x) (first_output rest) <= cut)%nat <->
      forall id, x = id \/ In id rest -> (id < cut)%nat).
    rewrite Nat.max_lub_iff, ih. split.
    + intros [head rest_ids] id [<- | member]; auto.
    + intros all. split; [apply all; now left|]. intros id member. apply all. now right.
Qed.

Theorem output_order left right : (forall id, In id left <-> In id right) ->
  first_output left = first_output right.
Proof.
  intros same. apply Nat.le_antisymm; apply output_cut; intros id member.
  - apply (proj1 (output_cut right _) (Nat.le_refl _) id). now apply same.
  - apply (proj1 (output_cut left _) (Nat.le_refl _) id). now apply same.
Qed.

Theorem output_successor ids :
  first_output (first_output ids :: ids) = S (first_output ids).
Proof.
  change (Nat.max (S (first_output ids)) (first_output ids) = S (first_output ids)).
  apply Nat.max_l. lia.
Qed.

Definition prior_outputs cut (rows : output_book) :=
  filter (fun row => Nat.ltb (fst row) cut) rows.

Inductive output_steps (cut : nat) : nat -> output_book -> nat -> output_book -> Prop :=
| output_stop : forall n rows, output_steps cut n rows n rows
| create_output : forall n rows x last final,
    output_steps cut (S n) ((n,x) :: rows) last final ->
    output_steps cut n rows last final
| collect_output : forall n left id x right last final, (cut <= id)%nat ->
    output_steps cut n (left ++ right) last final ->
    output_steps cut n (left ++ (id,x) :: right) last final.

Theorem output_history cut n rows last final : output_steps cut n rows last final ->
  (cut <= n)%nat -> (n <= last)%nat /\ prior_outputs cut final = prior_outputs cut rows.
Proof.
  intros path. induction path as [|n rows x last final path ih|n left id x right last final permitted path ih]; intros floor.
  - auto with arith.
  - destruct (ih ltac:(lia)) as [later history]. split; [lia|].
    rewrite history. unfold prior_outputs. cbn [filter fst]. now rewrite (proj2 (Nat.ltb_ge n cut) floor).
  - destruct (ih floor) as [later history]. split; [assumption|].
    rewrite history. unfold prior_outputs. rewrite !filter_app. cbn [filter fst].
    now rewrite (proj2 (Nat.ltb_ge id cut) permitted).
Qed.

Theorem receive_cut cut left id x right :
  prior_outputs cut (left ++ (id,x) :: right) = prior_outputs cut (left ++ right) <-> (cut <= id)%nat.
Proof.
  unfold prior_outputs. rewrite !filter_app. cbn [filter fst].
  destruct (Nat.ltb id cut) eqn:side.
  - apply Nat.ltb_lt in side. split; [|lia]. intros same.
    apply (f_equal (@length _)) in same. rewrite !length_app in same. cbn in same. lia.
  - apply Nat.ltb_ge in side. intuition.
Qed.

Print Assumptions receive_cut.
Print Assumptions output_history.
Print Assumptions output_cut.
Print Assumptions output_order.
Print Assumptions output_successor.
Print Assumptions count_cannot_price.
Print Assumptions output_value.
Print Assumptions receive_once.
Print Assumptions public_difference.
Print Assumptions debit_representative.
Print Assumptions successive_debits.
Print Assumptions receipt_spending.
Print Assumptions paired_moves.
Print Assumptions read_reserve.
Print Assumptions public_alone.
Print Assumptions private_value.
Print Assumptions history_total.