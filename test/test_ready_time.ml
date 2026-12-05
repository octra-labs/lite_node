(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module T = Octra_consensus.Epoch_time
module P = Octra_consensus.C_epoch_time_policy
module Pace = Octra_consensus.C_pace

let require label value = if not value then failwith label

let test_ready () =
  let previous = Some 100_000L in
  List.iter (fun kind ->
    List.iter (fun entry ->
      require "fast epoch rejected"
        (Result.is_ok (T.check_proposal ~rule:T.Ready ~kind ~now:entry ~previous ~entry)))
      [100.; 100.001; 100.5; 101.; 1000.];
    List.iter (fun entry ->
      require "invalid fast timestamp accepted"
        (Result.is_error (T.check_proposal ~rule:T.Ready ~kind ~now:100. ~previous ~entry)))
      [99.999; 105.001; nan; infinity; neg_infinity; -1.];
    require "fast initial drift accepted"
      (Result.is_error (T.check_proposal ~rule:T.Ready ~kind ~now:100. ~previous:None ~entry:401.)))
    [T.Fresh; T.Reproposal];
  require "old interval changed"
    (Result.is_error (T.check_proposal ~rule:T.Uniform ~kind:T.Fresh
      ~now:100.001 ~previous ~entry:100.001));
  require "ready clock did not open" (T.delay_ms ~rule:T.Ready ~now:100.001 ~previous:100. = 0L);
  require "future parent ignored" (T.delay_ms ~rule:T.Ready ~now:100. ~previous:102. = 2000L);
  require "invalid clock opened" (T.delay_ms ~rule:T.Ready ~now:nan ~previous:100. > 0L)

let test_activation () =
  let activation = Some P.{anchor_epoch = 99; anchor_state_root = String.make 64 'a';
    activation_epoch = 100} in
  let select = P.select ~chain_id:"octra-mainnet" ~activation in
  require "early ready rule" (select ~epoch_id:99L = T.Historical);
  require "ready rule missing" (select ~epoch_id:100L = T.Ready);
  require "ready rule lost" (select ~epoch_id:101L = T.Ready);
  require "future ready cadence ignored" (select ~epoch_id:Int64.max_int = T.Ready);
  require "mainnet activated" (P.rule_for_epoch ~chain_id:"octra-mainnet"
    ~epoch_id:Int64.max_int = T.Historical);
  require "devnet changed to ready" (P.select ~chain_id:"octra-devnet-9871-cluster"
    ~activation ~epoch_id:100L = T.Uniform)

let test_pace () =
  let make rule = Pace.make ~height:100L ~generation:5 ~now:1_000_000_000L
    ~started:999_000_000L ~interval:(Int64.mul (T.minimum_ms rule) 1_000_000L)
    ~delay:(Int64.mul (T.delay_ms ~rule ~now:100.001 ~previous:100.) 1_000_000L) in
  require "ready epoch waited for slot" (make T.Ready = None);
  let slow = make T.Uniform in
  require "old epoch lost pacing" (Option.is_some slow);
  require "wrong height kept timer" (Pace.remaining slow ~height:101L ~generation:5 ~now:1_000_000_000L = 0L);
  require "wrong generation kept timer" (Pace.remaining slow ~height:100L ~generation:6 ~now:1_000_000_000L = 0L)

let () =
  test_ready ();
  test_activation ();
  test_pace ();
  print_endline "event = test name = ready_time status = passed"