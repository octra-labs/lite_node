(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module F = K.Fee_policy
module W = K.Fee_state
module S = K.Store_irmin
module H = K.Head_record

let ok = function Ok x -> x | Error reason -> failwith reason
let need reason value = if not value then failwith reason
let run = Lwt_main.run
let z = Z.of_int
let index = String.make 64 'b'

let series ?(target = 2) ?(capacity = 4) ?(lane = K.Resource_lanes.Pvac) ?(activation = 17L) ?(chain = "price-study") () =
  let terms = F.market ~target:(z target) ~capacity:(z capacity) ~floor:(z 7) ~ceiling:(z 50) ~speed:(z 8) |> ok in
  let clock = K.Reward_time.schedule ~chain_id:chain ~origin_ms:Z.zero ~window_ms:(z 1000)
    ~grace_ms:Z.zero ~skew_ms:Z.zero ~windows:1 |> ok |> K.Reward_time.finalized_clock in
  F.series terms ~budget:32 ~lane ~clock ~activation |> ok

let market = series ()

let finish store epoch ts =
  run (S.set_meta store "last_epoch" (string_of_int epoch));
  run (S.commit_epoch_batch store "close work window");
  run (S.tag_epoch store epoch);
  let ledger = run (S.state_hash store) in
  let state_root = K.Epoch_index_commitment.folded_state_root ~ledger_state_root:ledger ~epoch_index_root:index in
  H.{schema_version; generation = epoch; epoch_id = epoch; state_root; ts; ledger_state_root = Some ledger;
    irmin_commit = None; txid_hi = 0L; txlog_seg = None; txlog_off = None; epochlog_off = None;
    commit_id = string_of_int epoch; quorum_cert_hash = None; epoch_index_hash = Some index; epoch_index_root = Some index}

let batch store action =
  run (S.begin_epoch_batch store);
  Fun.protect ~finally:(fun () -> if S.batch_open store then S.abort_epoch_batch store) action

let open_store ?(readonly = false) dir action =
  let store = run (S.open_store ~readonly (Filename.concat dir "irmin_store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> action store)

let write ?(scope = market) store parent ts work price total = batch store (fun () ->
  let apply () = run (Fee_input.stage store scope ~parent ~epoch_ts:ts work) in
  let state = ok (apply ()) in
  need "stored work price differs" (state.next_price = z price && state.work = z total);
  need "window was recorded twice" (apply () = Error "fee write parent differs");
  finish store (parent.epoch_id + 1) ts)

let inspect store head price total =
  let state = run (W.read store market head) |> ok in
  need "reopened work price differs" (state.next_price = z price && state.work = z total);
  need "child quote differs" (run (W.price store market ~parent:head) = Ok (z price))

let resume dir middle hot last = open_store dir (fun store ->
  inspect store middle 7 4; inspect store hot 8 0; inspect store last 7 1;
  List.iter (fun other -> need "other fee terms accepted" (run (W.read store other middle) = Error "stored fee window differs"))
    [series ~target:1 (); series ~chain:"other" (); series ~activation:16L ()];
  need "work from another lane accepted" (run (W.read store (series ~lane:Fhe ()) middle) = Error "fee window missing");
  let fail head why = need "other work parent accepted" (run (W.read store market head) = Error why) in
  fail {middle with state_root = last.state_root} "store snapshot root differs";
  fail {middle with epoch_index_root = Some (String.make 64 'c')} "store snapshot root differs";
  fail {middle with ledger_state_root = last.ledger_state_root} "fee parent ledger differs";
  fail {middle with ts = 1.} "stored fee window differs";
  batch store (fun () -> need "work written on another head"
    (run (Fee_input.stage store market ~parent:middle ~epoch_ts:1. 0) = Error "fee write parent differs"));
  run (S.rollback_to_epoch store middle.epoch_id) |> ok;
  run (S.set_meta store "other_value" "separate state");
  batch store (fun () -> need "work written on different ledger with same price"
    (run (Fee_input.stage store market ~parent:middle ~epoch_ts:1. 0) = Error "fee write parent differs"));
  run (S.rollback_to_epoch store middle.epoch_id) |> ok;
  let a = write store middle 1. 0 8 0 in
  let b = write store a 2. 1 7 1 in
  need "reopened fee roots differ" (a.state_root = hot.state_root && b.state_root = last.state_root);
  let missing = batch store (fun () ->
    run (S.remove_path store ["meta"; "work_price:pvac"]); finish store 21 3.) in
  need "missing work quote opened at minimum" (run (W.price store market ~parent:missing) = Error "fee window missing");
  batch store (fun () -> need "missing work window reopened at minimum"
    (run (Fee_input.stage store market ~parent:missing ~epoch_ts:4. 0) = Error "fee window missing"));
  let bad = batch store (fun () ->
    run (S.set_meta store "work_price:pvac" (String.concat " " [market.id; "22"; "4"; "07"; "0"]));
    finish store 22 4.) in
  need "other price encoding accepted" (run (W.price store market ~parent:bad) = Error "stored fee window differs");
  need "occupied work opening accepted" (run (W.price store (series ~activation:23L ()) ~parent:bad) = Error "fee window already open");
  let tree = batch store (fun () ->
    run (S.write store ["meta"; "work_price:pvac"; "other"] "keep"); finish store 23 5.) in
  need "work opening replaced a directory"
    (run (W.price store (series ~activation:24L ()) ~parent:tree) = Error "work price path is not a value"))

let step ~target ~capacity price work =
  let used = min capacity work in
  let change = price * abs (used - target) / (target * 8) in
  let next = if used > target then price + max 1 change else if used = 0 then price - max 1 change else price - change in
  min 50 (max 7 next)

let lane_windows () = Test_workspace.with_dir "lane-windows" (fun dir -> open_store dir (fun store ->
  let scope = series ~lane:Standard ~target:4 ~capacity:16 () in
  let step = step ~target:4 ~capacity:16 in
  let moves first count = Fee_input.sent ~first K.Transaction.Standard count in
  let marks = Fee_input.sent ~first:90 K.Transaction.ValidatorReady 7 in
  let record ?charged ?unpaid (parent : H.t) ts sent = batch store (fun () ->
    let demand = Fee_input.lane_demand ?charged ?unpaid scope parent sent in
    let state = run (W.stage store scope ~parent ~epoch_ts:ts demand) |> ok in
    finish store (parent.epoch_id + 1) ts, state) in
  let put ?charged ?unpaid parent ts sent price total =
    let head, (state : F.window) = record ?charged ?unpaid parent ts sent in
    need "lane price differs" (state.next_price = z price);
    need "lane load differs" (state.work = z total);
    head in
  let first = batch store (fun () -> finish store 16 0.) in
  let a = put ~charged:(moves 20 1) ~unpaid:(moves 30 1) first 0.1 (moves 1 4) 7 5 in
  let b = put a 0.5 (moves 1 4) 7 9 in
  let raised = step 7 9 in
  let c = put b 1. (moves 1 12) raised 12 in
  let peak = step raised 12 in
  need "loaded lane kept its price" (raised = 8 && peak = 10);
  let rec cool parent ts price left =
    let head = put parent ts [] price 0 in
    if price = 7 then head else begin
      need "idle lane kept its price" (left > 0 && step price 0 < price);
      cool head (ts +. 1.) (step price 0) (left - 1)
    end in
  let quiet = cool c 2. peak 50 in
  need "marks cannot show a price change" (step 7 0 = 7 && step 7 (List.length marks) > 7);
  let marked = List.fold_left (fun (parent : H.t) _ ->
    let head, (state : F.window) = record parent (parent.ts +. 1.) marks in
    need "marks moved the lane price" (state.next_price = z 7);
    head) quiet [1; 2; 3] in
  let last = put marked (marked.ts +. 1.) [] 7 0 in
  need "lane price not readable" (run (W.price store scope ~parent:last) = Ok (z 7));
  need "lane window stored under another lane" (run (W.read store (series ~target:4 ~capacity:16 ()) last) = Error "fee window missing");
  List.iter (fun lane -> batch store (fun () ->
    need "Program lane window recorded" (run (W.stage store (series ~lane ~target:4 ~capacity:16 ()) ~parent:last
      ~epoch_ts:(last.ts +. 1.) (Fee_input.lane_demand scope last [])) = Error "lane has no verification price")))
    K.Resource_lanes.[Program; Program_deploy];
  let name = "work_price:standard" in
  let missing = batch store (fun () ->
    run (S.remove_path store ["meta"; name]); finish store (last.epoch_id + 1) (last.ts +. 1.)) in
  need "missing lane window read" (run (W.price store scope ~parent:missing) = Error "fee window missing");
  let leaf price (parent : H.t) = batch store (fun () ->
    let ts = parent.ts +. 1. in
    let at = K.Reward_time.fee_slot scope.clock ~epoch_ts:ts |> ok in
    run (S.set_meta store name (String.concat " " [scope.id; string_of_int (parent.epoch_id + 1); Z.to_string at.index; price; "0"]));
    finish store (parent.epoch_id + 1) ts) in
  let exact = leaf "7" missing in
  need "exact lane window not read" (run (W.price store scope ~parent:exact) = Ok (z 7));
  need "altered lane window read" (run (W.price store scope ~parent:(leaf "07" exact)) = Error "stored fee window differs")))

let check () = Test_workspace.with_dir "fee-store" (fun dir ->
  let middle, hot, last = open_store dir (fun store ->
    let first = batch store (fun () -> finish store 16 0.) in
    need "opening work quote differs" (run (W.price store market ~parent:first) = Ok (z 7));
    need "early work quote accepted" (run (W.price store (series ~activation:18L ()) ~parent:first) = Error "work price is not active");
    need "opening quote ignored root" (run (W.price store market ~parent:{first with state_root = String.make 64 '0'})
      = Error "store snapshot root differs");
    need "work written outside epoch" (run (Fee_input.stage store market ~parent:first ~epoch_ts:0.1 0)
      = Error "fee write requires epoch batch");
    batch store (fun () ->
      let source from parent = Fee_input.sample from parent 1 in
      let other = series ~chain:"other" () in
      List.iter (fun demand -> need "work from other block accepted"
        (run (W.stage store market ~parent:first ~epoch_ts:0.1 demand) = Error "fee work belongs to another block"))
        [source other first; source market {first with epoch_id = 15}; source market {first with state_root = index}]);
    let a = write store first 0.1 2 7 2 in
    batch store (fun () ->
      need "earlier time accepted" (run (Fee_input.stage store market ~parent:a ~epoch_ts:0. 0)
        = Error "fee block time precedes parent");
      ignore (run (Fee_input.stage store market ~parent:a ~epoch_ts:0.2 9) |> ok);
      inspect store a 7 2);
    let b = write store a 0.5 2 7 4 in
    let c = write store b 1. 0 8 0 in
    b, c, write store c 2. 1 7 1) in
  let exe = Unix.realpath Sys.executable_name in
  let args = [|exe; "read-work"; dir; H.to_json middle; H.to_json hot; H.to_json last|] in
  need "work price process failed" (run (Lwt_process.exec (exe, args)) = Unix.WEXITED 0))