(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module G = K.Rule_graph
module F = K.Fee_policy
module W = K.Fee_state
module B = K.Fee_opening
module S = K.Store_irmin
module H = K.Head_record
module T = K.Transaction
module X = K.Epoch_exec
module L = K.Ledger
module J = Yojson.Safe
module N = Octra_node_runtime
module Case = Fee_store_case

let run = Lwt_main.run
let ok = Case.ok
let need = Case.need
let z = Z.of_int

let proof = 2, 4, 8, 7, 50
let lift = 2, 4, 8, 9, 50
let narrow = 2, 4, 8, 6, 7
let flat = 4, 16, 8, 1000, 100000

let lane name (target, capacity, speed, floor, ceiling) ops =
  let text values = `List (List.map (fun value -> `String (string_of_int value)) values) in
  `List [`String name; text [target; capacity; speed; floor; ceiling];
    `List (List.map (fun (op, cost) -> `List [`String op; `String (string_of_int cost)]) ops)]

let duties = ["compute_return", 1000; "standard", 1200; "validator_bond", 1000; "validator_evidence", 1000;
  "validator_exit", 1000; "validator_ready", 1000; "validator_set_update", 1000; "validator_withdraw", 1000]

let cells = ["circle_balance_cell_put", 23; "circle_register_cell_put", 11000; "key_switch", 19; "recrypt", 29]

let claims claim = ["claim", claim; "decrypt", 1100; "encrypt", 1300; "private", 2300; "stealth", 2500]

let prices = J.to_string (`List [lane "standard" flat duties; lane "circle_compute" lift ["circle_call", 33];
  lane "pvac" proof (claims 18); lane "fhe" narrow cells])

let step (target, capacity, speed, floor, ceiling) price work =
  let used = min capacity work in
  let change = price * abs (used - target) / (target * speed) in
  let next = if used > target then price + max 1 change else if used = 0 then price - max 1 change else price - change in
  min ceiling (max floor next)

let clamp (_, _, _, floor, ceiling) price = min ceiling (max floor price)

let base (_, _, _, floor, _) = floor

let payer = (Fee_input.offer T.Standard 0).from

let send nonce ou = Fee_input.offer ~nonce T.Standard ou

let stamp clock k =
  let start = K.Reward_time.opening_ms clock (z k) and next = K.Reward_time.opening_ms clock (z (k + 1)) in
  Z.to_float (Z.add start (Z.div (Z.sub next start) (z 4))) /. 1000.

let leaves store = List.map (fun name -> run (S.get_meta store ("work_price:" ^ name))) ["standard"; "circle_compute"; "pvac"; "fhe"]

let windows store graph (head : H.t) =
  let book = B.at graph ~epoch:head.epoch_id |> ok |> Option.get in
  List.map (fun (series : F.series) ->
    let row = run (W.read store series head) |> ok in
    K.Resource_lanes.to_string series.lane, (Z.to_int row.at.index, Z.to_int row.work, Z.to_int row.next_price)) (B.lanes book)

let open_lanes store opening clock height =
  let book = B.read opening |> ok |> Option.get in
  Case.batch store (fun () ->
    let ledger = L.create store in
    ok (L.add_account ledger payer (z 1_000_000));
    run (L.flush_dirty_lwt ledger);
    let at = K.Reward_time.fee_slot clock ~epoch_ts:(stamp clock 0) |> ok in
    List.iter (fun (series : F.series) ->
      let work = if series.lane = K.Resource_lanes.Circle_compute then 0 else 4 in
      let state = F.open_window series ~height:(Int64.of_int height) ~at ~work:(z work) |> ok in
      run (S.set_meta store ("work_price:" ^ K.Resource_lanes.to_string series.lane) (F.encode state))) (B.lanes book);
    Case.finish store height (stamp clock 0))

let execution store graph (parent : H.t) txs =
  run (W.execution store ~rules:(Some graph) ~chain_id:(G.chain_id graph) ~epoch:(Int64.of_int (parent.epoch_id + 1))
    ~root:parent.state_root ~head:(fun () -> Some parent) (List.map (fun tx -> T.Exact tx) txs))

let body store graph (parent : H.t) ts txs =
  let block = execution store graph parent txs |> ok |> Option.get in
  let ledger = L.create store in
  let backend = {(X.make_live_backend store ledger) with X.prices = Some block} in
  let height = parent.epoch_id + 1 in
  let env = X.{chain_id = G.chain_id graph; epoch_id = height; proposer_addr = payer; validator_addrs = [];
    validator_pubkeys = []; prev_state_root = parent.state_root; epoch_ts = ts; ready_state_root_at = None; ready_max_lag = 0} in
  let paid = List.map (fun tx -> tx, run (X.process_standard_tx ~backend ~env tx) |> Result.map_error snd |> ok) txs in
  run (W.close store block ~rules:graph ~epoch_ts:ts ~paid []) |> ok;
  run (L.flush_dirty_lwt ledger);
  run (S.set_meta store "last_epoch" (string_of_int height));
  List.map (fun (_, fee) -> Z.to_int fee) paid, run (S.get_batch_tree_hash store) |> Option.get

let preview store graph parent ts txs = Case.batch store (fun () -> body store graph parent ts txs)

let apply store graph (parent : H.t) ts txs = Case.batch store (fun () ->
  let fees, root = body store graph parent ts txs in
  let head = Case.finish store (parent.epoch_id + 1) ts in
  need "applied root differs from its batch" (head.ledger_state_root = Some root);
  head, fees)

let block store graph parent ts txs =
  let author = preview store graph parent ts txs in
  let (head : H.t), fees = apply store graph parent ts txs in
  need ("author root differs at " ^ string_of_int head.epoch_id) (author = (fees, Option.get head.ledger_state_root));
  head, fees

let balance store = run (S.get_balance store payer) |> Z.to_int

let quotes store graph (parent : H.t) =
  let book = B.at graph ~epoch:(parent.epoch_id + 1) |> ok |> Option.get in
  List.map (fun (tariff : F.tariff) ->
    let price = run (W.price ~book store tariff.priced ~parent) |> ok in
    K.Resource_lanes.to_string tariff.priced.lane, Z.to_int price) book.tariffs

let required graph height op =
  let tx = {(send 1 0) with op_type = op} in
  let at = Some (graph, Int64.of_int height) in
  Z.to_int (B.least_at at tx |> ok), Z.to_int (B.limit_at at tx |> ok)

let refused store graph opening (head : H.t) tx =
  let at = Some (graph, Int64.of_int (head.epoch_id + 1)) in
  let held = B.read opening |> ok in
  let pin = run (W.pin store held ~head:(fun () -> Some head) ~at tx) |> Result.map Option.is_none in
  let submit = N.Node_rest_facade.check_ingress graph ~head:(fun () -> Some head.epoch_id) [tx] |> Result.map ignore in
  pin, submit

let rpc graph store (head : H.t) op =
  let prior _ = Lwt.return_ok (`String "prior") in
  let read = N.Fee_read_rpc.create ~rules:graph ~chain_id:(G.chain_id graph) store ~head:(fun () -> Some head) ~prior |> ok in
  match run (read (`List [`String op])) with
  | Ok (`Assoc fields) -> List.assoc_opt "minimum" fields
  | Ok other -> Some other
  | Error _ -> None

let claim store =
  let nonce = (L.find (L.create store) payer).nonce in
  {(send (nonce + 1) 100) with op_type = T.ClaimOp; amount = Z.zero}

let paid store block tx =
  let ledger = L.create store in
  let backend = {(X.make_overlay_backend store ledger (L.Overlay.create ledger)) with X.prices = Some block} in
  Z.to_int (X.pay ~backend tx |> ok)

let charged quote fee = quote = Some (`String (string_of_int fee))

let imports dir graph clock first =
  let path = Filename.concat dir "import" in
  Unix.mkdir path 0o700;
  Case.open_store path (fun store ->
    ignore (Case.batch store (fun () -> Case.finish store (first - 1) (stamp clock 0)));
    need "empty opening state refused" (run (W.check_import store graph) = Ok ());
    ignore (Case.batch store (fun () ->
      run (S.set_meta store "work_price:standard" "0");
      Case.finish store first (stamp clock 0)));
    need "opening state with a window of a later lane accepted" (run (W.check_import store graph) = Error "fee window already open"))

let slot_zero ~snapshot ~opening ~graph clock first =
  let stamps = List.map (stamp clock) [0; 0; 1] in
  need "slot zero clock differs" (List.map (fun ts -> Z.to_int (K.Reward_time.fee_slot clock ~epoch_ts:ts |> ok).index) stamps = [0; 0; 1]);
  let busy = List.init 6 (fun i -> send (i + 2) 1300) in
  Test_workspace.with_dir "price-slot-zero" (fun dir -> Case.open_store dir (fun store ->
    let start = open_lanes store opening clock first in
    let before, fees = block store graph start (List.nth stamps 0) [send 1 1300] in
    need "slot zero charge before the change differs" (fees = [1300]);
    need "slot zero windows before the change differ" (windows store graph before
      = ["circle_compute", (0, 0, 7); "pvac", (0, 4, 7); "fhe", (0, 4, 7)]);
    let changed, fees = block store graph before (List.nth stamps 1) busy in
    need "slot zero charges at the change differ" (fees = List.map (fun _ -> 1200) busy);
    need "slot zero windows at the change differ" (windows store graph changed
      = ["standard", (0, 6, 1000); "circle_compute", (0, 0, base lift); "pvac", (0, 4, base proof); "fhe", (0, 4, base narrow)]);
    need "slot zero snapshot at the change refused" (snapshot store graph changed.epoch_id (List.nth stamps 1) = Ok ());
    let after, fees = block store graph changed (List.nth stamps 2) [send 8 6000] in
    need "slot zero charge after the change differs" (fees = [1200]);
    need "slot zero windows after the change differ" (windows store graph after
      = ["standard", (1, 1, step flat 1000 6); "circle_compute", (1, 0, step lift (base lift) 0);
        "pvac", (1, 0, step proof (base proof) 4); "fhe", (1, 0, step narrow (base narrow) 4)]);
    need "slot zero snapshot after the change refused" (snapshot store graph after.epoch_id (List.nth stamps 2) = Ok ())))

let copy store dir name height =
  let path = Filename.concat dir name in
  Unix.mkdir path 0o700;
  let expected_commit = run (S.get_commit_hash store) |> Option.get in
  ignore (run (S.create_compact_store store ~expected_commit ~target:(Filename.concat path "irmin_store")) |> ok);
  Case.open_store path (fun copy -> run (S.tag_epoch copy height));
  path

let check ~snapshot ~opening ~graph ~height:x =
  let clock = (K.Reward_profile.decode ~chain_id:(G.chain_id graph) (Option.get (G.opening_profile graph)) |> ok).context.clock in
  let parent_book = B.at graph ~epoch:(x - 1) |> ok |> Option.get and next_book = B.at graph ~epoch:x |> ok |> Option.get in
  let held = B.hold graph |> ok |> Option.get in
  let first = parent_book.plan.activation_epoch in
  let stamps = List.map (stamp clock) [1; 1; 2; 2] in
  need "test clock slots differ" (x = first + 2
    && List.map (fun ts -> Z.to_int (K.Reward_time.fee_slot clock ~epoch_ts:ts |> ok).index) stamps = [1; 1; 2; 2]);
  need "book before the change differs from the opening" (Some parent_book = (B.read opening |> ok) && not (B.full parent_book));
  need "book from the change differs" (B.full next_book && next_book.start = x
    && List.map (fun (s : F.series) -> K.Resource_lanes.to_string s.lane, Int64.to_int s.activation) (B.lanes next_book)
      = ["standard", x; "circle_compute", first; "pvac", first; "fhe", first]
    && B.at graph ~epoch:(x + 1) = Ok (Some next_book) && B.at ~book:parent_book graph ~epoch:x = Ok (Some next_book));
  need "held book lost the change" (held.next = Some next_book && B.at ~book:held graph ~epoch:(x - 1) = Ok (Some parent_book)
    && B.at ~book:held graph ~epoch:(x + 1) = Ok (Some next_book));
  need "operator table decision differs" (B.full_at ~book:held graph None = Ok false
    && B.full_at ~book:held graph (Some (first - 1)) = Ok false && B.full_at ~book:held graph (Some (x - 1)) = Ok false
    && B.full_at ~book:held graph (Some x) = Ok true && B.full_at ~book:held graph (Some (x + 1)) = Ok true);
  need "table view read as an opening" (B.read (G.stored_table graph ~epoch:x |> ok) = Error "table view is not an opening");
  need "table view mark differs" (G.table_view (G.stored_table graph ~epoch:x |> ok) && not (G.table_view graph)
    && not (G.table_view opening) && B.read (G.stored_table opening ~epoch:x |> ok) = Ok (Some parent_book));
  let view = G.stored_table graph ~epoch:(x - 1) |> ok in
  let denied result = result = Error "table view is not an opening" in
  need "table view chose a book" (G.table_view view && List.for_all (fun book -> denied (B.at ?book view ~epoch:x)) [None; Some parent_book; Some held]
    && not (B.current parent_book view ~epoch:x) && not (B.current held view ~epoch:x)
    && denied (B.hold view) && denied (B.full_at ~book:held view (Some x))
    && denied (B.least_at ~book:held (Some (view, Int64.of_int x)) (send 2 1000))
    && B.assigned ~book:held (Some (view, Int64.of_int x)) T.Standard);
  need "full graph lost the change book" (B.at ~book:held graph ~epoch:x = Ok (Some next_book)
    && B.current next_book graph ~epoch:x && not (B.current parent_book graph ~epoch:x)
    && B.at (G.stored_table opening ~epoch:x |> ok) ~epoch:x = Ok (Some parent_book));
  need "quotes before the change differ" (required graph (x - 1) T.Standard = (1000, 1000) && required graph (x - 1) T.ClaimOp = (3000, 3000));
  need "quotes from the change differ" (required graph x T.Standard = (1200, 1200 + 100000 - 1000)
    && required graph x T.ClaimOp = (18, 18 + 50 - 7) && required graph (x + 1) T.Standard = (1200, 100200));
  let low = send 2 1000 and short = "verification fee is insufficient" in
  let busy = List.init 6 (fun i -> send (i + 2) 1300) in
  let path = [List.nth stamps 0, [send 1 1300]; List.nth stamps 1, busy; List.nth stamps 2, [send 8 (5 * 1200)];
    List.nth stamps 3, [send 9 1262]] in
  let parent_price = step proof 7 4 in
  let carried = clamp proof parent_price and narrowed = clamp narrow parent_price and lifted = clamp lift (step proof 7 0) in
  let raised = step flat 1000 6 in
  need "model prices differ" (parent_price = 8 && carried = 8 && narrowed = 7 && lifted = 9 && raised = 1062);
  Test_workspace.with_dir "price-switch" (fun dir ->
    let live = Filename.concat dir "live" and replay = Filename.concat dir "replay" in
    List.iter (fun path -> Unix.mkdir path 0o700) [live; replay];
    let start = Case.open_store live (fun store -> open_lanes store opening clock first) in
    need "replay opening differs" (Case.open_store replay (fun store -> open_lanes store opening clock first) = start);
    let heads, early, late, kept = Case.open_store live (fun store ->
      need "first windows differ" (windows store graph start = ["circle_compute", (0, 0, 7); "pvac", (0, 4, 7); "fhe", (0, 4, 7)]);
      need "transfer at the constant refused before the change" (refused store graph opening start low = (Ok true, Ok ()));
      need "quotes before the change differ" (rpc graph store start "standard" = Some (`String "prior")
        && rpc graph store start "claim" = Some (`String "17"));
      let ts, txs = List.nth path 0 in
      let before, fees = block store graph start ts txs in
      need "signed charge before the change differs" (fees = [1300] && balance store = 1_000_000 - 1300);
      need "windows before the change differ" (windows store graph before
        = ["circle_compute", (1, 0, step proof 7 0); "pvac", (1, 0, parent_price); "fhe", (1, 0, parent_price)]);
      need "snapshot before the change refused" (snapshot store graph before.epoch_id ts = Ok ());
      let early = copy store dir "before" before.epoch_id in
      need "carried prices differ" (quotes store graph before = ["standard", 1000; "circle_compute", lifted; "pvac", carried; "fhe", narrowed]);
      need "quotes for the change differ" (rpc graph store before "standard" = Some (`String "1200")
        && rpc graph store before "claim" = Some (`String (string_of_int (18 + carried - 7))));
      need "transfer under the new floor passed the pool" (refused store graph opening before low = (Error short, Error short));
      let offered = execution store graph before (low :: busy) |> Result.map ignore in
      need ("block with a transfer under the new floor gave " ^ Result.fold ~ok:(fun () -> "ok") ~error:Fun.id offered) (offered = Error short);
      let chosen_book = B.child ~book:held graph before |> ok in
      let fees_at = run (W.block store chosen_book ~parent:before) |> ok in
      let claim_x = paid store fees_at (claim store) in
      let quoted_x = rpc graph store before "standard" and claimed_x = rpc graph store before "claim" in
      let chosen, left = List.partition (fun tx -> Result.is_ok (W.due (Some fees_at) tx)) (low :: busy) in
      need "author kept a transfer under the new floor" (left = [low] && chosen = busy && W.due (Some fees_at) low = Error short);
      need "author book differs from the change" (chosen_book = next_book);
      let ts, _ = List.nth path 1 in
      let changed, fees = block store graph before ts chosen in
      need "minimum at X - 1 differs from the charge of block X" (charged quoted_x (List.hd fees) && charged claimed_x claim_x);
      need "charges at the change differ" (fees = List.map (fun _ -> 1200) busy && balance store = 1_000_000 - 1300 - 6 * 1200);
      need "windows at the change differ" (windows store graph changed
        = ["standard", (1, 6, 1000); "circle_compute", (1, 0, lifted); "pvac", (1, 0, carried); "fhe", (1, 0, narrowed)]);
      need "snapshot at the change refused" (snapshot store graph changed.epoch_id ts = Ok ());
      need "quotes after the change differ" (quotes store graph changed = ["standard", 1000; "circle_compute", lifted; "pvac", carried; "fhe", narrowed]);
      let fees_next = run (W.block store (B.child ~book:held graph changed |> ok) ~parent:changed) |> ok in
      let claim_next = paid store fees_next (claim store) in
      let quoted_next = rpc graph store changed "standard" and claimed_next = rpc graph store changed "claim" in
      let ts, txs = List.nth path 2 in
      let after, fees = block store graph changed ts txs in
      need "minimum at X differs from the charge of block X + 1" (charged quoted_next (List.hd fees) && charged claimed_next claim_next);
      need "charge after the change differs" (fees = [1200] && balance store = 1_000_000 - 1300 - 7 * 1200);
      need "windows after the change differ" (windows store graph after
        = ["standard", (2, 1, raised); "circle_compute", (2, 0, step lift lifted 0); "pvac", (2, 0, step proof carried 0); "fhe", (2, 0, step narrow narrowed 0)]);
      need "snapshot after the change refused" (snapshot store graph after.epoch_id ts = Ok ());
      need "raised quote differs" (quotes store graph after = ["standard", raised; "circle_compute", 9; "pvac", 7; "fhe", 6]);
      let late = copy store dir "after" after.epoch_id in
      let ts, txs = List.nth path 3 in
      let last, fees = block store graph after ts txs in
      need "raised charge differs" (fees = [1200 + raised - 1000] && balance store = 1_000_000 - 1300 - 7 * 1200 - 1262);
      [before; changed; after; last], early, late, leaves store) in
    let same live_head (head : H.t) store =
      need ("cold root differs at " ^ string_of_int head.epoch_id) (head.state_root = live_head.H.state_root
        && windows store graph head = Case.open_store live (fun origin -> windows origin graph live_head)) in
    let cold dir parent steps = List.fold_left (fun (parent : H.t) ((ts, txs), expected) ->
      let head, _ = Case.open_store dir (fun store -> apply store graph parent ts txs) in
      Case.open_store dir (same expected head);
      head) parent steps in
    let steps = List.combine path heads in
    ignore (cold replay start steps);
    let before = List.nth heads 0 and after = List.nth heads 2 in
    Case.open_store early (fun store -> need "import before the change refused" (snapshot store graph before.epoch_id before.ts = Ok ()));
    ignore (cold early before (List.tl steps));
    Case.open_store late (fun store -> need "import after the change refused" (snapshot store graph after.epoch_id after.ts = Ok ()));
    Case.open_store late (same after after);
    ignore (cold late after [List.nth steps 3]);
    List.iter (fun path -> Case.open_store path (fun store -> need "stored windows differ" (leaves store = kept))) [replay; early; late];
    imports dir graph clock first);
  slot_zero ~snapshot ~opening ~graph clock first;
  Printf.printf "event = price_switch change = %d signed = 1300 floor = 1200 raised = %d claim = %d pvac = %d fhe = %d circle = %d minimum = charged slot_zero = passed cold = passed imports = 2\n%!"
    x raised (18 + carried - 7) carried narrowed lifted