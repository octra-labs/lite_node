(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module N = Octra_node_runtime
module P = C.Tx_staging
module R = N.Node_rest_facade

let require label value = if not value then failwith label

let profile active =
  let module P = N.Consensus_profile in
  let chain_id = "octra-mainnet" and env _ = None in
  let rules = Some (Reward_journal.journal_rules active) in
  let profile = P.assigned_profile rules ~chain_id ~height:43L env |> Result.get_ok |> Option.get in
  let peer epoch = P.peer_hash ~profile ~chain_id ~epoch env in
  let apply = P.execution_reader rules env |> Result.get_ok in
  let current = peer 43 in
  if active then List.iter (fun key -> List.iter (fun value ->
    let settings name = if name = key then Some value else None in
    let other = P.assigned_profile rules ~chain_id ~height:43L settings |> Result.get_ok |> Option.get in
    let read = P.execution_reader rules settings |> Result.get_ok in
    require "assigned work differs" (P.peer_hash ~profile:other ~chain_id ~epoch:43 settings = current
      && read ~chain_id ~epoch:43 = Some current);
    require "historical work ignored" (P.compat_hash settings <> P.compat_hash env
      && P.peer_hash ~profile:other ~chain_id ~epoch:42 settings = P.compat_hash settings)) ["0"; "128"])
    ["OCTRA_FHE_MAX_PER_EPOCH"; "OCTRA_STEALTH_MAX_PER_EPOCH"];
  require "prior profile changed" (N.Text.raw_to_hex (peer 42) = "4cdd751ed8ed2684c52f001c6a4c4c9cacc3306850f7f60a6ee69ff2f8871ed9"
    && apply ~chain_id ~epoch:42 = None);
  require "mark execution and peer differ" (List.for_all (fun epoch ->
    peer epoch = current && apply ~chain_id ~epoch = Some current) [43; 44]);
  if active then begin
    require "earlier mark profile accepted"
      (N.Text.raw_to_hex current <> "2b02ac9ce6576eb73b76a25ebd91921f576dd0b9288c77c774baf203fa4bf427");
    require "assigned mark profile differs"
      (N.Text.raw_to_hex current = "e50c999f0db74132bba865b751c2c8c458a35d75384b98158c9825fed64f191d")
  end
  else require "assigned Circle profile differs"
    (N.Text.raw_to_hex current = "0ecd60a0ff3b1d51735fbbb21618285ed7d67dc7f20e5aa05726f3de9af8202e")

let heights () =
  profile false; profile true;
  let open C.Reward_roots in
  require "snapshot depth differs" (Octra_bootstrap.Root_win.width = 64);
  require "wrong reward history height" (List.map (point ~epoch:66L) [0L; 1L; 64L; 65L; 66L]
    = [Outside; Earlier 1; Earlier 64; Parent; Outside]);
  require "invalid reward height" (point ~epoch:0L 0L = Outside && point ~epoch:Int64.max_int (-1L) = Outside)

let coverage point signed =
  let point = {point with C.Head_manifest.epoch_id = 65} in
  let root = String.make 64 'a' in
  let old = signed 0L root and edge = signed 1L root and tip = signed 65L point.state_root in
  let mark tx = C.Reward_ready.decode tx.C.Transaction.message |> Result.get_ok in
  let view complete =
    let visits = ref [] in
    let read at = visits := at :: !visits; Ok (if complete || at >= 1 then Some root else None) in
    let pool tx = N.Reward_pool.mark_root ~history:read ~head:(fun () -> Some point) point (mark tx)
      |> Result.map (fun stable -> stable ()) in
    let decisions = List.map pool [old; edge; tip] in
    require "pool read beyond retained window" (!visits = [1]);
    visits := [];
    let read at = Lwt.return (read at |> Result.get_ok) in
    let prepared = C.Reward_roots.prepare ~epoch:66L ~parent:point.state_root ~read [old; edge; tip; edge] |> Lwt_main.run in
    require "execution read beyond retained window" (Result.is_ok prepared && !visits = [1]);
    decisions in
  let expected = [Error "reward ready finalized root differs"; Ok true; Ok true] in
  require "archive and retained marks differ" (view true = expected && view false = expected)

let intake ~rules ~ledger ~point ~load ~current ~prior ~other =
  let tip = ref (Some point) and calls = ref 0 and move = ref false in
  let history = ref true and visits = ref 0 in
  let read at = incr visits; if !history then Ok (Some (List.assoc at prior)) else Ok None in
  let state = load (fun () -> !tip) read in
  let chain_id = C.Rule_graph.chain_id rules in
  let at () = Option.map (fun h -> h.C.Head_manifest.epoch_id) !tip in
  let runtime = R.{swarm_ref = ref None; signing = (fun () -> C.Tx_signature.Network chain_id);
    duty = (fun () -> N.Duty_rules.read rules ~lifecycle:false (at ())); pin_duty = Test_workspace.no_duty_read;
    reward_state = (fun () -> incr calls;
      if !move && !calls = 2 then tip := Some {point with generation = point.generation + 1};
      state);
    proof_mode = C.Resource_lanes.queue_after (Some rules) ~chain_id; check_ingress = R.check_ingress rules ~head:at;
    queue_head = (fun () -> Option.map Int64.of_int (at ()));
    preverify_admit = (fun _ -> Ok ()); save_drops = (function [] -> () | _ -> failwith "unexpected pool drop");
    find_drop = (fun _ -> None); drops_by_addr = (fun _ ~limit:_ ~offset:_ -> [])} in
  let add tx = calls := 0; R.add_tx_to_staging ~relay:false ~bft_mode:true runtime ledger tx in
  let account () = Option.map (fun a -> a.C.Ledger_types.balance, a.nonce) (C.Ledger.find_opt ledger current.C.Transaction.from) in
  let before = account () in
  Fun.protect ~finally:P.clear (fun () ->
    P.clear ();
    require "different signed root accepted" (add other = Error "reward ready finalized root differs" && P.staging_size () = 0);
    history := false;
    require "missing root entered pool" (add current = Error C.Reward_roots.missing && P.staging_size () = 0);
    history := true;
    require "signed ancestor refused" (add current = Ok (C.Transaction.hash current) && P.staging_size () = 1);
    move := true;
    require "changed head acknowledged queued mark" (add current = Error "validator duty head changed" && P.staging_size () = 1);
    require "intake changed account" (before = account () && !visits >= 4))

let live ~store ~point ~rules ~reward ~parent ~closing_source ~env ~set ~good ~other =
  let module S = C.Store_irmin in
  let run = Lwt_main.run in
  let before = Option.get (run (S.get_commit_hash store)) in
  let trial env inputs refused = Test_workspace.with_dir "mark-result" (fun dir ->
    S.create_compact_store store ~expected_commit:before ~target:(Filename.concat dir "irmin_store") |> run |> Result.get_ok |> ignore;
    Recovery_case.with_stores dir (fun data copy ->
      let ledger = C.Ledger.create copy in
      let account () = let a = C.Ledger.find ledger good.C.Transaction.from in a.balance, a.nonce in
      let balance = account () and marks = run (S.get_meta copy C.Reward_ready.meta_key) in
      Fun.protect ~finally:(fun () ->
        S.abort_epoch_batch copy; C.Store_chaindata.abort_batch data; C.Ledger.abort_journal ledger |> Result.get_ok) (fun () ->
        match run (Reward_journal.apply_body ~refused ~rules ~store:copy ~ledger ~data ~reward ~parent:(Some parent)
          ~closing_source ~gate:(C.Preverify_commit.create []) ~max_fhe:1 ~ledger_root:(C.Head_manifest.ledger_state_root point)
          ~parent_root:point.state_root ~env ~set inputs) with
        | confirmed, fee, _ -> Ok (confirmed, fee, account (), run (S.get_batch_tree_hash copy), run (S.get_meta copy C.Reward_ready.meta_key))
        | exception Failure why ->
          require "missing source changed live parent" (account () = balance && run (S.get_meta copy C.Reward_ready.meta_key) = marks
            && run (S.state_hash copy) = C.Head_manifest.ledger_state_root point);
          Error why))) in
  let empty = trial env [] [] |> Result.get_ok in
  let confirmed, fee, _, root, _ = empty in
  require "empty live result differs" (confirmed = [] && Z.equal fee Z.zero && Option.is_some root);
  require "different root changed live result" (trial env [other] [other, "reward ready finalized root differs"] = Ok empty);
  let missing = {env with C.Epoch_exec.ready_state_root_at = Some (fun _ -> Lwt.return_none)} in
  require "missing root produced live receipts" (trial missing [good] [] = Error C.Reward_roots.missing)