(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Core = Octra_core

let require reason test = if not test then invalid_arg reason
let result = function Ok value -> value | Error reason -> invalid_arg reason

let opening_rules path hash signers =
  let module Release = Octra_node_runtime.Opening_release in
  let check raw = match signers with
    | None -> Release.store_rules ~sha256:hash raw
    | Some set ->
      let ( let* ) = Result.bind in
      let* trust, _ = Release.sealed ~predecessor:(`Stopped set) ~sha256:hash raw in
      Option.to_result ~none:"stopped rule plan missing" trust.rules in
  result (Octra_bootstrap.State_sync_manifest.load_limited check path)

let reward_key =
  let open Core in
  let fixed = [Reward_profile.key; Reward_payout.money_key; Reward_epoch.epoch_key;
    Reward_ready.meta_key; Reward_close.meta_key; Reward_payout.shares_key; Reward_payout.absent_key;
    Reward_payout.burn_key; Reward_fee_settle.key; Reward_epoch.pool_key; Reward_payout.surplus_key;
    Reward_payout.backing_key; "reward_assignments"; Reward_origin.output_key; Reward_fee_book.scope] in
  let indexed = [Reward_share.credit_key ""; "reward_earned:"; Reward_cut.key ""; Reward_fee_settle.credit_key "";
    "reward_assignment:"; "reward_members:"; "reward_fee_slot:"] in
  fun key -> List.mem key fixed || List.exists (fun prefix -> String.starts_with ~prefix key) indexed

let money rules chain (head : Core.Head_manifest.t) read ~balance ~metadata =
  let open Lwt.Syntax in
  match rules with
  | None ->
    metadata (fun key ->
      require "offline reward rules required" (not (reward_key key));
      Lwt.return_unit)
  | Some graph ->
    let plan = result (Option.to_result ~none:"reward windows not assigned" (Core.Rule_graph.epoch_time_activation graph)) in
    let epoch = head.epoch_id in
    require "reward windows not active" (epoch >= plan.activation_epoch
      && result (Core.Reward_profile.active rules ~chain_id:(Core.Rule_graph.chain_id graph) ~epoch));
    let row = result (Core.Store_chaindata.checked_epoch_header chain plan.anchor_epoch) in
    require "offline opening root differs" (row.id = plan.anchor_epoch && row.state_root = plan.anchor_state_root);
    let chain_id = Core.Rule_graph.chain_id graph in
    let profile = result (Octra_node_runtime.Consensus_profile.execution_reader rules (fun _ -> None)) in
    require "offline execution profile missing" (Option.is_some (profile ~chain_id ~epoch));
    let different ~stored ~expected =
      let hex = Octra_node_runtime.Text.raw_to_hex in
      Printf.sprintf "execution profile hash differs: epoch = %d stored = %s expected = %s"
        epoch (hex stored) (hex expected) in
    let* checked = Core.Epoch_exec.check_execution_read ~different ~profile ~chain_id ~epoch read in
    result checked;
    let+ checked = Core.Reward_restart.check graph ~read ~balance ~epoch ~stamp:head.ts in
    result checked

let review_window path hash skew delay =
  let module Release = Octra_node_runtime.Opening_release in
  let ( let* ) = Result.bind in
  let number value =
    if value = "" || String.length value > 39
      || not (String.for_all (function '0' .. '9' -> true | _ -> false) value)
      || String.length value > 1 && value.[0] = '0' then Error "invalid clock measurement"
    else Ok (Z.of_string value) in
  let* error_ms = number skew in
  let* delay_ms = number delay in
  let check raw =
    if Digestif.SHA256.(to_hex (digest_string raw)) <> hash then Error "opening file digest differs" else
    Release.signing_room raw ~error_ms ~delay_ms in
  Octra_bootstrap.State_sync_manifest.load_limited check path

let restart dir =
  let module N = Octra_node_runtime in
  let env = Sys.getenv_opt in
  require "restart check requires mainnet" (env "OCTRA_CHAIN_ID" = Some "octra-mainnet");
  require "restart directory differs" (env "OCTRA_DATA_DIR" = Some dir && not (Filename.is_relative dir));
  let mode = N.Consensus_mode.of_inputs ~cli_observer:false ~env_mode:(env "OCTRA_CONSENSUS_MODE") in
  ignore (result (N.Startup_process_shell.check_mainnet ~role:mode.role ~init_mode:false dir));
  let trust = result (Lazy.force N.Opening_release.assigned) in
  let inspect () =
    (match N.Wal_start.check dir with Ok () -> () | Error error -> invalid_arg error.reason);
    ignore (Core.Crypto.Wallet.for_chain ~chain_id:"octra-mainnet" (Filename.concat dir "wallet.json")) in
  match N.Opening_start.inspect_restart ~env ~dir trust inspect with
  | Some () -> ()
  | None ->
    let restart = N.Startup_store_shell.reserve_restart ~trust ~env ~lock_wait:0. dir in
    Fun.protect ~finally:(fun () -> N.Startup_store_shell.release_restart restart) inspect

let () =
  (match Array.to_list Sys.argv with
  | [_; "--key-directory"; path; hash; proof] ->
    (try
       let load f path = result (Octra_bootstrap.State_sync_manifest.load_limited f path) in
       let head = load (fun raw ->
         if Digestif.SHA256.(to_hex (digest_string raw)) <> hash then Error "wallet directory HEAD differs"
         else Ok (Core.Head_manifest.of_json raw)) path in
       let value = load (fun raw -> Ok (Lwt_main.run (Core.Store_inventory.check_key_directory ~head raw))) proof in
       let kind, keyed, removed = match value with None -> "absent", 0, 0 | Some (n, m) -> "present", n, m in
       Printf.printf "event = wallet_directory epoch = %d directory = %s references = %d removed = %d\n%!"
         head.epoch_id kind keyed removed;
       exit 0
     with exn -> Printf.eprintf "event = wallet_directory status = refused reason = %S\n%!" (Printexc.to_string exn); exit 2)
  | [_; "--opening-member"; dir; address; pubkey] ->
    (try
       require "signer directory differs" (not (Filename.is_relative dir) && Sys.getenv_opt "OCTRA_DATA_DIR" = Some dir);
       let hash, epoch, votes = Octra_node_runtime.Opening_start.inspect_member ~env:Sys.getenv_opt ~dir ~address ~pubkey in
       Printf.printf "%s %d %s\n%!" hash epoch votes; exit 0
     with error ->
       Printf.eprintf "event = opening_member status = refused reason = %S\n%!" (Printexc.to_string error); exit 2)
  | [_; "--opening-votes"; dir; path; sha256] ->
    let check raw =
      let module N = Octra_node_runtime in
      let ( let* ) = Result.bind in
      let* source = N.Opening_release.stopped ~sha256 ~head:(Core.Head_manifest.contents dir) raw in
      let* record = N.Opening_parent.first_journal source dir in
      Ok record.finalize in
    (match Octra_bootstrap.State_sync_manifest.load_limited check path with
    | Ok final ->
      Printf.printf "event = opening_votes epoch = %Ld signers = %d proposal = %s\n%!"
        final.epoch_id (List.length final.precommits) (Octra_consensus.Finality_log.hex final.proposal_id);
      exit 0
    | Error why -> Printf.eprintf "event = opening_votes status = refused reason = %S\n%!" why; exit 2
    | exception exn -> Printf.eprintf "event = opening_votes status = incomplete reason = %S\n%!" (Printexc.to_string exn); exit 2)
  | [_; "--circle-room"; path; sha256] ->
    let check = Octra_node_runtime.Opening_release.circle_room ~sha256 in
    (match Octra_bootstrap.State_sync_manifest.load_limited check path with
    | Ok (low, high) ->
      Printf.printf "event = circle_room min_fee = %s min_reserve = %s min_slots = %d peak_fee = %s peak_reserve = %s peak_slots = %d sha256 = %s\n%!"
        (Z.to_string low.fee) (Z.to_string low.reserve) low.slots (Z.to_string high.fee) (Z.to_string high.reserve) high.slots sha256;
      exit (if high.slots > 0 then 0 else 2)
    | Error why -> Printf.eprintf "event = circle_room status = refused reason = %S\n%!" why; exit 2)
  | [_; "--result-epoch"; path; hash; archive; pin; binary] ->
    (match Result_review.check path hash archive pin binary with
    | Ok (head, at) ->
      Printf.printf "event = result_schedule status = matched head = %d epoch = %d\n%!" head at;
      exit 0
    | Error why -> Printf.eprintf "event = result_schedule status = refused reason = %S\n%!" why; exit 2)
  | [_; "--window"; path; hash; skew; delay] ->
    (match review_window path hash skew delay with
    | Ok room ->
      let fits = Z.sign room > 0 in
      Printf.printf "event = reward_window status = %s room_ms = %s sha256 = %s error_ms = %s delay_ms = %s\n%!"
        (if fits then "feasible" else "no_window") (Z.to_string room) hash skew delay;
      exit (if fits then 0 else 2)
    | Error reason -> Printf.eprintf "event = reward_window status = refused reason = %S\n%!" reason; exit 2)
  | [_; "--inventory"; dir] ->
    (match Lwt_main.run (Core.Store_inventory.scan dir) with
    | counts, spans ->
      List.iter (fun (name, count) ->
        Printf.printf "event = store_inventory finding = %s count = %d\n" name count) counts;
      List.iter (fun (journal, bytes) ->
        if Z.sign bytes > 0 then
          Printf.printf "event = store_inventory journal = %s unframed_bytes = %s\n"
            journal (Z.to_string bytes)) spans;
      Printf.printf "event = store_inventory status = surveyed classes = %d readonly = true\n%!"
        (List.length counts);
      exit (if counts = [] then 0 else 2)
    | exception error ->
      Printf.eprintf "event = store_inventory status = incomplete reason = %S\n%!" (Printexc.to_string error);
      exit 2)
  | [_; "--restart"; dir] ->
    (match restart dir with
    | () -> Printf.printf "event = restart_inputs status = verified readonly = true\n%!"; exit 0
    | exception error ->
      Printf.eprintf "event = restart_inputs status = refused reason = %S\n%!" (Printexc.to_string error);
      exit 2)
  | _ -> ());
  let strict, dir, opening = match Array.to_list Sys.argv with
    | [_; dir] when not (String.starts_with ~prefix:"--" dir) -> false, dir, None
    | [_; "--strict"; dir] -> true, dir, None
    | [_; "--strict"; dir; "--opening"; path; hash] -> true, dir, Some (path, hash, None)
    | [_; "--strict"; dir; "--opening"; path; hash; "--stopped"; set] -> true, dir, Some (path, hash, Some set)
    | _ ->
      Printf.eprintf "event = usage command = check_store argument = [--strict|--restart|--inventory] data_dir | --opening-votes data_dir file sha256 | --strict data_dir --opening file sha256 [--stopped set_hash] | --key-directory HEAD HEAD_SHA256 proof | --window file sha256 error_ms delay_ms | --circle-room file sha256 | --result-epoch opening sha256 history sha256 old_binary\n%!";
      exit 1 in
  let inspect () =
    let rules = Option.map (fun (path, hash, set) -> opening_rules path hash set) opening in
    Lwt_main.run (Core.Store_inspect.check ~rules ~money:(money rules) ~strict dir) in
  match inspect () with
  | plan ->
    let action, epoch = match plan with
      | Core.Recovery_phase.Empty _ -> "empty", -1
      | Stay (head, _) -> "stay", head.epoch_id
      | Trim (head, _) -> "trim_txlog", head.epoch_id
      | Cut (head, _, _) -> "cut_to_head", head.epoch_id
      | Publish head -> "publish_head", head.epoch_id in
    let pin = match opening with None -> "" | Some (_, hash, _) -> " opening = " ^ hash in
    Printf.printf "event = store_check status = verified action = %s epoch = %d readonly = true%s%s\n%!"
      action epoch (if strict then " mode = strict" else "") pin
  | exception error ->
    Printf.eprintf "event = store_check status = refused reason = %S readonly = true\n%!"
      (Printexc.to_string error);
    exit 2