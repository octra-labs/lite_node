(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module P = N.Consensus_proposal
module V = N.Consensus_proposal_preview_shell
module T = K.Transaction
module Pool = K.Tx_staging
module H = K.Head_manifest
module Worker = K.Circle_wasm_worker
let run = Lwt_main.run
let ok = Circle_proposal.unwrap
let require = Circle_proposal.expect

let busy action =
  let before = Worker.memory_stats () and inbox = Worker.inbox_stats () in
  let entered, start = Lwt.wait () and gate, release = Lwt.wait () in
  let input = Yojson.Safe.to_string (`Assoc [
    "action", `String "execute"; "code_b64", `String (Base64.encode_exn (Circle_proposal.callback_code ()));
    "export_name", `String "octra_update"; "request_b64", `String ""; "storage_pairs", `List [];
    "fuel_limit", `Int 20_000_000; "execution_profile", `String "standard";
    "hfhe_strict", `Bool true; "update_policy", `Bool true; "is_view", `Bool false]) in
  let held = Worker.run ~call:(fun raw ->
    let id = Yojson.Safe.Util.member "id" (Yojson.Safe.from_string raw) in
    Lwt.wakeup_later start ();
    Lwt.map (fun () -> Yojson.Safe.to_string (`Assoc ["id", id;
      "response_b64", `String (Base64.encode_exn "OCWS1\003\000\000\000\0017");
      "storage_pairs", `List []; "effort", `Int 0])) gate) input in
  Fun.protect ~finally:(fun () ->
    Lwt.wakeup_later release ();
    require "occupied session did not complete" (Result.is_ok (run held));
    require "occupied session retained memory" (Worker.memory_stats () = before && Worker.inbox_stats () = inbox))
    (fun () ->
      run (Lwt_unix.with_timeout 5. (fun () -> Lwt.choose [entered; Lwt.map (fun _ -> failwith "missing circle callback") held]));
      let working () = Lwt.is_sleeping held && (Worker.memory_stats ()).jobs > before.jobs in
      require "circle session not occupied" (working ());
      let value = action () in
      require "circle session completed before finality" (working ());
      value)

let insert ledger height txs =
  List.iter (fun tx ->
    let lookup who = Option.map (fun (row : K.Ledger_types.account) -> row.balance, row.nonce) (K.Ledger.find_opt ledger who) in
    ignore (Pool.add_smart ~lookup ~head:(Int64.of_int height) tx |> ok)) txs

let choose ?(ordinary = T.Standard) ?(parent_txs = fun _ -> None)
    graph ledger (head : H.t) (shell : V.deps) (input : P.build_preview_request) =
  let height = head.epoch_id + 1 and base = Int64.of_int head.epoch_id in
  let saved = ref None in
  let objects ?(circles = true) () =
    Pool.ready_epoch_txs ~capacity:Pool.max_ou ~confirmed_nonce:(fun who ->
      Option.map (fun (row : K.Ledger_types.account) -> row.nonce) (K.Ledger.find_opt ledger who))
      ~accept:(fun tx -> Result.is_ok (Pool.Preview.send (Ready (Some base, T.hash tx))))
    |> (if circles then Fun.id else N.Circle_refill.without) in
  let deps = P.{current = (fun () -> true); start_height = (fun _ -> Lwt.return_unit);
    current_epoch = (fun () -> height); state_attested = (fun () -> true); quarantine_active = (fun () -> false);
    quarantine_reason = (fun () -> ""); read_prev_ledger_root = (fun () -> Lwt.return_some (H.ledger_state_root head));
    cached_head = (fun () -> Some head); current_round = (fun () -> 0);
    parent_commit = (fun ~epoch_id -> require "offered epoch differs" (epoch_id = input.epoch_id); Ok input.parent_commit);
    parent_txs; frozen_bundle = (fun _ -> None);
    publish_bundle = (fun block ->
      require "offered input hashes differ" (block.tx_hashes = List.map T.hash block.txs);
      saved := Some (block.txs, block.receipts_json); Ok ());
    staging_txs = objects; evict_preview = (fun ?epoch:_ _ -> failwith "funded input evicted");
    hold_preview = (fun ~epoch tx -> Pool.Preview.send (Hold {head = base; epoch; hash = T.hash tx}) |> ok);
    admits_tx = K.Tx_envelope.permits_tx ~rules:graph ~chain_id:shell.chain_id ~epoch:input.epoch_id;
    build_preverify_once = (fun ~state_root:_ ~tx_hashes txs ->
      require "ordinary precheck input differs" (List.map T.hash txs = tx_hashes && List.for_all (fun tx -> tx.T.op_type = ordinary) txs);
      K.Preverify_worker.run_many ~registered:true ~keyed:true ~strict:true ~field_policy:K.Private_ledger.Unique_fields ~ledger txs);
    staging_total = Pool.staging_size; proposer = (fun () -> input.proposer); validator_pubkeys = (fun _ -> input.validator_pubkeys);
    preview = V.run shell ~catch_exn:true; prev_eic_root = (fun () -> Option.get head.epoch_index_root);
    next_txid = (fun () -> Int64.succ head.txid_hi); head_txid_hi = (fun () -> Some head.txid_hi);
    set_proposal = (fun _ _ -> ()); freeze = (fun _ _ -> ()); now = (fun () -> input.epoch_ts); previous_epoch_ts = (fun _ -> Some head.ts)} in
  let limits = N.Startup_runtime_limits.proposal_limits {int_value = N.Env.int_value; opt = Sys.getenv_opt} ~default_max_ou:Pool.max_ou_per_epoch in
  let result = run (P.make_proposal ~rules:graph ~prepare:(V.prepare shell ~catch_exn:true) deps ~chain_id:shell.chain_id
    ~root_to_raw32:N.Consensus_epoch_apply_guard.raw32_of_pre_root ~limits ~epoch_id:input.epoch_id) in
  match result, !saved with
  | Some row, Some (txs, body) -> row.header, txs, body
  | _ -> failwith "funded proposal missing"