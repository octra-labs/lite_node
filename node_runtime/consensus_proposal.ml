(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Transaction = Octra_core.Transaction
module String_map = Map.Make (String)
module Fees = Octra_core.Fee_state

type limits = Proposal_budget.limits = {
  max_txs : int;
  max_bytes : int;
  max_ou : Z.t;
}

type totals = Proposal_budget.totals = {
  count : int;
  bytes : int;
  ou : Z.t;
}

type capped = {
  txs : Transaction.t list;
  skipped : int;
  totals : totals;
}

type verified_bundle = {
  txs : Transaction.t list;
  inputs : Transaction.t list;
  receipts_json : string list;
  rejections : Octra_core.Tx_outcome.rejection list;
  preverify : Octra_core.Preverify_commit.t;
}

type local_preverify_bundle = {
  batch : Octra_core.Preverify_worker.batch;
  ready_txs : Transaction.t list;
  receipts_json : string list;
  skipped_count : int;
  skipped_sample : string;
}

type build_preverify = {
  batch : Octra_core.Preverify_worker.batch;
  heavy_count : int;
  capped : capped;
  txs : Transaction.t list;
  tx_hashes : string list;
  receipts : Octra_core.Preverify_receipt.t list;
  skipped_count : int;
  skipped_sample : string;
}

type proposal_check_result =
  | Proposal_proceed
  | Proposal_defer

type layera_diag_context = {
  validator_addrs : string list;
  validators_sha : string;
  meta_current : string;
  meta_last : string;
  meta_supply : string;
  meta_emission : string;
}

type preview_status =
  | Preview_ok of {
      post_state_root : string;
    }
  | Preview_error of string

type preview_decision =
  | Preview_accept of {
      computed_root : string;
      preview_eic_root : string;
    }
  | Preview_root_mismatch of {
      expected_root : string;
      computed_root : string option;
      preview_eic_root : string;
    }
  | Preview_error_reject of string

type prev_root_decision =
  | Prev_root_match
  | Prev_root_mismatch of {
      waited_steps : int;
      streak_after : int;
      quarantine_reason : string option;
    }

type prev_root_wait_deps = {
  read_root : unit -> string Lwt.t;
  replay_stashed : unit -> unit Lwt.t;
  sleep : float -> unit Lwt.t;
}

type prev_root_sample = {
  initial_root : string;
  current_root : string;
  tries_left : int;
}

type build_preview_status =
  | Build_preview_ok of {
      post_state_root : string;
      confirmed : Transaction.t list;
      rejected : Transaction.t list;
    }
  | Build_preview_error of string

type 'a confirmed = {items : 'a list; ids : string list}

let identify id items = {items; ids = List.map id items}
let confirmed_txs items = identify Transaction.hash items
let confirmed_members items = identify Transaction.request_id items

type build_preview_plan = {
  members : Transaction.t confirmed;
  rejected_hashes : string list;
  proposed_state_root : string;
  preview_consensus_root : string option;
  preview_error : string option;
}

type build_preview_output = {
  plan : build_preview_plan;
  executed : Transaction.t list;
  receipts_json : string list;
  rejected_count : int;
}

type proposal_roots = {
  prev_ledger_root : string;
  prev_state_root : string;
}

type tx_hash_check =
  | Tx_hash_ok of string list
  | Tx_hash_mismatch

type 'a authored = {
  header : Octra_consensus.C_types.epoch_header;
  parent_commit : Octra_consensus.C_types.parent_commit option;
  proposal_id : string;
  txid_hi : int64;
  tx_hashes : string list;
  txs : 'a list;
  receipts_json : string list;
  frozen_bundle : 'a Consensus_bundle_cache.frozen_block;
}

type proposal_envelope = Transaction.t authored

type 'a saved_proposal = {
  header : Octra_consensus.C_types.epoch_header;
  tx_hashes : string list;
  txs : 'a list;
  receipts_json : string list;
  proposal_id : string;
  proposal_id_short : string;
}

type frozen_proposal = Transaction.t saved_proposal

type 'tx preview_request = {
  epoch_id : int64;
  epoch_ts : float;
  proposal_id : string;
  expected_prev_root : string;
  prev_state_root : string;
  parent_commit : Octra_consensus.C_types.parent_commit option;
  proposer : string;
  validator_pubkeys : (string * string) list;
  preverify : Octra_core.Preverify_commit.t;
  txs : 'tx list;
}

type build_preview_request = Transaction.t preview_request

type prepared = {
  execution : Octra_core.Epoch_exec.exec_result;
  preverify : Octra_core.Preverify_commit.t;
}

type prepare = build_preview_request -> (prepared, string) result Lwt.t

type method_preview = Transaction.request preview_request ->
  (Transaction.request Octra_core.Epoch_exec.executed * Octra_core.Preverify_commit.t, string) result Lwt.t

type method_vote = {
  lookup : string -> Consensus_bundle_cache.encoded option;
  capture : method_preview;
  remember : proposal_id:string -> tx_hashes:string list -> txs:Transaction.request list -> receipts_json:string list -> unit;
}

type 'a author_deps = {
  current : unit -> bool;
  start_height : int64 -> unit Lwt.t;
  current_epoch : unit -> int;
  state_attested : unit -> bool;
  quarantine_active : unit -> bool;
  quarantine_reason : unit -> string;
  read_prev_ledger_root : unit -> string option Lwt.t;
  cached_head : unit -> Octra_core.Head_manifest.t option;
  current_round : unit -> int;
  parent_commit :
    epoch_id:int64 ->
    (Octra_consensus.C_types.parent_commit option, string) result;
  parent_txs : Octra_consensus.C_types.epoch_header -> Transaction.t list option;
  frozen_bundle : string -> 'a Consensus_bundle_cache.frozen_block option;
  publish_bundle : 'a Consensus_bundle_cache.frozen_block -> (unit, string) result;
  staging_txs : ?circles:bool -> unit -> Transaction.t list;
  evict_preview : ?epoch:int64 -> Transaction.t -> unit;
  hold_preview : epoch:int64 -> Transaction.t -> unit;
  admits_tx : Transaction.t -> bool;
  build_preverify_once :
    state_root:string ->
    tx_hashes:string list ->
    Transaction.t list ->
    Octra_core.Preverify_worker.batch Lwt.t;
  staging_total : unit -> int;
  proposer : unit -> string;
  validator_pubkeys : int64 -> (string * string) list;
  preview :
    build_preview_request ->
    (Octra_core.Epoch_exec.exec_result, string) result Lwt.t;
  prev_eic_root : unit -> string;
  next_txid : unit -> int64;
  set_proposal : 'a list -> string list -> unit;
  head_txid_hi : unit -> int64 option;
  freeze : string -> 'a Consensus_bundle_cache.frozen_block -> unit;
  now : unit -> float;
  previous_epoch_ts : int64 -> float option;
}

type make_proposal_deps = Transaction.t author_deps

type verify_proposal_deps = {
  current : unit -> bool;
  now : unit -> float;
  previous_epoch_ts : int64 -> float option;
  quarantine_active : unit -> bool;
  quarantine_reason : unit -> string;
  mark_quarantine : string -> unit;
  prev_root_streak : unit -> int;
  set_prev_root_streak : int -> unit;
  state_root_streak : unit -> int;
  set_state_root_streak : int -> unit;
  limits : limits;
  layera_diag_live : unit -> bool;
  layera_env_diag_context : unit -> layera_diag_context;
  layera_diag_context : validator_addrs:string list -> layera_diag_context;
  wait_prev_root : prev_root_wait_deps;
  max_prev_root_wait_tries : int;
  prev_root_wait_delay_seconds : float;
  quarantine_mismatch_threshold : int;
  staging_txs : unit -> Transaction.t list;
  cached_bundle : header:Octra_consensus.C_types.epoch_header -> Consensus_bundle_fetch.proposal_bundle option;
  validate_preverify_once :
    state_root:string ->
    tx_hashes:string list ->
    Transaction.t list ->
    Octra_core.Preverify_worker.batch Lwt.t;
  driver_available : unit -> bool;
  validate_bundle :
    header:Octra_consensus.C_types.epoch_header ->
    expected_hashes:string list ->
    Octra_consensus.C_driver.bundle_response_record ->
    Consensus_bundle_validation.accepted option;
  query_bundle :
    epoch_id:int64 ->
    proposal_id:string ->
    validate:(Octra_consensus.C_driver.bundle_response_record -> bool) ->
    Octra_consensus.C_driver.bundle_response_record option Lwt.t;
  store_bundle :
    proposal_id:string ->
    tx_hashes:string list ->
    txs:Transaction.t list ->
    receipts_json:string list ->
    unit;
  public_key_for_tx : Transaction.t -> string option;
  verify_address_pubkey : addr:string -> pubkey:string -> bool;
  verify_tx_signature : signing:Octra_core.Tx_signature.t -> Transaction.t -> pubkey:string -> bool;
  validator_pubkeys : int64 -> (string * string) list;
  read_local_ledger_root : unit -> string Lwt.t;
  read_opening_ledger_root : unit -> string option Lwt.t;
  preview :
    build_preview_request ->
    (Octra_core.Epoch_exec.exec_result, string) result Lwt.t;
  prev_eic_root : unit -> string;
  next_txid : unit -> int64;
  head_txid_hi : unit -> int64 option;
  root_to_raw32 : string -> string;
  set_proposal : Transaction.t list -> string list -> unit;
  share_txs : Transaction.t list -> unit;
  verify_parent_commit :
    epoch_id:int64 ->
    Octra_consensus.C_types.parent_commit option ->
    (unit, string) result;
}

type before_precommit_deps = {
  chain_id : string;
  validator_set : unit -> Octra_consensus.C_types.validator_set;
  current_tx_hashes : unit -> string list;
  cached_bundle : string -> Consensus_bundle_cache.encoded option;
  sync_bundle :
    tx_hashes:string list ->
    txs:Transaction.request list ->
    receipts_json:string list ->
    unit;
  mark_unsynced : unit -> unit;
  write_pending : Octra_core.Wal.pending_commit -> unit;
  now : unit -> float;
}

type precommit_sync_plan =
  | Precommit_sync_current
  | Precommit_sync_missing of {
      pid_short : string;
    }
  | Precommit_sync_decoded of {
      pid_short : string;
      tx_hashes : string list;
      txs : Transaction.request list;
      receipts_json : string list;
    }
  | Precommit_sync_decode_failed of {
      pid_short : string;
      error : string;
    }

type reject_reason =
  | Missing_txs of {
      have : int;
      need : int;
    }
  | Disabled_operation of {
      hash : string;
      op_type : string;
    }
  | Underpriced_transaction of {
      hash : string;
      op_type : string;
      provided : Z.t;
      required : Z.t;
    }
  | Receipt_root_mismatch
  | Receipt_decode_failed of string
  | Preverify_gate_failed of string
  | Invalid_tx_envelope of string
  | Bundle_limit of {
      totals : totals;
      limits : limits;
    }
  | Invalid_tx_signature of {
      hash : string;
      from_addr : string;
    }

type verification_deps = {
  public_key_for_tx : Transaction.t -> string option;
  verify_address_pubkey : addr:string -> pubkey:string -> bool;
  verify_tx_signature : signing:Octra_core.Tx_signature.t -> Transaction.t -> pubkey:string -> bool;
}

type validator_pubkeys = (string * string) list

type check_plan =
  | Proceed
  | Defer_state_not_attested
  | Defer_quarantine of {
      reason : string;
    }
  | Realign_past_height of {
      target_epoch : int64;
    }
  | Defer_apply_gap

let limits ~max_txs ~max_bytes ~max_ou =
  {
    max_txs = max 1 max_txs;
    max_bytes = max 1024 max_bytes;
    max_ou;
  }

let exact tx = Transaction.Exact tx
let wire_size tx = Proposal_budget.wire_size (exact tx)
let totals ?private_work txs = Proposal_budget.totals ?private_work ~member:exact txs

let select_staged ~hash_tx ~hashes txs =
  let index =
    List.fold_left
      (fun index tx ->
        let hash = hash_tx tx in
        if String_map.mem hash index then index
        else String_map.add hash tx index)
      String_map.empty
      txs
  in
  List.filter_map (fun hash -> String_map.find_opt hash index) hashes

let fits = Proposal_budget.fits

let within_limits ?private_work ~limits txs = fits limits (totals ?private_work txs)

let cap ?private_work ~limits txs =
  let txs, skipped, totals = Proposal_budget.select ?private_work ~limits ~member:exact txs in
  {txs; skipped; totals}

let first_three render items =
  items
  |> List.fold_left
       (fun (n, acc) item ->
          if n >= 3 then (n, acc)
          else (n + 1, render item :: acc))
       (0, [])
  |> snd
  |> List.rev
  |> String.concat ","

let first_disabled_bft_tx ?rules ~chain_id ~epoch txs =
  List.find_opt
    (fun tx ->
       not
         (Octra_core.Tx_envelope.permits_tx ?rules ~chain_id ~epoch tx))
    txs

let short n s = String.sub s 0 (min n (String.length s))

let rec check_prices fees = function
  | [] -> Ok ()
  | tx :: rest ->
    let required = match fees with None -> Ok (Transaction.ou_cost tx) | Some block -> Fees.required block tx in
    match required with
    | Error reason -> Error (Invalid_tx_envelope reason)
    | Ok required when Z.lt tx.Transaction.ou required ->
      Error (Underpriced_transaction {hash = short 12 (Transaction.hash tx);
        op_type = Transaction.op_type_to_string tx.op_type; provided = tx.ou; required})
    | Ok _ -> check_prices fees rest

let precheck ?(calls = Octra_core.Rule_graph.Prior) ?private_work ?(enhanced_update = false)
    ~rate ~ordered ~run_many txs =
  if not ordered then run_many txs
  else
    let module Worker = Octra_core.Preverify_worker in
    let module Lanes = Octra_core.Resource_lanes in
    let circle tx = tx.Transaction.op_type = Transaction.CircleCall in
    let ordinary = List.filter (fun tx -> not (circle tx)) txs in
    let open Lwt.Syntax in
    let* (batch : Worker.batch) = run_many ordinary in
    let checked = List.fold_left (fun found (item : Worker.ready) ->
      let hash = Transaction.hash item.tx in
      if String_map.mem hash found then found else String_map.add hash item found)
      String_map.empty batch.ready in
    let isolated = List.exists (fun (item : Worker.ready) ->
      Worker.snapshot_transition item.tx) batch.ready in
    let gate = Octra_core.Preverify_commit.create ~calls ?private_work ~rate ~enhanced_update [] in
    let rec select used ready skipped = function
      | [] ->
        let ready = List.rev ready in
        let skipped = batch.skipped @ List.rev skipped in
        if skipped = [] then Lwt.return Worker.{ready; skipped}
        else
        let included = Circle_refill.before
          ~excluded:(List.map (fun (item : Worker.skip) -> item.tx) skipped)
          (List.map (fun (item : Worker.ready) -> item.tx) ready)
          |> List.fold_left (fun kept tx -> String_map.add (Transaction.hash tx) () kept) String_map.empty in
        let ready, dependent = List.partition (fun (item : Worker.ready) ->
          String_map.mem (Transaction.hash item.tx) included) ready in
        let dependent = List.map (fun (item : Worker.ready) ->
          let unavailable = List.exists (fun (prior : Worker.skip) ->
            prior.kind = Worker.Unavailable && prior.tx.Transaction.from = item.tx.Transaction.from
            && prior.tx.nonce <= item.tx.nonce) skipped in
          Worker.{ tx = item.tx; reason = "predecessor deferred";
            kind = if unavailable then Unavailable else Deferred }) dependent in
        Lwt.return Worker.{ ready; skipped = skipped @ dependent }
      | tx :: rest ->
        let checked = if circle tx then Some Worker.{tx; receipt = None}
          else String_map.find_opt (Transaction.hash tx) checked in
        match checked with
        | None -> select used ready skipped rest
        | Some item ->
          let verdict = if circle tx && isolated then Error "circle cell isolation"
            else Octra_core.Preverify_commit.check_work gate used tx in
          (match verdict with
           | Ok used -> select used (item :: ready) skipped rest
           | Error reason -> select used ready (Worker.{tx; reason; kind = Deferred} :: skipped) rest) in
    select (List.map (fun lane -> lane, Lanes.zero) Lanes.all) [] [] txs

let prepared_batch txs (prepared : prepared) =
  let module Worker = Octra_core.Preverify_worker in
  let ready = List.map (fun tx -> Worker.{
    tx; receipt = Result.to_option (Octra_core.Preverify_commit.receipt_for_tx prepared.preverify tx);
  }) txs in
  Worker.{ ready; skipped = [] }

let local_preverify_bundle ?rules ~chain_id ~epoch ~run_many ~tx_hashes txs =
  match first_disabled_bft_tx ?rules ~chain_id ~epoch txs with
  | Some tx ->
    Lwt.return {
      batch = { Octra_core.Preverify_worker.ready = []; skipped = [] };
      ready_txs = [];
      receipts_json = [];
      skipped_count = 1;
      skipped_sample = Transaction.bft_reject_reason tx.Transaction.op_type;
    }
  | None ->
    let open Lwt.Syntax in
    let* batch = run_many txs in
    let ready_txs = Octra_core.Preverify_worker.txs batch in
    let receipts_json =
      Octra_core.Preverify_worker.receipt_json_for_hashes batch.ready tx_hashes
    in
    let skipped_sample =
      first_three
        (fun (item : Octra_core.Preverify_worker.skip) -> item.reason)
        batch.skipped
    in
    Lwt.return {
      batch;
      ready_txs;
      receipts_json;
      skipped_count = List.length batch.skipped;
      skipped_sample;
    }

let capture_local (prepare : prepare) (request : build_preview_request)
    (local : local_preverify_bundle) =
  let module Worker = Octra_core.Preverify_worker in
  let hashes = List.map Transaction.hash request.txs in
  let receipts = Worker.receipts_for_hashes local.batch.ready hashes in
  let request = { request with preverify = {request.preverify with receipts} } in
  let open Lwt.Syntax in
  let+ result = Lwt.catch (fun () -> prepare request) (function
    | Octra_core.Exec_resource.Exhausted (hash, resource) ->
      Lwt.return_error ("execution unavailable:" ^ hash ^ ":" ^ Octra_core.Exec_resource.name resource)
    | error -> Lwt.fail error) in
  Result.map (fun prepared ->
    let batch = prepared_batch request.txs prepared in
    { local with batch; ready_txs = request.txs;
      receipts_json = Worker.receipt_json_for_hashes batch.ready hashes }, prepared.execution) result

let check_local_bundle ~expected_hashes
    (received : Consensus_bundle_fetch.proposal_bundle)
    (local : local_preverify_bundle) =
  let received_hashes = List.map Transaction.hash received.txs in
  let local_hashes = List.map Transaction.hash local.ready_txs in
  if received_hashes <> expected_hashes then
    Error "received_tx_hash_mismatch"
  else if local_hashes <> expected_hashes then
    Error "local_preverify_tx_mismatch"
  else
    match Octra_core.Tx_outcome.split_admit received.receipts_json with
    | Error error -> Error ("received_outcome_invalid:" ^ error)
    | Ok artifacts ->
      if local.receipts_json <> artifacts.preverify then
        Error "local_preverify_receipt_mismatch"
      else
        Ok received

let payment_slots ?rules ~chain_id ~epoch prior =
  let module G = Octra_core.Rule_graph in
  Result.bind (G.table_at ?rules ~chain_id epoch) (fun graph ->
    let selected = Option.fold ~none:(Ok None)
      ~some:(fun graph -> Octra_core.Private_slots.assigned graph ~epoch:(Int64.to_int epoch)) graph in
    Result.map (function
      | Some (slots, _) -> Some slots
      | None when G.tx_envelope_at ~chain_id ~epoch = G.Active -> prior
      | None -> None) selected)

let payment_keys rules ~chain_id ~epoch =
  Result.bind (Octra_core.Rule_graph.table_at ?rules ~chain_id epoch) (Option.fold ~none:(Ok None) ~some:(fun graph ->
    Result.map (fun slots -> Option.bind slots snd) (Octra_core.Private_slots.assigned graph ~epoch:(Int64.to_int epoch))))

let build_preverify ?private_work ?private_slots ?keys ~run_many ~limits txs =
  let open Lwt.Syntax in
  let heavy_count =
    List.fold_left
      (fun n tx ->
         if Octra_core.Preverify_queue.needs_preverify tx then n + 1 else n)
      0
      txs
  in
  let* batch = run_many txs in
  let ready_txs = Octra_core.Preverify_worker.txs batch in
  let ready_txs = match private_slots with
    | None -> ready_txs
    | Some limits -> Octra_core.Private_slots.choose ~keys ~limits ~inputs:txs ~ready:ready_txs in
  let capped = cap ?private_work ~limits ready_txs in
  let txs = capped.txs in
  let tx_hashes = List.map Transaction.hash txs in
  let receipts =
    Octra_core.Preverify_worker.receipts_for_hashes batch.ready tx_hashes
  in
  let skipped_sample =
    first_three
      (fun (item : Octra_core.Preverify_worker.skip) ->
         let hash = Transaction.hash item.tx in
         let short = String.sub hash 0 (min 12 (String.length hash)) in
         short ^ ":" ^ item.reason)
      batch.skipped
  in
  Lwt.return {
    batch;
    heavy_count;
    capped;
    txs;
    tx_hashes;
    receipts;
    skipped_count = List.length batch.skipped;
    skipped_sample;
  }

let receipt_root_matches ~header receipts_json =
  Octra_consensus.C_hash.receipt_root receipts_json =
  header.Octra_consensus.C_types.receipt_root

let invalid_signature deps ~signing tx =
  match deps.public_key_for_tx tx with
  | None ->
    Some (Invalid_tx_signature {
      hash = short 12 (Transaction.hash tx);
      from_addr = short 14 tx.from;
    })
  | Some pubkey ->
    if deps.verify_address_pubkey ~addr:tx.from ~pubkey
       && deps.verify_tx_signature ~signing tx ~pubkey then
      None
    else
      Some (Invalid_tx_signature {
        hash = short 12 (Transaction.hash tx);
        from_addr = short 14 tx.from;
      })

let verify_signatures deps ~signing txs =
  List.find_map (invalid_signature deps ~signing) txs

let verify_bundle ?rules ?fees deps ~limits ~header ~expected_tx_count txs receipts_json =
  let have = List.length txs in
  if have <> expected_tx_count then
    Error (Missing_txs { have; need = expected_tx_count })
  else if not (Consensus_bundle_validation.fee_parent rules fees header) then Error (Invalid_tx_envelope "verification fee parent differs")
  else if not (receipt_root_matches ~header receipts_json) then
    Error Receipt_root_mismatch
  else
    match Octra_core.Tx_outcome.split_admit receipts_json with
    | Error error -> Error (Receipt_decode_failed error)
    | Ok artifacts ->
      match
        Octra_core.Tx_outcome.merge
          ~confirmed:txs
          ~rejections:artifacts.rejections
      with
      | Error error -> Error (Receipt_decode_failed error)
      | Ok inputs ->
    let ( let* ) = Result.bind in
    let* () = Consensus_bundle_validation.check_inputs ?rules ~historical_charges:true
      ~header ~rejections:artifacts.rejections inputs
      |> Result.map_error (fun error -> Invalid_tx_envelope error) in
    match first_disabled_bft_tx ?rules ~chain_id:header.chain_id ~epoch:header.epoch_id inputs with
    | Some tx ->
      Error
        (Disabled_operation {
           hash = short 12 (Transaction.hash tx);
           op_type = Transaction.op_type_to_string tx.Transaction.op_type;
         })
    | None ->
      let* () = check_prices fees inputs in
        match
          Result.bind (Octra_core.Rule_graph.host_names_at ?rules ~chain_id:header.chain_id header.epoch_id)
            (fun hosts -> Octra_core.Preverify_commit.receipts_of_strings ?hosts artifacts.preverify)
        with
        | Error e -> Error (Receipt_decode_failed e)
        | Ok receipts ->
          let* calls, private_work, rate, enhanced_update = Octra_core.Fee_opening.gate_terms ?rules ~chain_id:header.chain_id header.epoch_id
            |> Result.map_error (fun error -> Preverify_gate_failed error) in
          let preverify = Octra_core.Preverify_commit.create ~calls ?private_work ~rate ~enhanced_update receipts in
          let executed = Octra_core.Tx_outcome.executed ~confirmed:txs artifacts.rejections in
          match Octra_core.Preverify_commit.check preverify executed with
          | Error e -> Error (Preverify_gate_failed e)
          | Ok () ->
            let totals = totals ?private_work inputs in
            if not (fits limits totals) then Error (Bundle_limit { totals; limits })
            else
              let* signing = Octra_core.Tx_signature.assigned rules ~chain_id:header.chain_id ~epoch:header.epoch_id
                |> Result.map_error (fun why -> Invalid_tx_envelope why) in
              match verify_signatures deps ~signing inputs with
              | Some bad -> Error bad
              | None ->
                Ok {
                  txs;
                  inputs;
                  receipts_json;
                  rejections = artifacts.rejections;
                  preverify;
                }

let validator_pubkeys_from_driver driver =
  driver.Octra_consensus.C_driver.engine.Octra_consensus.C_engine.vs.validators
  |> List.map (fun v ->
       v.Octra_consensus.C_types.address,
       Base64.encode_exn v.Octra_consensus.C_types.pubkey)

let validator_pubkeys ~driver ~default =
  match driver with
  | Some driver -> validator_pubkeys_from_driver driver
  | None -> default ()

let epoch_exec_env ~chain_id ~epoch_id ~epoch_ts ~proposer ~validator_pubkeys
    ~prev_state_root ~ready_state_root_at ~ready_max_lag =
  Octra_core.Epoch_exec.{
    chain_id;
    epoch_id = Int64.to_int epoch_id;
    proposer_addr = proposer;
    validator_addrs = List.map fst validator_pubkeys;
    validator_pubkeys;
    prev_state_root;
    epoch_ts;
    ready_state_root_at = Some ready_state_root_at;
    ready_max_lag;
  }

let wait_for_prev_root deps ~target_root ~max_tries ~delay_seconds =
  let open Lwt.Syntax in
  let* initial_root = deps.read_root () in
  let* current_root =
    if initial_root = target_root then
      Lwt.return initial_root
    else
      let* () = deps.replay_stashed () in
      deps.read_root ()
  in
  let rec loop tries_left current_root =
    if current_root = target_root || tries_left <= 0 then
      Lwt.return { initial_root; current_root; tries_left }
    else
      let* () = deps.sleep delay_seconds in
      let* next_root = deps.read_root () in
      loop (tries_left - 1) next_root
  in
  loop max_tries current_root

let log_reject ~epoch_id = function
  | Missing_txs { have; need } ->
    Octra_log.warn "consensus"
      "reject proposal reason = missing_txs have = %d need = %d"
      have need
  | Disabled_operation { hash; op_type } ->
    Octra_log.warn "consensus"
      "reject proposal reason = disabled_operation hash = %s op_type = %s"
      hash op_type
  | Underpriced_transaction { hash; op_type; provided; required } ->
    Octra_log.warn "consensus"
      "reject proposal reason = underpriced_transaction hash = %s op_type = %s provided = %s required = %s"
      hash
      op_type
      (Z.to_string provided)
      (Z.to_string required)
  | Receipt_root_mismatch ->
    Octra_log.warn "consensus"
      "reject proposal reason = receipt_root_mismatch"
  | Receipt_decode_failed e ->
    Octra_log.warn "consensus"
      "reject proposal reason = receipt_decode_failed error = %s"
      e
  | Preverify_gate_failed e ->
    Octra_log.warn "consensus"
      "reject proposal reason = preverify_gate_failed error = %s"
      e
  | Invalid_tx_envelope error ->
    Octra_log.warn "consensus"
      "event = proposal_refused reason = transaction_envelope error = %s" error
  | Bundle_limit { totals; limits } ->
    Octra_log.warn "consensus"
      "reject proposal reason = bundle_limit epoch = %Ld txs = %d/%d bytes = %d/%d ou = %s/%s"
      epoch_id
      totals.count limits.max_txs
      totals.bytes limits.max_bytes
      (Z.to_string totals.ou)
      (Z.to_string limits.max_ou)
  | Invalid_tx_signature { hash; from_addr } ->
    Octra_log.warn "consensus"
      "reject proposal reason = invalid_tx_signature hash = %s from = %s"
      hash from_addr

let preview_eic_root ~epoch_id ~tx_hashes ~start_txid ~prev_eic_root =
  let _, root =
    Octra_core.Epoch_index_commitment.next_root_from_hashes
      ~prev:prev_eic_root
      ~epoch_id:(Int64.to_int epoch_id)
      ~start_txid
      tx_hashes
  in
  root

let preview_ledger_root ~tx_count ~local_ledger_root ~post_state_root =
  if String.length post_state_root > 0 then
    Some post_state_root
  else if tx_count = 0 then
    Some local_ledger_root
  else
    None

let preview_decision ~root_to_raw32 ~epoch_id ~tx_hashes ~tx_count
    ~start_txid ~prev_eic_root ~local_ledger_root ~proposed_state_root
    ~preview =
  match preview with
  | Preview_error e ->
    Preview_error_reject e
  | Preview_ok { post_state_root } ->
    let preview_eic_root =
      preview_eic_root ~epoch_id ~tx_hashes ~start_txid ~prev_eic_root
    in
    let computed_root =
      match
        preview_ledger_root
          ~tx_count
          ~local_ledger_root
          ~post_state_root
      with
      | Some ledger_root ->
        let consensus_root =
          Octra_core.Epoch_index_commitment.folded_state_root
            ~ledger_state_root:ledger_root
            ~epoch_index_root:preview_eic_root
        in
        Some (root_to_raw32 consensus_root)
      | None ->
        None
    in
    match computed_root with
    | Some root when root = proposed_state_root ->
      Preview_accept {
        computed_root = root;
        preview_eic_root;
      }
    | _ ->
      Preview_root_mismatch {
        expected_root = proposed_state_root;
        computed_root;
        preview_eic_root;
      }

let preview_status_of_result = function
  | Stdlib.Ok res ->
    Preview_ok {
      post_state_root = res.Octra_core.Epoch_exec.post_state_root;
    }
  | Stdlib.Error e ->
    Preview_error e

let prev_eic_root_from_head = function
  | Some head ->
    (match head.Octra_core.Head_manifest.ledger_state_root,
           head.Octra_core.Head_manifest.epoch_index_root with
     | Some _, Some root -> root
     | _ -> Octra_core.Epoch_index_commitment.genesis_root)
  | None -> Octra_core.Epoch_index_commitment.genesis_root

let proposal_roots ~root_to_raw32 ~ledger_head ~cached_head =
  let zero = String.make 32 '\x00' in
  let prev_ledger_root =
    match ledger_head with
    | Some h when String.length h > 0 -> root_to_raw32 h
    | _ -> zero
  in
  let prev_state_root =
    match cached_head with
    | Some h ->
      let root = h.Octra_core.Head_manifest.state_root in
      if String.length root > 0 then root_to_raw32 root else prev_ledger_root
    | None -> prev_ledger_root
  in
  {
    prev_ledger_root;
    prev_state_root;
  }

let prev_root_decision ~certified_root ~epoch_id ~target_root ~current_root ~max_wait_tries
    ~tries_left ~current_streak ~quarantine_threshold =
  if target_root = current_root then
    Prev_root_match
  else
    let certified = certified_root = Some target_root in
    let streak_after = if certified then current_streak + 1 else current_streak in
    let quarantine_reason =
      if certified && streak_after >= quarantine_threshold then
        Some (
          Printf.sprintf
            "prev_state_root_mismatch_streak = %d epoch = %Ld"
            streak_after
            epoch_id
        )
      else
        None
    in
    Prev_root_mismatch {
      waited_steps = max 0 (max_wait_tries - tries_left);
      streak_after;
      quarantine_reason;
    }

let build_preview_plan ~root_to_raw32 ~epoch_id ~start_txid ~prev_eic_root
    ~prev_ledger_root ~default_ledger_root ~input_txs:_ ~preview =
  match preview with
  | Build_preview_error e ->
    {
      members = confirmed_txs [];
      rejected_hashes = [];
      proposed_state_root = default_ledger_root;
      preview_consensus_root = None;
      preview_error = Some e;
    }
  | Build_preview_ok { confirmed; rejected = _ :: _ as rejected; _ } ->
    {
      members = confirmed_txs confirmed;
      rejected_hashes = List.map Transaction.hash rejected;
      proposed_state_root = default_ledger_root;
      preview_consensus_root = None;
      preview_error = Some "preview_rejected_transactions";
    }
  | Build_preview_ok { post_state_root; confirmed; rejected } ->
    let members = confirmed_txs confirmed in
    let rejected_hashes = List.map Transaction.hash rejected in
    let preview_eic_root =
      preview_eic_root
        ~epoch_id
        ~tx_hashes:members.ids
        ~start_txid
        ~prev_eic_root
    in
    let preview_ledger_root =
      if String.length post_state_root > 0 then
        post_state_root
      else if confirmed = [] then
        prev_ledger_root
      else
        default_ledger_root
    in
    let consensus_root =
      Octra_core.Epoch_index_commitment.folded_state_root
        ~ledger_state_root:preview_ledger_root
        ~epoch_index_root:preview_eic_root
    in
    {
      members;
      rejected_hashes;
      proposed_state_root = root_to_raw32 consensus_root;
      preview_consensus_root = Some consensus_root;
      preview_error = None;
    }

let build_preview_status_of_result = function
  | Stdlib.Ok res ->
    let artifacts = res.Octra_core.Epoch_exec.artifacts in
    Build_preview_ok {
      post_state_root = res.Octra_core.Epoch_exec.post_state_root;
      confirmed = List.map fst artifacts.confirmed;
      rejected =
        List.map
          (fun (r : Octra_core.Epoch_exec.tx_reject) -> r.tx)
          (List.filter (fun (r : Octra_core.Epoch_exec.tx_reject) -> not r.charged)
             artifacts.rejected);
    }
  | Stdlib.Error e ->
    Build_preview_error e

let build_preview_output ~root_to_raw32 ~epoch_id ~start_txid ~prev_eic_root
    ~prev_ledger_root ~default_ledger_root ~input_txs ~batch
    ~rejections ~preview_result =
  let plan =
    build_preview_plan
      ~root_to_raw32
      ~epoch_id
      ~start_txid
      ~prev_eic_root
      ~prev_ledger_root
      ~default_ledger_root
      ~input_txs
      ~preview:(build_preview_status_of_result preview_result)
  in
  let executed = Octra_core.Tx_outcome.executed ~confirmed:plan.members.items rejections in
  {
    plan;
    executed;
    receipts_json =
      Octra_core.Tx_outcome.encode
        (Octra_core.Preverify_worker.receipt_json_for_hashes
           batch.Octra_core.Preverify_worker.ready
           (List.map Transaction.hash executed))
        rejections;
    rejected_count = List.length rejections;
  }

type preview_partition =
  | Preview_partition_stable of Transaction.t list
  | Preview_partition_retry of {
      confirmed : Transaction.t list;
      rejections : Octra_core.Epoch_exec.tx_reject list;
    }
  | Preview_partition_invalid

let sorted_hashes txs =
  List.map Transaction.hash txs
  |> List.sort String.compare

let distinct hashes =
  List.length hashes = List.length (List.sort_uniq String.compare hashes)

let preview_partition ~input_txs ~confirmed ~rejected =
  let input_hashes = sorted_hashes input_txs in
  let confirmed_hashes = sorted_hashes confirmed in
  let rejected_txs =
    List.map (fun (item : Octra_core.Epoch_exec.tx_reject) -> item.tx) rejected
  in
  let rejected_hashes = sorted_hashes rejected_txs in
  let output_hashes =
    List.sort String.compare (confirmed_hashes @ rejected_hashes)
  in
  if
    not (distinct input_hashes)
    || not (distinct output_hashes)
    || input_hashes <> output_hashes
  then
    Preview_partition_invalid
  else
    match rejected with
    | [] -> Preview_partition_stable confirmed
    | _ ->
      Preview_partition_retry {
        confirmed;
        rejections = rejected;
      }

let rejection_tuples rejections =
  List.map
    (fun (item : Octra_core.Epoch_exec.tx_reject) ->
       item.tx, item.error_type, item.reason)
    rejections

let verify_preview_partition ~inputs ~confirmed ~rejections = function
  | Stdlib.Error error -> Error ("preview_failed:" ^ error)
  | Stdlib.Ok result ->
    let artifacts = result.Octra_core.Epoch_exec.artifacts in
    Octra_core.Tx_outcome.verify_replay ~inputs ~confirmed ~rejections ~observed:(List.map fst artifacts.confirmed)
      ~charged:(List.filter_map (fun (r : Octra_core.Epoch_exec.tx_reject) -> if r.charged then Some r.tx else None) artifacts.rejected)
      (rejection_tuples artifacts.rejected)

let preview_moved ~prior ~result =
  let rows (value : Octra_core.Epoch_exec.exec_result) =
    let paid = List.filter (fun (row : Octra_core.Epoch_exec.tx_reject) ->
      row.charged) value.artifacts.rejected in
    Octra_core.Tx_outcome.build
      ~inputs:(List.map (fun (row : Octra_core.Epoch_exec.tx_reject) -> row.tx) paid)
      (rejection_tuples paid)
    |> Result.map (fun texts ->
      List.map (fun (tx, _) -> Transaction.hash tx, None) value.artifacts.confirmed
      @ List.map (fun (row : Octra_core.Tx_outcome.rejection) ->
        Transaction.hash row.tx, Some (row.error_type, row.reason)) texts) in
  match rows prior, rows result with
  | Error error, _ | _, Error error -> Error ("preview_outcome_invalid:" ^ error)
  | Ok before, Ok after ->
    Ok (List.filter (fun row -> not (List.mem row after)) before
      @ List.filter (fun row -> not (List.mem row before)) after
      |> List.map fst |> List.sort_uniq String.compare)

let raw32_to_hex r =
  Text.hash32_hex r

let raw_hex_prefix n s =
  String.concat ""
    (List.init (min n (String.length s))
       (fun i -> Printf.sprintf "%02x" (Char.code s.[i])))

let raw_hex8 s =
  raw_hex_prefix 8 s

let short_or_unknown n s =
  if String.length s >= n then
    String.sub s 0 n
  else
    "?"

let layera_validator_addrs ~env ~local_addr =
  match env with
  | Some s ->
    String.split_on_char ',' s
    |> List.filter_map (fun e ->
      match String.split_on_char ':' e with
      | addr :: _ when String.length addr > 3 -> Some addr
      | _ -> None)
    |> List.sort String.compare
  | None ->
    [local_addr]

let layera_diag_context ~validator_addrs ~hash_validators ~meta =
  {
    validator_addrs;
    validators_sha = hash_validators (String.concat "," validator_addrs);
    meta_current = meta "current_epoch";
    meta_last = meta "last_epoch";
    meta_supply = meta "total_supply";
    meta_emission = meta "emission_remaining";
  }

let layera_env_diag_context ~env ~local_addr ~hash_validators ~meta =
  layera_diag_context
    ~validator_addrs:(layera_validator_addrs ~env ~local_addr)
    ~hash_validators
    ~meta

let log_layera_prev_mismatch ~epoch_id ~round ~leader ~target_root ~our_root
    ~initial_root ~waited_steps ctx =
  Octra_log.error "consensus"
    "LAYERA_PREV_MISMATCH epoch = %Ld round = %d leader = %s validators_n = %d validators_sha = %s target = %s our = %s initial = %s waited = %dx0.05s meta[current = %s,last = %s,supply = %s,emission = %s]"
    epoch_id
    round
    (short_or_unknown 14 leader)
    (List.length ctx.validator_addrs)
    (raw_hex8 ctx.validators_sha)
    (raw_hex8 target_root)
    (raw_hex8 our_root)
    (raw_hex8 initial_root)
    waited_steps
    ctx.meta_current
    ctx.meta_last
    ctx.meta_supply
    ctx.meta_emission

let log_layera_preview_mismatch ~epoch_id ~round ~proposer ~tx_count
    ~expected_root ~computed_root ~tx_list_hash ~tx_hashes ctx =
  let sample_hashes = first_three (short 12) tx_hashes in
  Octra_log.error "consensus"
    "LAYERA_PREVIEW_MISMATCH epoch = %Ld round = %d proposer = %s tx_count = %d validators_n = %d validators_sha = %s expected = %s computed = %s tx_list_hash = %s sample_txs = %s meta[current = %s,last = %s,supply = %s,emission = %s]"
    epoch_id
    round
    (short_or_unknown 14 proposer)
    tx_count
    (List.length ctx.validator_addrs)
    (raw_hex8 ctx.validators_sha)
    (raw_hex8 expected_root)
    (match computed_root with Some root -> raw_hex8 root | None -> "-")
    (raw_hex8 tx_list_hash)
    sample_hashes
    ctx.meta_current
    ctx.meta_last
    ctx.meta_supply
    ctx.meta_emission

let log_layera_preview_error ~epoch_id ~round ~proposer ~error ctx =
  Octra_log.error "consensus"
    "LAYERA_PREVIEW_ERROR epoch = %Ld round = %d proposer = %s validators_n = %d validators_sha = %s err = %s"
    epoch_id
    round
    (short_or_unknown 14 proposer)
    (List.length ctx.validator_addrs)
    (raw_hex8 ctx.validators_sha)
    error

let log_build_preverify ~epoch_id ~round ~limits ~staging_total ~raw_count
    ~admitted_count ~prev_root shaped =
  let capped = shaped.capped in
  Octra_log.info "consensus"
    "make_proposal epoch = %Ld round = %d staging_total = %d epoch_txs_raw = %d after_consensus_filter = %d heavy = %d preverify_ready = %d preverify_skipped = %d final_txs = %d receipts = %d skipped_by_limit = %d bytes = %d/%d ou = %s/%s prev_root = %s"
    epoch_id
    round
    staging_total
    raw_count
    admitted_count
    shaped.heavy_count
    (List.length shaped.receipts)
    shaped.skipped_count
    (List.length shaped.txs)
    (List.length shaped.receipts)
    capped.skipped
    capped.totals.bytes
    limits.max_bytes
    (Z.to_string capped.totals.ou)
    (Z.to_string limits.max_ou)
    (raw_hex8 prev_root)

let log_build_skipped ~epoch_id shaped =
  if shaped.skipped_count > 0 then
    Octra_log.warn "consensus"
      "make_proposal skipped_heavy_preverify_txs = %d epoch = %Ld sample = %s"
      shaped.skipped_count
      epoch_id
      shaped.skipped_sample

let log_preview_result ~epoch_id final_tx_count = function
  | { preview_consensus_root = Some root; preview_error = None; _ } ->
    Octra_log.info "consensus"
      "preview epoch = %Ld consensus_root = %s txs = %d"
      epoch_id
      (short 16 root)
      final_tx_count
  | { preview_error = Some e; _ } ->
    Octra_log.warn "consensus" "preview error = %s action = use_prev_root" e
  | _ -> ()

let tx_list_hash tx_hashes =
  Octra_net.Hash_domain.hash "octra:tx_list" (String.concat "" tx_hashes)

let tx_hash_check ~expected_tx_list_hash ~tx_hashes =
  if expected_tx_list_hash = tx_list_hash tx_hashes then
    Tx_hash_ok tx_hashes
  else
    Tx_hash_mismatch

let proposal_id_short proposal_id =
  short 16 (Digestif.SHA256.to_hex (Digestif.SHA256.of_raw_string proposal_id))

let sha256_raw_hex raw =
  Digestif.SHA256.to_hex (Digestif.SHA256.of_raw_string raw)

let frozen_proposal (frozen : _ Consensus_bundle_cache.frozen_block) =
  let header = frozen.header in
  let proposal_id = Octra_consensus.C_hash.proposal_id header in
  {
    header;
    tx_hashes = frozen.tx_hashes;
    txs = frozen.txs;
    receipts_json = frozen.receipts_json;
    proposal_id;
    proposal_id_short = proposal_id_short proposal_id;
  }

let frozen_inputs_ok ?rules ~member ~chain_id ~epoch (frozen : _ saved_proposal) =
  let module B = Consensus_bundle_validation in
  let ( let* ) = Result.bind in
  let identity = frozen.header.chain_id = chain_id && frozen.header.epoch_id = epoch in
  let check () =
    let* book = Octra_bootstrap.State_sync.method_book rules epoch in
    match book with
    | None when chain_id <> "octra-mainnet" ->
      if List.for_all (fun item -> match member item with Transaction.Exact _ -> true | Budgeted _ -> false) frozen.txs
      then Ok () else Error "saved proposal requires Program pricing"
    | _ when not identity -> Error "saved proposal height or chain differs"
    | Some (graph, _) ->
      let items = List.map member frozen.txs in
      let* wire = B.read_requests ~header:frozen.header
        (frozen.tx_hashes, List.map Transaction.request_bytes items, frozen.receipts_json) in
      B.check_priced graph frozen.header wire
    | None ->
      let confirmed = List.filter_map (fun item -> Result.to_option (Octra_core.Tx_payload.exact_request (member item))) frozen.txs in
      let* () = if List.compare_lengths confirmed frozen.txs = 0 then Ok () else Error "saved proposal requires Program pricing" in
      let* parts = Octra_core.Tx_outcome.split_admit frozen.receipts_json in
      let* inputs = Octra_core.Tx_outcome.merge ~confirmed ~rejections:parts.rejections in
      B.check_inputs ?rules ~historical_charges:true ~header:frozen.header ~rejections:parts.rejections inputs in
  Result.is_ok (check ())

let log_frozen_proposal ~epoch_id ~round (frozen : _ saved_proposal) =
  Octra_log.info "consensus"
    "make_proposal epoch = %Ld round = %d using frozen bundle txs = %d pid = %s"
    epoch_id
    round
    (List.length frozen.txs)
    frozen.proposal_id_short

let proposal_txid_hi ~final_count ~next_txid ~head_txid_hi =
  if final_count = 0 then
    match head_txid_hi with
    | Some txid -> txid
    | None -> Int64.sub next_txid 1L
  else
    Int64.add next_txid (Int64.of_int (final_count - 1))

let build_header ~chain_id ~epoch_id ~prev_state_root ~final_hashes
    ~receipts_json ~proposed_state_root ~creator_addr ~next_txid
    ~head_txid_hi ~parent_commit_hash ~ts =
  let proto_version =
    Octra_consensus.C_protocol.version_for_epoch epoch_id
  in
  let parent_commit_hash =
    if
      proto_version
      = Octra_consensus.C_types.proto_version_parent_legacy
    then
      if Octra_net.Hash_domain.is_nil parent_commit_hash then
        parent_commit_hash
      else
        invalid_arg "legacy proposal has parent commit"
    else
      parent_commit_hash
  in
  Octra_consensus.C_types.{
    proto_version;
    chain_id;
    epoch_id;
    prev_state_root;
    tx_list_hash = tx_list_hash final_hashes;
    receipt_root = Octra_consensus.C_hash.receipt_root receipts_json;
    proposed_state_root;
    parent_commit_hash;
    creator_addr;
    txid_hi =
      proposal_txid_hi
        ~final_count:(List.length final_hashes)
        ~next_txid
        ~head_txid_hi;
    ts;
  }

let build_proposal_envelope ~chain_id ~epoch_id ~prev_state_root
    ~members ~receipts_json ~proposed_state_root
    ~creator_addr ~next_txid ~head_txid_hi ~parent_commit ~ts =
  let proto_version =
    Octra_consensus.C_protocol.version_for_epoch epoch_id
  in
  let parent_commit =
    if
      proto_version
      = Octra_consensus.C_types.proto_version_parent_legacy
    then
      match parent_commit with
      | None -> None
      | Some _ -> invalid_arg "legacy proposal has parent commit"
    else
      parent_commit
  in
  let parent_commit_hash =
    Octra_consensus.C_hash.parent_commit_hash_opt parent_commit
  in
  let header =
    build_header
      ~chain_id
      ~epoch_id
      ~prev_state_root
      ~final_hashes:members.ids
      ~receipts_json
      ~proposed_state_root
      ~creator_addr
      ~next_txid
      ~head_txid_hi
      ~parent_commit_hash
      ~ts
  in
  {
    header;
    parent_commit;
    proposal_id = Octra_consensus.C_hash.proposal_id header;
    txid_hi = header.Octra_consensus.C_types.txid_hi;
    tx_hashes = members.ids;
    txs = members.items;
    receipts_json;
    frozen_bundle =
      {
        Consensus_bundle_cache.header = header;
        tx_hashes = members.ids;
        txs = members.items;
        receipts_json;
      };
  }

let sync_steps ~pid_short ~current_tx_hashes tx_hashes txs receipts_json =
  if current_tx_hashes = tx_hashes then Precommit_sync_current
  else Precommit_sync_decoded {pid_short; tx_hashes; txs; receipts_json}

let precommit_sync_plan ~hosts ~proposal_id ~current_tx_hashes ~cached_bundle =
  let pid_short = proposal_id_short proposal_id in
  match cached_bundle with
  | None ->
    Precommit_sync_missing { pid_short }
  | Some raw ->
    match Consensus_bundle_cache.decode ?hosts raw with
    | Ok bundle ->
      sync_steps ~pid_short ~current_tx_hashes bundle.tx_hashes (List.map exact bundle.txs) bundle.receipts_json
    | Error error ->
      Precommit_sync_decode_failed {
        pid_short;
        error;
      }

let pending_commit ~epoch_id ~round ~proposal_id ~proposed_state_root ~txid_hi
    ~ts ~validator_addr ~proposal_wire ~vote_wire ~tx_hashes ~txs_json
    ~receipts_json =
  Octra_core.Wal.{
    epoch_id = Int64.to_int epoch_id;
    round;
    proposal_id = sha256_raw_hex proposal_id;
    proposed_state_root = sha256_raw_hex proposed_state_root;
    txid_hi;
    ts;
    validator_addr;
    proposal_b64 = Some (Base64.encode_exn proposal_wire);
    vote_b64 = Some (Base64.encode_exn vote_wire);
    tx_hashes;
    txs_json;
    receipts_json;
  }

let precommit_record_matches ~chain_id ~validator_set ~epoch_id ~round ~proposal_id
    ~proposed_state_root ~txid_hi ~validator_addr ~proposal_wire ~vote_wire
    (tx_hashes, _txs_json, receipts_json) =
  try
    let proposal = Octra_consensus.C_codec.decode_propose proposal_wire in
    let vote = Octra_consensus.C_codec.decode_vote vote_wire in
    let proposal_hash =
      Octra_consensus.C_hash.proposal_id proposal.header
    in
    let proposal_hashes = List.map Text.hash32_hex proposal.tx_hashes in
    if proposal.epoch_id <> epoch_id then Error "proposal epoch mismatch"
    else if proposal.round <> round then Error "proposal round mismatch"
    else if not
      (Octra_consensus.C_types.proposal_is_well_formed
         ~chain_id
         ~validator_set
         proposal)
    then
      Error "proposal envelope mismatch"
    else if proposal_hash <> proposal_id then Error "proposal id mismatch"
    else if proposal.header.proposed_state_root <> proposed_state_root then
      Error "proposal state root mismatch"
    else if proposal.header.txid_hi <> txid_hi then Error "proposal txid mismatch"
    else if proposal_hashes <> tx_hashes then Error "proposal bundle mismatch"
    else if
      Octra_consensus.C_engine.tx_list_hash_for_header tx_hashes
      <> proposal.header.tx_list_hash
    then
      Error "proposal tx list root mismatch"
    else if
      Octra_consensus.C_hash.receipt_root receipts_json
      <> proposal.header.receipt_root
    then
      Error "proposal receipt root mismatch"
    else if
      Octra_consensus.C_hash.parent_commit_hash_opt proposal.parent_commit
      <> proposal.header.parent_commit_hash
    then
      Error "proposal parent commit mismatch"
    else if vote.chain_id <> proposal.chain_id then Error "vote chain mismatch"
    else if vote.epoch_id <> epoch_id then Error "vote epoch mismatch"
    else if vote.round <> round then Error "vote round mismatch"
    else if vote.vote_type <> Octra_consensus.C_types.Precommit then
      Error "vote type mismatch"
    else if vote.proposal_id <> proposal_id then Error "vote proposal mismatch"
    else if vote.validator <> validator_addr then Error "vote validator mismatch"
    else
      Ok ()
  with exn ->
    Error (Printexc.to_string exn)

let handle_before_precommit ?rules deps ~epoch_id ~round ~proposal_id
    ~proposed_state_root ~txid_hi ~validator_addr ~proposal_wire ~vote_wire =
  let module G = Octra_core.Rule_graph in
  let refuse reason =
    deps.mark_unsynced ();
    Octra_log.error "consensus" "event = refuse_precommit reason = %s" reason;
    false in
  if String.length proposal_id <> 32 || String.length proposed_state_root <> 32 then refuse "precommit hash size"
  else
  match deps.cached_bundle proposal_id with
  | None ->
    deps.mark_unsynced ();
    Octra_log.warn "consensus" "event = refuse_precommit reason = bundle_missing pid = %s" (proposal_id_short proposal_id);
    false
  | Some ((tx_hashes, txs_json, receipts_json) as raw) ->
    let entry = pending_commit ~epoch_id ~round ~proposal_id ~proposed_state_root ~txid_hi
      ~ts:(deps.now ()) ~validator_addr ~proposal_wire ~vote_wire ~tx_hashes ~txs_json ~receipts_json in
    let chain_id = deps.chain_id and validator_set = deps.validator_set () in
    let ( let* ) = Result.bind in
    let decode () =
      let current_tx_hashes = deps.current_tx_hashes () in
      let* terms = G.receipt_terms ?rules ~chain_id epoch_id in
      let* checked = match terms with
        | G.Active, _ | _, Some _ -> Ok true
        | G.Prior, None -> Result.map Option.is_some (Octra_bootstrap.State_sync.method_book rules epoch_id) in
      if checked then begin
        let* record = Consensus_pending_commit_recovery.recover_record ?rules ~chain_id ~validator_set entry in
        Ok (sync_steps ~pid_short:(proposal_id_short proposal_id) ~current_tx_hashes tx_hashes record.txs receipts_json)
      end else
        let* () = precommit_record_matches ~chain_id ~validator_set ~epoch_id ~round ~proposal_id
          ~proposed_state_root ~txid_hi ~validator_addr ~proposal_wire ~vote_wire raw in
        let* hosts = G.host_names_at ?rules ~chain_id epoch_id in
        Ok (precommit_sync_plan ~hosts ~proposal_id ~current_tx_hashes ~cached_bundle:(Some raw)) in
    match decode () with
    | Error error -> refuse ("record_mismatch error = " ^ error)
    | Ok (Precommit_sync_decode_failed {pid_short; error}) -> refuse ("bundle_decode pid = " ^ pid_short ^ " error = " ^ error)
    | Ok (Precommit_sync_missing _) -> refuse "bundle_missing"
    | Ok plan ->
      (match plan with
      | Precommit_sync_decoded {pid_short; tx_hashes; txs; receipts_json} ->
        deps.sync_bundle ~tx_hashes ~txs ~receipts_json;
        Octra_log.info "consensus" "event = before_precommit bundle = synced pid = %s n = %d" pid_short (List.length tx_hashes)
      | _ -> ());
      try
        deps.write_pending entry;
        Octra_log.info "consensus"
          "event = pending_commit durable = true epoch = %Ld round = %d pid = %s txid_hi = %Ld"
          epoch_id round (short 16 entry.proposal_id) txid_hi;
        true
      with exn -> refuse ("pending_commit_write error = " ^ Printexc.to_string exn)

let check_plan ~epoch_id ~current_epoch ~state_attested ~quarantine_active
    ~quarantine_reason =
  if not state_attested then
    Defer_state_not_attested
  else if quarantine_active then
    Defer_quarantine { reason = quarantine_reason }
  else
    let target_local_epoch = Int64.to_int epoch_id in
    if target_local_epoch < current_epoch then
      Realign_past_height { target_epoch = Int64.of_int current_epoch }
    else if target_local_epoch > current_epoch then
      Defer_apply_gap
    else
      Proceed

let handle_proposal_check ~start_height ~epoch_id ~current_epoch
    ~state_attested ~quarantine_active ~quarantine_reason =
  let open Lwt.Syntax in
  match
    check_plan
      ~epoch_id
      ~current_epoch
      ~state_attested
      ~quarantine_active
      ~quarantine_reason
  with
  | Defer_state_not_attested ->
    Octra_log.warn "consensus"
      "defer proposal epoch = %Ld local_current_epoch = %d reason = state_not_attested"
      epoch_id current_epoch;
    Lwt.return Proposal_defer
  | Defer_quarantine { reason } ->
    Octra_log.warn "consensus"
      "defer proposal epoch = %Ld local_current_epoch = %d reason = self_quarantine quarantine_reason = %s"
      epoch_id current_epoch reason;
    Lwt.return Proposal_defer
  | Realign_past_height { target_epoch } ->
    Octra_log.warn "consensus"
      "defer stale proposal epoch = %Ld local_current_epoch = %d action = realign_height target_epoch = %Ld"
      epoch_id current_epoch target_epoch;
    let* () = start_height target_epoch in
    Lwt.return Proposal_defer
  | Defer_apply_gap ->
    Octra_log.warn "consensus"
      "defer proposal epoch = %Ld local_current_epoch = %d reason = apply_not_caught_up"
      epoch_id current_epoch;
    Lwt.return Proposal_defer
  | Proceed ->
    Lwt.return Proposal_proceed

type verify_step = Bundle | Checks | Execution | Outcomes | State

let step_name = function
  | Bundle -> "bundle"
  | Checks -> "checks"
  | Execution -> "execution"
  | Outcomes -> "outcomes"
  | State -> "state"

let time_verify (propose : Octra_consensus.C_types.propose) pid step run =
  let started = Mtime_clock.elapsed_ns () in
  let write status =
    let elapsed = Int64.sub (Mtime_clock.elapsed_ns ()) started in
    Octra_log.info "consensus"
      "event = proposal_step epoch = %Ld round = %d pid = %s step = %s status = %s elapsed_ms = %.0f"
      propose.epoch_id propose.round (proposal_id_short pid) (step_name step)
      status (Int64.to_float elapsed /. 1_000_000.)
  in
  write "begin";
  Lwt.try_bind run
    (fun result -> write "returned"; Lwt.return result)
    (fun exn ->
      write (match exn with Lwt.Canceled -> "cancelled" | _ -> "exception");
      Lwt.fail exn)

let check_method (deps : verify_proposal_deps) source ~rules ~fees ~calls ~private_work ~rate ~enhanced_update ~header ~pid ~hashes
    ~(request : Transaction.request list -> Transaction.request preview_request) wire receipts =
  let open Lwt.Syntax in
  let module K = Octra_core in
  let module B = Consensus_bundle_validation in
  let module D = Octra_consensus.C_driver in
  let reject why = Octra_log.warn "consensus" "event = method_vote status = rejected reason = %s" why; D.Proposal_reject in
  let ordinary = List.filter_map (function Transaction.Exact tx -> Some tx | Budgeted _ -> None) wire.B.inputs in
  let inputs = List.map Transaction.hash ordinary in
  let checked =
    let ( let* ) = Result.bind in
    let* () = B.check_priced rules header wire in
    let* () = if B.fee_parent (Some rules) (Some fees) header then Ok () else Error "verification fee parent differs" in
    let totals = Proposal_budget.totals ?private_work ~member:Fun.id wire.inputs in
    let* () = if fits deps.limits totals then Ok () else Error "bundle proposal limit" in
    let* () = K.Fee_state.check_offers fees ~rules wire.inputs in
    let* signing = K.Tx_signature.assigned (Some rules) ~chain_id:header.chain_id ~epoch:header.epoch_id in
    let keys = {public_key_for_tx = deps.public_key_for_tx; verify_address_pubkey = deps.verify_address_pubkey;
      verify_tx_signature = deps.verify_tx_signature} in
    if Option.is_some (first_disabled_bft_tx ~rules ~chain_id:header.chain_id ~epoch:header.epoch_id ordinary)
    then Error "disabled proposal operation"
    else if Option.is_some (verify_signatures keys ~signing ordinary) then Error "invalid proposal signature"
    else Ok () in
  match checked with
  | Error why -> Lwt.return (reject why)
  | Ok () ->
    let task = request wire.inputs in
    let* batch = precheck ~calls ?private_work ~rate ~enhanced_update ~ordered:true ~run_many:(fun items ->
      deps.validate_preverify_once ~state_root:task.expected_prev_root ~tx_hashes:(List.map Transaction.hash items) items) ordinary in
    if not (deps.current ()) then Lwt.return D.Proposal_wait
    else if batch.skipped <> [] || List.map Transaction.hash (K.Preverify_worker.txs batch) <> inputs then
      Lwt.return (if K.Preverify_worker.may_retry ~inputs:ordinary batch then D.Proposal_wait else reject "method preverify differs")
    else
      let preverify = {task.preverify with receipts = K.Preverify_worker.receipts_for_hashes batch.ready inputs} in
      let* result = source.capture {task with preverify} in
      if not (deps.current ()) then Lwt.return D.Proposal_wait else
      match result with
      | Error why ->
        Octra_log.warn "consensus" "event = method_vote status = not_executed reason = %s" why;
        Lwt.return D.Proposal_wait
      | Ok (execution, local) ->
        match Proposal_method.partition wire execution with
        | Error why -> Lwt.return (reject why)
        | Ok () when Proposal_method.receipt_bytes wire local <> wire.notes.preverify -> Lwt.return (reject "method receipts differ")
        | Ok () ->
          let decision = preview_decision ~root_to_raw32:deps.root_to_raw32 ~epoch_id:header.epoch_id ~tx_hashes:hashes
            ~tx_count:(List.length wire.confirmed) ~start_txid:(deps.next_txid ()) ~prev_eic_root:(deps.prev_eic_root ())
            ~local_ledger_root:task.expected_prev_root ~proposed_state_root:header.proposed_state_root
            ~preview:(Preview_ok {post_state_root = execution.post_state_root}) in
          match decision with
          | Preview_accept _ ->
            source.remember ~proposal_id:pid ~tx_hashes:hashes ~txs:wire.confirmed ~receipts_json:receipts;
            deps.set_prev_root_streak 0;
            deps.set_state_root_streak 0;
            Lwt.return D.Proposal_accept
          | Preview_root_mismatch _ | Preview_error_reject _ -> Lwt.return (reject "method state root differs")

let verify_current ?methods ?rules ?fees ?prepare (deps : verify_proposal_deps) ~chain_id (propose : Octra_consensus.C_types.propose) =
  let open Lwt.Syntax in
  let open Octra_consensus.C_types in
  let accept = Octra_consensus.C_driver.Proposal_accept in
  let reject = Octra_consensus.C_driver.Proposal_reject in
  let wait = Octra_consensus.C_driver.Proposal_wait in
  let opening = Octra_core.Rule_graph.first_parent rules ~epoch:propose.epoch_id in
  if not (deps.current ()) then Lwt.return wait else
  if not (Option.fold ~none:true ~some:(fun s -> propose.parent_commit = None &&
    Result.is_ok (Consensus_parent_commit.first_header s propose.header)) opening) then Lwt.return reject else
  match
    deps.verify_parent_commit
      ~epoch_id:propose.epoch_id
      propose.parent_commit
  with
  | Error reason ->
    Octra_log.warn "consensus"
      "reject proposal reason = parent_commit detail = %s"
      reason;
    Lwt.return reject
  | Ok () ->
  let previous =
    if propose.epoch_id <= 0L then Ok None
    else
      match deps.previous_epoch_ts (Int64.pred propose.epoch_id) with
      | None -> Error `Pending
      | Some value ->
        begin
          match Octra_consensus.Epoch_time.of_seconds value with
          | Ok time -> Ok (Some time)
          | Error reason -> Error (`Invalid reason)
        end
  in
  match previous with
  | Error `Pending ->
    Octra_log.info "consensus"
      "event = proposal_wait epoch = %Ld round = %d reason = previous_epoch_time_unavailable"
      propose.epoch_id propose.round;
    Lwt.return wait
  | Error (`Invalid reason) ->
    Octra_log.warn "consensus"
      "reject proposal reason = invalid_epoch_time detail = %s"
      reason;
    Lwt.return reject
  | Ok previous ->
    let epoch_time_check =
      if not
        (valid_round_is_well_formed
           ~round:propose.round
           propose.valid_round)
      then
        Error "proposal valid round is invalid"
      else
        let kind =
          match propose.valid_round with
          | None -> Octra_consensus.Epoch_time.Fresh
          | Some _ -> Octra_consensus.Epoch_time.Reproposal
        in
        Result.bind (Octra_core.Rule_graph.proposal_clock rules ~chain_id) (fun time_for ->
          Octra_consensus.Epoch_time.check_proposal ~rule:(time_for ~epoch_id:propose.epoch_id)
            ~kind ~now:(deps.now ()) ~previous ~entry:propose.header.ts)
    in
    match epoch_time_check with
  | Error reason ->
    Octra_log.warn "consensus"
      "reject proposal reason = invalid_epoch_time detail = %s"
      reason;
    Lwt.return reject
  | Ok _ when deps.quarantine_active () -> begin
      Octra_log.warn "consensus"
        "reject proposal reason = self_quarantine epoch = %Ld detail = %s"
        propose.epoch_id
        (deps.quarantine_reason ());
      Lwt.return reject
    end
  | Ok _ ->
    let target = match opening with Some s -> deps.root_to_raw32 s.head.state_root | None -> propose.header.prev_state_root in
    let* root_sample =
      wait_for_prev_root
        deps.wait_prev_root
        ~target_root:target
        ~max_tries:deps.max_prev_root_wait_tries
        ~delay_seconds:deps.prev_root_wait_delay_seconds
    in
    if not (deps.current ()) then Lwt.return wait else
    let initial_our = root_sample.initial_root in
    let our_root = root_sample.current_root in
    match
      prev_root_decision
        ~certified_root:(Option.map
          (fun (parent : parent_commit) -> parent.certificate.header.proposed_state_root)
          propose.parent_commit)
        ~epoch_id:propose.epoch_id
        ~target_root:target
        ~current_root:our_root
        ~max_wait_tries:deps.max_prev_root_wait_tries
        ~tries_left:root_sample.tries_left
        ~current_streak:(deps.prev_root_streak ())
        ~quarantine_threshold:deps.quarantine_mismatch_threshold
    with
    | Prev_root_mismatch { waited_steps; streak_after; quarantine_reason } ->
      deps.set_prev_root_streak streak_after;
      Option.iter deps.mark_quarantine quarantine_reason;
      if deps.layera_diag_live () then
        log_layera_prev_mismatch
          ~epoch_id:propose.epoch_id
          ~round:propose.round
          ~leader:propose.header.creator_addr
          ~target_root:target
          ~our_root
          ~initial_root:initial_our
          ~waited_steps
          (deps.layera_env_diag_context ());
      Octra_log.warn "consensus"
        "reject proposal reason = prev_state_root_mismatch epoch = %Ld leader = %s target = %s our = %s initial = %s wait_steps = %d wait_delay_sec = %.2f"
        propose.epoch_id
        (short_or_unknown 14 propose.header.creator_addr)
        (raw_hex8 target)
        (raw_hex8 our_root)
        (raw_hex8 initial_our)
        waited_steps
        deps.prev_root_wait_delay_seconds;
      Lwt.return reject
    | Prev_root_match ->
      let expected_txid_hi =
        proposal_txid_hi
          ~final_count:(List.length propose.tx_hashes)
          ~next_txid:(deps.next_txid ())
          ~head_txid_hi:(deps.head_txid_hi ())
      in
      if not (Int64.equal propose.header.txid_hi expected_txid_hi) then begin
        Octra_log.warn "consensus"
          "reject proposal reason = txid_hi_mismatch expected = %Ld received = %Ld"
          expected_txid_hi
          propose.header.txid_hi;
        Lwt.return reject
      end else
      let tx_hashes_hex = List.map raw32_to_hex propose.tx_hashes in
      match
        tx_hash_check
          ~expected_tx_list_hash:propose.header.tx_list_hash
          ~tx_hashes:tx_hashes_hex
      with
      | Tx_hash_mismatch ->
        Octra_log.warn "consensus"
          "reject proposal reason = tx_list_hash_mismatch";
        Lwt.return reject
      | Tx_hash_ok tx_hashes_hex ->
        match Octra_core.Fee_opening.gate_terms ?rules ~chain_id propose.epoch_id with
        | Error _ -> Lwt.return reject
        | Ok (calls, private_work, rate, enhanced_update) ->
        let* ledger = match opening with
          | None -> Lwt.map Option.some (deps.read_local_ledger_root ())
          | Some s ->
            let+ actual = deps.read_opening_ledger_root () in
            if actual = Some (Octra_core.Head_manifest.ledger_state_root s.head) then actual else None in
        if not (deps.current ()) then Lwt.return wait else
        match ledger with
        | None -> Lwt.return reject
        | Some local_ledger_root_for_preview ->
        let pid = Octra_consensus.C_hash.proposal_id propose.header in
        let validator_pubkeys = deps.validator_pubkeys propose.epoch_id in
        let request txs = {
          epoch_id = propose.epoch_id; epoch_ts = propose.header.ts;
          proposal_id = Printf.sprintf "verify-%Ld" propose.epoch_id;
          expected_prev_root = local_ledger_root_for_preview; prev_state_root = our_root;
          parent_commit = propose.parent_commit; proposer = propose.header.creator_addr;
          validator_pubkeys;
          preverify = Octra_core.Preverify_commit.create ~calls ?private_work ~rate ~enhanced_update []; txs;
        } in
        let saved = ref None in
        let capture prepare txs local =
          let prepare (request : build_preview_request) =
            if not (deps.current ()) then Lwt.return_error "proposal context changed" else
            let key = request.txs, request.preverify.receipts in
            match !saved with
            | Some (prior, result) when prior = key -> Lwt.return_ok result
            | _ ->
              let* result = time_verify propose pid Execution (fun () -> prepare request) in
              if not (deps.current ()) then Lwt.return_error "proposal context changed"
              else begin
                (match result with Ok value -> saved := Some (key, value) | Error _ -> ());
                Lwt.return result
              end
          in
          capture_local prepare (request txs) local
        in
        let staging_snapshot = deps.staging_txs () in
        let tx_list_local =
          select_staged
            ~hash_tx:Transaction.hash
            ~hashes:tx_hashes_hex
            staging_snapshot
        in
        let missing_count =
          List.length tx_hashes_hex - List.length tx_list_local
        in
        let* path = match methods with
          | None -> Lwt.return (Proposal_method.Earlier None)
          | Some source -> Proposal_method.select ~rules ~header:propose.header ~hashes:tx_hashes_hex
              ~cached:(fun () -> source.lookup pid) ~complete:(missing_count = 0) ~current:deps.current
              ~query:(fun ~validate -> if deps.driver_available () then
                deps.query_bundle ~epoch_id:propose.epoch_id ~proposal_id:pid ~validate else Lwt.return_none) in
        if not (deps.current ()) then Lwt.return wait else
        match path with
        | Proposal_method.Missing -> Lwt.return wait
        | Invalid why ->
          Octra_log.warn "consensus" "event = proposal_body status = invalid reason = %s" why;
          Lwt.return reject
        | Method (wire, receipts) -> (match methods, rules, fees with
          | Some source, Some rules, Some fees ->
            check_method deps source ~rules ~fees ~calls ~private_work ~rate ~enhanced_update ~header:propose.header ~pid ~hashes:tx_hashes_hex ~request wire receipts
          | _ -> Lwt.return reject)
        | Earlier reply ->
        let local_preverify txs =
          let run_many txs = precheck ~calls ?private_work ~rate ~enhanced_update ~ordered:(Option.is_some prepare) ~run_many:(fun txs ->
            deps.validate_preverify_once
              ~state_root:local_ledger_root_for_preview
              ~tx_hashes:(if Option.is_some prepare then List.map Transaction.hash txs else tx_hashes_hex)
              txs) txs
          in
          let* shaped =
            time_verify propose pid Checks (fun () -> local_preverify_bundle ?rules ~chain_id ~epoch:propose.epoch_id
              ~run_many
              ~tx_hashes:tx_hashes_hex
              txs)
          in
          if shaped.skipped_count > 0 then
            Octra_log.warn "consensus"
              "verify_proposal local_preverify_skipped = %d sample = %s"
              shaped.skipped_count
              shaped.skipped_sample;
          let* shaped = match prepare with
            | None -> Lwt.return shaped
            | Some prepare ->
              let+ captured = capture prepare txs shaped in
              match captured with
              | Ok (local, _) -> local
              | Error _ -> {shaped with ready_txs = []; receipts_json = []} in
          Lwt.return Consensus_bundle_fetch.{
            txs = shaped.ready_txs;
            receipts_json = shaped.receipts_json;
            rejections = [];
          }
        in
        let proposal_id_short = proposal_id_short pid in
        let* bundle_state =
          time_verify propose pid Bundle (fun () -> Consensus_bundle_fetch.ensure_proposal
            {
              cached_proposal_bundle = (fun () ->
                deps.cached_bundle ~header:propose.header);
              local_preverify_bundle = (fun () ->
                local_preverify tx_list_local);
              local_bundle_valid = (fun bundle ->
                receipt_root_matches
                  ~header:propose.header
                  bundle.Consensus_bundle_fetch.receipts_json);
              driver_available = deps.driver_available;
              validate_bundle = (fun response ->
                deps.validate_bundle
                  ~header:propose.header
                  ~expected_hashes:tx_hashes_hex
                  response);
              query_bundle = (fun ~validate ->
                match reply with
                | Some r -> Lwt.return (if validate r then Some r else None)
                | None -> deps.query_bundle ~epoch_id:propose.epoch_id ~proposal_id:pid ~validate);
              store_proposal_bundle = (fun accepted ->
                let bundle = accepted.Consensus_bundle_fetch.bundle in
                deps.store_bundle
                  ~proposal_id:pid
                  ~tx_hashes:tx_hashes_hex
                  ~txs:bundle.txs
                  ~receipts_json:bundle.receipts_json);
            }
            ~epoch_id:propose.epoch_id
            ~proposal_id_short
            ~expected_hash_count:(List.length tx_hashes_hex)
            ~local_tx_count:(List.length tx_list_local)
            ~missing_count
            ~hashes_empty:
              (Consensus_bundle_cache.header_has_empty_bundle propose.header))
        in
        if not (deps.current ()) then Lwt.return wait else
        match bundle_state with
        | Consensus_bundle_fetch.Proposal_wait ->
          Lwt.return wait
        | Consensus_bundle_fetch.Proposal_ready proposal_bundle ->
        let tx_list = proposal_bundle.Consensus_bundle_fetch.txs in
        let receipts_json = proposal_bundle.receipts_json in
        match
            verify_bundle ?rules ?fees
              {
                public_key_for_tx = deps.public_key_for_tx;
                verify_address_pubkey = deps.verify_address_pubkey;
                verify_tx_signature = deps.verify_tx_signature;
              }
              ~limits:deps.limits
              ~header:propose.header
              ~expected_tx_count:(List.length propose.tx_hashes)
              tx_list
              receipts_json
        with
        | Error reason ->
          log_reject ~epoch_id:propose.epoch_id reason;
          Lwt.return reject
        | Ok verified ->
          let input_hashes = List.map Transaction.hash verified.inputs in
          let* prepared =
            time_verify propose pid Checks (fun () -> local_preverify_bundle ?rules ~chain_id ~epoch:propose.epoch_id
              ~run_many:(precheck ~calls ?private_work ~rate ~enhanced_update ~ordered:(Option.is_some prepare) ~run_many:(fun txs ->
                deps.validate_preverify_once
                  ~state_root:local_ledger_root_for_preview
                  ~tx_hashes:(if Option.is_some prepare then List.map Transaction.hash txs else input_hashes)
                  txs))
              ~tx_hashes:input_hashes
              verified.inputs)
          in
          if not (deps.current ()) then Lwt.return wait else
          let () =
            if prepared.skipped_count > 0 then
              Octra_log.warn "consensus"
                "verify_proposal local_preverify_skipped = %d sample = %s"
                prepared.skipped_count
                prepared.skipped_sample
          in
          let prepared_hashes =
            List.map Transaction.hash prepared.ready_txs
          in
          if prepared_hashes <> input_hashes || prepared.skipped_count > 0 then begin
            if Octra_core.Preverify_worker.may_retry
                 ~inputs:verified.inputs prepared.batch then begin
              Octra_log.warn "consensus"
                "defer proposal reason = preverify_unavailable epoch = %Ld"
                propose.epoch_id;
              Lwt.return wait
            end else begin
              Octra_log.warn "consensus"
                "reject proposal reason = local_preverify_mismatch epoch = %Ld"
                propose.epoch_id;
              Lwt.return reject
            end
          end else
            let executed = Octra_core.Tx_outcome.executed ~confirmed:verified.txs verified.rejections in
            let executed_hashes = List.map Transaction.hash executed in
            let local = {
              prepared with
              ready_txs = verified.txs;
              receipts_json =
                Octra_core.Preverify_worker.receipt_json_for_hashes
                  prepared.batch.ready
                  executed_hashes;
            } in
            let* captured = match prepare with
              | None -> Lwt.return_ok (local, None)
              | Some prepare ->
                let+ captured = capture prepare executed local in
                Result.map (fun ((local : local_preverify_bundle), execution) ->
                  let local = {local with ready_txs = verified.txs;
                    receipts_json = Octra_core.Preverify_worker.receipt_json_for_hashes
                      local.batch.ready executed_hashes} in
                  local, Some execution) captured in
            if not (deps.current ()) then Lwt.return wait else
            match captured with
            | Error error ->
              Octra_log.warn "consensus"
                "event = proposal_prepare status = unavailable epoch = %Ld reason = %s"
                propose.epoch_id error;
              Lwt.return wait
            | Ok (local, execution) ->
            match
              check_local_bundle
                ~expected_hashes:tx_hashes_hex
                proposal_bundle
                local
            with
            | Error reason ->
              Octra_log.warn "consensus"
                "reject proposal reason = local_preverify_mismatch epoch = %Ld detail = %s"
                propose.epoch_id
                reason;
              Lwt.return reject
            | Ok _ ->
            let tx_list = verified.txs in
            let receipts_json = verified.receipts_json in
            let preverify = verified.preverify in
            deps.store_bundle
              ~proposal_id:pid
              ~tx_hashes:tx_hashes_hex
              ~txs:tx_list
              ~receipts_json;
            let proposer = propose.header.creator_addr in
            let validator_addrs = List.map fst validator_pubkeys in
            let input_preverify =
              Octra_core.Preverify_commit.create ~calls ?private_work ~rate ~enhanced_update
                (Octra_core.Preverify_worker.receipts_for_hashes
                   prepared.batch.ready
                   input_hashes)
            in
            let* rejection_partition =
              match verified.rejections with
              | [] -> Lwt.return_ok ()
              | rejections ->
                let* result =
                  time_verify propose pid Outcomes (fun () -> match prepare with
                  | Some prepare ->
                    Lwt.map (Result.map snd)
                      (capture prepare verified.inputs prepared)
                  | None -> deps.preview {
                    epoch_id = propose.epoch_id;
                    epoch_ts = propose.header.ts;
                    proposal_id =
                      Printf.sprintf "verify-outcomes-%Ld" propose.epoch_id;
                    expected_prev_root = local_ledger_root_for_preview;
                    prev_state_root = our_root;
                    parent_commit = propose.parent_commit;
                    proposer;
                    validator_pubkeys;
                    preverify = input_preverify;
                    txs = verified.inputs;
                  })
                in
                Lwt.return (match prepare, result with
                  | Some _, Error error -> Error (`Unavailable error)
                  | _ -> Result.map_error (fun error -> `Invalid error)
                    (verify_preview_partition
                     ~inputs:verified.inputs
                     ~confirmed:tx_list
                     ~rejections
                     result))
            in
            if not (deps.current ()) then Lwt.return wait else
            match rejection_partition with
            | Error (`Unavailable reason) ->
              Octra_log.warn "consensus"
                "event = proposal_outcomes status = unavailable epoch = %Ld reason = %s"
                propose.epoch_id reason;
              Lwt.return wait
            | Error (`Invalid reason) ->
              Octra_log.warn "consensus"
                "reject proposal reason = rejection_partition_mismatch epoch = %Ld detail = %s"
                propose.epoch_id
                reason;
              Lwt.return reject
            | Ok () ->
            let* preview_result =
              time_verify propose pid State (fun () -> match execution with
              | Some result -> Lwt.return_ok result
              | None -> deps.preview {
                epoch_id = propose.epoch_id;
                epoch_ts = propose.header.ts;
                proposal_id = Printf.sprintf "verify-%Ld" propose.epoch_id;
                expected_prev_root = local_ledger_root_for_preview;
                prev_state_root = our_root;
                parent_commit = propose.parent_commit;
                proposer;
                validator_pubkeys;
                preverify;
                txs = Octra_core.Tx_outcome.executed ~confirmed:tx_list verified.rejections;
              })
            in
            if not (deps.current ()) then Lwt.return wait else
            match
              let charged = List.filter (fun (r : Octra_core.Tx_outcome.rejection) ->
                r.charged) verified.rejections in
              let charged = Octra_core.Tx_outcome.build
                ~inputs:(Octra_core.Tx_outcome.executed ~confirmed:tx_list charged)
                ~charged:(List.map (fun (r : Octra_core.Tx_outcome.rejection) -> r.tx) charged)
                (List.map (fun (r : Octra_core.Tx_outcome.rejection) ->
                  r.tx, r.error_type, r.reason) charged) in
              Result.bind charged (fun rejections -> verify_preview_partition
                ~inputs:(Octra_core.Tx_outcome.executed ~confirmed:tx_list rejections)
                ~confirmed:tx_list
                ~rejections
                preview_result)
            with
            | Error reason ->
              Octra_log.warn "consensus"
                "reject proposal reason = accepted_partition_mismatch epoch = %Ld detail = %s"
                propose.epoch_id
                reason;
              Lwt.return reject
            | Ok () ->
            let decision =
            preview_decision
              ~root_to_raw32:deps.root_to_raw32
              ~epoch_id:propose.epoch_id
              ~tx_hashes:tx_hashes_hex
              ~tx_count:(List.length tx_list)
              ~start_txid:(deps.next_txid ())
              ~prev_eic_root:(deps.prev_eic_root ())
              ~local_ledger_root:local_ledger_root_for_preview
              ~proposed_state_root:propose.header.proposed_state_root
              ~preview:(preview_status_of_result preview_result)
          in
            let root_matches =
            match decision with
            | Preview_accept _ ->
              Octra_log.info "consensus"
                "accept proposal epoch = %Ld root = verified txs = %d"
                propose.epoch_id
                (List.length tx_list);
              true
            | Preview_root_mismatch { computed_root; _ } ->
              if deps.layera_diag_live () then
                log_layera_preview_mismatch
                  ~epoch_id:propose.epoch_id
                  ~round:propose.round
                  ~proposer
                  ~tx_count:(List.length tx_list)
                  ~expected_root:propose.header.proposed_state_root
                  ~computed_root
                  ~tx_list_hash:propose.header.tx_list_hash
                  ~tx_hashes:tx_hashes_hex
                  (deps.layera_diag_context ~validator_addrs);
              Octra_log.warn "consensus"
                "reject proposal reason = state_root_mismatch epoch = %Ld"
                propose.epoch_id;
              false
            | Preview_error_reject error ->
              if deps.layera_diag_live () then
                log_layera_preview_error
                  ~epoch_id:propose.epoch_id
                  ~round:propose.round
                  ~proposer:propose.header.creator_addr
                  ~error
                  (deps.layera_diag_context ~validator_addrs);
              Octra_log.warn "consensus"
                "reject proposal reason = preview_failed error = %s"
                error;
              false
          in
            if root_matches then begin
              deps.set_prev_root_streak 0;
              deps.set_state_root_streak 0;
              deps.set_proposal tx_list tx_hashes_hex;
              deps.share_txs tx_list;
              deps.store_bundle
                ~proposal_id:pid
                ~tx_hashes:tx_hashes_hex
                ~txs:tx_list
                ~receipts_json;
              Lwt.return accept
            end else begin
              Lwt.return reject
            end

let verify_proposal ?methods ?rules ?fees ?prepare (deps : verify_proposal_deps) ~chain_id propose =
  let module Work = Octra_core.Exec_resource in
  Work.select ~running:deps.current (fun () ->
    Lwt.catch (fun () -> verify_current ?methods ?rules ?fees ?prepare deps ~chain_id propose) (function
      | Work.Unavailable Work.Time | Work.Exhausted (_, Work.Time) | Work.Window_expired _ ->
        Lwt.return Octra_consensus.C_driver.Proposal_wait
      | error -> Lwt.fail error))

let proposal_inputs (deps : _ author_deps) epoch =
  deps.current_epoch (), deps.current_round (), deps.cached_head (),
  deps.prev_eic_root (), deps.next_txid (), deps.head_txid_hi (),
  deps.proposer (), deps.validator_pubkeys epoch, deps.parent_commit ~epoch_id:epoch,
  (if epoch <= 0L then None else deps.previous_epoch_ts (Int64.pred epoch))

let rec make_attempt ~wrap ~member ?offer ?rules ?clock ?limit ?(accept = fun () -> true) ?(finish = fun () -> false)
    ~replay_cut ~hold_time ~hold_window ~saved ~replay ~remember ~refill ~steps ~deferred ~cut_lanes ~refusals ?prepare ?private_slots (deps : _ author_deps)
    ~chain_id ~root_to_raw32 ~limits ~epoch_id =
  match payment_slots ?rules ~chain_id ~epoch:epoch_id private_slots, payment_keys rules ~chain_id ~epoch:epoch_id with
  | Error reason, _ | _, Error reason -> Octra_log.warn "consensus" "proposal work rules unavailable: %s" reason; Lwt.return_none
  | Ok private_slots, Ok keys ->
  let open Lwt.Syntax in
  if not (deps.current ()) then Lwt.return_none else
  let* proposal_check =
    handle_proposal_check
      ~start_height:deps.start_height
      ~epoch_id
      ~current_epoch:(deps.current_epoch ())
      ~state_attested:(deps.state_attested ())
      ~quarantine_active:(deps.quarantine_active ())
      ~quarantine_reason:(deps.quarantine_reason ())
  in
  if not (deps.current ()) then Lwt.return_none else
  match proposal_check, Octra_core.Rule_graph.proposal_clock rules ~chain_id with
  | Proposal_defer, _ ->
    Lwt.return_none
  | Proposal_proceed, Error reason ->
    Octra_log.warn "consensus" "defer proposal reason = %s" reason;
    Lwt.return_none
  | Proposal_proceed, Ok time_for ->
    let now = deps.now () in
    let delay_ms =
      if epoch_id <= 0L then
        0L
      else
        match deps.previous_epoch_ts (Int64.pred epoch_id) with
        | Some previous ->
          let rule = time_for ~epoch_id in
          Octra_consensus.Epoch_time.delay_ms ~rule ~now ~previous
        | None ->
          Octra_consensus.Epoch_time.interval_ms
    in
    if delay_ms > 0L then begin
      Octra_log.info "consensus"
        "defer proposal reason = epoch_time epoch = %Ld delay_ms = %Ld"
        epoch_id
        delay_ms;
      Lwt.return_none
    end else
    begin
      match deps.parent_commit ~epoch_id with
      | Error reason ->
        Octra_log.warn "consensus"
          "defer proposal reason = parent_commit epoch = %Ld detail = %s"
          epoch_id
          reason;
        Lwt.return_none
      | Ok parent_commit ->
    let* prev_ledger_root_opt = deps.read_prev_ledger_root () in
    if not (deps.current ()) then Lwt.return_none else
    let roots =
      proposal_roots
        ~root_to_raw32
        ~ledger_head:prev_ledger_root_opt
        ~cached_head:(deps.cached_head ())
    in
    let prev_ledger_root = roots.prev_ledger_root in
    let prev_root = roots.prev_state_root in
    let opening = Octra_core.Rule_graph.first_parent rules ~epoch:epoch_id in
    let wire_root = match opening with None -> prev_root | Some s -> s.previous in
    if not (Option.fold ~none:true ~some:(fun (s : Octra_core.Rule_graph.stopped) ->
      deps.cached_head () = Some s.head && parent_commit = None && prev_ledger_root_opt = Some (Octra_core.Head_manifest.ledger_state_root s.head)) opening)
    then Lwt.return_none else
    let proposal_round = deps.current_round () in
    let freeze_key = Consensus_bundle_cache.freeze_key ~epoch_id ~round:proposal_round in
    match deps.frozen_bundle freeze_key with
    | Some saved ->
      let frozen = frozen_proposal saved in
      if
        frozen.header.parent_commit_hash
        <> Octra_consensus.C_hash.parent_commit_hash_opt parent_commit
      then begin
        Octra_log.warn "consensus"
          "defer proposal reason = frozen_parent_commit_mismatch epoch = %Ld"
          epoch_id;
        Lwt.return_none
      end else if not (Option.fold ~none:true ~some:(fun s -> Result.is_ok (Consensus_parent_commit.first_header s frozen.header)) opening)
      then Lwt.return_none else if not (frozen_inputs_ok ?rules ~member ~chain_id ~epoch:epoch_id frozen) then Lwt.return_none
      else begin
        log_frozen_proposal ~epoch_id ~round:proposal_round frozen;
        Lwt.return_some ({
          header = frozen.header;
          tx_hashes = frozen.tx_hashes;
          parent_commit; proposal_id = frozen.proposal_id;
          txid_hi = frozen.header.txid_hi; txs = frozen.txs;
          receipts_json = frozen.receipts_json; frozen_bundle = saved;
        }, None)
      end
    | None ->
      let saved_inputs = proposal_inputs deps epoch_id in
      if deps.parent_commit ~epoch_id <> Ok parent_commit then Lwt.return_none else
      match Octra_core.Resource_lanes.queue_mode rules ~chain_id (Some epoch_id),
        Octra_core.Rule_graph.ready_modes rules ~chain_id epoch_id,
        Octra_core.Fee_opening.gate_terms ?rules ~chain_id epoch_id with
      | Error reason, _, _ | _, Error reason, _ | _, _, Error reason ->
        Octra_log.warn "consensus" "defer proposal selection reason = %s" reason;
        Lwt.return_none
      | Ok mode, Ok (ready, _), Ok (calls, private_work, rate, enhanced_update) ->
      let* paid = match offer with
        | None -> Lwt.return_none
        | Some choose ->
          Octra_core.Exec_resource.select ?clock ?limit ~running:deps.current (fun () ->
            choose ~current:deps.current ~prev_ledger_root ~prev_root ~wire_root ~parent_commit
              ~mode ~ready ~calls ~private_work ~rate ~enhanced_update ~private_slots ~ordered:(Option.is_some prepare)) in
      match paid with
      | Some envelope ->
        let* ledger = deps.read_prev_ledger_root () in
        if not (deps.current ()) || not (deps.state_attested ()) || deps.quarantine_active ()
          || ledger <> prev_ledger_root_opt || proposal_inputs deps epoch_id <> saved_inputs then Lwt.return_none
        else Lwt.return_some (envelope, Some freeze_key)
      | None when not (deps.current ()) -> Lwt.return_none
      | None ->
      let select = List.filter (fun tx -> deps.admits_tx tx
        && Result.is_ok (Octra_core.Resource_lanes.queue_check ~enhanced_update ~mode ~rate tx)
        && Result.is_ok (Octra_core.Tx_envelope.check_epoch ?rules ~chain_id ~epoch:epoch_id [tx])) in
      let tx_list_raw = deps.staging_txs () in
      let tx_list_selected = select tx_list_raw in
      let tx_list_selected =
        if ready <> Octra_core.Rule_graph.Active
          || not (List.exists Octra_core.Preverify_worker.snapshot_transition tx_list_selected)
        then tx_list_selected
        else
          let previous = Circle_turn.previous ~chain_id ~epoch:epoch_id
            ~lookup:deps.parent_txs parent_commit in
          let ordinary = select (deps.staging_txs ~circles:false ()) in
          Circle_turn.select ~ordered:(Option.is_some prepare)
            ~epoch:epoch_id ~previous ~ordinary tx_list_selected in
      let selected_hashes = List.map Transaction.hash tx_list_selected in
      let* pre_shape =
        Octra_core.Exec_resource.interrupt (fun () -> build_preverify
          ?private_work ?private_slots ?keys
          ~run_many:(precheck ~calls ?private_work ~rate ~enhanced_update ~ordered:(Option.is_some prepare) ~run_many:(fun txs ->
            deps.build_preverify_once
              ~state_root:prev_ledger_root
              ~tx_hashes:(if Option.is_some prepare then List.map Transaction.hash txs else selected_hashes)
              txs))
          ~limits
          tx_list_selected)
      in
      if not (deps.current ()) then Lwt.return_none else
      let () = log_build_skipped ~epoch_id pre_shape in
      let tx_list = pre_shape.txs in
      let pool = match private_slots with
        | None -> tx_list
        | Some _ ->
          Octra_core.Private_slots.select
            ~limits:{fhe = max_int; stealth = max_int}
            ~inputs:tx_list_selected ~ready:(Octra_core.Preverify_worker.txs pre_shape.batch) in
      log_build_preverify
        ~epoch_id
        ~round:proposal_round
        ~limits
        ~staging_total:(deps.staging_total ())
        ~raw_count:(List.length tx_list_raw)
        ~admitted_count:(List.length tx_list_selected)
        ~prev_root
        pre_shape;
      let proposer = deps.proposer () in
      let validator_pubkeys = deps.validator_pubkeys epoch_id in
      let epoch_ts = deps.now () in
      let refused = ref [] in
      let rec preview_until_stable attempt ceiling pool inputs remaining accumulated first =
        let measure = (2 * ((2 * List.length pool) - List.length inputs))
          + (if accumulated = [] then 1 else 0) in
        if not (deps.current ()) then Lwt.return_error "proposal context changed"
        else if Option.is_some prepare && !steps = 0 then
          Lwt.return_error "preview_work_limit"
        else if Option.is_none prepare && (measure < 0 || measure >= ceiling) then
          Lwt.return_error "preview_retry_limit"
        else
          let () = if Option.is_some prepare then decr steps in
          let remaining_hashes = List.map Transaction.hash remaining in
          let receipts =
            Octra_core.Preverify_worker.receipts_for_hashes
              pre_shape.batch.ready
              remaining_hashes
          in
          let preverify = Octra_core.Preverify_commit.create ~calls ?private_work ~rate ~enhanced_update receipts in
          let request = {
            epoch_id; epoch_ts; proposal_id = Printf.sprintf "propose-%Ld" epoch_id;
            expected_prev_root = prev_ledger_root; prev_state_root = prev_root;
            parent_commit; proposer; validator_pubkeys; preverify; txs = remaining;
          } in
          let* preview_result =
            match replay_cut ~replay remaining with
            | Some hash -> Lwt.return (`Skipped hash)
            | None ->
            Octra_core.Exec_resource.select ?clock ?limit ~running:deps.current (fun () ->
            Lwt.catch
              (fun () ->
                let defer ?(hold = true) ?(window = false) hash resource =
                  if not (deps.current ()) then
                    raise (Octra_core.Exec_resource.Unavailable Time);
                  if saved && resource = Octra_core.Exec_resource.Time && replay hash then
                    raise (Octra_core.Exec_resource.Exhausted (hash, resource));
                  match List.find_opt (fun tx -> Transaction.hash tx = hash) remaining with
                  | None -> failwith "preview resource identity"
                  | Some tx ->
                    let hold = hold && (resource <> Octra_core.Exec_resource.Time || hold_time hash) in
                    let fresh = not (List.exists (fun tx -> Transaction.hash tx = hash) !deferred) in
                    if resource = Octra_core.Exec_resource.Time then
                      cut_lanes := Octra_core.Resource_lanes.of_op tx.Transaction.op_type :: !cut_lanes;
                    deferred := Circle_refill.first (tx :: !deferred);
                    if hold && fresh then begin
                      (if window then hold_window else deps.hold_preview) ~epoch:epoch_id tx;
                      Octra_log.warn "consensus"
                      "event = proposal_resource_hold epoch = %Ld hash = %s resource = %s"
                      epoch_id hash (Octra_core.Exec_resource.name resource)
                    end else
                      Octra_log.info "consensus"
                        "event = proposal_window_skip epoch = %Ld hash = %s" epoch_id hash;
                    if resource = Octra_core.Exec_resource.Time && replay hash then
                      raise (Octra_core.Exec_resource.Exhausted (hash, resource)) in
                let module Inputs = Map.Make (String) in
                let module Lane = Octra_core.Resource_lanes in
                let lanes = List.map (fun tx -> Transaction.hash tx, Lane.of_op tx.Transaction.op_type)
                  remaining |> List.to_seq |> Inputs.of_seq in
                let continuing () = !deferred <> [] in
                let allow hash = match Inputs.find_opt hash lanes with
                  | Some Lane.Standard | None -> true
                  | Some lane -> not (List.mem lane !cut_lanes) in
                let accept () = accept () || (continuing () && finish ()) in
                let* result, partial = Octra_core.Exec_resource.preview ~replay ~allow ~accept
                  ~defer:(defer ~hold:true)
                  ~omit:(fun hash -> defer ~window:true hash Octra_core.Exec_resource.Time) (fun () ->
                let* result = match prepare with
                  | None -> Lwt.map (Result.map (fun execution -> execution, pre_shape.batch))
                      (deps.preview request)
                  | Some prepare -> Lwt.map (Result.map (fun prepared ->
                      let artifacts = prepared.execution.Octra_core.Epoch_exec.artifacts in
                      let executed = List.map fst artifacts.confirmed
                        @ List.filter_map (fun (row : Octra_core.Epoch_exec.tx_reject) ->
                          if row.charged then Some row.tx else None) artifacts.rejected
                        |> Transaction.consensus_order in
                      prepared.execution, prepared_batch executed prepared)) (prepare request) in
                Lwt.return result) in
                Lwt.return (`Result (result, partial)))
              (function
                | Octra_core.Exec_resource.Exhausted (hash, resource) ->
                  Lwt.return (`Exhausted (hash, resource))
                | Octra_core.Exec_resource.Window_expired hash -> Lwt.return (`Window hash)
                | error -> Lwt.fail error))
          in
          if not (deps.current ()) then Lwt.return_error "proposal context changed" else
          let defer ?(hold = true) ?(window = false) excluded resource =
            let fresh = List.filter (fun tx -> not (List.exists (fun prior ->
              Transaction.hash prior = Transaction.hash tx) !deferred)) excluded in
            let held = if not hold then [] else List.filter (fun tx ->
              resource <> Octra_core.Exec_resource.Time || hold_time (Transaction.hash tx)) fresh in
            if resource = Octra_core.Exec_resource.Time then
              cut_lanes := List.map (fun tx ->
                Octra_core.Resource_lanes.of_op tx.Transaction.op_type) excluded @ !cut_lanes;
            deferred := Circle_refill.first (excluded @ !deferred);
            List.iter ((if window then hold_window else deps.hold_preview) ~epoch:epoch_id)
              (Circle_refill.first held);
            let hashes = List.map Transaction.hash excluded in
            let exclude txs =
              if Option.is_some prepare || resource = Octra_core.Exec_resource.Time then
                Circle_refill.before
                  ~excluded:(excluded
                    @ List.map (fun row -> row.Octra_core.Epoch_exec.tx) accumulated) txs
              else List.filter (fun tx -> not (List.mem (Transaction.hash tx) hashes)) txs in
            let retained = exclude inputs in
            Octra_log.warn "consensus"
              "event = proposal_resource_deferred epoch = %Ld hash = %s count = %d resource = %s remaining = %d held = %b"
              epoch_id (List.hd hashes) (List.length excluded)
              (Octra_core.Exec_resource.name resource) (List.length retained) hold;
            let pool = exclude pool in
            preview_until_stable (attempt + 1) measure pool retained retained [] None
          in
          match preview_result with
          | `Skipped hash ->
            if saved then raise (Octra_core.Exec_resource.Unavailable Time);
            let excluded = List.filter (fun tx -> Transaction.hash tx = hash) remaining in
            if excluded = [] then Lwt.return_error "preview_resource_identity"
            else defer ~hold:false excluded Octra_core.Exec_resource.Time
          | `Window hash ->
            if saved && replay hash then
              raise (Octra_core.Exec_resource.Unavailable Time);
            let excluded = List.filter (fun tx -> Transaction.hash tx = hash) remaining in
            if excluded = [] then Lwt.return_error "preview_resource_identity"
            else defer ~window:true excluded Octra_core.Exec_resource.Time
          | `Exhausted (hash, resource) ->
            if saved && resource = Octra_core.Exec_resource.Time && replay hash then
              raise (Octra_core.Exec_resource.Unavailable Time);
            let excluded = List.filter (fun tx -> Transaction.hash tx = hash) remaining in
            if excluded = [] then Lwt.return_error "preview_resource_identity"
            else defer excluded resource
          | `Result (Stdlib.Error error, _) ->
            Lwt.return_error error
          | `Result (Stdlib.Ok (result, batch), partial) ->
            let artifacts = result.Octra_core.Epoch_exec.artifacts in
            let processed = List.map fst artifacts.confirmed
              @ List.map (fun row -> row.Octra_core.Epoch_exec.tx) artifacts.rejected in
            List.iter (fun tx -> remember (Transaction.hash tx)) processed;
            let inputs, remaining, pool = if not partial then inputs, remaining, pool else
              let module Hashes = Set.Make (String) in
              let hashes = List.map Transaction.hash processed |> Hashes.of_list in
              let finished tx = Hashes.mem (Transaction.hash tx) hashes in
              let retained = List.filter finished (Transaction.consensus_order remaining) in
              if List.length retained <> List.length processed then
                failwith "preview selection differs";
              let omitted = List.filter (fun tx -> not (finished tx)) remaining
                |> List.map Transaction.hash |> Hashes.of_list in
              let keep tx = not (Hashes.mem (Transaction.hash tx) omitted) in
              List.filter keep inputs, retained, List.filter keep pool in
            let paid, unpaid = List.partition
              (fun (r : Octra_core.Epoch_exec.tx_reject) -> r.charged) artifacts.rejected in
            let charged = List.map (fun (r : Octra_core.Epoch_exec.tx_reject) -> r.tx) paid in
            let confirmed = Transaction.consensus_order (List.map fst artifacts.confirmed @ charged) in
            begin
              match
                preview_partition
                  ~input_txs:remaining
                  ~confirmed
                  ~rejected:unpaid
              with
              | Preview_partition_invalid ->
                Lwt.return_error "preview_partition_mismatch"
              | Preview_partition_stable stable_txs ->
                begin
                  match
                    Octra_core.Tx_outcome.build
                      ~charged
                      ~inputs
                      (rejection_tuples (accumulated @ paid))
                  with
                  | Error error ->
                    Lwt.return_error ("preview_outcome_invalid:" ^ error)
                  | Ok rejections ->
                    let plain = List.map fst artifacts.confirmed in
                    match first with
                    | Some prior when Result.is_error (verify_preview_partition
                        ~inputs ~confirmed:plain ~rejections (Stdlib.Ok prior)) ->
                      begin
                        match preview_moved ~prior ~result with
                        | Error error -> Lwt.return_error error
                        | Ok moved ->
                          let changed = List.filter (fun tx ->
                            List.mem (Transaction.hash tx) moved) inputs in
                          let exclude txs =
                            if Option.is_some prepare then Circle_refill.before ~excluded:changed txs
                            else List.filter (fun tx -> not (List.mem (Transaction.hash tx) moved)) txs in
                          let retained = exclude inputs in
                          Octra_log.info "consensus"
                            "event = proposal_outcome_deferred epoch = %Ld count = %d entries = %d"
                            epoch_id (List.length changed) (List.length retained);
                          let pool = if Option.is_some prepare then pool else exclude pool in
                          preview_until_stable (attempt + 1) measure pool retained retained [] None
                      end
                    | _ ->
                    if Option.is_some prepare then
                      List.iter (fun (item : Octra_core.Epoch_exec.tx_reject) ->
                        deps.evict_preview ~epoch:epoch_id item.tx;
                        refused := item.tx :: !refused) accumulated;
                    Lwt.return_ok
                      (build_preview_output
                         ~root_to_raw32
                         ~epoch_id
                         ~start_txid:(deps.next_txid ())
                         ~prev_eic_root:(deps.prev_eic_root ())
                         ~prev_ledger_root
                         ~default_ledger_root:prev_root
                         ~input_txs:stable_txs
                         ~batch
                         ~rejections
                         ~preview_result:(Stdlib.Ok result))
                end
              | Preview_partition_retry { confirmed; rejections = current } ->
                let excluded = List.filter_map (fun (row : Octra_core.Epoch_exec.tx_reject) ->
                  if Octra_core.Tx_envelope.omit_update rules ~epoch:epoch_id row.tx.op_type row.error_type
                  then Some row.tx else None) current in
                if excluded <> [] then begin
                  let excluded = Circle_refill.first excluded in
                  List.iter (fun tx -> deps.evict_preview ~epoch:epoch_id tx) excluded;
                  refused := excluded @ !refused;
                  let keep = Circle_refill.before ~excluded in
                  let inputs = keep inputs in
                  preview_until_stable (attempt + 1) measure (keep pool) inputs inputs [] None
                end else
                let unavailable = List.filter (fun row ->
                  let code = row.Octra_core.Epoch_exec.error_type in
                  code = "vm_transition_incomplete" || code = "vm_transition_exception") current in
                let () = if Option.is_some prepare then
                  let rejected = List.filter (fun row -> not (List.mem row unavailable)) current in
                  refusals := Circle_refill.first
                    (List.map (fun row -> row.Octra_core.Epoch_exec.tx) rejected @ !refusals) in
                if Option.is_some prepare && unavailable <> [] then
                  defer (List.map (fun row -> row.Octra_core.Epoch_exec.tx) unavailable) Octra_core.Exec_resource.Host
                else
                let count = List.length inputs in
                let inputs, confirmed, pool, current =
                  if Option.is_none prepare || accumulated <> [] then inputs, confirmed, pool, current
                  else
                    let module Hashes = Set.Make (String) in
                    let rejected = List.map (fun row -> row.Octra_core.Epoch_exec.tx) current
                      |> Circle_refill.first in
                    let hashes = List.map Transaction.hash rejected |> Hashes.of_list in
                    let current = List.filter (fun row ->
                      Hashes.mem (Transaction.hash row.Octra_core.Epoch_exec.tx) hashes) current in
                    let retained = List.map Transaction.hash confirmed
                      |> Hashes.of_list |> Hashes.union hashes in
                    let inputs = List.filter (fun tx ->
                      Hashes.mem (Transaction.hash tx) retained) inputs
                      |> Circle_refill.through ~rejected in
                    inputs, confirmed,
                    Circle_refill.before ~excluded:rejected pool, current in
                Octra_log.warn "consensus"
                  "event = proposal_preview_retry epoch = %Ld attempt = %d rejected = %d remaining = %d"
                  epoch_id
                  attempt
                  (List.length current)
                  (List.length confirmed);
                let refill = match prepare, private_slots with
                    | Some _, _ -> None
                    | None, None -> None
                    | None, Some slots ->
                      let module Hashes = Set.Make (String) in
                      let included = List.map Transaction.hash inputs |> Hashes.of_list in
                      let fresh tx = not (Hashes.mem (Transaction.hash tx) included) in
                      let eligible = confirmed @ List.filter fresh pool in
                      let selected = Octra_core.Private_slots.choose
                        ~keys ~limits:slots ~inputs:eligible ~ready:eligible in
                      let extended = (cap ?private_work ~limits (inputs @ List.filter fresh selected)).txs in
                      if List.length extended > List.length inputs then Some extended else None in
                match refill with
                | Some extended ->
                  preview_until_stable (attempt + 1) measure pool extended extended [] None
                | None ->
                if Option.is_some prepare && List.length inputs <> count then
                  preview_until_stable (attempt + 1) measure pool inputs inputs [] None
                else if accumulated = [] then begin
                  preview_until_stable
                    (attempt + 1)
                    measure
                    pool
                    inputs
                    confirmed
                    current
                    (Some result)
                end else
                  let module Hashes = Set.Make (String) in
                  let deferred =
                    List.map
                      (fun (item : Octra_core.Epoch_exec.tx_reject) ->
                        Transaction.hash item.tx)
                      current
                    |> Hashes.of_list
                  in
                  let retained =
                    if Option.is_some prepare then
                      Circle_refill.before ~excluded:(List.map (fun row ->
                        row.Octra_core.Epoch_exec.tx) current) inputs
                    else List.filter
                      (fun tx -> not (Hashes.mem (Transaction.hash tx) deferred))
                      inputs
                  in
                  Octra_log.info "consensus"
                    "event = proposal_dependency_deferred epoch = %Ld count = %d entries = %d"
                    epoch_id
                    (Hashes.cardinal deferred)
                    (List.length retained);
                  let pool = if Option.is_some prepare then pool else List.filter (fun tx ->
                    not (Hashes.mem (Transaction.hash tx) deferred)) pool in
                  preview_until_stable (attempt + 1) measure pool retained retained [] None
            end
      in
      let* stable_preview = preview_until_stable 1 ((4 * List.length pool) + 2)
        pool tx_list tx_list [] None in
      if not (deps.current ()) then Lwt.return_none else
      match stable_preview with
      | Stdlib.Error error ->
        Octra_log.warn "consensus"
          "defer proposal reason = preview_failed epoch = %Ld detail = %s"
          epoch_id
          error;
        Lwt.return_none
      | Stdlib.Ok build_output ->
        let build_plan = build_output.plan in
        let final_tx_list = build_plan.members.items in
        let envelope = build_proposal_envelope
          ~chain_id ~epoch_id ~prev_state_root:wire_root
          ~members:{build_plan.members with items = List.map wrap final_tx_list}
          ~receipts_json:build_output.receipts_json
          ~proposed_state_root:build_plan.proposed_state_root ~creator_addr:proposer
          ~next_txid:(deps.next_txid ()) ~head_txid_hi:(deps.head_txid_hi ())
          ~parent_commit ~ts:epoch_ts in
        let saved = envelope, Some freeze_key in
        let refill = if not (accept ()) then None
          else if Option.is_some prepare && (not refill || !steps < 2) then None
          else if Option.is_some prepare then
            Circle_refill.work ~selected:build_output.executed ~rejected:(!refused @ !deferred) tx_list_selected
          else Circle_refill.select ~selected:tx_list ~confirmed:final_tx_list
            ~rejected:build_output.rejected_count tx_list_selected in
        match refill with
        | Some remaining ->
          if List.length remaining >= List.length tx_list_selected then
            Lwt.return_none
          else
          begin
          if Option.is_none prepare then List.iter (fun tx -> deps.evict_preview tx) tx_list;
          let deps = {deps with staging_txs = (fun ?(circles = true) () ->
            if circles then remaining else Circle_refill.without remaining)} in
          Lwt.catch (fun () ->
            make_attempt ~wrap ~member ?rules ?clock ?limit ~accept ~finish ~replay_cut ~hold_time ~hold_window
              ~saved:(Option.is_some prepare) ~replay ~remember ~refill:false ~steps ~deferred ~cut_lanes ~refusals ?prepare ?private_slots deps
              ~chain_id ~root_to_raw32 ~limits ~epoch_id) (function
            | Octra_core.Exec_resource.Unavailable Time when Option.is_some prepare ->
              if not (deps.current ()) then Lwt.return_none else
              let* ledger = Octra_core.Exec_resource.interrupt deps.read_prev_ledger_root in
              if not (deps.current ()) || not (deps.state_attested ())
                  || deps.quarantine_active () || build_plan.preview_error <> None
                  || Option.is_none ledger || ledger <> prev_ledger_root_opt
                  || proposal_inputs deps epoch_id <> saved_inputs
                  || Option.is_some (deps.frozen_bundle freeze_key) then
                Lwt.return_none
              else Lwt.return_some saved
            | error -> Lwt.fail error)
          end
        | None ->
        log_preview_result ~epoch_id (List.length final_tx_list) build_plan;
        Lwt.return_some saved
    end

let build_proposal ~wrap ~member ?offer ?rules ?clock ?limit ?accept ?finish ?prepare ?private_slots ?hold_window
    ?(replay_cut = fun ~replay:_ _ -> None) ?(hold_time = fun _ -> true)
    deps ~chain_id ~root_to_raw32 ~limits ~epoch_id =
  let hold_window = Option.value hold_window ~default:deps.hold_preview in
  let steps = ref 4 in
  let deferred = ref [] in
  let cut_lanes = ref [] in
  let refusals = ref [] in
  let module Hashes = Set.Make (String) in
  let completed = ref Hashes.empty in
  let replay hash = Hashes.mem hash !completed in
  let remember hash = completed := Hashes.add hash !completed in
  match prepare with
  | None ->
    make_attempt ~wrap ~member ?offer ?rules ?clock ?limit ?accept ?finish ~replay_cut ~hold_time ~hold_window ~saved:false ~replay ~remember ~refill:true ~steps ~deferred ~cut_lanes ~refusals ?private_slots deps
      ~chain_id ~root_to_raw32 ~limits ~epoch_id
  | Some _ ->
    let captured = ref None in
    let removed = ref [] in
    let deps = {deps with
      staging_txs = (fun ?(circles = true) () ->
        let txs = deps.staging_txs ~circles () in
        if circles && Option.is_none !captured then captured := Some txs;
        txs);
      evict_preview = (fun ?epoch tx ->
        deps.evict_preview ?epoch tx;
        removed := tx :: !removed);
    } in
    let open Lwt.Syntax in
    let* result = make_attempt ~wrap ~member ?offer ?rules ?clock ?limit ?accept ?finish ~replay_cut ~hold_time ~hold_window ~saved:false ~replay ~remember ~refill:true ~steps ~deferred ~cut_lanes ~refusals ?prepare ?private_slots deps
      ~chain_id ~root_to_raw32 ~limits ~epoch_id in
    match result with
    | None when !steps = 0 && deps.current () ->
      let inputs = Option.value !captured ~default:[] in
      let excluded = !removed @ !refusals @ !deferred in
      let module Hashes = Set.Make (String) in
      let held = ref Hashes.empty in
      let hold () =
        let removed = List.map Transaction.hash !removed |> Hashes.of_list in
        List.iter (fun tx ->
          let hash = Transaction.hash tx in
          if not (Hashes.mem hash removed || Hashes.mem hash !held) then begin
            deps.hold_preview ~epoch:epoch_id tx;
            held := Hashes.add hash !held
          end) (Circle_refill.first !refusals) in
      hold ();
      let retained = Circle_refill.before ~excluded inputs in
      Octra_log.info "consensus"
        "event = proposal_sender_reserve epoch = %Ld remaining = %d"
        epoch_id (List.length retained);
      let deps = {deps with staging_txs = (fun ?(circles = true) () ->
        if circles then retained else Circle_refill.without retained)} in
      let* result = make_attempt ~wrap ~member ?rules ?clock ?limit ?accept ?finish ~replay_cut ~hold_time ~hold_window ~saved:false ~replay ~remember ~refill:false ~steps:(ref 2) ~deferred ~cut_lanes ~refusals
        ?prepare ?private_slots deps
        ~chain_id ~root_to_raw32 ~limits ~epoch_id
      in
      if deps.current () then hold ();
      Lwt.return result
    | _ -> Lwt.return result

let publish_priced ~rules ~fees ~member ~current ~publish (block : _ Consensus_bundle_cache.frozen_block) =
  let module Notes = Octra_core.Tx_outcome.Signed in
  let ( let* ) = Result.bind in
  if not (Consensus_bundle_validation.fee_parent (Some rules) (Some fees) block.header)
  then Error "verification fee parent differs" else
  let* parts = Notes.split block.receipts_json in
  let* inputs = Notes.merge ~confirmed:(List.map member block.txs) ~rejections:parts.rejections in
  let* () = Fees.check_offers fees ~rules inputs in
  if current () then publish block else Error "proposal is no longer current"

let author ~wrap ~member ?offer ?rules ?fees ?(clock = fun () -> Int64.to_float (Mtime_clock.elapsed_ns ()) /. 1e9)
    ?budget ?prepare ?private_slots (deps : _ author_deps)
    ~chain_id ~root_to_raw32 ~limits ~epoch_id =
  let budget = match budget with
    | Some budget -> budget
    | None -> float_of_int (Octra_consensus.C_engine.timeout_ms
        ~round:(deps.current_round ()) ~step:Octra_consensus.C_types.ProposeStep) /. 1000. in
  if not (Float.is_finite budget) || budget <= 0. then invalid_arg "proposal duration invalid";
  let started, budget = Option.value (Octra_consensus.C_proposal_work_gate.window ())
    ~default:(clock (), budget) in
  let reserve = min (budget /. 2.) (max 3. (budget /. 3.)) in
  let deadline = started +. budget -. reserve in
  let margin = min 1. ((budget -. reserve) /. 10.) in
  let accept () = clock () < started +. (budget -. reserve) /. 2. in
  let finish () = clock () < deadline -. margin in
  let priced = Fees.matches rules ~chain_id ~epoch:epoch_id fees in
  let current () = priced && deps.current () && clock () < deadline
    && Option.fold ~none:true ~some:(fun block -> deps.cached_head () = Some (Fees.parent block)) fees in
  let deps = {deps with current} in
  let module Work = Octra_core.Exec_resource in
  let module Times = Map.Make (String) in
  let module Hashes = Set.Make (String) in
  let spent = ref Times.empty in
  let short_windows = ref Hashes.empty in
  let renewals = ref Hashes.empty in
  let record hash seconds =
    let prior = Option.value (Times.find_opt hash !spent) ~default:0. in
    spent := Times.add hash (max prior seconds) !spent in
  let spare tx = margin *. (if Octra_core.Resource_lanes.of_op tx.Transaction.op_type
    <> Octra_core.Resource_lanes.Standard then 2. else 1.) in
  let replay_cut ~replay txs =
    let available = deadline -. clock () in
    let rec scan used = function
      | [] -> None
      | tx :: rest ->
        let hash = Transaction.hash tx in
        if not (replay hash) then scan used rest else
        let total = used +. Option.value (Times.find_opt hash !spent) ~default:0. in
        if total >= available -. spare tx then begin
          short_windows := Hashes.add hash !short_windows;
          Some hash
        end else scan total rest in
    scan 0. (Transaction.consensus_order txs) in
  let hold_time hash = not (Hashes.mem hash !short_windows) in
  let hold_window ~epoch tx =
    if not (Hashes.mem (Transaction.hash tx) !renewals) then deps.hold_preview ~epoch tx
    else
      let result = match deps.cached_head () with
        | None -> Error "preview head unavailable"
        | Some head -> Octra_core.Tx_staging.Preview.send (Renew {
            head = Int64.of_int head.epoch_id; epoch; hash = Transaction.hash tx}) in
      if Result.is_error result then raise (Work.Unavailable Work.Host) in
  let scale hash base =
    let costly = Option.fold ~none:false ~some:(fun tx ->
        Octra_core.Resource_lanes.of_op tx.Transaction.op_type <> Octra_core.Resource_lanes.Standard)
      (Octra_core.Tx_staging.find_by_hash hash) in
    let spare = margin *. (if costly then 2. else 1.) in
    let operation = Octra_core.Tx_staging.preview_limit hash base in
    let completion = max 0.001 (deadline -. clock () -. spare) in
    if Option.value (Times.find_opt hash !spent) ~default:0. >= completion then begin
      short_windows := Hashes.add hash !short_windows;
      renewals := Hashes.remove hash !renewals;
      raise (Work.Window_expired hash)
    end;
    if operation <= completion then begin
      short_windows := Hashes.remove hash !short_windows;
      renewals := Hashes.remove hash !renewals;
      Work.Operation operation
    end else begin
      if base > completion then begin
        short_windows := Hashes.add hash !short_windows;
        renewals := Hashes.remove hash !renewals
      end else begin
        short_windows := Hashes.remove hash !short_windows;
        renewals := Hashes.add hash !renewals
      end;
      Work.Completion completion
    end in
  let open Lwt.Syntax in
  let* selected = Work.select ~clock ~scale ~record ~running:current (fun () ->
    Lwt.catch (fun () ->
      build_proposal ~wrap ~member ?offer ?rules ~clock ~limit:(min 90. (budget /. 4.)) ~accept ~finish ~replay_cut ~hold_time ~hold_window ?prepare ?private_slots deps
        ~chain_id ~root_to_raw32 ~limits ~epoch_id) (function
      | Work.Unavailable resource ->
        Octra_log.warn "consensus"
          "event = proposal_resource_stop epoch = %Ld resource = %s"
          epoch_id (Work.name resource);
        Lwt.return_none
      | error -> Lwt.fail error)) in
  match selected with
  | None -> Lwt.return_none
  | Some _ when not (current ()) -> Lwt.return_none
  | Some (envelope, freeze_key) ->
    if Option.fold ~none:false ~some:(fun key ->
        Option.is_some (deps.frozen_bundle key)) freeze_key then Lwt.return_none else
    let publication = match rules, fees with
      | Some graph, Some block -> publish_priced ~rules:graph ~fees:block ~member ~current
          ~publish:deps.publish_bundle envelope.frozen_bundle
      | _, None when Consensus_bundle_validation.fee_parent rules None envelope.header ->
        deps.publish_bundle envelope.frozen_bundle
      | _ -> Error "verification fee parent differs" in
    match publication with
    | Error detail ->
      Octra_log.warn "consensus" "defer proposal reason = publication_refused epoch = %Ld detail = %s" epoch_id detail;
      Lwt.return_none
    | Ok () ->
    Option.iter (fun _ ->
      deps.set_proposal envelope.txs envelope.tx_hashes;
      Octra_log.info "consensus"
        "proposing epoch = %Ld txs = %d txid_hi = %Ld"
        epoch_id (List.length envelope.txs) envelope.txid_hi) freeze_key;
    Option.iter (fun key -> deps.freeze key envelope.frozen_bundle) freeze_key;
    Lwt.return_some Octra_consensus.C_driver.{header = envelope.header;
      tx_hashes = envelope.tx_hashes; parent_commit = envelope.parent_commit}

let make_proposal ?rules = author ~wrap:Fun.id ~member:exact ?offer:None ?rules

type order_source = {
  queue : ?circles:bool -> unit -> Transaction.request list;
  execute : method_preview;
}

let priced_proposal source rules fees (deps : Transaction.request author_deps) ~chain_id ~root_to_raw32 ~limits ~epoch_id
    ~current ~prev_ledger_root ~prev_root ~wire_root ~parent_commit ~mode ~ready ~calls ~private_work ~rate ~enhanced_update ~private_slots ~ordered =
  let module K = Octra_core in
  let module M = Proposal_method in
  let module W = K.Exec_resource in
  let open Lwt.Syntax in
  let queue = source.queue () in
  if not (M.has_order queue) then Lwt.return_none else
  let eligible = List.filter (fun tx -> deps.admits_tx tx && Result.is_ok (K.Resource_lanes.queue_check ~enhanced_update ~mode ~rate tx)
    && Result.is_ok (K.Tx_envelope.check_epoch ~rules ~chain_id ~epoch:epoch_id [tx])) in
  let plain = eligible (M.ordinary queue) in
  let plain = if ready <> K.Rule_graph.Active || not (List.exists K.Preverify_worker.snapshot_transition plain) then plain else
    let previous = Circle_turn.previous ~chain_id ~epoch:epoch_id ~lookup:deps.parent_txs parent_commit in
    Circle_turn.select ~ordered ~epoch:epoch_id ~previous ~ordinary:(eligible (M.ordinary (source.queue ~circles:false ()))) plain in
  let available = M.ready_members plain queue in
  let chosen, _, _ = Proposal_budget.select ?private_work ~limits ~member:Fun.id available in
  if not (M.has_order chosen) then Lwt.return_none else
  let* shape = W.interrupt (fun () -> build_preverify ?private_work ?private_slots ~limits
    ~run_many:(precheck ~calls ?private_work ~rate ~enhanced_update ~ordered ~run_many:(fun txs ->
      deps.build_preverify_once ~state_root:prev_ledger_root ~tx_hashes:(List.map Transaction.hash txs) txs))
    (M.ordinary chosen)) in
  let txs = M.ready_members shape.txs chosen in
  if not (current ()) || not (M.has_order txs) || Result.is_error (Fees.check_offers fees ~rules txs) then Lwt.return_none else
  let preverify = K.Preverify_commit.create ~calls ?private_work ~rate ~enhanced_update shape.receipts in
  let proposer = deps.proposer () and stamp = deps.now () in
  let request = {epoch_id; epoch_ts = stamp; proposal_id = Printf.sprintf "propose-%Ld" epoch_id;
    expected_prev_root = prev_ledger_root; prev_state_root = prev_root; parent_commit; proposer;
    validator_pubkeys = deps.validator_pubkeys epoch_id; preverify; txs} in
  let* result = Lwt.catch (fun () -> source.execute request) (function
    | W.Exhausted (id, _) ->
      if current () && List.exists (fun item -> Transaction.request_id item = id) txs then
        ignore (K.Tx_staging.Preview.send (Hold {head = Int64.pred epoch_id; epoch = epoch_id; hash = id}));
      Lwt.return_error "Program preview unavailable"
    | W.Unavailable _ | W.Window_expired _ -> Lwt.return_error "Program preview unavailable"
    | error -> Lwt.fail error) in
  if not (current ()) then Lwt.return_none else
  let assembled =
    let ( let* ) = Result.bind in
    let* execution, local = result in
    let* confirmed, receipts_json = M.authored txs execution local in
    let members = confirmed_members confirmed and next_txid = deps.next_txid () in
    let index = preview_eic_root ~epoch_id ~tx_hashes:members.ids ~start_txid:next_txid ~prev_eic_root:(deps.prev_eic_root ()) in
    let root = K.Epoch_index_commitment.folded_state_root ~ledger_state_root:execution.post_state_root ~epoch_index_root:index in
    let envelope = build_proposal_envelope ~chain_id ~epoch_id ~prev_state_root:wire_root ~members ~receipts_json
      ~proposed_state_root:(root_to_raw32 root) ~creator_addr:proposer ~next_txid ~head_txid_hi:(deps.head_txid_hi ()) ~parent_commit ~ts:stamp in
    let* wire = Consensus_bundle_validation.read_requests ~header:envelope.header
      (members.ids, List.map Transaction.request_bytes confirmed, receipts_json) in
    let* () = Consensus_bundle_validation.check_priced rules envelope.header wire in
    Ok envelope in
  match assembled with
  | Ok envelope -> Lwt.return_some envelope
  | Error reason -> Octra_log.warn "consensus" "event = program_proposal_skipped epoch = %Ld reason = %s" epoch_id reason; Lwt.return_none

let make_member_proposal ?orders ?rules ?fees ?clock ?budget ?prepare ?private_slots deps ~chain_id ~root_to_raw32 ~limits ~epoch_id =
  let build ?offer () = author ~wrap:exact ~member:Fun.id ?offer ?rules ?fees ?clock ?budget ?prepare ?private_slots deps
    ~chain_id ~root_to_raw32 ~limits ~epoch_id in
  match orders, rules, fees with
  | Some source, Some graph, Some block ->
    (match Octra_bootstrap.State_sync.method_book rules epoch_id with
     | Ok (Some _) -> build ~offer:(priced_proposal source graph block deps ~chain_id ~root_to_raw32 ~limits ~epoch_id) ()
     | Ok None -> build ()
     | Error reason -> Octra_log.warn "consensus" "event = program_price_unavailable epoch = %Ld reason = %s" epoch_id reason; Lwt.return_none)
  | _ -> build ()