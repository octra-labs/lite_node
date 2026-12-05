(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module N = Octra_node_runtime
module V = Octra_consensus.C_types
module S = C.Store_irmin
module D = C.Store_chaindata
module G = N.Consensus_catchup_shell
module J = N.Consensus_finality_journal
module F = N.Consensus_finality_state
module I = C.Epoch_index_commitment
module Tx = C.Transaction

let ok = function Ok value -> value | Error reason -> failwith reason
let need why value = if not value then failwith why
let unused _ = failwith "unexpected work block lookup"
let raw = N.Text.hex_to_string
let hex value = Digestif.SHA256.(to_hex (of_raw_string value))

let body ~opening ~directory ~refusals ~rules ~store ~ledger ~data ~head ~parent ~state ~chain ~closing (v : G.validated_record) =
  let open Lwt.Syntax in
  let record = v.record and epoch = Int64.to_int v.record.epoch_id in
  let members = (Option.get record.finality).validator_set in
  let pubkeys = List.map (fun (m : V.validator_info) -> m.address, Base64.encode_exn m.pubkey) members.validators in
  let before = head.C.Head_manifest.state_root in
  let proposer = Option.get (F.find_proposer state epoch) in
  let plan () = N.Set_rule.bind rules ~chain_id:chain ~parent:(Some parent) ~epoch |> Result.map ignore in
  let start = D.next_txid data in
  let read_root h = Lwt.return (if h = head.epoch_id then Some before else None) in
  let apply () =
    N.Epoch_atomic.run_store ~store ~ledger ~chaindata:data (fun () ->
      let* selected = N.Consensus_epoch_apply_start_shell.run {
        source = {rules; find_finalized = F.find_finalized state; cached_bundle = unused; receipt_root_matches = unused;
          header_has_empty_bundle = unused; staging_txs = unused; store_empty_bundle = unused; fatal = failwith; exit = unused};
        preflight = {ledger_hash = (fun () -> S.state_hash store); cached_head = (fun () -> Some head);
          expected_prev_root = N.Consensus_parent_commit.apply_parent ~rules state; check_execution = (fun epoch head ->
            N.Consensus_profile.check_execution_parent ~rules ~chain_id:chain Sys.getenv_opt ~epoch ~store ~head);
          begin_store_batch = (fun () -> N.Consensus_epoch_apply_preflight.store_batch ?opening ~rules
            ~epoch ~head:(fun () -> Some head) ledger store);
          begin_chaindata_batch = (fun () -> D.begin_batch data); fatal = failwith; require_sync = unused; exit = unused};
        epoch_env = {chain_id = chain; current_epoch = (fun () -> epoch); epoch_ts = (fun _ -> Some record.epoch_ts);
          driver = (fun () -> None); validator_default = (fun _ -> pubkeys); ready_state_root_at = read_root; ready_max_lag = 0};
        now = Unix.gettimeofday; staging_size = (fun () -> 0); clear_spent_nonces = (fun () -> C.Ledger.clear_spent_nonces ledger);
        log_processing = (fun ~epoch_id:_ ~tx_count:_ ~deferred:_ ~elapsed:_ -> ())}
        {epoch_id = epoch; override_ordered_txs = Some v.parsed_txs; override_receipts_json = Some record.receipts_json;
          consensus_mode = true; elapsed = 0.} in
      let charged = match refusals, selected.epoch_rejections with
        | true, [r; u] when r.charged && not u.charged -> [r.tx, r.reason]
        | false, [] -> []
        | _ -> failwith "work refusal flags differ" in
      need "unpaid work reached execution" (selected.ordered_txs = v.parsed_txs @ List.map fst charged);
      let gate = C.Preverify_commit.gate_of_strings ~required:true selected.preverify_receipts_json |> ok |> Option.get in
      let env = N.Consensus_epoch_apply_env.standard_for_proposer ~validator_pubkeys:pubkeys selected.epoch_env
        ~proposer_addr:proposer.creator_addr ~prev_state_root:selected.pre_consensus_root in
      let* included, fees, settled = Payment_body.apply ~compute:(N.Compute_settle.make ()) ~recorded:selected.epoch_rejections
        ~refused:charged ~rules ~store ~ledger ~data ~reward:v.reward ~parent:(Some parent)
        ~closing_source:closing ~gate ~max_fhe:0 ~ledger_root:selected.pre_state_hash ~parent_root:before ~env ~set:members
        selected.ordered_txs in
      need "work payment count differs" (included = v.parsed_txs && List.length included = 1);
      need "work charge differs" (fees = List.fold_left (fun sum (tx, _) -> Z.add sum tx.Tx.ou) (List.hd included).ou charged);
      let hashes = List.map Tx.hash included in
      let prior = Option.get head.epoch_index_root in
      let index_hash, index = I.next_root_from_hashes ~prev:prior ~epoch_id:epoch ~start_txid:start hashes in
      let* () = C.Ledger.flush_dirty_lwt ledger in
      let* () = S.commit_epoch_batch store "work payment" in
      C.Ledger.commit_journal ledger |> ok;
      let* base = S.state_hash store in
      let after = I.folded_state_root ~ledger_state_root:base ~epoch_index_root:index in
      need "work ledger differs from certificate" (Some (raw after) = F.find_expected_root state epoch);
      let source = N.Consensus_reward_attribution.to_source v.reward |> ok in
      C.Preverify_receipt_store.write directory ~epoch_id:epoch ~receipts:selected.epoch_receipts_json;
      D.set_epoch data (N.Consensus_epoch_commit.epoch_header ~epoch_id:epoch ~state_root:after ~prev_state_root:before
        ~parent_commit:(N.Consensus_runtime_boot_shell.last_commit data) ~start_txid:start ~tx_count:(List.length included)
        ~finalized_by:env.proposer_addr ~finalized_at:record.epoch_ts ~proposer ~confirmed_fees:fees ~plan:settled.plan
        ~reward_recipients:settled.reward_recipients ~reward_source:source);
      D.set_epoch_index_commitment data ~epoch_id:epoch ~epoch_hash:index_hash ~root:index;
      D.commit_batch data;
      List.iter (fun (row : C.Tx_outcome.rejection) ->
        match D.get_rejected_tx data (Tx.hash row.tx) with
        | Some (who, _, _, nonce, kind, reason, at, _) ->
          need "stored work refusal differs" (who = row.tx.from && nonce = row.tx.nonce && at = epoch
            && kind = row.error_type && reason = row.reason)
        | None -> failwith "stored work refusal missing") selected.epoch_rejections;
      Lwt.return N.Consensus_epoch_apply_checked.Apply_done) in
  N.Consensus_epoch_apply_checked.run_node ~consensus_mode:true ~current_epoch:(ref epoch)
    ~head:(fun () -> D.last_epoch_id data |> ok |> Option.get) ~catchup_queue:(N.Consensus_catchup_queue.create ())
    ~catchup_in_progress:(ref true) ~clear_state_attested:unused ~preflight:plan ~defer:failwith ~apply ~retry:unused

let check ?opening ?(resume = false) ?(refusals = true) ~rules ~store ~directory ~(parent : V.parent_commit) ~pin ~index ~index_hash ~closing record =
  let open Lwt.Syntax in
  let header = parent.certificate.header in
  let chain = header.chain_id and height = Int64.to_int header.epoch_id in
  let set_hash = Octra_consensus.C_config.validator_set_hash parent.validator_set in
  let* base = S.state_hash store in
  let before = hex header.proposed_state_root in
  let data = D.open_chaindata ~rules (Filename.concat directory "chaindata") in
  Lwt.finalize (fun () ->
    if not resume then begin
      let profile = N.Consensus_profile.execution_reader (Some rules) Sys.getenv_opt |> ok in
      let config = Octra_consensus.C_config.hash ~chain_id:chain ~validator_set:parent.validator_set
        ?runtime_profile_hash:(profile ~chain_id:chain ~epoch:height) () in
      let floor = C.History_floor.create ~rules:(Some rules) ~chain_id:chain ~epoch:height ~state_root:before
        ~ledger_state_root:base ~txid_hi:header.txid_hi ~config_hash:(hex config) ~validator_set_hash:(hex set_hash)
        ~epoch_index_hash:index_hash ~epoch_index_root:index ~parent_commit:parent |> ok in
      D.seed_history_floor data floor |> ok
    end;
    need "work database parent differs" (D.last_epoch_id data = Ok (Some height)
      && D.next_txid data = Int64.succ header.txid_hi && D.get_epoch_index_commitment data height = (Some index_hash, Some index));
    let head = match opening with Some (head, _) -> head | None -> C.Head_manifest.{schema_version = 3; generation = 1; epoch_id = height; state_root = before;
      ledger_state_root = Some base; irmin_commit = None; txid_hi = header.txid_hi; txlog_seg = None; txlog_off = None;
      epochlog_off = None; commit_id = pin; ts = header.ts; quorum_cert_hash = None; epoch_index_hash = Some index_hash;
      epoch_index_root = Some index} in
    let ledger = C.Ledger.create_from_store store and state = F.create () in
    let epoch () = D.last_epoch_id data |> ok |> Option.get in
    let cached () =
      let at = epoch () in
      let root = if at = height then before else (D.get_epoch_header data at |> Option.get).state_root in
      G.{cached_root = raw root; cached_eic = snd (D.get_epoch_index_commitment data at)} in
    let read_root () =
      let+ base = S.state_hash store in
      raw (I.folded_state_root ~ledger_state_root:base ~epoch_index_root:(Option.get (cached ()).cached_eic)) in
    let callbacks = F.callbacks state in
    let write (v : G.validated_record) =
      let final = Option.get v.record.finality in
      let saved = J.stage ~rules directory ~chain_id:chain ~validator_set:final.validator_set
        ~bundle:{txs = List.map (fun tx -> Octra_core.Transaction.Exact tx) v.parsed_txs; tx_hashes = v.record.tx_hashes; receipts_json = v.record.receipts_json} final.finalize in
      let module Log = Octra_consensus.Finality_log in
      let entry = Log.of_finalize saved in
      Log.check_write directory entry;
      Log.write directory entry;
      G.bind_finality v saved |> ok in
    let advance next =
      need "work replay height differs" (next = Int64.of_int (epoch () + 1));
      Lwt.return_unit in
    let deps = G.{chain_id = chain; rules = Some rules; expected_validator_set_hash = (fun _ -> Ok set_hash);
      head_before_record = epoch; find_finalized = callbacks.find_finalized; put_proposer = callbacks.store_proposer;
      put_expected_root = F.store_expected_root state; activate_gap = unused;
      point_source = {head_epoch = epoch; read_root; cached_head = cached; next_txid = (fun () -> D.next_txid data)};
      write_finality = write; promote_finality = (fun v -> J.promote_applied ~rules directory ~epoch:v.record.epoch_id
        ~state_root:v.record.state_root); apply_record = body ~opening:(Option.map snd opening) ~directory ~refusals ~rules ~store ~ledger ~data ~head ~parent ~state ~chain ~closing;
      advance_height = advance} in
    let part = Octra_consensus.C_driver.{responder_addr = header.creator_addr; request_id = pin; status = "ok";
      records = [record]; next_epoch = None} in
    let* result = G.apply_chunk_records deps ~prev_eic:index ~start_txid:(D.next_txid data) part in
    ignore (ok result);
    match J.read_at_head ~rules ~chain_id:chain ~epoch:record.epoch_id ~state_root:(hex record.state_root)
      ~txid_hi:(Int64.pred (D.next_txid data)) directory with
    | J.Valid {bundle = Some b; _} when b.receipts_json = record.receipts_json -> Lwt.return_unit
    | J.Invalid why -> Lwt.fail_with why
    | _ -> Lwt.fail_with "committed work receipts differ") (fun () -> D.close data; Lwt.return_unit)