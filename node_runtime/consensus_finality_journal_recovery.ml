(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C_types = Octra_consensus.C_types
module Flow = Consensus_finalized_flow
module Journal = Consensus_finality_journal
module Log = Octra_log

type outcome =
  | Continue
  | Armed
  | Blocked

type invalid_plan =
  | Drop_unapplied
  | Block_invalid

type deps = {
  read_journal : unit -> (Journal.read_result, Journal.read_error) result;
  read_pending_epoch : unit -> (int64 option, string) result;
  drop_invalid_unapplied : head_epoch:int -> (int, string) result;
  head_epoch : unit -> int;
  root_at_epoch : int -> string option;
  current_root : unit -> string option;
  parent_root : Journal.record -> (string, string) result;
  write_finality : C_types.finalize -> unit;
  store_finalized :
    epoch:int ->
    validator_set:C_types.validator_set ->
    C_types.finalize ->
    unit;
  store_proposer : Flow.proposer_info -> unit;
  store_expected_root : epoch:int -> root:string -> unit;
  store_bundle :
    proposal_id:string ->
    tx_hashes:string list ->
    txs:Octra_core.Transaction.request list ->
    receipts_json:string list ->
    unit;
  set_proposal :
    Octra_core.Transaction.request list ->
    string list ->
    unit;
  reset_proposal_state : unit -> unit;
  set_consensus_finalized : bool -> unit;
  clear_state_attested : unit -> unit;
  commit_journal : epoch:int64 -> state_root:string -> unit;
  mark_quarantine : string -> unit;
  require_sync : Sync_need.t -> unit;
}

let short value =
  String.concat ""
    (List.init (min 8 (String.length value)) (fun index ->
      Printf.sprintf "%02x" (Char.code value.[index])))

let sync deps =
  try
    let head = deps.head_epoch () in
    if head >= 0 && head < max_int then
      Some (Sync_need.journal ~epoch:(head + 1) ~head)
    else begin
      Log.warn "finality"
        "event = finality_journal_recovery action = sync_marker_refused reason = invalid_head head = %d"
        head;
      None
    end
  with exn ->
    Log.warn "finality"
      "event = finality_journal_recovery action = sync_marker_refused reason = head_unavailable detail = %s"
      (Printexc.to_string exn);
    None

let block deps reason =
  deps.mark_quarantine reason;
  Log.fatal "finality"
    "event = finality_journal_recovery action = block reason = %s"
    reason;
  Option.iter deps.require_sync (sync deps);
  Blocked

let classify_invalid ~head_epoch = function
  | Ok (Some epoch)
    when Int64.compare epoch (Int64.of_int head_epoch) > 0 ->
    Drop_unapplied
  | Ok (Some _)
  | Ok None
  | Error _ ->
    Block_invalid

let invalid deps reason =
  try
    let head_epoch = deps.head_epoch () in
    let plan =
      try classify_invalid ~head_epoch (deps.read_pending_epoch ())
      with _ -> Block_invalid
    in
    match plan with
    | Drop_unapplied ->
      begin
        match deps.drop_invalid_unapplied ~head_epoch with
        | Ok finality_entries ->
          Log.warn "finality"
            "event = finality_journal_recovery action = drop_unapplied finality_entries = %d reason = %s"
            finality_entries
            reason;
          Continue
        | Error drop_reason ->
          block deps
            ("finality_journal_drop_unapplied_failed:" ^ drop_reason)
      end
    | Block_invalid ->
      block deps ("finality_journal_invalid:" ^ reason)
  with exn ->
    block deps
      ("finality_journal_invalid_recovery_failed:" ^ Printexc.to_string exn)

let applied deps record target =
  try
    match deps.root_at_epoch target with
    | Some root
      when root = record.Journal.finalize.C_types.header.proposed_state_root ->
      deps.commit_journal
        ~epoch:record.finalize.C_types.epoch_id
        ~state_root:root;
      Log.info "finality"
        "event = finality_journal_recovery action = commit_applied epoch = %d"
        target;
      Continue
    | Some _ ->
      block deps "finality_journal_applied_root_mismatch"
    | None ->
      block deps "finality_journal_applied_root_missing"
  with exn ->
    block deps
      ("finality_journal_commit_applied_failed:" ^ Printexc.to_string exn)

let store_bundle deps finalize = function
  | None -> ()
  | Some bundle ->
    deps.set_proposal bundle.Journal.txs bundle.tx_hashes;
    deps.store_bundle
      ~proposal_id:finalize.C_types.proposal_id
      ~tx_hashes:bundle.tx_hashes
      ~txs:bundle.txs
      ~receipts_json:bundle.receipts_json

let arm deps record target =
  let finalize = record.Journal.finalize in
  let current_root =
    try Result.map (fun expected -> deps.current_root (), expected) (deps.parent_root record) with
    | exn -> Error (Printexc.to_string exn)
  in
  match current_root with
  | Error reason ->
    block deps ("finality_journal_head_root_failed:" ^ reason)
  | Ok (None, _) ->
    block deps "finality_journal_head_root_missing"
  | Ok (Some root, expected) when root <> expected ->
    block deps "finality_journal_prev_root_mismatch"
  | Ok (Some _, _) ->
    try
      deps.write_finality finalize;
      deps.store_finalized
        ~epoch:target
        ~validator_set:record.Journal.validator_set
        finalize;
      (match
         Flow.proposer_info
           ~epoch:target
           ~creator_addr:finalize.C_types.header.creator_addr
           ~commit_round:finalize.C_types.commit_round
       with
       | Some proposer -> deps.store_proposer proposer
       | None -> ());
      (match Flow.expected_root finalize.C_types.header.proposed_state_root with
       | Some root -> deps.store_expected_root ~epoch:target ~root
       | None -> ());
      deps.reset_proposal_state ();
      store_bundle deps finalize record.bundle;
      deps.set_consensus_finalized true;
      deps.clear_state_attested ();
      Log.warn "finality"
        "event = finality_journal_recovery action = arm epoch = %d round = %d pid = %s bundle = %b"
        target
        finalize.C_types.commit_round
        (short finalize.C_types.proposal_id)
        (Option.is_some record.bundle);
      Armed
    with exn ->
      block deps
        ("finality_journal_arm_failed:" ^ Printexc.to_string exn)

let recover deps record =
  let target = Int64.to_int record.Journal.finalize.C_types.epoch_id in
  let head = deps.head_epoch () in
  if target <= head then
    applied deps record target
  else if target = head + 1 then
    arm deps record target
  else
    block deps "finality_journal_height_gap"

let run deps =
  match deps.read_journal () with
  | Error error ->
    let action, prefix, reason = match error with
      | Journal.Read_set reason -> "stop_set", "finality_journal_set_unavailable:", reason
      | Journal.Read_record reason -> "stop_record", "finality_journal_record_unreadable:", reason
      | Journal.Read_bundle reason -> "stop_bundle", "finality_journal_bundle_invalid:", reason in
    deps.clear_state_attested ();
    deps.mark_quarantine (prefix ^ reason);
    Log.warn "finality"
      "event = finality_journal_recovery action = %s reason = %s"
      action reason;
    raise (Consensus_pending_commit_recovery.Store_fault (prefix ^ reason))
  | Ok Journal.Missing -> Continue
  | Ok (Journal.Invalid reason) ->
    invalid deps reason
  | Ok (Journal.Valid record) ->
    recover deps record