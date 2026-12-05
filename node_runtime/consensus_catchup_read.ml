(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C_codec = Octra_consensus.C_codec
module Epochlog = Octra_core.Epochlog

type deps = {
  chain_id : string;
  get_epoch_json : int -> string option;
  epoch_time : int -> float option;
  get_tx_by_txid : int64 -> (string * string) option;
  read_receipts : int -> string list;
  root_to_raw32 : string -> string;
  reward_source :
    int ->
    Epochlog.epoch_header ->
    (Octra_consensus.C_types.reward_source, string) result;
  read_finality : int -> C_codec.catchup_finality option;
}

type state = {
  offset : int;
  records : C_codec.catchup_epoch_record list;
  total_bytes : int;
  next_epoch : int64 option;
}

let read_txs deps ~start_txid ~tx_count =
  let rec collect position acc =
    if position >= tx_count then Ok (List.rev acc)
    else match deps.get_tx_by_txid (Int64.add start_txid (Int64.of_int position)) with
      | None -> Error "transaction_missing"
      | Some row -> collect (position + 1) (row :: acc) in
  collect 0 []

let log_proposer_divergence ~epoch_id elog =
  if String.length elog.Epochlog.finalized_by > 3
     && String.length elog.proposer.Epochlog.creator_addr > 3
     && elog.finalized_by <> elog.proposer.creator_addr then
    Octra_log.warn "catchup"
      "lookup_catchup_range epoch = %Ld proposer = %s finalized_by = %s"
      epoch_id
      (Text.addr_short elog.proposer.creator_addr)
      (Text.addr_short elog.finalized_by)

let read_record ?rules deps ~epoch_id ~target_int json =
  let ( let* ) = Result.bind in
  let record =
    let* epoch = Option.to_result ~none:"epoch_invalid" (Epochlog.epoch_of_json json) in
    let* finality = Option.to_result ~none:"finality_missing" (deps.read_finality target_int) in
    let* ts = Option.to_result ~none:"committed_time_missing" (deps.epoch_time target_int) in
    let* _ = Octra_consensus.Epoch_time.of_seconds ts in
    let* rows = read_txs deps ~start_txid:epoch.start_txid ~tx_count:epoch.tx_count in
    let reward_source at _ = Consensus_reward_attribution.range_source ?rules ~chain_id:deps.chain_id ~epoch_id
      ~historical:(fun () -> deps.reward_source at epoch) finality epoch in
    Octra_bootstrap.State_sync.check_range_record ?rules ~raw_root:deps.root_to_raw32 ~chain_id:deps.chain_id
      ~reward_source ~epoch_id:target_int ~epoch:{epoch with finalized_at = ts} ~finality ~rows (deps.read_receipts target_int)
    |> Result.map (fun record -> log_proposer_divergence ~epoch_id epoch; record) in
  match record with
  | Ok record -> Some record
  | Error reason ->
    Octra_log.warn "catchup" "lookup_catchup_range epoch = %Ld reason = %s" epoch_id reason;
    None

let finish state =
  match List.rev state.records with
  | [] -> `NotFound
  | records -> `Ok (records, state.next_epoch)

let next_after_full_chunk ~from_epoch offset =
  Some (Int64.add from_epoch (Int64.of_int offset))

let range ?rules ?(max_chunk = Octra_consensus.C_catchup.range_epochs)
    ?(max_bytes = 4_000_000) deps ~from_epoch ~max_epochs =
  try
    let max_chunk = min max_epochs max_chunk in
    let rec collect state =
      if state.offset >= max_chunk then finish state
      else
        let epoch_id = Int64.add from_epoch (Int64.of_int state.offset) in
        let target_int = Int64.to_int epoch_id in
        match deps.get_epoch_json target_int with
        | None ->
          if state.records = [] then `NotFound
          else `Ok (List.rev state.records, Some epoch_id)
        | Some json ->
          match read_record ?rules deps ~epoch_id ~target_int json with
          | None -> finish state
          | Some (record, size) ->
            if state.total_bytes + size > max_bytes && state.records <> [] then
              `Ok (List.rev state.records, Some epoch_id)
            else
              let offset = state.offset + 1 in
              let next_epoch =
                if offset >= max_chunk then next_after_full_chunk ~from_epoch offset
                else state.next_epoch
              in
              collect {
                offset;
                records = record :: state.records;
                total_bytes = state.total_bytes + size;
                next_epoch;
              }
    in
    collect {
      offset = 0;
      records = [];
      total_bytes = 0;
      next_epoch = None;
    }
  with exn ->
    `Internal (Printexc.to_string exn)