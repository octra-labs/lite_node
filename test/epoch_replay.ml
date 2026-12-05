(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module X = Octra_core.Epoch_exec
module T = Octra_core.Transaction
module O = Octra_core.Tx_outcome
module W = Octra_core.Preverify_worker
module G = Octra_core.Preverify_commit
module E = Octra_core.Epoch_index_commitment
module J = Octra_node_runtime.Consensus_join_rpc
module P = Octra_node_runtime.Consensus_proposal

type applied = {
  result : X.exec_result;
  index_root : string;
}

type deps = {
  calls : Octra_core.Rule_graph.mode;
  head : unit -> string Lwt.t;
  preverify : T.t list -> W.batch Lwt.t;
  preview : G.t -> T.t list -> (X.exec_result, string) result Lwt.t;
  apply : G.t -> J.prepared -> applied Lwt.t;
}

type trace = {
  epoch : int64;
  ledger_root : string;
  index_root : string;
  state_root : string;
  confirmed : string list;
  confirmed_checks : (Octra_core.Resource_lanes.lane * int) list;
  charged_checks : (Octra_core.Resource_lanes.lane * int) list;
  rejections : string list;
  fees : Z.t;
  entry_root : string;
  entry_fees : Z.t;
}

let get = function
  | Ok value -> value
  | Error reason -> failwith reason

let require reason value =
  if not value then failwith reason

module Input : sig
  type t
  val prepare : string list -> t list
  val hash : t list -> string
  val read : t -> string
end = struct
  type t = { path : string; sum : string }

  let digest raw = Digestif.SHA256.(to_hex (digest_string raw))

  let bytes path =
    let descriptor = Unix.openfile path [Unix.O_RDONLY; Unix.O_NONBLOCK] 0 in
    let channel, size =
      try
        let info = Unix.fstat descriptor in
        require "replay input is not a regular file" (info.st_kind = Unix.S_REG);
        require "replay input exceeds size limit"
          (info.st_size >= 0 && info.st_size <= 64 * 1024 * 1024);
        Unix.clear_nonblock descriptor;
        Unix.in_channel_of_descr descriptor, info.st_size
      with error -> Unix.close descriptor; raise error
    in
    Fun.protect ~finally:(fun () -> close_in_noerr channel) (fun () ->
      let raw = really_input_string channel size in
      require "replay input grew during read"
        (input channel (Bytes.create 1) 0 1 = 0);
      raw)

  let prepare paths =
    require "replay input count is invalid"
      (paths <> [] && List.length paths <= 256);
    let pages = List.map (fun path -> { path; sum = digest (bytes path) }) paths in
    let sums = List.map (fun page -> page.sum) pages in
    require "replay inputs repeat"
      (List.length (List.sort_uniq String.compare sums) = List.length sums);
    pages

  let hash pages =
    match List.map (fun page -> page.sum) pages with
    | [] -> failwith "replay input count is invalid"
    | [sum] -> sum
    | sums -> digest ("octra:replay_ranges:v1\000" ^ String.concat "" sums)

  let read page =
    let raw = bytes page.path in
    require "replay input changed after preparation" (digest raw = page.sum);
    raw
end

let hashes txs = List.map T.hash txs

let positions txs result =
  require "replay execution count differs" (result.X.artifacts.tx_count = List.length txs);
  require "replay execution fee is negative" (Z.sign result.artifacts.confirmed_fees >= 0);
  List.iter (fun (tx, position) ->
    require "replay confirmed position differs"
      (position >= 0 && Option.map T.hash (List.nth_opt txs position) = Some (T.hash tx))
  ) result.artifacts.confirmed

let execution (prepared : J.prepared) =
  let outcomes = get (O.decode_final ~confirmed:prepared.txs prepared.record.receipts_json) in
  let paid = List.filter (fun (item : O.rejection) -> item.charged) outcomes.rejections in
  let inputs = O.executed ~confirmed:prepared.txs paid in
  let rejections = get (O.build ~inputs
    ~charged:(List.map (fun (item : O.rejection) -> item.tx) paid)
    (List.map (fun (item : O.rejection) -> item.tx, item.error_type, item.reason) paid)) in
  inputs, rejections

let artifacts prepared result =
  let inputs, rejections = execution prepared in
  positions inputs result;
  get (P.verify_preview_partition ~inputs ~confirmed:prepared.txs ~rejections (Ok result));
  require "replay executed rejection order differs"
    (hashes (List.map (fun (item : X.tx_reject) -> item.tx) result.X.artifacts.rejected)
      = hashes (List.map (fun (item : O.rejection) -> item.tx) rejections))

let stable deps expected =
  let open Lwt.Syntax in
  let* current = deps.head () in
  require "replay preview changed the starting state" (current = expected);
  Lwt.return_unit

let run deps ~cursor ~(prepared : J.prepared) =
  let open Lwt.Syntax in
  let record = prepared.record in
  require "replay epoch differs from cursor" (record.epoch_id = cursor.J.epoch);
  require "replay previous root differs" (record.prev_state_root = cursor.prev_root);
  require "replay prepared epoch differs"
    (Int64.of_int prepared.epoch_int = record.epoch_id);
  let count = Int64.of_int (List.length prepared.txs) in
  require "replay transaction cursor is invalid"
    (Int64.compare cursor.txid 0L > 0 &&
     Int64.compare cursor.txid (Int64.sub Int64.max_int count) <= 0);
  let next_txid = Int64.add cursor.txid count in
  require "replay finalized transaction cursor differs"
    (record.finality.finalize.header.txid_hi = Int64.pred next_txid);
  require "replay next cursor differs"
    (record.epoch_id <> Int64.max_int &&
     prepared.next_cursor.epoch = Int64.succ record.epoch_id &&
     prepared.next_cursor.prev_root = record.state_root &&
     prepared.next_cursor.eic = prepared.expected_eic &&
     prepared.next_cursor.txid = next_txid);
  require "replay prepared transactions differ" (hashes prepared.txs = record.tx_hashes);
  let outcomes = get (O.decode_final ~confirmed:prepared.txs record.receipts_json) in
  let inputs = get (O.merge ~confirmed:prepared.txs ~rejections:outcomes.rejections) in
  let* initial = deps.head () in
  require "replay starting root differs"
    (E.folded_state_root ~ledger_state_root:initial ~epoch_index_root:cursor.eic
      = cursor.prev_root);
  let* batch = deps.preverify inputs in
  require "replay preverify omitted an input transaction"
    (batch.W.skipped = [] && hashes (W.txs batch) = hashes inputs);
  let confirmed_hashes = hashes prepared.txs in
  let executed, _ = execution prepared in
  let receipts = W.receipts_for_hashes batch.ready (hashes executed) in
  let actual_receipts = W.json_of_receipts receipts in
  require "replay preverify receipts differ" (actual_receipts = outcomes.preverify);
  let input_gate = G.create ~calls:deps.calls (W.receipts_for_hashes batch.ready (hashes inputs)) in
  let execution_gate = G.create ~calls:deps.calls receipts in
  get (G.check input_gate inputs);
  get (G.check execution_gate executed);
  let* () = stable deps initial in
  let* checked = deps.preview input_gate inputs in
  get (P.verify_preview_partition ~inputs ~confirmed:prepared.txs
    ~rejections:outcomes.rejections checked);
  let checked = get checked in
  positions inputs checked;
  require "replay rejected order differs"
    (hashes (List.map (fun (item : X.tx_reject) -> item.tx) checked.artifacts.rejected)
      = hashes (List.map (fun (item : O.rejection) -> item.tx) outcomes.rejections));
  let rejections =
    get (O.build ~inputs
      ~charged:(List.filter_map (fun (item : X.tx_reject) ->
        if item.charged then Some item.tx else None) checked.artifacts.rejected)
      (List.map (fun (item : X.tx_reject) -> item.tx, item.error_type, item.reason)
        checked.artifacts.rejected))
    |> List.map O.encode_rejection
  in
  let* () = stable deps initial in
  let* preview = deps.preview execution_gate executed in
  let preview = get preview in
  artifacts prepared preview;
  let* () = stable deps initial in
  let _, index_root = E.next_root_from_hashes_i64 ~prev:cursor.eic
    ~epoch_id:record.epoch_id ~start_txid:cursor.txid confirmed_hashes in
  require "replay prepared index differs" (index_root = prepared.expected_eic);
  let fold ledger_root = E.folded_state_root
    ~ledger_state_root:ledger_root ~epoch_index_root:index_root in
  require "replay confirmed preview root differs"
    (fold preview.post_state_root = record.state_root);
  let* applied = deps.apply execution_gate prepared in
  artifacts prepared applied.result;
  require "replay apply differs from confirmed preview"
    (applied.result.post_state_root = preview.post_state_root);
  require "replay applied index differs" (applied.index_root = index_root);
  require "replay applied fees differ"
    (Z.equal applied.result.artifacts.confirmed_fees preview.artifacts.confirmed_fees);
  let* actual_head = deps.head () in
  require "replay reported apply root differs from store"
    (actual_head = applied.result.post_state_root);
  let state_root = fold actual_head in
  require "replay finalized root differs" (state_root = record.state_root);
  let module Hashes = Octra_consensus.C_types.String_set in
  let included = Hashes.of_list confirmed_hashes in
  let confirmed, charged = List.partition (fun (row : Octra_core.Preverify_receipt.t) ->
    Hashes.mem row.tx_hash included) receipts in
  let counts rows = List.map (fun lane ->
    lane, List.fold_left (fun n (row : Octra_core.Preverify_receipt.t) ->
      if row.lane = lane then n + 1 else n) 0 rows) Octra_core.Resource_lanes.preverify_lanes in
  Lwt.return {
    epoch = record.epoch_id;
    ledger_root = actual_head;
    index_root;
    state_root;
    confirmed = confirmed_hashes;
    confirmed_checks = counts confirmed;
    charged_checks = counts charged;
    rejections;
    fees = applied.result.artifacts.confirmed_fees;
    entry_root = checked.post_state_root;
    entry_fees = checked.artifacts.confirmed_fees;
  }

let equal left right =
  left.epoch = right.epoch
  && left.ledger_root = right.ledger_root
  && left.index_root = right.index_root
  && left.state_root = right.state_root
  && left.confirmed = right.confirmed
  && left.confirmed_checks = right.confirmed_checks
  && left.charged_checks = right.charged_checks
  && left.rejections = right.rejections
  && Z.equal left.fees right.fees
  && left.entry_root = right.entry_root
  && Z.equal left.entry_fees right.entry_fees