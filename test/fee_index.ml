(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module D = K.Store_chaindata
module T = K.Transaction
module J = Yojson.Safe
module N = Octra_node_runtime
module Sink = N.Consensus_epoch_apply_sender
module A = Opening_payment

let run = Lwt_main.run
let need = A.require
let z = Z.of_int

let read dir f =
  let data = D.open_chaindata ~readonly:true (Filename.concat dir "price-journal") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () -> f data)

let receipt data (tx : T.t) = D.get_program_receipt_raw data ~tx_hash:(T.hash tx)

let expected epoch charged limit =
  J.to_string (`Assoc ["fee_charged_raw", `String (string_of_int charged); "fee_limit_raw", `String (string_of_int limit);
    "epoch", `Int epoch])

let charged data tx = match Option.map J.from_string (receipt data tx) with
  | Some (`Assoc fields) -> (match List.assoc_opt "fee_charged_raw" fields with Some (`String n) -> Z.of_string n | _ -> Z.zero)
  | _ -> Z.zero

let field name = function `Assoc fields -> List.assoc_opt name fields | _ -> None

let lookup data (tx : T.t) =
  match run (N.History_read_rpc.transaction ~find_drop:(fun _ -> None) data ~params:(`List [`String (T.hash tx)])) with
  | Ok json -> json
  | Error _ -> `Null

let block dir ~epoch rows refused =
  read dir (fun data ->
    List.iter (fun ((tx : T.t), fee, limit) ->
      let shown = Option.value ~default:"none" (receipt data tx) in
      need ("fee receipt differs: " ^ shown) (receipt data tx = Some (expected epoch fee limit))) rows;
    need "refused transaction has a fee receipt" (List.for_all (fun tx -> receipt data tx = None) refused);
    List.fold_left (fun sum (tx, _, _) -> Z.add sum (charged data tx)) Z.zero rows)

let vm dir block (call : T.t) (plain : T.t) =
  let path = Filename.concat dir "fee-vm" in
  Unix.mkdir path 0o700;
  let kept = J.to_string (`Assoc ["contract", `String call.to_; "method", `String "transfer"; "epoch", `Int 14; "success", `Bool true]) in
  need "fee record written for a Work operation" (Sink.fee_record (Some block) ~epoch_id:14 call ~fee:call.ou = None
    && Option.is_some (Sink.fee_record (Some block) ~epoch_id:14 plain ~fee:(z 1062)));
  let data = D.open_chaindata (Filename.concat path "price-journal") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    D.begin_batch data;
    D.save_receipt_raw data ~tx_hash:(T.hash call) ~json:kept;
    List.iter (fun ((tx : T.t), fee) -> Option.iter (fun json -> D.save_receipt_raw data ~tx_hash:(T.hash tx) ~json)
      (Sink.fee_record (Some block) ~epoch_id:14 tx ~fee)) [call, call.ou; plain, z 1062];
    D.commit_batch data);
  read path (fun data ->
    need ("VM receipt differs: " ^ Option.value ~default:"none" (receipt data call)) (receipt data call = Some kept);
    need "transfer fee receipt differs" (receipt data plain = Some (expected 14 1062 (Z.to_int plain.ou))))

let absent dir txs = read dir (fun data -> need "fee receipt outside a full table" (List.for_all (fun tx -> receipt data tx = None) txs))

let rows dir ~fee (tx : T.t) (plain : T.t) (refused : T.t) (other : T.t) =
  let path = Filename.concat dir "fee-rows" in
  Unix.mkdir path 0o700;
  let data = D.open_chaindata (Filename.concat path "price-journal") in
  let total = ref Z.zero and saved = ref [] in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    D.begin_batch data;
    let sink = Sink.live_tx_sink {chaindata = data; current_epoch = (fun () -> 16); pending_tx_saves = ref [];
      total_tx_count = ref 0; confirmed_fees = total; paid_fees = ref []; processed_hashes = saved} in
    sink.confirm_paid tx ~fee:(z fee);
    D.save_receipt_raw data ~tx_hash:(T.hash tx) ~json:(Sink.fee_receipt ~epoch_id:16 tx ~fee:(z fee));
    sink.confirm_paid plain ~fee:plain.ou;
    sink.reject_charged refused ~fee:(z 962) "compute_return_rejected" "compute fee or nonce differs";
    sink.reject_member (Exact other) ~fee:(Some (z 1062)) "standard_rejected" "kept signed";
    D.set_epoch data {K.Epochlog.empty_epoch_header with id = 16; start_txid = 0L; tx_count = 2};
    D.commit_batch data;
    need "recorded charges differ" (Z.equal !total (Z.add (z (fee + 962 + 1062)) plain.ou) && List.length !saved = 4));
  let head = Option.get (K.Head_manifest.get_cached ()) in
  Opening_ingress.with_head {head with epoch_id = 16; txid_hi = 1L; txlog_seg = None; txlog_off = None} (fun () ->
  read path (fun data ->
    let shown json = Option.value ~default:`Null (field "fee_charged_raw" json) in
    let looked = lookup data tx and kept = lookup data plain in
    need ("lookup fee differs: " ^ J.to_string looked) (shown looked = `String (string_of_int fee)
      && field "ou" looked = Some (`String (Z.to_string tx.ou)) && shown kept = `Null);
    let page = match run (D.public_addr_rows data tx.from ~limit:100 ~offset:0) with
      | Ok status -> status.D.rows
      | Error why -> failwith why in
    let fees = List.map (fun row -> field "hash" row, shown row) page |> List.sort compare in
    let mine = List.sort compare [Some (`String (T.hash tx)), `String (string_of_int fee); Some (`String (T.hash plain)), `Null] in
    need ("history fee differs: " ^ J.to_string (`List (List.map snd fees))) (List.filter (fun row -> List.mem row mine) fees = mine);
    let entry (tx : T.t) = match D.get_rejected_entry data (T.hash tx) with
      | Ok (Some (_, price)) -> price
      | Ok None -> failwith "refused row missing"
      | Error why -> failwith why in
    need "refused fee differs" (entry refused = ["fee_charged_raw", `String "962"] && entry other = []);
    let refusals = D.rejected_by_epoch_rows data 16 ~limit:10 ~offset:0 in
    need "refused history fee differs" (List.sort compare (List.map shown refusals) = [`Null; `String "962"])))