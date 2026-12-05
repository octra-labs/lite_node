(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module A = Opening_payment
module S = Octra_core.Store_irmin
module T = S.Store.Tree
module X = Octra_core.Epoch_exec
module P = Octra_core.Reward_profile

let view dir select =
  let store = A.run (S.open_store ~readonly:true (Filename.concat dir "cipher-cold/irmin_store")) in
  Fun.protect ~finally:(fun () -> A.run (S.close store)) (fun () -> select store)

let tip store = A.run (S.capture_read_snapshot store) |> A.ok
let field tree name = A.run (T.find tree ["meta"; name])

let marker view =
  A.require "profile witness height differs" (view.S.epoch_id = 11L);
  X.check_execution_epochs ~epoch:11 ~last:(field view.tree "last_epoch")
    ~current:(field view.tree "current_epoch") |> A.ok;
  let bytes = Option.get (field view.tree X.execution_meta_key) in
  let record = X.execution_marker_of_string bytes |> A.ok in
  A.require "profile witness record differs" (record.epoch = 11 && X.execution_marker_to_string record = Ok bytes);
  bytes

let compare graph old next =
  let prior = marker old and active = marker next in
  let profile = Octra_node_runtime.Consensus_profile.execution_reader (Some graph) (fun _ -> None) |> A.ok in
  A.require "distinct execution records required" (prior <> active && old.state_root <> next.state_root);
  X.check_execution ~profile ~chain_id:A.chain ~epoch:11 (Some active) |> A.ok;
  let replace view bytes expected =
    A.require "another state entry differs" (Opening_cipher.marker_root view bytes = expected) in
  replace old active next.state_root;
  replace next prior old.state_root

let journal graph dir payments =
  let module D = Octra_core.Store_chaindata in
  let module Tx = Octra_core.Transaction in
  let data = D.open_chaindata ~rules:graph ~readonly:true (Filename.concat dir "irmin_store-journal") in
  Fun.protect ~finally:(fun () -> D.close data) (fun () ->
    A.require "payment journal count differs" (D.next_txid data = Int64.of_int (List.length payments));
    List.iteri (fun pos tx ->
      match D.get_tx_by_txid data (Int64.of_int pos) with
      | Some (hash, bytes) ->
        A.require "payment journal order differs" (hash = Tx.hash tx);
        A.require "payment journal entry differs" (D.get_tx_by_hash data hash = Some (12, bytes)
          && Tx.of_yojson (Yojson.Safe.from_string bytes) = Ok tx)
      | None -> failwith "payment journal entry missing") payments)

let check archive origin old next =
  let graph = Opening_cipher.rules archive in
  let read name = Opening_chain.read (Filename.concat archive name) in
  let parent, first = read "cipher-parent" and child, payments = read "cipher-block" in
  let receipts = Yojson.Safe.from_file (Filename.concat archive "cipher-receipts") |> Yojson.Safe.Util.to_list
    |> List.map Yojson.Safe.Util.to_string in
  let members = view archive (fun store ->
    let start = tip store in
    A.require "profile witness opening differs" (start.epoch_id = 10L && start.state_root = origin);
    let terms = Option.get (field start.tree P.key) |> P.decode ~chain_id:A.chain |> A.ok in
    terms.context.validators) in
  A.verify graph members None 11 origin parent first;
  A.require "empty signed opening required" (first = []);
  view old (fun store ->
    let head = A.run (S.capture_read_snapshot_epoch store ~epoch_id:11L) |> A.ok in
    A.require "profile witness parent root differs" (A.raw head.state_root = parent.certificate.header.proposed_state_root);
    A.verify ~receipts graph members (Some parent) 12 head.state_root child payments;
    journal graph old payments;
    let last = tip store in
    A.require "profile witness payment root differs" (last.epoch_id = 12L && last.state_root = Opening_cipher.signed_root
      && A.raw last.state_root = child.certificate.header.proposed_state_root);
    A.require "signed payment record differs" (field last.tree X.execution_meta_key = Some Opening_cipher.signed_marker);
    let profile = Octra_node_runtime.Consensus_profile.execution_reader (Some graph) (fun _ -> None) |> A.ok in
    A.require "assigned reader accepted historical state" (A.run (X.check_execution_state ~profile
      ~chain_id:A.chain ~epoch:12 store) = Error "execution profile hash differs");
    let projected = Opening_cipher.marker_root last (Opening_cipher.payment_marker graph) in
    view next (fun store ->
      let current = tip store in
      compare graph head current;
      Printf.printf "height = 11 field = %s old = %s new = %s signed_child = %s projected_child = %s\n%!"
        X.execution_meta_key head.state_root current.state_root last.state_root projected))