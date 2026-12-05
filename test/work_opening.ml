(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module C = Octra_consensus.C_types
module S = K.Store_irmin
module H = K.Head_record
module R = Octra_node_runtime.Opening_release
module B = Compute_paid_block
module P = Opening_pair
module A = Opening_chain

let file directory = Filename.concat directory "work-opening.json"

let make directory store ~index_hash ~index ~initial (parent : C.parent_commit) =
  let snap = B.run (S.capture_read_snapshot store) |> B.ok in
  let validators = parent.validator_set and cert = parent.certificate in
  let state_root = B.hex cert.header.proposed_state_root in
  let head = H.{schema_version = 3; generation = 1; epoch_id = 7; state_root;
    ledger_state_root = Some snap.state_root; irmin_commit = Some snap.commit_hash; txid_hi = cert.header.txid_hi;
    txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = B.hex (Octra_consensus.C_hash.parent_commit_hash parent);
    ts = cert.header.ts; quorum_cert_hash = None; epoch_index_hash = Some index_hash; epoch_index_root = Some index} in
  let supply = Z.add initial validators.total_weight in
  let profile, opened = Work_money.reference ~store ~ledger:(K.Ledger.create_from_store store) ~supply ~validators in
  let raw = H.to_json head in
  let amounts = A.amounts ~public:(Z.to_string supply) ~encrypted:"0" P.chain raw in
  let money = A.opening_record ~terms:(A.digest profile) P.chain raw snap.state_root opened in
  let build table =
    let wire = Price_import.linked table opened (A.digest money) (A.digest amounts) in
    let ready = Price_bridge.ready in
    let packet = P.snapshot ~wire head ~ready ~profile ~config:ready ~validators ~exporters:validators in
    Price_import.funding packet money amounts `Null in
  let packet = build (P.table ~work:true) in
  let unmetered = build (P.table ~extra:["settle"]) in
  let read sha256 input = R.funding ~sha256 ~head:raw input in
  B.need "work accepted another package pin" (read (A.digest unmetered) packet = Error "opening file digest differs");
  B.need "work accepted unmetered payment" (read (A.digest unmetered) unmetered = Error "work settlement requires metered VM");
  Out_channel.with_open_bin (file directory) (fun out -> output_string out packet);
  A.digest packet

let read directory ~anchor ~pin (parent : C.parent_commit) =
  let packet = In_channel.with_open_bin (file directory) In_channel.input_all in
  let voters = parent.validator_set in
  let hash = B.hex (Octra_consensus.C_config.validator_set_hash voters) in
  let trust, prepare = R.sealed ~predecessor:(`Certified hash) ~sha256:pin packet |> B.ok in
  let rules = Option.get trust.rules in
  let head, _ = Option.get (K.Rule_graph.opening_ledger rules) in
  B.need "work package parent differs" (head.state_root = anchor && head.epoch_id = 7
    && head.commit_id = B.hex (Octra_consensus.C_hash.parent_commit_hash parent)
    && trust.validators = (Octra_bootstrap.Sync_anchor.encoded_validator_set voters |> B.ok));
  rules, head, prepare