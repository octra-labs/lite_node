(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module K = Octra_core
module N = Octra_node_runtime
module Wire = Octra_consensus.C_codec

let need = Opening_chain.require
let ok = Opening_chain.get
let hash raw = Digestif.SHA256.(to_hex (digest_string raw))

let rules raw =
  let open Yojson.Safe.Util in
  let packet = Yojson.Safe.from_string raw in
  let field name = member name packet |> to_string in
  let limit = Octra_bootstrap.State_sync_manifest.manifest_limit in
  K.Opening_rules.read_with_directory ~directory:(Some (limit, field "directory")) ~chain_id:Opening_payment.chain
    ~head:(field "head") ~profile:(field "profile") ~table:(Base64.decode_exn (field "table"))
    ~ready_config_hash:Opening_pair.ready ~encrypt:true ~decrypt:true ~renew:false ~continuation_hash:(field "record") |> ok

let body_id proposal vote hashes txs receipts =
  let list rows = `List (List.map (fun row -> `String row) rows) in
  hash (Yojson.Safe.to_string (`List [`String (Base64.encode_exn (Wire.encode_propose proposal));
    `String (Base64.encode_exn (Wire.encode_vote vote)); list hashes; list txs; list receipts]))

let read dir file pin voters expected =
  let raw = In_channel.with_open_bin file In_channel.input_all in
  need "method lock rules differ" (hash raw = pin);
  let validator_set = Wire.decode_validator_set (Base64.decode_exn voters) in
  let entry = match K.Wal.read_pending_commits dir with [row] -> row | _ -> failwith "expected one method lock" in
  let chain_id = Opening_payment.chain in
  let row = N.Consensus_pending_commit_recovery.recover_record ~rules:(rules raw) ~chain_id ~validator_set entry |> ok in
  need "cold method body or vote differs" (body_id row.proposal row.vote row.tx_hashes
    (List.map K.Transaction.request_bytes row.txs) row.receipts_json = expected);
  let module Engine = Octra_consensus.C_engine in
  let engine = Engine.create ~chain_id ~my_addr:row.vote.validator ~validator_set
    ~start_height:row.vote.epoch_id ~can_vote:(fun () -> false) in
  Engine.restore_precommit_lock engine row.proposal |> ok;
  need "cold method lock differs" (engine.state.locked_round = row.vote.round && engine.state.locked_value = Some row.proposal.header);
  Printf.printf "event = cold_method_lock epoch = %Ld round = %d members = %d\n%!" row.vote.epoch_id row.vote.round (List.length row.txs)