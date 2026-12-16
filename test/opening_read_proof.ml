(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus
module K = Octra_core
module N = Octra_node_runtime
module J = Yojson.Safe.Util

let run = Lwt_main.run
let need = Opening_chain.require
let get = Opening_chain.get

let migration ~prior ~named ~first =
  let module M = K.Pvac_migration in
  let module V = N.Rpc_view in
  let chain_id = K.Rule_graph.chain_id named in
  let report graph epoch cls key =
    V.pvac_migration_status ~bft_rules:graph ~keyed:false ~addr:K.Validator_registry.escrow_address
      ~cipher:"stored" ~epoch ~math:false ~owner_migration_mode:K.Rule_graph.Prior ~cipher_mode:K.Rule_graph.Prior
      ~proof_mode:K.Rule_graph.Prior (M.status_of_classes cls key) (K.Pvac_migration_check.disabled ~chain_id) in
  let has key value = List.mem_assoc key (J.to_assoc value) in
  let old = report (Some prior) first M.Proven_cipher M.Current and current = report (Some named) first M.Proven_cipher M.Current in
  List.iter (fun value -> need "missing migration field" (has "can_keyed_migrate" value))
    [old; report None first M.Proven_cipher M.Current; report (Some named) (first - 1) M.Proven_cipher M.Current];
  need "opening migration fields differ" (J.member "migration_route" current = `String "keyed_migration"
    && J.member "cipher_class" current = `String "proven" && J.member "can_keyed_migrate" current = J.member "key_switch_admitted" current);
  need "opening changed migration authority" (J.member "migration_record" current = J.member "migration_record" old
    && J.member "can_owner_proof_migrate" old = J.member "can_owner_proof_migrate" current
    && J.member "can_cipher_proof_migrate" old = J.member "can_cipher_proof_migrate" current);
  let unavailable = report (Some named) first M.Legacy_hfhe M.Missing in
  need "missing migration record was offered" (J.member "cipher_class" unavailable = `String "historical"
    && J.member "record_status" (J.member "history_replay" unavailable) = `String "unavailable"
    && J.member "can_public_migrate" (J.member "history_replay" unavailable) = `Bool false)

let check ~prior ~named (head : K.Head_record.t) =
  let chain_id = K.Rule_graph.chain_id prior and first = head.epoch_id + 1 in
  migration ~prior ~named ~first;
  let seed = String.make 32 'r' in
  let pubkey = Mirage_crypto_ec.Ed25519.(priv_of_octets seed |> Result.get_ok |> pub_of_priv |> pub_to_octets) in
  let public = Base64.encode_exn pubkey in
  let address = K.Crypto.Address.address_from_pubkey public in
  let validator_set = C.C_types.make_validator_set [C.C_types.{address; pubkey}] in
  let config_hash = C.C_config.hash ~chain_id ~validator_set () in
  let signer = N.Light_rpc.{chain_id; validator_addr = address; validator_pubkey = public;
    validator_priv_b64 = Base64.encode_exn seed; config_hash} in
  let schema epoch = run (N.Status_read_rpc.runtime_version
    ~signing:(K.Tx_signature.Network chain_id) ~profile:None ~chain_id ~epoch ~validator_address:address
    ~program_trust_hash:None ~runtime_profile_hash:None ~validator_set_ref:(ref validator_set)
    ~scheduled_validator_set_ref:(ref None)) |> Result.get_ok |> J.member "schema" in
  List.iter (fun epoch -> need "release schema depends on height" (schema epoch = `String "octra-runtime-release"))
    [first-1; first];
  Test_workspace.with_dir "opening-read-proof" (fun dir ->
    let store = run (K.Store_irmin.open_store (Filename.concat dir "irmin_store")) in
    Fun.protect ~finally:(fun () -> run (K.Store_irmin.close store)) (fun () ->
      run (K.Store_irmin.set_account store address {K.Ledger_types.empty_account with balance = Z.of_int 71; nonce = 3});
      let ledger = run (K.Store_irmin.state_hash store) and index = Opening_chain.digest "index" in
      let state_root = K.Epoch_index_commitment.folded_state_root ~ledger_state_root:ledger ~epoch_index_root:index in
      let make epoch addr =
        let h = {head with epoch_id = epoch; state_root; ledger_state_root = Some ledger; epoch_index_root = Some index} in
        get (run (N.Light_rpc.account_proof signer ~store ~addr h)) in
      List.iter (fun (addr, exists) ->
        List.iter (fun epoch ->
        let current = make epoch addr in
        let current_root = J.member "root" current in
        need "root label differs" (J.member "version" current_root = `String "octra-signed-root");
        need "account label differs" (J.member "version" current = `String "octra-account-inclusion");
        let b = get (C.C_light_json.account_proof current) in
        need "account proof lost inclusion" (b.exists = exists && Option.is_some b.account = exists);
        need "account proof changed signed root" (C.C_light_root.verify ~validator_set ~chain_id ~config_hash b.root
          && b.irmin_proof.ledger_state_root = ledger && b.root.ledger_state_root = Some ledger);
        let rename name value json = `Assoc (List.map (fun (k, v) -> k, if k = name then value else v) (J.to_assoc json)) in
        need "mixed proof wrappers accepted" (Result.is_error (C.C_light_json.account_proof (rename "root" (rename "version" (`String "unknown") current_root) current)));
        need "opening proof omitted existence" (Result.is_error (C.C_light_json.account_proof (rename "exists" `Null current)));
        match b.account with
        | None -> ()
        | Some found -> need "account witness differs" (found.address = addr && found.balance = "71" && found.nonce = 3
          && C.C_light_account.witness_ok found && J.member "proof_kind" (J.member "account" current) = `String "account_witness")) [first-1; first])
        [address, true; K.Validator_registry.escrow_address, false]))