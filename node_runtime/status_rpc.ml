(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Rpc = Octra_core.Rpc

let node_version () =
  Rpc_view.node_version ()

let runtime_version ~source_commit ~binary_hash ~consensus_standard
    ~consensus_standard_hash ~activation_graph_hash ~compat_wire_profile
    ~compat_wire_rules_id ~runtime_profile_hash ~config_hash ~chain_id
    ~validator =
  Rpc_view.runtime_version
    ~source_commit
    ~binary_hash
    ~consensus_standard
    ~consensus_standard_hash
    ~activation_graph_hash
    ~compat_wire_profile
    ~compat_wire_rules_id
    ~runtime_profile_hash
    ~config_hash
    ~chain_id
    ~validator

let validator_view_pubkey ~validator_view_pub ~validator_address =
  Rpc_view.validator_view_pubkey
    ~validator_view_pub
    ~validator_address

let epoch_tags ~count ~min_epoch ~max_epoch ~keep_epochs ~split_epoch
    ~gc_enabled ~gc_running ~gc_need =
  Rpc_view.epoch_tags
    ~count
    ~min_epoch
    ~max_epoch
    ~keep_epochs
    ~split_epoch
    ~gc_enabled
    ~gc_running
    ~gc_need

let enrollment_epoch = function
  | None -> `Null
  | Some epoch -> `String (Int64.to_string epoch)

let validator_enrollment ~rules ~chain_id ~head_epoch ~address ~pubkey
    (entry : Octra_core.Validator_entry.entry option) =
  if head_epoch < 0 then
    Error (Rpc.err (-32000) "invalid committed validator head" None)
  else match entry with
  | None ->
    Ok
      (`Assoc [
        "head_epoch", `Int head_epoch;
        "address", `String address;
        "consensus_pubkey", `String pubkey;
        "identity", `String "self_reported";
        "state", `String "absent";
        "bond", `Null;
        "bonded_epoch", `Null;
        "ready_epoch", `Null;
        "exit_epoch", `Null;
        "withdraw_epoch", `Null;
        "withdraw_remaining_epochs", `Null;
      ])
  | Some entry ->
    let entry_pubkey = Base64.encode_exn entry.pubkey in
    if not (String.equal entry.address address) then
      Error (Rpc.err (-32000) "validator enrollment address differs" None)
    else if not (String.equal entry_pubkey pubkey) then
      Error (Rpc.err (-32000) "validator enrollment public key differs" None)
    else
      let state =
        match entry.exit_epoch, entry.ready_epoch with
        | Some _, _ -> "exiting"
        | None, Some _ -> "ready"
        | None, None -> "bonded"
      in
      let withdrawal =
        match entry.exit_epoch with
        | None -> Ok None
        | Some _ ->
          let assigned = Option.fold ~none:false ~some:Octra_core.Rule_graph.has_table rules in
          let next = if assigned then Int64.succ (Int64.of_int head_epoch) else Int64.of_int head_epoch in
          (if next > Int64.of_int max_int then Error "withdrawal epoch out of range"
           else Octra_core.Validator_policy.withdraw_epoch ~rules ~chain_id ~epoch:(Int64.to_int next) entry)
          |> Result.map Option.some
          |> Result.map_error (fun reason -> Rpc.err (-32000) reason None)
      in
      Result.map (fun withdraw_epoch ->
        `Assoc [
          "head_epoch", `Int head_epoch;
          "address", `String address;
          "consensus_pubkey", `String pubkey;
          "identity", `String "self_reported";
          "state", `String state;
          "bond", `String (Z.to_string entry.bond);
          "bonded_epoch", `String (Int64.to_string entry.bonded_epoch);
          "ready_epoch", enrollment_epoch entry.ready_epoch;
          "exit_epoch", enrollment_epoch entry.exit_epoch;
          "withdraw_epoch", enrollment_epoch withdraw_epoch;
          "withdraw_remaining_epochs", enrollment_epoch
            (Option.map (fun epoch -> Int64.max 0L
              (Int64.sub epoch (Int64.of_int head_epoch))) withdraw_epoch);
        ]) withdrawal

let consensus_peer_states
    ~now ~diag ~peer_records ~voting ~voting_reason ~round_state ~round_peers
    ~round_votes ~round_agreed =
  let diag_json, score_rows = Rpc_view.peer_diag diag ~now in
  match peer_records with
  | None ->
    Rpc_view.consensus_peer_states
      ~enabled:false
      ~voting
      ~voting_reason
      ~round_state
      ~round_peers
      ~round_votes
      ~round_agreed
      ~peers:[]
      ~scores:score_rows
      ~diag:diag_json
  | Some records ->
    let peers =
      records
      |> List.sort (fun a b ->
        String.compare a.Octra_consensus.C_driver.responder_addr
          b.Octra_consensus.C_driver.responder_addr)
      |> List.map (Rpc_view.consensus_peer ~now)
    in
    Rpc_view.consensus_peer_states
      ~enabled:true
      ~voting
      ~voting_reason
      ~round_state
      ~round_peers
      ~round_votes
      ~round_agreed
      ~peers
      ~scores:score_rows
      ~diag:diag_json

let node_status ~wallet_duty ~epoch ~validator ~roots ~timestamp ~head =
  Rpc_view.node_status ~wallet_duty
    ~epoch
    ~validator
    ~roots
    ~timestamp
    ~head

let node_stats ~current_epoch ~total_accounts ~active_accounts ~true_total
    ~encrypted ~max_supply ~total_confirmed ~staging ~recent_tx_count
    ~latest_epochs ~head =
  let display_supply = Z.add true_total encrypted in
  Rpc_view.node_stats
    ~current_epoch
    ~total_accounts
    ~active_accounts
    ~display_supply
    ~encrypted_supply:encrypted
    ~max_supply
    ~total_confirmed
    ~staging
    ~recent_tx_count
    ~latest_epochs
    ~head

let validator_set_proof ~chain_id ~config_hash ?program_trust_hash
    ?runtime_profile_hash ?scheduled validator_set =
  let proof =
    Octra_consensus.C_light_validator_set.of_validator_set
      ~chain_id
      ~config_hash
      ?program_trust_hash
      ?runtime_profile_hash
      ?scheduled
      validator_set
  in
  if Octra_consensus.C_light_validator_set.verify proof then
    Ok (Rpc_view.validator_set_proof proof)
  else
    Error (Rpc.err (-32000) "invalid validator set proof" None)