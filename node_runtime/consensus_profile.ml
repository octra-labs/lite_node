(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let int_value getenv name default =
  match getenv name with
  | None -> default
  | Some raw ->
    try int_of_string raw with _ -> default

let bool_value getenv name =
  match getenv name with
  | Some "1" | Some "true" -> true
  | _ -> false

let admit_ops getenv =
  Option.value ~default:"" (getenv "OCTRA_BFT_ADMIT_OPS")
  |> String.split_on_char ','
  |> List.map String.trim
  |> List.filter (fun value -> value <> "")
  |> List.sort_uniq String.compare

let receipt_activation getenv =
  Octra_core.Preverify_receipt_policy.activation_epoch_of getenv

let private_result_activation getenv =
  match Octra_core.Private_result_policy.activation_epoch_of getenv with
  | Ok epoch -> epoch
  | Error _ -> 0

let crypto_profile getenv =
  Octra_core.Transaction.bft_crypto_profile_of getenv
  |> Octra_core.Transaction.bft_crypto_profile_name

let release_profile getenv =
  Octra_core.Transaction.bft_release_profile_of getenv
  |> Octra_core.Transaction.bft_release_profile_name

let emission_schedule getenv =
  match Octra_core.Emission_schedule.of_env getenv with
  | Ok value -> value
  | Error _ -> Octra_core.Emission_schedule.inactive

let required_receipt_activation getenv profile =
  match getenv "OCTRA_PREVERIFY_RECEIPT_ACTIVATION_EPOCH" with
  | None | Some "" ->
    Error (profile ^ " requires preverify receipt activation epoch")
  | Some raw ->
    begin
      try
        let epoch = int_of_string raw in
        if epoch < 0 then
          Error (profile ^ " requires nonnegative preverify receipt activation epoch")
        else
          Ok epoch
      with _ ->
        Error (profile ^ " requires valid preverify receipt activation epoch")
    end

let required_private_result_activation getenv profile =
  match getenv Octra_core.Private_result_policy.env_name with
  | None | Some "" ->
    Error (profile ^ " requires private result activation epoch")
  | Some _ ->
    begin
      match Octra_core.Private_result_policy.activation_epoch_of getenv with
      | Ok epoch -> Ok epoch
      | Error reason -> Error reason
    end

let migration_root getenv =
  Option.value ~default:"" (getenv "OCTRA_PVAC_MIGRATION_ROOT")

let valid_migration_root value =
  String.length value = 64
  && String.for_all
       (function
         | '0' .. '9' | 'a' .. 'f' -> true
         | _ -> false)
       value

let validate_migration getenv profile =
  match getenv "OCTRA_PVAC_MIGRATION_ROOT" with
  | Some root when valid_migration_root root ->
    Ok ()
  | _ ->
    Error (profile ^ " requires migration accept root")

let validate_validator_schedule validator_policy schedule =
  match validator_policy, Octra_core.Emission_schedule.activation_epoch schedule with
  | Octra_core.Validator_policy.Inactive, _ -> Ok ()
  | Octra_core.Validator_policy.Bonded _,
    None ->
    Error "bonded validator entry requires security_curve emission"
  | Octra_core.Validator_policy.Bonded validator,
    Some at ->
    if at > validator.activation_epoch then
      Error "validator entry activation precedes emission activation"
    else
      Ok ()

let validate ?chain_id getenv =
  match Octra_consensus.C_protocol.activation_epoch_of getenv with
  | Error error -> Error error
  | Ok _ ->
    match Octra_core.Validator_policy.of_env getenv with
    | Error error -> Error error
    | Ok validator_policy ->
    match Octra_core.Private_result_policy.activation_epoch_of getenv with
    | Error error -> Error error
    | Ok _ ->
      match Octra_core.Emission_schedule.of_env ?chain_id getenv with
      | Error error -> Error error
      | Ok schedule ->
        begin
          match validate_validator_schedule validator_policy schedule with
          | Error _ as error -> error
          | Ok () ->
        match getenv "OCTRA_BFT_RELEASE_PROFILE" with
        | None | Some "" ->
          Ok ()
        | Some value ->
          if value <> "devnet_private_v1" && value <> "devnet_full_v1" then
            Error ("unknown BFT release profile = " ^ value)
          else if admit_ops getenv <> [] then
            Error (value ^ " rejects OCTRA_BFT_ADMIT_OPS")
          else
            match required_receipt_activation getenv value with
            | Error error -> Error error
            | Ok receipt_epoch ->
              match required_private_result_activation getenv value with
              | Error error -> Error error
              | Ok _ ->
              match getenv "OCTRA_BFT_CRYPTO_PROFILE" with
              | Some raw when raw <> "" ->
                Error (value ^ " rejects OCTRA_BFT_CRYPTO_PROFILE")
              | _ ->
                if value = "devnet_private_v1" then
                  if getenv "OCTRA_EMISSION_GUARD" <> Some "1" then
                    Error (value ^ " env = OCTRA_EMISSION_GUARD required_value = 1")
                  else
                    begin
                      match Octra_core.Emission_schedule.activation_epoch schedule with
                      | None -> Ok ()
                      | Some _ ->
                        Error (value ^ " rejects active emission")
                    end
                else if getenv "OCTRA_EMISSION_GUARD" = Some "1" then
                  Error (value ^ " env = OCTRA_EMISSION_GUARD rejected_value = 1")
                else
                  begin
                    match Octra_core.Emission_schedule.activation_epoch schedule with
                    | Some at when at = receipt_epoch ->
                      validate_migration getenv "devnet_full_v1"
                    | Some _ ->
                      Error
                        (value
                         ^ " requires matching emission and preverify activation epochs")
                    | None ->
                      Error (value ^ " requires security_curve emission")
                  end
        end

let crypto_engine () =
  Octra_core.Pvac_registry.expected_kat ()

let circle_hfhe_abi = "keyed_range_commitment"
let program_fhe_abi = "proof_verify_view_only"
let standard = "octra_consensus"
let compat_wire_domain = "octra:consensus_profile:finalized_rejection"
let compat_wire_profile = 16
let compat_wire_rules_id = "finalized_rejection_commitment"

let runtime_env getenv = Startup_runtime_limits.{
  int_value = (fun name default -> int_value getenv name default);
  opt = getenv;
}

let put_budget ?(limits = Octra_core.Resource_lanes.default_budget) buf lane =
  let budget = limits lane in
  Octra_net.Oce1.put_string buf (Octra_core.Resource_lanes.to_string lane);
  Octra_net.Oce1.put_u32_int buf budget.max_txs;
  Octra_net.Oce1.put_u32_int buf budget.max_bytes;
  Octra_net.Oce1.put_string buf (Z.to_string budget.max_ou);
  Octra_net.Oce1.put_u32_int buf budget.max_proof

let put_int buf value =
  Octra_net.Oce1.put_string buf (string_of_int value)

let graph_hash chain_id digest =
  Octra_net.Hash_domain.hash_encoded "octra:consensus_activations" (fun buf ->
    Octra_net.Oce1.put_string buf standard;
    Octra_net.Oce1.put_string buf chain_id;
    Octra_net.Oce1.put_string buf digest)

let activation_graph_hash ~chain_id =
  graph_hash chain_id (Octra_core.Rule_graph.consensus_id ~chain_id ~epoch:max_int)

let compat_hash getenv =
  let env = runtime_env getenv in
  let schedule = emission_schedule getenv in
  let validator_policy =
    Octra_core.Validator_policy.of_env_exn getenv
  in
  let private_limits = Startup_runtime_limits.private_limits env in
  let epoch_min_ms = Epoch_cadence.minimum_ms in
  let proposal_limits = Startup_runtime_limits.proposal_limits env
    ~default_max_ou:Octra_core.Tx_staging.max_ou_per_epoch in
  Octra_net.Hash_domain.hash_encoded compat_wire_domain (fun buf ->
    put_int buf proposal_limits.max_txs;
    put_int buf epoch_min_ms;
    put_int buf proposal_limits.max_bytes;
    Octra_net.Oce1.put_string buf
      (Z.to_string proposal_limits.max_ou);
    put_int buf private_limits.max_stealth_defer;
    put_int buf private_limits.max_stealth_per_epoch;
    put_int buf private_limits.max_fhe_per_epoch;
    Octra_net.Oce1.put_bool buf
      (bool_value getenv "OCTRA_STEALTH_INLINE_VERIFY");
    Octra_net.Oce1.put_string buf
      (Octra_core.Transaction.stealth_min_ou_of getenv |> Z.to_string);
    put_int buf (receipt_activation getenv);
    put_int buf (private_result_activation getenv);
    put_int buf (Startup_runtime_limits.multi_exec_max env);
    Octra_net.Oce1.put_bool buf
      (getenv "OCTRA_EMISSION_GUARD" = Some "1");
    Octra_net.Oce1.put_string buf (release_profile getenv);
    Octra_net.Oce1.put_string buf (crypto_profile getenv);
    Octra_net.Oce1.put_string buf
      (Octra_core.Emission_schedule.consensus_id schedule);
    Octra_net.Oce1.put_string buf
      (Octra_core.Validator_policy.consensus_id validator_policy);
    Octra_net.Oce1.put_string buf
      (Option.value ~default:"" (getenv "OCTRA_FEE_RECIPIENT"));
    Octra_net.Oce1.put_string buf
      (Octra_consensus.C_protocol.consensus_id getenv);
    Octra_net.Oce1.put_string buf Octra_core.Fee_policy.consensus_id;
    Octra_net.Oce1.put_string buf
      (match Octra_core.Emission_schedule.activation_epoch schedule with
       | Some value -> string_of_int value
       | None -> "");
    Octra_net.Oce1.put_string buf (crypto_engine ());
    Octra_net.Oce1.put_string buf circle_hfhe_abi;
    Octra_net.Oce1.put_string buf program_fhe_abi;
    Octra_net.Oce1.put_string buf compat_wire_rules_id;
    Octra_net.Oce1.put_string buf Octra_vm.Program_package.compiler_profile_id;
    Octra_net.Oce1.put_string buf (migration_root getenv);
    Octra_net.Oce1.put_list Octra_net.Oce1.put_string buf (admit_ops getenv);
    List.iter (put_budget buf) Octra_core.Resource_lanes.all)

let count_env read = function
  | "OCTRA_FHE_MAX_PER_EPOCH" | "OCTRA_STEALTH_MAX_PER_EPOCH" -> None
  | key -> read key

let result_env ?rules ~chain_id env =
  let module G = Octra_core.Rule_graph in
  let module P = Octra_core.Private_result_policy in
  if Option.fold ~none:false ~some:G.has_table rules && Option.is_some (env Octra_core.Validator_policy.env_name)
  then Error ("mainnet rejects " ^ Octra_core.Validator_policy.env_name) else
  match rules, Option.bind rules G.result_epoch with
  | Some graph, Some at ->
    if G.chain_id graph <> chain_id then Error "private result network differs" else
    let fixed key = if key = P.env_name then Some (string_of_int at) else env key in
    begin match env P.env_name with
    | None | Some "" -> Ok fixed
    | Some raw -> Result.bind (P.activation_epoch_of (fun _ -> Some raw)) (fun local ->
      if local = at then Ok fixed else Error "private result schedule differs")
    end
  | _ -> Ok env

let ready_inputs ?rules ~chain_id env =
  let ( let* ) = Result.bind in
  let* env = result_env ?rules ~chain_id env in
  let* program_trust = Program_launch.trust env in
  try
    let digest read = Octra_consensus.C_config.network_hash ~chain_id
      ~runtime_profile_hash:(compat_hash read) () |> Text.raw_to_hex in
    let prior = digest env in
    let ready = match rules with
      | Some graph when chain_id = "octra-mainnet" && Octra_core.Rule_graph.chain_id graph = chain_id
        && Option.is_some (Octra_core.Rule_graph.epoch_time_activation graph) ->
        (match Octra_core.Rule_graph.ready_config_hash graph with
        | Some pinned when pinned <> prior ->
          let fixed = digest (count_env env) in
          if fixed = pinned then fixed else prior
        | _ -> prior)
      | _ -> prior in
    Ok (program_trust, ready)
  with Invalid_argument reason -> Error reason

let put_standard_component buf name value =
  Octra_net.Oce1.put_string buf name;
  Octra_net.Oce1.put_string buf value

let circle_update_hash ~active ~write_work ~max_ou ~input_bytes =
  Octra_net.Hash_domain.hash_encoded_hex "octra:circle_update_work" (fun buf ->
    Octra_net.Oce1.put_string buf write_work;
    Octra_net.Oce1.put_string buf (Z.to_string max_ou);
    Octra_net.Oce1.put_u32_int buf input_bytes;
    if active then begin
      Octra_net.Oce1.put_string buf "load:initial:exchange_in:exchange_out:final:commit:byte_sum_round_once:journal_write_effort:octb_and_nested_program_limit";
      Octra_net.Oce1.put_u32_int buf Octra_core.Resource_lanes.circle_code_limit;
      Octra_net.Oce1.put_u32_int buf Octra_core.Circle_storage_work.entry_work;
      Octra_net.Oce1.put_u32_int buf Octra_core.Circle_storage_work.byte_work;
      Octra_net.Oce1.put_u32_int buf Octra_core.Circle_storage_work.byte_chunk
    end)

let put_circle_update buf ~calls ~enhanced_update =
  let limits = Octra_core.Resource_lanes.block_budget ~enhanced_update calls in
  let max_ou = (limits Circle_compute).max_ou in
  let input_bytes = Octra_core.Circle_wasm_native.max_update_input_bytes in
  put_standard_component buf "circle_guest_write_work"
    (circle_update_hash ~write_work:"byte_plus_64" ~max_ou ~input_bytes ~active:enhanced_update);
  put_budget ~limits buf Circle_compute;
  put_int buf input_bytes

let circle_update_input ~calls ~enhanced_update =
  let buf = Buffer.create 256 in
  put_circle_update buf ~calls ~enhanced_update;
  Buffer.contents buf

let time_components = function
  | Octra_consensus.Epoch_time.Ready -> [
      "epoch_time", "ready_monotonic_future_5000_initial_300000";
      "reward_cycle", "state_policy:clock_quorum:clock_ranges:reward_resume:own_windows:escrow_weights:fee_receipts:recyclable_burn:private_supply";
      "fee_custody", "inclusion_slot:work_marks:stake_rate:window_count_times_cap:separate_claims";
      "issue_payout", "window_rate:period_cash:funded_carry";
    ]
  | Octra_consensus.Epoch_time.Historical | Octra_consensus.Epoch_time.Uniform -> []

exception Profile_rule of Octra_core.Rule_graph.fault

type circle_record = Assigned_rights | Before_rights

let encode_standard ?(circle_record = Assigned_rights) ?assignment ?policy ?(rate = Octra_core.Resource_lanes.Declared) ?height
    ~chain_id ~epoch getenv =
  let mode read prior = match assignment with
    | None -> prior ~chain_id ~epoch
    | Some (_, graph, _) ->
      match read graph ~epoch with
      | Ok value -> value
      | Error fault -> raise (Profile_rule fault) in
  let terms_at = Option.value height ~default:epoch in
  let validator_policy = match assignment with
    | Some (_, graph, _) ->
      (match Octra_core.Validator_policy.opening_at graph ~epoch:terms_at with
       | Ok value -> value
       | Error reason -> invalid_arg reason)
    | None -> Octra_core.Validator_policy.of_env_exn getenv in
  let participating = Octra_core.Set_terms.fold (Option.map (fun (_, graph, _) -> graph) assignment) ~epoch:terms_at in
  let schedule = emission_schedule getenv in
  Octra_net.Hash_domain.hash_encoded "octra:consensus_standard" (fun buf ->
    Octra_net.Oce1.put_string buf standard;
    Octra_net.Oce1.put_string buf chain_id;
    let slots = Option.bind assignment (fun (_, graph, _) -> match Octra_core.Private_slots.limits ~rate graph ~epoch with
      | Ok value -> value | Error fault -> raise (Profile_rule fault)) in
    let compat = if Option.is_some slots then count_env getenv else getenv in
    put_standard_component buf "runtime_compatibility" (compat_hash compat);
    Option.iter (fun (_, graph, _) ->
      let active rule = match rule graph ~epoch with
        | Ok value -> value = Octra_core.Rule_graph.Active
        | Error fault -> raise (Profile_rule fault) in
      let calls_and_batch = active Octra_core.Rule_graph.circle_calls
        && active Octra_core.Rule_graph.circle_batch in
      let metered_circle = calls_and_batch
        && active Octra_core.Rule_graph.proof_exec in
      let circle_update calls =
        if metered_circle then begin
          let enhanced_update = match Octra_core.Rule_graph.circle_update graph ~epoch with
            | Ok value -> value
            | Error fault -> raise (Profile_rule fault) in
          Buffer.add_string buf (circle_update_input ~calls ~enhanced_update)
        end in
      match Octra_core.Rule_graph.shared_calls graph ~epoch with
      | Ok Active ->
        put_standard_component buf "shared_calls" "reserved_vm_work";
        put_int buf Octra_core.Resource_lanes.vm_floor;
        circle_update Active
      | Ok Prior ->
        if calls_and_batch then
          put_standard_component buf "circle_work" "single_call_receipt";
        circle_update Prior
      | Error fault -> raise (Profile_rule fault)) assignment;
    Option.iter (fun ((limits : Octra_core.Private_slots.limits), keys) ->
      put_standard_component buf "private_work" "receipt_lane_source_debit";
      put_int buf limits.fhe;
      put_int buf limits.stealth;
      Option.iter (put_int buf) keys) slots;
    put_standard_component buf "activation_graph"
      (match assignment with
      | None -> Octra_core.Rule_graph.consensus_id ~chain_id ~epoch
      | Some (digest, _, _) -> digest);
    Option.iter (fun (_, graph, _) ->
      (match Octra_core.Rule_graph.bonded_entry graph ~epoch with
       | Ok Active -> put_standard_component buf "shadow_order" "bond:older_first:address:rejoin_span"
       | Ok Prior -> ()
       | Error fault -> raise (Profile_rule fault));
      if circle_record = Assigned_rights && Octra_core.Wallet_material.vm_keys graph ~epoch then
        put_standard_component buf "wallet_key" (Octra_core.Wallet_material.consensus_id ());
      if circle_record = Assigned_rights && Option.is_some (Octra_core.Rule_graph.opening_ledger graph) then
        put_standard_component buf "account_load" "preserve_zero_cipher";
      Option.iter (put_standard_component buf "balance_continuation")
        (Octra_core.Rule_graph.balance_record graph)) assignment;
    put_standard_component buf "quorum"
      (Octra_consensus.C_quorum_policy.id_at
        (Option.value policy ~default:(Octra_consensus.C_quorum_policy.for_chain chain_id))
        ~chain_id ~epoch_id:(Int64.of_int epoch));
    put_standard_component buf "set_fold_bootstrap"
      (Octra_core.Set_fold.consensus_id Octra_core.Set_fold.standard);
    put_standard_component buf "set_fold_participating"
      (Octra_core.Set_fold.consensus_id participating);
    put_standard_component buf "set_fold_rule" Set_rule.consensus_id;
    put_standard_component buf "validator_entry"
      (Octra_core.Validator_policy.consensus_id validator_policy);
    put_standard_component buf "emission"
      (Octra_core.Emission_schedule.consensus_id schedule);
    put_standard_component buf "reward" Octra_core.Reward_policy.consensus_id;
    let rule = match assignment with
      | None -> Octra_consensus.C_epoch_time_policy.rule_for_epoch ~chain_id ~epoch_id:(Int64.of_int epoch)
      | Some (_, _, rule) -> rule in
    List.iter (fun (name, value) -> put_standard_component buf name value) (time_components rule);
    (match assignment, rule with
    | Some (_, graph, _), Ready when Octra_core.Reward_roots.assigned (Some graph) chain_id ->
      put_standard_component buf "reward_mark" "committed_hash32:parent_window";
      put_int buf Octra_core.Reward_roots.depth
    | _ -> ());
    put_standard_component buf "reward_source"
      Consensus_reward_attribution.consensus_id;
    put_standard_component buf "fee" Octra_core.Fee_policy.consensus_id;
    (match rate with
     | Octra_core.Resource_lanes.Signed _ ->
       put_standard_component buf "call_work" Octra_core.Resource_lanes.rate_id;
       put_int buf (Z.to_int Octra_core.Resource_lanes.work_rate);
       put_int buf (Z.to_int Octra_core.Transaction.source_minimum);
       put_standard_component buf "program_checks" "pvac_lane_price:shared_pvac_units:warm_slots";
       put_standard_component buf "circle_checks" "pvac_lane_price:shared_pvac_units:warm_slots";
       put_int buf Octra_core.Resource_lanes.check_work;
       put_int buf Octra_core.Private_slots.pvac_units;
       put_int buf Octra_core.Private_slots.fhe_units
     | Octra_core.Resource_lanes.Declared -> ());
    put_standard_component buf "private_receipt"
      Octra_core.Private_transition.consensus_id;
    put_standard_component buf "circle_receipt"
      Octra_core.Circle_cell_transition.consensus_id;
    put_standard_component buf "circle_storage"
      Octra_circle_runtime.Circle_runtime_storage.consensus_id;
    put_standard_component buf "circle_hfhe"
      Octra_core.Circle_hfhe_transcript.consensus_id;
    put_standard_component buf "integer_work" Octra_vm.Int_work.consensus_id;
    put_standard_component buf "program_compiler" Octra_vm.Program_package.standard_id;
    put_standard_component buf "vm_undo" "nested_commit";
    let linear = match assignment, policy with
      | Some _, Some schedule -> Octra_consensus.C_quorum_policy.select schedule (Int64.of_int epoch) = Octra_consensus.C_quorum_policy.Stake
      | _ -> Octra_consensus.C_quorum_policy.linear_weight ~chain_id ~epoch_id:(Int64.of_int epoch) in
    if linear then
      put_standard_component buf "relief_authors" "source_roles_state_proof";
    put_standard_component buf "proposal_protocol"
      (Octra_consensus.C_protocol.consensus_id getenv);
    begin
      match mode Octra_core.Rule_graph.set_plan Octra_core.Rule_graph.set_plan_at with
      | Octra_core.Rule_graph.Prior -> ()
      | Octra_core.Rule_graph.Active ->
        put_standard_component buf "set_plan" "retain_until_activation"
    end;
    begin match mode Octra_core.Rule_graph.math Octra_core.Rule_graph.math_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "math" "scalar65_field_signed_cipher_zero_q16:constant_cipher_product"
    end;
    begin match mode Octra_core.Rule_graph.exit Octra_core.Rule_graph.exit_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "validator_exit" (Octra_core.Validator_policy.exit_id_of validator_policy)
    end;
    begin match mode Octra_core.Rule_graph.ready_exec Octra_core.Rule_graph.ready_exec_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "ready_reference"
        Octra_core.Validator_ready_policy.window_id
    end;
    begin match mode Octra_core.Rule_graph.program_source Octra_core.Rule_graph.program_source_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "program_source"
        Octra_vm.Program_package.source_id
    end;
    begin match mode Octra_core.Rule_graph.source_create Octra_core.Rule_graph.source_create_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "source_create"
        "signed_package:preview:non_key_parent:one_child:shared_work:source_record:nested_undo"
    end;
    begin match mode Octra_core.Rule_graph.program_result Octra_core.Rule_graph.program_result_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "program_result"
        "program_exec_failed:circle_call_failed:signed_fee:nonce:undo:replay"
    end;
    begin match mode Octra_core.Rule_graph.fhe_work Octra_core.Rule_graph.fhe_work_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      let module VM = Octra_vm.Program_vm in
      let bases = List.map VM.effort_cost [
        VM.FHE_ADD (0, 0, 0, 0); VM.FHE_SUB (0, 0, 0, 0);
        VM.FHE_MUL (0, 0, 0, 0); VM.FHE_SCALE (0, 0, 0, 0);
        VM.FHE_DIV_CONST (0, 0, 0, 0); VM.FHE_ADD_CONST (0, 0, 0, 0);
        VM.FHE_SUB_CONST (0, 0, 0, 0); VM.FHE_SER (0, 0); VM.FHE_COMMIT (0, 0, 0)
      ] in
      put_standard_component buf "fhe_work"
        (String.concat ":" (Octra_vm.Fhe_view_policy.consensus_id :: List.map string_of_int bases))
    end;
    begin match mode Octra_core.Rule_graph.wasm_float Octra_core.Rule_graph.wasm_float_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "wasm_float" Octra_core.Circle_wasm_host.float_id
    end;
    begin match mode Octra_core.Rule_graph.tx_envelope (fun ~chain_id ~epoch ->
      Octra_core.Rule_graph.tx_envelope_at ~chain_id ~epoch:(Int64.of_int epoch)) with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "transaction_envelope" Octra_core.Tx_envelope.consensus_id
    end;
    begin match mode Octra_core.Rule_graph.fhe_work Octra_core.Rule_graph.fhe_work_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "program_preview" Octra_vm.Program_package.preview_id
    end;
    begin match mode Octra_core.Rule_graph.proof_exec Octra_core.Rule_graph.proof_exec_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "proof_exec"
        "fhe_zero_range_commit:groth16_bn254:journal_undo:resource_abort:pure_loop_index:match_scope:if_scope:while_scope:fhe_key_io_16:fhe_key_load_16:circle_key_effort:circle_read_effort:circle_fhe_proofs:circle_value_calls:circle_storage_kinds:typed_call_args:octb_nested:circle_code_optin:circle_storage_io_16:circle_stream_io_16:call_journal_entries_32:circle_batch:circle_nested_optin:circle_spawn_optin:circle_payload_stack:circle_receipt_abort:circle_json_io_16";
      put_standard_component buf "wasm_calls"
        "suspend:code_optin:update_policy:journal_storage:exchange_bytes_16:exchange_entries_32:circle_delta:shared_fuel:transfer_50:depth_8";
      put_standard_component buf "wasm_limits"
        "full_request:receipt_9233:direct_16777216:session_67108864:response_2097152:reply_67108864:guest_refusal:error_utf8_256:hfhe_refusals"
    end;
    begin match mode Octra_core.Rule_graph.vm_bytes Octra_core.Rule_graph.vm_bytes_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      let id = Octra_vm.Byte_work.consensus_id in
      let split = String.index id ':' in
      put_standard_component buf "vm_bytes" ("bytes" ^ String.sub id split (String.length id - split));
      put_standard_component buf "compute_transfers" Octra_core.Compute_bill.consensus_id
    end;
    begin match mode Octra_core.Rule_graph.settle Octra_core.Rule_graph.settle_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "compute_settle" Octra_core.Compute_bill.consensus_id
    end;
    begin match mode Octra_core.Rule_graph.program_records Octra_core.Rule_graph.program_records_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "program_records"
        (if Octra_consensus.C_quorum_policy.round_wait
            (Option.value policy ~default:(Octra_consensus.C_quorum_policy.for_chain chain_id))
            (Int64.of_int epoch)
         then (if mode Octra_core.Rule_graph.scalar_work Octra_core.Rule_graph.scalar_work_at = Octra_core.Rule_graph.Active
           then Octra_vm.Program_record.scalar_id else Octra_vm.Program_record.prior_id)
         else Octra_vm.Program_record.released_id)
    end;
    begin match mode Octra_core.Rule_graph.seatless Octra_core.Rule_graph.seatless_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "execution_profile" "octra:execution_profile";
      put_standard_component buf "slash_reward" "burn_source_share";
      put_standard_component buf "slash_set" "exact_source_next"
    end;
    begin match mode Octra_core.Rule_graph.scalar_work Octra_core.Rule_graph.scalar_work_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "scalar_work" Octra_vm.Scalar_work.consensus_id;
      put_standard_component buf "program_code" "compile_source:opening_immutable:owner_offer_accept_renounce:octb_circle:source_author"
    end;
    begin match mode Octra_core.Rule_graph.proof_key Octra_core.Rule_graph.proof_key_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "proof_key" "pvac.proof.public_key.fields";
      put_standard_component buf "key_powers" "cyclic";
      put_standard_component buf "key_owner" "zero_proof_stored_amount";
      put_standard_component buf "wasm_table" "elements_65536:tables_1";
      put_standard_component buf "wasm_shape"
        "source:functions_10000:globals_1000:segments_1000:types_10000:imports_256:exports_256:arity_32:locals_4096:memories_1:tables_1";
      put_standard_component buf "wasm_errors" "input_fields"
    end;
    begin match mode Octra_core.Rule_graph.duty_marks Octra_core.Rule_graph.duty_marks_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "duty_marks" Octra_core.Set_fold.marks_id
    end;
    begin match mode Octra_core.Rule_graph.cipher_migration Octra_core.Rule_graph.cipher_migration_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "cipher_migration" Octra_core.Private_ledger.cipher_proof_id
    end;
    put_standard_component buf "tx_network" Octra_core.Tx_signature.consensus_id;
    let domain = Option.bind assignment (fun (_, graph, _) -> Option.map snd (Octra_core.Rule_graph.signing_plan graph)) in
    put_standard_component buf "tx_domain" (Option.value ~default:chain_id domain);
    begin match mode Octra_core.Rule_graph.program_inputs Octra_core.Rule_graph.program_inputs_at with
    | Octra_core.Rule_graph.Prior -> ()
    | Octra_core.Rule_graph.Active ->
      put_standard_component buf "program_inputs" Octra_core.Rule_graph.program_inputs_id
    end;
    if Octra_consensus.C_quorum_policy.round_wait
      (Option.value policy ~default:(Octra_consensus.C_quorum_policy.for_chain chain_id))
      (Int64.of_int epoch) then
      put_standard_component buf "round_wait" Octra_consensus.C_quorum_policy.round_wait_id;
    if circle_record = Assigned_rights then Option.iter (fun (_, graph, _) ->
      put_standard_component buf "circle_permissions" "public_install_and_update_assigned_call_and_code";
      match Octra_core.Rule_graph.circle graph ~epoch with
      | Ok Active ->
        put_standard_component buf "circle_child" "assigned_code_public_image";
        begin match Octra_core.Tx_envelope.child_fees graph ~epoch with
        | Ok true -> put_standard_component buf "child_fee" "assigned_image_refusal"
        | Ok false -> ()
        | Error fault -> raise (Profile_rule fault)
        end
      | Ok Prior -> ()
      | Error fault -> raise (Profile_rule fault)) assignment)

let standard_hash ?policy ~chain_id ~epoch getenv =
  encode_standard ?policy ~chain_id ~epoch getenv

type table_profile = { start : int; standard : string; graph : string }

type peer_profile = {
  policy : Octra_consensus.C_quorum_policy.t;
  enrollment : Octra_core.Validator_policy.t;
  prior : string;
  opening : table_profile;
  changes : table_profile list;
}

let table_profile source epoch =
  List.fold_left (fun chosen row -> if epoch >= row.start then row else chosen) source.opening source.changes

let peer_policy profile policy = match profile with
  | Some source -> Some source.policy
  | None -> policy

let peer_enrollment profile = Option.map (fun source -> source.enrollment) profile

let read_assignment ?rate circle_record rules ~chain_id ~height getenv =
  let module G = Octra_core.Rule_graph in
  let ( let* ) = Result.bind in
  let* source = G.table_at ?rules ~chain_id height in
  match source with
  | None -> Ok None
  | Some graph ->
    match G.standard_activation graph, G.table_hash graph, G.table_quorum graph with
    | Some plan, Some digest, Some policy ->
      let* getenv = result_env ~rules:graph ~chain_id getenv in
      let* () = validate ~chain_id getenv in
      let at = plan.activation_epoch in
      let* clock = G.proposal_clock rules ~chain_id in
      let prior = compat_hash getenv in
      let row start digest =
        let* rate = Option.fold ~none:(Octra_core.Fee_opening.call_rate ~rules:graph ~chain_id (Int64.of_int start)) ~some:Result.ok rate in
        let* graph = G.stored_table graph ~epoch:start in
        let assignment = digest, graph, clock ~epoch_id:(Int64.of_int at) in
        try
          let standard = encode_standard ~circle_record ~assignment ~policy ~rate ~height:start ~chain_id ~epoch:at getenv in
          Ok {start; standard; graph = graph_hash chain_id digest}
        with Profile_rule fault -> Error (G.fault_message fault) in
      let* opening = row at digest in
      let rec read rows = function
        | [] -> Ok (List.rev rows)
        | (start, hash) :: rest ->
          let* value = row start hash in
          read (value :: rows) rest in
      let* changes = read [] (G.table_changes graph) in
      let enrollment = Octra_core.Validator_policy.opening graph in
      Ok (Some {policy; enrollment; prior; opening; changes})
    | _ -> Error "peer profile rule table incomplete"

let assigned_profile ?rate rules = read_assignment ?rate Assigned_rights rules

let payment_archive_hash graph =
  let module G = Octra_core.Rule_graph in
  let chain_id = G.chain_id graph in
  Result.bind (read_assignment Before_rights (Some graph) ~chain_id ~height:0L (fun _ -> None)) (function
    | Some profile ->
      let epoch = profile.opening.start in
      if G.balance_mode graph ~epoch `Encrypt = G.Active && G.balance_mode graph ~epoch `Decrypt = G.Active
        && G.circle_calls graph ~epoch = Ok G.Prior && G.circle_code graph ~epoch = Ok G.Prior
      then Ok (epoch, profile.opening.standard)
      else Error "archive requires payment rules without Circle calls or code"
    | None -> Error "payment archive requires an assigned table")

let hash ?policy ~chain_id ~epoch getenv =
  match Octra_core.Rule_graph.standard_at ~chain_id ~epoch with
  | Octra_core.Rule_graph.Prior -> compat_hash getenv
  | Octra_core.Rule_graph.Active -> standard_hash ?policy ~chain_id ~epoch getenv

let peer_hash ?profile ?policy ~chain_id ~epoch getenv = match profile with
  | Some source -> if epoch < source.opening.start then source.prior else (table_profile source epoch).standard
  | None -> hash ?policy ~chain_id ~epoch getenv

let execution_profile ?policy ~chain_id ~epoch getenv =
  match Octra_core.Rule_graph.seatless_at ~chain_id ~epoch with
  | Octra_core.Rule_graph.Prior -> None
  | Octra_core.Rule_graph.Active -> Some (hash ?policy ~chain_id ~epoch getenv)

let execution_reader rules getenv =
  let module G = Octra_core.Rule_graph in
  match rules with
  | Some graph when G.has_table graph ->
    let chain = G.chain_id graph in
    Result.bind (assigned_profile rules ~chain_id:chain ~height:0L getenv) (function
      | None -> Error "execution rule table missing"
      | Some source -> Ok (fun ~chain_id ~epoch ->
        if chain_id <> chain then invalid_arg "execution rule network differs";
        if epoch < 0 || Int64.of_int epoch > Int64.of_int32 Int32.max_int then
          invalid_arg "execution rule epoch out of range";
        if epoch < source.opening.start then None else Some (table_profile source epoch).standard))
  | _ -> Ok (fun ~chain_id ~epoch -> execution_profile ~chain_id ~epoch getenv)

let check_execution_parent ?rules ~chain_id getenv =
  let reader = execution_reader rules getenv in
  fun ~epoch ~store ~head ->
  let row = Octra_core.Rule_graph.table_at ?rules ~chain_id (Int64.of_int epoch) in
  match Result.bind row (fun _ -> reader) with
  | Error reason -> Lwt.return_error reason
  | Ok profile ->
  match profile ~chain_id ~epoch with
  | None -> Lwt.return_ok ()
  | Some _ ->
    match head with
    | Some (head : Octra_core.Head_manifest.t) when epoch > 0 && head.epoch_id = epoch - 1 ->
      let open Lwt.Syntax in
      let* checked = Octra_core.Epoch_exec.check_execution_state ~profile ~chain_id ~epoch:head.epoch_id store in
      begin match checked with
      | Error _ as error -> Lwt.return error
      | Ok () ->
        let* last = Octra_core.Store_irmin.get_meta store "last_epoch" in
        let* current = Octra_core.Store_irmin.get_meta store "current_epoch" in
        Lwt.return (Octra_core.Epoch_exec.check_execution_epochs
          ~epoch:head.epoch_id ~last ~current)
      end
    | _ -> Lwt.return_error "execution profile requires the exact predecessor HEAD"

let epochs ?profile ?policy chain_id =
  let policy = Option.value policy ~default:(Octra_consensus.C_quorum_policy.for_chain chain_id) in
  let stake = Octra_consensus.C_quorum_policy.epochs policy |> List.map (fun epoch ->
    if epoch > Int64.of_int max_int then invalid_arg "stake epoch exceeds platform limit";
    Int64.to_int epoch) in
  let starts = stake @ Octra_core.Rule_graph.profile_epochs ~chain_id in
  let starts = Option.fold ~none:starts ~some:(fun source ->
    List.fold_left (fun starts row -> row.start :: starts) starts source.changes) profile in
  List.sort_uniq Int.compare starts

let status_hash profile ~chain_id ~epoch ~config_hash getenv =
  if config_hash = String.make 32 '\x00' then None
  else Some (peer_hash ?profile ~chain_id ~epoch getenv)

let report profile ~chain_id ~epoch getenv = match profile with
  | Some source ->
    let starts = (if source.opening.start = 0 then [] else [0, source.prior]) in
    let rows = List.map (fun row -> row.start, row.standard) (source.opening :: source.changes) in
    let row = table_profile source epoch in
    row.standard, row.graph, starts @ rows
  | None ->
    let starts = List.sort_uniq Int.compare (0 :: epochs chain_id) in
    standard_hash ~chain_id ~epoch getenv, activation_graph_hash ~chain_id,
    List.map (fun start -> start, hash ~chain_id ~epoch:start getenv) starts

let switch_for policy ~chain_id ~applied_epoch =
  applied_epoch < max_int
  && List.mem (applied_epoch + 1) (epochs ~policy chain_id)

let switch_after ~chain_id ~applied_epoch =
  switch_for (Octra_consensus.C_quorum_policy.for_chain chain_id) ~chain_id ~applied_epoch