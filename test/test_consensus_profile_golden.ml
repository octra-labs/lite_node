(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module P = Octra_node_runtime.Consensus_profile

let fail name = failwith ("test_consensus_profile_golden: " ^ name)

let expect name ok = if not ok then fail name

let raw_hex raw =
  String.to_seq raw
  |> Seq.map (fun c -> Printf.sprintf "%02x" (Char.code c))
  |> List.of_seq
  |> String.concat ""

let chain_id = "octra-devnet-9871-cluster"

let standard_golden =
  "b67f72e06e7e77145571ecd5c581ada081ccb823dc402dcd8e2c6da15444d972"

let compat_golden =
  "cd9b7460f301420f6fc85deeef58f158fa0738211136e73eace709f48a7f0878"

let empty_compat_golden =
  "4cdd751ed8ed2684c52f001c6a4c4c9cacc3306850f7f60a6ee69ff2f8871ed9"

let plan_golden =
  "fdfd3a09f3006e3cb8b27baee6cbe780704cdf6993d1f3405ee915a2563ef0f7"

let exit_golden =
  "2d859b30830e5e9728dba639e517535cba87930ae94734c416f34b4f45e51ff8"

let sample = [
  "OCTRA_BFT_PROPOSAL_MAX_TXS", "800";
  "OCTRA_BFT_PROPOSAL_MAX_BYTES", "4000000";
  "OCTRA_BFT_PROPOSAL_MAX_OU", "9000000000";
  "OCTRA_STEALTH_MAX_DEFER", "20";
  "OCTRA_STEALTH_MAX_PER_EPOCH", "3";
  "OCTRA_FHE_MAX_PER_EPOCH", "1";
  "OCTRA_STEALTH_INLINE_VERIFY", "1";
  "OCTRA_STEALTH_MIN_OU", "6000";
  "OCTRA_PREVERIFY_RECEIPT_ACTIVATION_EPOCH", "1266000";
  "OCTRA_PRIVATE_RESULT_ACTIVATION_EPOCH", "1266000";
  "OCTRA_MULTI_EXEC_MAX_CALLS", "6";
  "OCTRA_BFT_RELEASE_PROFILE", "devnet_full_v1";
  "OCTRA_EMISSION_ACTIVATION_EPOCH", "1266000";
  "OCTRA_VALIDATOR_ENTRY_ACTIVATION_EPOCH", "1266000";
  "OCTRA_FEE_RECIPIENT", "oct" ^ String.make 44 '1';
  "OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH", "1266000";
  "OCTRA_PVAC_MIGRATION_ROOT", String.make 64 'a';
]

let getenv name = List.assoc_opt name sample

let devnet = [
  "OCTRA_BFT_PROPOSAL_MAX_TXS", "1000";
  "OCTRA_BFT_PROPOSAL_MAX_BYTES", "5000000";
  "OCTRA_BFT_PROPOSAL_MAX_OU", "10000000000";
  "OCTRA_STEALTH_MAX_DEFER", "30";
  "OCTRA_STEALTH_MAX_PER_EPOCH", "1";
  "OCTRA_FHE_MAX_PER_EPOCH", "1";
  "OCTRA_STEALTH_MIN_OU", "5000";
  "OCTRA_PREVERIFY_RECEIPT_ACTIVATION_EPOCH", "1260767";
  "OCTRA_PRIVATE_RESULT_ACTIVATION_EPOCH", "1266000";
  "OCTRA_MULTI_EXEC_MAX_CALLS", "8";
  "OCTRA_BFT_RELEASE_PROFILE", "devnet_full_v1";
  "OCTRA_EMISSION_ACTIVATION_EPOCH", "1260767";
  "OCTRA_VALIDATOR_ENTRY_ACTIVATION_EPOCH", "1266000";
  "OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH", "1265416";
  "OCTRA_PVAC_MIGRATION_ROOT",
    "35a5ff289c799e701f315d31355d1007f8ab9c9825a8df67de380ddcf85640a8";
]

let components ~epoch getenv =
  let validator_policy = Octra_core.Validator_policy.of_env_exn getenv in
  let schedule =
    match Octra_core.Emission_schedule.of_env getenv with
    | Ok value -> value
    | Error reason -> fail ("emission schedule: " ^ reason)
  in
  [
    "runtime_compatibility", P.compat_hash getenv;
    "activation_graph", Octra_core.Rule_graph.consensus_id ~chain_id ~epoch;
    "quorum", Octra_consensus.C_quorum_policy.consensus_id_at
      ~chain_id ~epoch_id:(Int64.of_int epoch);
    "set_fold_bootstrap",
      Octra_core.Set_fold.consensus_id Octra_core.Set_fold.standard;
    "set_fold_participating",
      Octra_core.Set_fold.consensus_id Octra_core.Set_fold.participating;
    "set_fold_rule", Octra_node_runtime.Set_rule.consensus_id;
    "validator_entry",
      Octra_core.Validator_policy.consensus_id validator_policy;
    "emission", Octra_core.Emission_schedule.consensus_id schedule;
    "reward", Octra_core.Reward_policy.consensus_id;
    "reward_source",
      Octra_node_runtime.Consensus_reward_attribution.consensus_id;
    "fee", Octra_core.Fee_policy.consensus_id;
    "private_receipt", Octra_core.Private_transition.consensus_id;
    "circle_receipt", Octra_core.Circle_cell_transition.consensus_id;
    "circle_storage",
      Octra_circle_runtime.Circle_runtime_storage.consensus_id;
    "circle_hfhe", Octra_core.Circle_hfhe_transcript.consensus_id;
    "integer_work", Octra_vm.Int_work.consensus_id;
    "program_compiler", Octra_vm.Program_package.standard_id;
    "vm_undo", "nested_commit";
  ]
  @ (if Octra_consensus.C_quorum_policy.linear_weight ~chain_id ~epoch_id:(Int64.of_int epoch)
     then ["relief_authors", "source_roles_state_proof"] else [])
  @ ["proposal_protocol", Octra_consensus.C_protocol.consensus_id getenv]
  @ (match Octra_core.Rule_graph.set_plan_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["set_plan", "retain_until_activation"])
  @ (match Octra_core.Rule_graph.math_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["math", "scalar65_field_signed_cipher_zero_q16:constant_cipher_product"])
  @ (match Octra_core.Rule_graph.exit_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["validator_exit", Octra_core.Validator_policy.exit_id])
  @ (match Octra_core.Rule_graph.ready_exec_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["ready_reference", "proposal_delay2_inclusion_first"])
  @ (match Octra_core.Rule_graph.program_source_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["program_source", "aml_source:oct_gen_count:source_abi:checked_address:option_values:scalar_equality:shape_limits:overlap_64"])
  @ (match Octra_core.Rule_graph.source_create_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["source_create",
       "signed_package:preview:non_key_parent:one_child:shared_work:source_record:nested_undo"])
  @ (match Octra_core.Rule_graph.program_result_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["program_result",
       "program_exec_failed:circle_call_failed:signed_fee:nonce:undo:replay"])
  @ (match Octra_core.Rule_graph.fhe_work_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["fhe_work",
         String.concat ":" [Octra_vm.Fhe_view_policy.consensus_id;
           "500"; "500"; "10000"; "1000"; "1000"; "500"; "500"; "100"; "200"]])
  @ (match Octra_core.Rule_graph.wasm_float_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active ->
       ["wasm_float", Octra_core.Circle_wasm_host.float_id])
  @ (match Octra_core.Rule_graph.tx_envelope_at ~chain_id ~epoch:(Int64.of_int epoch) with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["transaction_envelope", "sender_key32_signature64_base64_scalar_unique_nonce"])
  @ (match Octra_core.Rule_graph.fhe_work_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> [
         "program_preview", "aml_2_preview:certificate_version:stored_version:source_compat"])
  @ (match Octra_core.Rule_graph.proof_exec_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> [
         "proof_exec", "fhe_zero_range_commit:groth16_bn254:journal_undo:resource_abort:pure_loop_index:match_scope:if_scope:while_scope:fhe_key_io_16:fhe_key_load_16:circle_key_effort:circle_read_effort:circle_fhe_proofs:circle_value_calls:circle_storage_kinds:typed_call_args:octb_nested:circle_code_optin:circle_storage_io_16:circle_stream_io_16:call_journal_entries_32:circle_batch:circle_nested_optin:circle_spawn_optin:circle_payload_stack:circle_receipt_abort:circle_json_io_16";
         "wasm_calls", "suspend:code_optin:update_policy:journal_storage:exchange_bytes_16:exchange_entries_32:circle_delta:shared_fuel:transfer_50:depth_8";
         "wasm_limits", "full_request:receipt_9233:direct_16777216:session_67108864:response_2097152:reply_67108864:guest_refusal:error_utf8_256:hfhe_refusals"])
  @ (match Octra_core.Rule_graph.vm_bytes_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["vm_bytes",
       "bytes:key_16777216:value_4194304:copy_16777216:write_4194304:alloc_134217728:unit_32:receipt_4194304:event_count_256:returns:shared_gross:inspect_isolated";
       "compute_transfers", Octra_core.Compute_bill.consensus_id])
  @ (match Octra_core.Rule_graph.settle_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["compute_settle", Octra_core.Compute_bill.consensus_id])
  @ (match Octra_core.Rule_graph.program_records_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["program_records",
       (if Octra_consensus.C_quorum_policy.round_wait
          (Octra_consensus.C_quorum_policy.for_chain chain_id) (Int64.of_int epoch)
        then (if Octra_core.Rule_graph.scalar_work_at ~chain_id ~epoch = Octra_core.Rule_graph.Active
          then Octra_vm.Program_record.scalar_id else Octra_vm.Program_record.prior_id)
        else Octra_vm.Program_record.released_id)])
  @ (match Octra_core.Rule_graph.seatless_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["execution_profile", "octra:execution_profile";
         "slash_reward", "burn_source_share"; "slash_set", "exact_source_next"])
  @ (match Octra_core.Rule_graph.scalar_work_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["scalar_work", Octra_vm.Scalar_work.consensus_id;
         "program_code", "compile_source:opening_immutable:owner_offer_accept_renounce:octb_circle:source_author"])
  @ (match Octra_core.Rule_graph.proof_key_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["proof_key", "pvac.proof.public_key.fields";
         "key_powers", "cyclic";
         "key_owner", "zero_proof_stored_amount";
         "wasm_table", "elements_65536:tables_1";
         "wasm_shape", "source:functions_10000:globals_1000:segments_1000:types_10000:imports_256:exports_256:arity_32:locals_4096:memories_1:tables_1";
         "wasm_errors", "input_fields"])
  @ (match Octra_core.Rule_graph.duty_marks_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["duty_marks", Octra_core.Set_fold.marks_id])
  @ (match Octra_core.Rule_graph.cipher_migration_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active ->
       ["cipher_migration", Octra_core.Private_ledger.cipher_proof_id])
  @ ["tx_network", Octra_core.Tx_signature.consensus_id; "tx_domain", chain_id]
  @ (match Octra_core.Rule_graph.program_inputs_at ~chain_id ~epoch with
     | Octra_core.Rule_graph.Prior -> []
     | Octra_core.Rule_graph.Active -> ["program_inputs", Octra_core.Rule_graph.program_inputs_id])
  @ (if Octra_consensus.C_quorum_policy.round_wait
       (Octra_consensus.C_quorum_policy.for_chain chain_id) (Int64.of_int epoch) then
       ["round_wait", Octra_consensus.C_quorum_policy.round_wait_id] else [])

let derived ~epoch getenv =
  Octra_net.Hash_domain.hash_encoded "octra:consensus_standard" (fun buf ->
    Octra_net.Oce1.put_string buf P.standard;
    Octra_net.Oce1.put_string buf chain_id;
    List.iter
      (fun (name, value) ->
        Octra_net.Oce1.put_string buf name;
        Octra_net.Oce1.put_string buf value)
      (components ~epoch getenv))

let test_execution_parent () =
  let module S = Octra_core.Store_irmin in
  let module E = Octra_core.Epoch_exec in
  let module H = Octra_core.Head_manifest in
  let module Preflight = Octra_node_runtime.Consensus_epoch_apply_preflight in
  let activation = Option.get (Octra_core.Rule_graph.seatless_activation_for_chain chain_id) in
  let epoch = activation.activation_epoch in
  let env name = List.assoc_opt name devnet in
  expect "execution profile starts at future seatless"
    (epoch > (Option.get (Octra_core.Rule_graph.program_records_activation_for_chain chain_id)).activation_epoch);
  expect "prior execution profile absent"
    (P.execution_profile ~chain_id ~epoch:(epoch - 1) env = None);
  expect "prior profile bytes preserved"
    (raw_hex (P.hash ~chain_id ~epoch:(epoch - 1) env)
      = "8a9d2a888ee269662861c89bafd571274b27d9fd52acbbf6a73b5bfd5f28a51f");
  let profile = Option.get (P.execution_profile ~chain_id ~epoch env) in
  expect "execution profile is raw32" (String.length profile = 32);
  expect "execution profile matches consensus" (profile = P.hash ~chain_id ~epoch env);
  let marker epoch profile = match E.execution_marker_to_string E.{ epoch; profile } with
    | Ok raw -> Some raw | Error reason -> fail reason in
  let wrong = String.mapi (fun index value ->
    if index = 0 then Char.chr (Char.code value lxor 1) else value) profile in
  let rec files path = match (Unix.lstat path).Unix.st_kind with
    | Unix.S_REG -> [path, Digest.file path]
    | Unix.S_DIR -> Sys.readdir path |> Array.to_list |> List.sort String.compare
      |> List.concat_map (fun name -> files (Filename.concat path name))
    | _ -> fail "unexpected startup store file" in
  Test_workspace.with_dir "execution_parent" (fun root ->
    let check name target head_epoch last current marker expected =
      let data = Filename.concat root name in
      Unix.mkdir data 0o700;
      let path = Filename.concat data "irmin_store" in
      let store = Lwt_main.run (S.open_store path) in
      let ledger_root, commit = Fun.protect ~finally:(fun () -> Lwt_main.run (S.close store)) (fun () ->
        Lwt_main.run (S.begin_epoch_batch store);
        List.iter (fun (key, value) -> match value with
          | None -> () | Some value -> Lwt_main.run (S.set_meta store key value))
          ["last_epoch", last; "current_epoch", current; E.execution_meta_key, marker];
        Lwt_main.run (S.commit_epoch_batch store "execution parent sample");
        Option.get (Lwt_main.run (S.get_head_hash store)), Lwt_main.run (S.get_commit_hash store)) in
      Option.iter (fun generation ->
        let index = Octra_core.Epoch_index_commitment.genesis_root in
        let state_root = Octra_core.Epoch_index_commitment.folded_state_root
          ~ledger_state_root:ledger_root ~epoch_index_root:index in
        H.atomic_write data (Octra_node_runtime.Consensus_epoch_commit.head_manifest
          ~generation ~state_root ~ledger_root ~irmin_commit:commit ~txid_hi:(-1L)
          ~txlog_seg:0 ~txlog_off:0 ~epochlog_off:0 ~commit_id:"execution-parent" ~ts:1.
          ~epoch_index_hash:index ~epoch_index_root:index)) head_epoch;
      let before = files data in
      let store = Lwt_main.run (S.open_store ~readonly:true path) in
      Fun.protect ~finally:(fun () -> Lwt_main.run (S.close store)) (fun () ->
        let head = H.load data in
        let actual = Lwt_main.run (P.check_execution_parent ~chain_id ~epoch:target ~store ~head env) in
        expect (name ^ " startup result differs") (actual = expected);
        let store_batches = ref 0 and chaindata_batches = ref 0 in
        let fatals = ref [] and exits = ref 0 and syncs = ref 0 in
        let before_batches () =
          expect (name ^ " execution checked after batch start")
            (!store_batches = 0 && !chaindata_batches = 0) in
        let effects = Preflight.{
          begin_store_batch = (fun () -> incr store_batches; Lwt.return_unit);
          begin_chaindata_batch = (fun () -> incr chaindata_batches);
          ledger_hash = (fun () -> Lwt.map Option.get (S.get_head_hash store));
          cached_head = (fun () -> head);
          expected_prev_root = (fun _ _ -> Ok (Option.map (fun value -> value.H.state_root) head));
          check_execution = (fun epoch selected ->
            before_batches ();
            expect (name ^ " preflight execution arguments differ") (epoch = target && selected = head);
            P.check_execution_parent ~chain_id ~epoch ~store ~head:selected env);
          fatal = (fun message -> before_batches (); fatals := message :: !fatals);
          require_sync = (fun _ -> incr syncs);
          exit = (fun () -> before_batches (); incr exits);
        } in
        let result = try Ok (Lwt_main.run (Preflight.run effects Preflight.{ epoch_id = target }))
          with Failure reason -> Error reason in
        expect (name ^ " preflight requested unrelated sync") (!syncs = 0);
        match expected, result with
        | Ok (), Ok result ->
          expect (name ^ " preflight batch counts differ")
            (!store_batches = 1 && !chaindata_batches = 1);
          expect (name ^ " accepted preflight reached fatal exit") (!fatals = [] && !exits = 0);
          expect (name ^ " preflight ledger root differs") (result.pre_state.ledger_root = ledger_root);
          let consensus_root = match head with None -> ledger_root | Some head -> head.H.state_root in
          expect (name ^ " preflight consensus root differs")
            (result.pre_state.consensus_root = consensus_root)
        | Error reason, Error actual ->
          expect (name ^ " preflight refusal differs") (actual = "execution profile refused: " ^ reason);
          expect (name ^ " refused preflight began batches")
            (!store_batches = 0 && !chaindata_batches = 0);
          expect (name ^ " preflight fatal exit differs")
            (!exits = 1 && !fatals = ["event = epoch_preflight action = refuse reason = " ^ reason])
        | _ -> fail (name ^ " preflight result differs"));
      expect (name ^ " startup changed store files") (files data = before) in
    let number value = Some (string_of_int value) in
    let parent = number (epoch - 1) and current = number epoch in
    let absent = Error "execution profile requires the exact predecessor HEAD" in
    check "prior" (epoch - 1) None None None None (Ok ());
    check "activation" epoch (Some (epoch - 1)) parent current None (Ok ());
    check "missing_head" epoch None parent current None absent;
    check "older_head" epoch (Some (epoch - 2)) parent current None absent;
    check "advanced_head" epoch (Some epoch) parent current None absent;
    check "activation_last" epoch (Some (epoch - 1)) (number (epoch - 2)) current None
      (Error "execution profile last epoch differs");
    check "activation_current" epoch (Some (epoch - 1)) parent (number (epoch + 1)) None
      (Error "execution profile current epoch differs");
    check "activation_marker" epoch (Some (epoch - 1)) parent current (marker (epoch - 1) profile)
      (Error "execution profile marker is unexpected");
    let last = number epoch and current = number (epoch + 1) in
    check "active" (epoch + 1) (Some epoch) last current (marker epoch profile) (Ok ());
    check "active_missing" (epoch + 1) (Some epoch) last current None
      (Error "execution profile marker is missing");
    check "active_profile" (epoch + 1) (Some epoch) last current (marker epoch wrong)
      (Error "execution profile hash differs");
    check "active_epoch" (epoch + 1) (Some epoch) last current (marker (epoch - 1) profile)
      (Error "execution profile epoch differs");
    check "active_advance" (epoch + 1) (Some epoch) (number (epoch + 1)) (number (epoch + 2))
      (marker epoch profile) (Error "execution profile last epoch differs"))

let vectors () =
  let sample = getenv and chain name = List.assoc_opt name devnet in
  let show label value = Printf.printf "profile = %s hash = %s\n%!" label (raw_hex value) in
  let standard label env epoch =
    let value = derived ~epoch env in
    expect ("profile components differ at " ^ label) (value = P.standard_hash ~chain_id ~epoch env);
    show label value in
  show "empty" (P.compat_hash (fun _ -> None));
  show "sample" (P.compat_hash sample);
  show "prior" (P.compat_hash chain);
  standard "standard" sample 1_500_000;
  List.iter (fun (label, epoch) -> standard label chain epoch)
    ["active", 1_500_000; "plan", 1_510_000; "exit", 1_572_000; "envelope", 1_614_500;
     "proof", 1_663_000; "next", 1_688_734; "stake", 1_737_333; "round", 1_740_000];
  Option.iter (fun (row : Octra_core.Rule_graph.activation) -> standard "scalar" chain row.activation_epoch)
    (Octra_core.Rule_graph.scalar_work_activation_for_chain chain_id)

let run () =
  List.iter (fun (calls, pin) ->
    let input = P.circle_update_input ~calls ~enhanced_update:true in
    expect "Circle storage work profile" (Digestif.SHA256.(to_hex (digest_string input)) = pin))
    Octra_core.Rule_graph.[
      Prior, "866e795095b111d9ae46741b5e5e24af450f7394e8b8970756b5545b377cc7ca";
      Active, "23a328b55ccd7e92d97191af12a607f649828cdb97096c9b1cfef682c25c6eb4"];
  test_execution_parent ();
  expect "historical time components differ" (P.time_components Historical = [] && P.time_components Uniform = []);
  expect "ready time components differ" (P.time_components Ready = [
    "epoch_time", "ready_monotonic_future_5000_initial_300000";
    "reward_cycle", "state_policy:clock_quorum:clock_ranges:reward_resume:own_windows:escrow_weights:fee_receipts:recyclable_burn:private_supply";
    "fee_custody", "inclusion_slot:work_marks:stake_rate:window_count_times_cap:separate_claims";
      "issue_payout", "window_rate:period_cash:funded_carry";
  ]);
  let module Entry = Octra_core.Validator_policy in
  expect "configured entry epoch differs"
    (Entry.activation_epoch (Entry.of_env_exn getenv) = Some 1_266_000);
  expect "missing entry setting enabled membership"
    (Entry.activation_epoch (Entry.of_env_exn (fun _ -> None)) = None);
  expect "profile validates" (P.validate getenv = Ok ());
  let standard = P.standard_hash ~chain_id ~epoch:1_500_000 getenv in
  let compat = P.compat_hash getenv in
  Printf.printf
    "event = consensus_profile_golden standard = %s compat = %s\n"
    (raw_hex standard)
    (raw_hex compat);
  expect "standard hash golden" (String.equal (raw_hex standard) standard_golden);
  expect "compat hash golden" (String.equal (raw_hex compat) compat_golden);
  expect "empty env compat hash golden"
    (String.equal (raw_hex (P.compat_hash (fun _ -> None))) empty_compat_golden);
  expect "standard hash binds every component"
    (String.equal standard (derived ~epoch:1_500_000 getenv));
  expect "component count" (List.length (components ~epoch:1_500_000 getenv) = 21);
  List.iter
    (fun epoch ->
      expect "prior epoch selects compat"
        (String.equal (P.hash ~chain_id ~epoch getenv) compat))
    [0; 1_499_998; 1_499_999];
  List.iter
    (fun epoch ->
      expect "released active profile preserved"
        (String.equal (P.hash ~chain_id ~epoch getenv) standard);
      expect "no additional profile switch"
        (not (P.switch_after ~chain_id ~applied_epoch:epoch)))
    [1_500_000; 1_500_001; 1_507_999; 1_508_000; 1_508_001; 1_509_998];
  expect "announced profile switch retained"
    (P.switch_after ~chain_id ~applied_epoch:1_499_999);
  expect "set plan prior sample preserved"
    (P.hash ~chain_id ~epoch:1_509_999 getenv = standard);
  let devnet_env name = List.assoc_opt name devnet in
  let prior_hash =
    "92169384b4074ace95f12be4d65cb255501fd77a2392deae727366ef822674ab"
  in
  let active_hash =
    "16007cb590b3df8ccf2d53667c28877536f2c749ef7230f33ee7a65688fc181c"
  in
  List.iter
    (fun (epoch, expected) ->
      let actual = raw_hex (P.hash ~chain_id ~epoch devnet_env) in
      expect "marker 12 profile" (String.equal actual expected);
      Printf.printf "event = devnet_profile epoch = %d hash = %s\n" epoch actual)
    [1_499_999, prior_hash; 1_500_000, active_hash;
     1_500_001, active_hash; 1_507_999, active_hash;
     1_508_000, active_hash; 1_508_001, active_hash; 1_509_999, active_hash];
  expect "set plan profile switches at the agreed epoch"
    (P.switch_after ~chain_id ~applied_epoch:1_509_999);
  List.iter (fun epoch ->
    let value = P.hash ~chain_id ~epoch getenv in
    expect "math component count" (List.length (components ~epoch getenv) = 23);
    expect "set plan hash binds components" (value = derived ~epoch getenv);
    expect "set plan hash differs" (value <> standard);
    expect "exit switch follows last prior epoch"
      (P.switch_after ~chain_id ~applied_epoch:epoch = (epoch = 1_571_999));
    let actual = raw_hex (P.hash ~chain_id ~epoch devnet_env) in
    expect "devnet profile binds components" (actual = raw_hex (derived ~epoch devnet_env));
    Printf.printf "event = set_plan_profile epoch = %d hash = %s\n"
      epoch actual;
    expect "set plan hash golden" (actual = plan_golden))
    [1_510_000; 1_510_001; 1_541_998; 1_541_999; 1_542_000;
     1_542_001; 1_548_999; 1_549_000; 1_549_001; 1_552_203;
     1_562_999; 1_563_000; 1_563_001; 1_566_998; 1_566_999;
     1_567_000; 1_567_001; 1_571_998; 1_571_999];
  let epoch = 1_572_000 in
  expect "exit activation switches profile" (P.switch_after ~chain_id ~applied_epoch:(epoch - 1));
  let current = P.hash ~chain_id ~epoch devnet_env in
  expect "exit profile differs" (raw_hex current <> plan_golden);
  Printf.printf "event = ready_profile epoch = %d hash = %s\n%!" epoch (raw_hex current);
  expect "exit profile golden" (raw_hex current = exit_golden);
  expect "exit profile commits parameters" (current = derived ~epoch devnet_env);
  expect "exit profile stable after activation"
    (current = P.hash ~chain_id ~epoch:1_614_499 devnet_env);
  List.iter (fun epoch ->
    expect "withdrawn activation keeps released profile"
      (current = P.hash ~chain_id ~epoch devnet_env))
    [1_582_999; 1_583_000; 1_583_001; 1_585_999; 1_586_000; 1_586_001;
     1_588_999; 1_589_000; 1_589_001; 1_601_499; 1_601_500; 1_601_501;
     1_605_499; 1_605_500; 1_605_501;
     1_607_499; 1_607_500; 1_607_501; 1_609_499; 1_609_500; 1_609_501;
     1_611_498; 1_611_499; 1_611_500; 1_611_501;
     1_612_998; 1_612_999; 1_613_000; 1_613_001; 1_614_499];
  let envelope = P.hash ~chain_id ~epoch:1_614_500 devnet_env in
  Printf.printf "event = tx_envelope_profile epoch = 1614500 hash = %s\n%!" (raw_hex envelope);
  expect "envelope profile differs" (envelope <> current);
  expect "envelope profile golden"
    (raw_hex envelope = "55c2ecdd1c545e37f2ae7239fec91fd19089bd5a188ee6923fb791825b3d01b6");
  expect "envelope binds components" (envelope = derived ~epoch:1_614_500 devnet_env);
  expect "envelope profile stable after activation"
    (envelope = P.hash ~chain_id ~epoch:1_614_501 devnet_env
     && envelope = P.hash ~chain_id ~epoch:1_662_999 devnet_env);
  List.iter (fun epoch ->
    expect "superseded proof date changed profile"
      (envelope = P.hash ~chain_id ~epoch devnet_env))
    [1_639_999; 1_640_000; 1_640_001; 1_644_999; 1_645_000; 1_645_001;
     1_649_999; 1_650_000; 1_650_001; 1_654_999; 1_655_000; 1_655_001;
     1_660_999; 1_661_000; 1_661_001];
  let proof = P.hash ~chain_id ~epoch:1_663_000 devnet_env in
  expect ("proof profile golden = " ^ raw_hex proof)
    (raw_hex proof = "3d14df17a528d24debd766fa7afd9d73d334cfa48da3325ee5f4d5b708bc806b");
  expect "proof profile differs" (proof <> envelope);
  expect "proof binds components" (proof = derived ~epoch:1_663_000 devnet_env);
  List.iter (fun epoch ->
    expect "proof profile persists" (proof = P.hash ~chain_id ~epoch devnet_env))
    [1_671_999; 1_672_000; 1_672_001; 1_681_999; 1_682_000; 1_682_001;
     1_683_733; 1_683_734; 1_683_735; 1_688_733];
  let next = P.hash ~chain_id ~epoch:1_688_734 devnet_env in
  expect "next profile differs" (next <> proof);
  expect ("next profile golden = " ^ raw_hex next)
    (raw_hex next = "71ca03bdf600c6a9a25d2214dcbacd3c6bd412df9a241fe1eabae501ada4dd9e");
  expect "next profile components" (next = derived ~epoch:1_688_734 devnet_env);
  let activation = (Option.get
    (Octra_core.Rule_graph.stake_activation_for_chain chain_id)).activation_epoch in
  List.iter (fun epoch ->
    expect "next profile persists" (next = P.hash ~chain_id ~epoch devnet_env))
    [1_688_735; 1_692_238; 1_702_237; 1_702_238; 1_702_239;
     1_709_237; 1_709_238; 1_709_239; 1_710_740; 1_710_741; 1_710_742; activation - 1];
  let released = P.hash ~chain_id ~epoch:activation devnet_env in
  expect "stake profile epoch" (activation = 1_737_333);
  Printf.printf "event = stake_profile epoch = %d hash = %s\n%!" activation (raw_hex released);
  expect ("stake profile golden = " ^ raw_hex released)
    (raw_hex released = "3c79eef4b3f121361d4ff8c40bc573724e12d01749873f6139411f80eb15fc34");
  expect "stake profile differs" (released <> next);
  expect "stake profile components" (released = derived ~epoch:activation devnet_env);
  let second = Option.get (Octra_consensus.C_quorum_policy.round_epoch ~chain_id) |> Int64.to_int in
  expect "round profile epoch" (second = 1_740_000);
  List.iter (fun epoch ->
    expect "stake profile persists" (released = P.hash ~chain_id ~epoch devnet_env))
    [activation + 1; second - 1];
  let rounds = P.hash ~chain_id ~epoch:second devnet_env in
  expect ("round profile golden = " ^ raw_hex rounds)
    (raw_hex rounds = "8a9d2a888ee269662861c89bafd571274b27d9fd52acbbf6a73b5bfd5f28a51f");
  expect "round profile components" (rounds = derived ~epoch:second devnet_env);
  if Option.is_some (Octra_core.Rule_graph.scalar_work_activation_for_chain chain_id) then begin
    let scalar = Option.get (Octra_core.Rule_graph.scalar_work_activation_for_chain chain_id) in
    expect "round profile persists"
      (rounds = P.hash ~chain_id ~epoch:(scalar.activation_epoch - 1) devnet_env);
    List.iter (fun epoch ->
      expect "preactivation profile differs"
        (rounds = P.hash ~chain_id ~epoch devnet_env))
      [second + 1; scalar.anchor_epoch; 1_841_999; 1_842_000; 1_842_001;
        scalar.activation_epoch - 2];
    let scalar_profile = P.hash ~chain_id ~epoch:scalar.activation_epoch devnet_env in
    expect "scalar profile components" (scalar_profile = derived ~epoch:scalar.activation_epoch devnet_env);
    expect ("work profile golden = " ^ raw_hex scalar_profile)
      (raw_hex scalar_profile = "86f43a22b5144e83ba13bda8b0233530c5880de0cf56666eca4857c5160e8817");
    expect "scalar profile differs" (scalar_profile <> rounds);
    expect "scalar profile next epoch" (scalar_profile = P.hash ~chain_id ~epoch:(scalar.activation_epoch + 1) devnet_env);
    expect "scalar profile persists" (scalar_profile = P.hash ~chain_id ~epoch:max_int devnet_env);
    expect "scalar profile switching"
      (P.switch_after ~chain_id ~applied_epoch:(scalar.activation_epoch - 1));
    expect "old profile switch retained"
      (not (P.switch_after ~chain_id ~applied_epoch:1_841_999));
    expect "release profile switch missing"
      (P.switch_after ~chain_id ~applied_epoch:1_844_999);
    List.iter (fun epoch ->
      Printf.printf "event = scalar_profile epoch = %d hash = %s\n%!"
        epoch (raw_hex (P.hash ~chain_id ~epoch devnet_env)))
      [scalar.activation_epoch - 1; scalar.activation_epoch; scalar.activation_epoch + 1]
  end else begin
    expect "scalar schedule enabled" (Octra_core.Rule_graph.scalar_work_activation_for_chain chain_id = None);
    List.iter (fun epoch ->
      expect "inactive scalar changed released profile" (rounds = P.hash ~chain_id ~epoch devnet_env);
      expect "inactive scalar profile switching" (not (P.switch_after ~chain_id ~applied_epoch:epoch)))
      [1_759_492; 1_769_491; 1_769_492; 1_769_493; 2_000_000; max_int - 1]
  end;
  expect "round profile switching" (P.switch_after ~chain_id ~applied_epoch:(second - 1));
  Printf.printf "event = next_profile epoch = 1688734 hash = %s\n%!" (raw_hex next);
  Printf.printf "event = proof_profile epoch = 1663000 hash = %s\n%!" (raw_hex proof);
  Printf.printf "event = exit_profile epoch = %d hash = %s\n" epoch (raw_hex current);
  List.iter (fun (applied_epoch, expected) ->
    expect "profile switch epoch"
      (P.switch_after ~chain_id ~applied_epoch = expected))
    [0, false; 1_499_998, false; 1_499_999, true;
     1_500_000, false; 1_500_001, false; 1_507_999, false;
     1_508_000, false; 1_508_001, false; 1_509_998, false;
     1_509_999, true; 1_510_000, false; 1_510_001, false;
     1_582_999, false; 1_583_000, false; 1_583_001, false;
     1_585_999, false; 1_586_000, false; 1_586_001, false;
     1_588_998, false; 1_588_999, false; 1_589_000, false; 1_589_001, false;
     1_601_499, false; 1_601_500, false; 1_601_501, false;
     1_605_499, false; 1_605_500, false; 1_605_501, false;
     1_607_499, false; 1_607_500, false; 1_607_501, false;
     1_609_499, false; 1_609_500, false; 1_609_501, false;
     1_611_498, false; 1_611_499, false; 1_611_500, false; 1_611_501, false;
     1_612_998, false; 1_612_999, false; 1_613_000, false; 1_613_001, false;
     1_614_498, false; 1_614_499, true; 1_614_500, false; 1_614_501, false;
     1_639_998, false; 1_639_999, false; 1_640_000, false; 1_640_001, false;
     1_644_999, false; 1_645_000, false; 1_645_001, false;
     1_649_998, false; 1_649_999, false; 1_650_000, false; 1_650_001, false;
     1_654_999, false; 1_655_000, false; 1_655_001, false;
     1_660_999, false; 1_661_000, false; 1_661_001, false;
     1_662_998, false; 1_662_999, true; 1_663_000, false; 1_663_001, false;
     1_671_998, false; 1_671_999, false; 1_672_000, false; 1_672_001, false;
     1_681_998, false; 1_681_999, false; 1_682_000, false; 1_682_001, false;
     1_683_732, false; 1_683_733, false; 1_683_734, false; 1_683_735, false;
     1_688_732, false; 1_688_733, true; 1_688_734, false; 1_688_735, false;
     1_702_236, false; 1_702_237, false; 1_702_238, false; 1_702_239, false;
     1_709_237, false; 1_709_238, false; 1_709_239, false;
     1_710_740, false; 1_710_741, false; 1_710_742, false;
     activation - 2, false; activation - 1, true; activation, false; activation + 1, false;
     max_int, false];
  List.iter (fun epoch ->
    expect "other chain profile preserved"
      (P.hash ~chain_id:"octra-mainnet" ~epoch getenv = compat);
    expect "other chain does not switch"
      (not (P.switch_after ~chain_id:"octra-mainnet" ~applied_epoch:epoch)))
    [0; 1_499_999; 1_500_000; 1_509_999; 1_510_000; 1_510_001;
     1_566_999; 1_567_000; 1_567_001; 1_571_999;
     1_572_000; 1_572_001; 1_582_999; 1_583_000; 1_583_001;
     1_585_999; 1_586_000; 1_586_001; 1_588_999; 1_589_000; 1_589_001;
     1_601_499; 1_601_500; 1_601_501; 1_605_499; 1_605_500; 1_605_501;
     1_607_499; 1_607_500; 1_607_501; 1_609_499; 1_609_500; 1_609_501;
     1_611_499; 1_611_500; 1_611_501; 1_612_999; 1_613_000; 1_613_001;
     1_614_499; 1_614_500; 1_614_501; 1_639_999; 1_640_000; 1_640_001;
     1_649_999; 1_650_000; 1_650_001; 1_662_999; 1_663_000; 1_663_001;
     1_671_999; 1_672_000; 1_672_001; 1_681_999; 1_682_000; 1_682_001;
     1_683_733; 1_683_734; 1_683_735; 1_688_733; 1_688_734; 1_688_735;
     1_702_237; 1_702_238; 1_702_239; activation - 1; activation; activation + 1; max_int];
  expect "standard binds chain"
    (not (String.equal standard (P.standard_hash ~chain_id:"octra-mainnet" ~epoch:1_500_000 getenv)));
  print_endline "status = pass test = consensus_profile_golden"

let () = match Array.to_list Sys.argv with
  | [_] -> run ()
  | [_; "--vectors"] -> vectors ()
  | _ -> fail "unknown profile action"