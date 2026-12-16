(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Core = Octra_core
module Gate = Core.Preverify_commit
module Tx = Core.Transaction
module Hashes = Set.Make (String)

type prepared = Consensus_proposal.prepared = {
  execution : Core.Epoch_exec.exec_result;
  preverify : Gate.t;
}

type ('tx, 'a) input_runner =
    epoch_id:int ->
    proposal_id:string ->
    expected_prev_root:string option ->
    preverify:Octra_core.Preverify_commit.t ->
    parent_commit:Octra_consensus.C_types.parent_commit option ->
    reward:Consensus_reward_attribution.t ->
    env:Octra_core.Epoch_exec.env ->
    txs:'tx list ->
    ('a, string) result Lwt.t

type 'a runner = (Octra_core.Transaction.t, 'a) input_runner

type backend = {
  run : Core.Epoch_exec.exec_result runner;
  prepare : prepared runner;
  inputs : capture:bool -> (Tx.request, Tx.request Core.Epoch_exec.executed * Gate.t) input_runner;
}

type deps = {
  chain_id : string;
  rules : Octra_core.Rule_graph.t;
  backend : backend;
  ready_state_root_at : int -> string option Lwt.t;
  ready_max_lag : int;
  warn : string -> unit;
}

let host_reason = function
  | "hfhe verifier busy" -> "hfhe_verifier_busy"
  | "proof worker queue is full" -> "proof_queue_full"
  | "proof worker timed out" -> "proof_timeout"
  | "proof worker memory limit exceeded" -> "proof_memory"
  | "hfhe backend exception" -> "hfhe_exception"
  | "compute memory busy" -> "compute_memory"
  | "native input busy" -> "native_input"
  | "circle session busy" -> "circle_session_busy"
  | "circle session closed" -> "circle_session_closed"
  | reason when String.starts_with ~prefix:"proof worker unavailable: " reason -> "proof_unavailable"
  | reason when String.starts_with ~prefix:"proof worker failed: " reason -> "proof_failed"
  | _ -> "native_other"

let member_work ~epoch ~hash ~direct action =
  let report = function
    | Octra_circle_runtime.Circle_exec.Execution_unavailable reason ->
      Octra_log.warn "consensus"
        "event = circle_host_unavailable epoch = %d hash = %s reason = %s reason_hash = %s"
        epoch hash (host_reason reason)
        Digestif.SHA256.(digest_string reason |> to_hex);
      Lwt.fail (Core.Exec_resource.Unavailable Host)
    | Core.Exec_resource.Unavailable resource as error when direct ->
      Octra_log.warn "consensus"
        "event = circle_resource_unavailable epoch = %d hash = %s resource = %s"
        epoch hash (Core.Exec_resource.name resource);
      Lwt.fail error
    | error when Core.Exec_resource.can_defer () && Local_fault.named error ->
      Octra_log.warn "consensus"
        "event = proposal_local_fault epoch = %d hash = %s reason = %s"
        epoch hash (Printexc.to_string error);
      Lwt.fail (Core.Exec_resource.Unavailable Host)
    | error -> Lwt.fail error in
  Core.Exec_resource.run ~hash (fun () ->
    Core.Exec_resource.interrupt (fun () -> Lwt.catch action report))

let tx_work ~epoch ~tx ~capture ~circle process =
  let direct = capture && tx.Tx.op_type = Tx.CircleCall in
  member_work ~epoch ~hash:(Tx.hash tx) ~direct (if direct then circle else process)

let node_backend
    ?(opening_at = fun _ -> None)
    ?closing_parent
    ?compute
    ?(voting_set = fun ~epoch:_ -> Ok None)
    ?(private_artifacts = fun _ -> [])
    ?(key_artifacts = fun _ -> [])
    ~program_trust
    ~rules
    ~legacy_replay
    ~private_result_policy
    ~max_fhe
    ~max_stealth
    store
    ledger =
  let reader = Consensus_profile.execution_reader (Some rules) Sys.getenv_opt in
  let execute (type item) (form : item Core.Epoch_exec.input_form) ~capture ~epoch_id ~proposal_id ~expected_prev_root ~preverify
      ~parent_commit ~reward ~env ~(txs : item list) =
      if epoch_id <> env.Core.Epoch_exec.epoch_id || Core.Rule_graph.chain_id rules <> env.chain_id then
        Lwt.return_error "preview execution scope differs"
      else
      let plain : Tx.t list = match form with
        | Bodies -> txs | Requests -> List.filter_map (function Tx.Exact tx -> Some tx | Budgeted _ -> None) txs in
      let hash : item -> string = match form with Bodies -> Tx.hash | Requests -> Tx.request_id in
      let work : _ -> _ -> item -> _ = match form with
        | Bodies -> Gate.check_work
        | Requests -> Gate.member_work in
      let preverify =
        Octra_core.Preverify_commit.with_artifacts
          (private_artifacts plain)
          preverify
        |> Octra_core.Preverify_commit.with_keys (key_artifacts plain)
      in
      match Core.Fee_opening.gate_terms ~rules ~chain_id:env.Core.Epoch_exec.chain_id (Int64.of_int epoch_id) with
      | Error error -> Lwt.return_error error
      | Ok terms ->
      let preverify = Gate.with_terms terms preverify in
      match reader with
      | Error error -> Lwt.return_error error
      | Ok execution_profile ->
      match Octra_core.Rule_graph.circle rules ~epoch:epoch_id with
      | Error fault ->
        Lwt.return_error (Octra_core.Rule_graph.fault_message fault)
      | Ok circle_mode ->
        begin
          match
            Octra_core.Rule_graph.wasm_compute rules ~epoch:epoch_id
          with
          | Error fault ->
            Lwt.return_error (Octra_core.Rule_graph.fault_message fault)
          | Ok wasm_compute_mode ->
            begin
              match
                Octra_core.Rule_graph.object_cost rules ~epoch:epoch_id,
                Octra_core.Rule_graph.owner_migration rules ~epoch:epoch_id,
                Octra_core.Rule_graph.cipher_migration rules ~epoch:epoch_id
              with
              | Error fault, _, _
              | _, Error fault, _
              | _, _, Error fault ->
                Lwt.return_error (Octra_core.Rule_graph.fault_message fault)
              | Ok object_cost_mode, Ok owner_migration_mode, Ok cipher_mode ->
                let object_cost =
                  object_cost_mode = Octra_core.Rule_graph.Active in
                begin
                  match
                    Octra_core.Private_ledger.fields_at
                      rules
                      ~epoch:epoch_id
                  with
                  | Error fault ->
                    Lwt.return_error
                      (Octra_core.Rule_graph.fault_message fault)
                  | Ok field_policy ->
                    match
                      Set_rule.bind
                        rules
                        ~chain_id:env.Octra_core.Epoch_exec.chain_id
                        ~parent:parent_commit
                        ~epoch:epoch_id
                    with
                    | Error error -> Lwt.return_error error
                    | Ok fold ->
                      begin
                        match fold epoch_id with
                        | Error error -> Lwt.return_error error
                        | Ok fold_ctx ->
                      Octra_core.State_preview.with_preview ~rules ~private_result_policy
                        ?compute
                        ~base_store:store
                        ~base_ledger:ledger
                        ~proof_mode:fold_ctx.Octra_core.Epoch_exec.standard_mode
                        ~math:fold_ctx.math
                        ~fold
                        ~epoch_id
                        ~proposal_id
                        ?expected_prev_root
                        (fun backend -> Opening_frame.preview (opening_at epoch_id) ~rules ~epoch:epoch_id backend (fun backend ->
                let voting_set = match voting_set ~epoch:epoch_id with
                  | Ok set -> Option.map (fun set -> epoch_id, set) set
                  | Error reason -> failwith reason in
                let closing_source = Option.map (fun read -> read ~epoch:epoch_id ~root:env.prev_state_root parent_commit) closing_parent in
                let backend = {backend with Core.Epoch_exec.voting_set; closing_source; execution_profile} in
                let open Lwt.Syntax in
                let* checked =
                  let inspect = capture || match form with
                    | Bodies -> false | Requests -> List.exists (function Tx.Budgeted _ -> true | Exact _ -> false) txs in
                  if not inspect then Lwt.return_ok ()
                  else Lwt.return (Gate.check_room ~hash ~work preverify txs)
                in
                match checked with
                | Error error -> Lwt.return_error ("preverify_commit_gate:" ^ error)
                | Ok () ->
                let* snapshot =
                  if capture then
                    Lwt.map Core.Preverify_worker.state_hash (Core.Ledger.hash backend.ledger)
                  else Lwt.return "" in
                let captured = ref [] in
                let private_transition =
                  Octra_core.Private_transition.create ~rules:(Some rules)
                    ~registered:fold_ctx.registered
                    ~preverify:(Some preverify)
                    ~ledger:backend.Octra_core.Epoch_exec.ledger
                    ~epoch_id
                    ~owner_migration_mode
                    ~cipher_mode
                    ~keyed:(fold_ctx.proof_key = Core.Rule_graph.Active)
                    ~proof_mode:fold_ctx.Octra_core.Epoch_exec.standard_mode
                    ~math:fold_ctx.math
                    ~field_policy
                    ~result_policy:(private_result_policy epoch_id)
                    ~legacy_replay
                    ~limits:Octra_core.Private_transition.{
                      max_fhe;
                      max_stealth;
                    }
                in
                let process_tx ~backend ~env
                    (tx : Octra_core.Transaction.t) =
                  let circle () =
                    let* result, binding = Consensus_vm_transition.capture_circle
                      ~slot:(Core.Private_transition.take private_transition)
                      ~circle_mode ~wasm_compute_mode ~program_trust ~object_cost
                      ~backend ~env tx in
                    let receipt = match binding with
                      | None -> Error "circle receipt capture missing"
                      | Some binding ->
                        let hosts = match Core.Rule_graph.circle_host_names rules ~epoch:epoch_id with
                          | Ok value -> value
                          | Error fault -> raise (Local_fault.Policy_unavailable (Core.Rule_graph.fault_message fault)) in
                        let circle = Consensus_circle_preverify.circle_state ?hosts snapshot binding in
                        match Core.Preverify_worker.circle_receipt tx circle with
                        | Core.Preverify_worker.Ready receipt -> Ok receipt
                        | Skip error | Defer error -> Error error in
                    (match result, receipt with
                     | Ok _, Ok receipt -> captured := receipt :: !captured
                     | Ok (Core.Epoch_exec.Confirmed _), Error error -> failwith error
                     | _ -> ());
                    Lwt.return result in
                  tx_work ~epoch:epoch_id ~tx ~capture ~circle (fun () ->
                  if Tx.bft_crypto_op tx.op_type
                    && Core.Tx_envelope.permits_tx ~rules ~chain_id:env.Core.Epoch_exec.chain_id ~epoch:(Int64.of_int epoch_id) tx
                  then
                    let open Lwt.Syntax in
                    let* result =
                      Octra_core.Private_transition.process
                        private_transition
                        ~backend
                        ~env
                        tx in
                    Lwt.return
                      (Result.map
                         (fun fee -> Octra_core.Epoch_exec.Confirmed fee)
                         result)
                  else
                    Consensus_vm_transition.process_tx
                      ~preverify
                      ~slot:(Octra_core.Private_transition.take private_transition)
                      ~circle_mode
                      ~wasm_compute_mode
                      ~program_trust
                      ~object_cost
                      ~backend
                      ~env
                      tx)
                in
                let process_input : prices:Core.Fee_state.block option -> backend:Core.Epoch_exec.backend ->
                    env:Core.Epoch_exec.env -> item -> _ = match form with
                  | Bodies -> (fun ~prices:_ -> process_tx)
                  | Requests -> (fun ~prices ~backend ~env ->
                    let methods = lazy (match prices with
                      | None -> Error "Program price is not assigned"
                      | Some block -> Consensus_vm_transition.paid_methods ~backend ~env ~block ~parent_commit ~program_trust) in
                    function
                    | Tx.Exact tx -> process_tx ~backend ~env tx
                    | Budgeted order as input ->
                      member_work ~epoch:epoch_id ~hash:(Tx.request_id input) ~direct:false (fun () ->
                        Consensus_vm_transition.method_effect ~record:ignore methods order)) in
                let* result = Octra_core.Epoch_exec.run_input_receipts form ~captured:(fun () -> !captured)
                  ~capture
                  ~checkpoint:(Some (fun () ->
                    Core.Private_transition.checkpoint private_transition))
                  ~reward:(Some reward)
                  ~preverify:(Some preverify)
                  ~backend
                  ~env
                  ~txs
                  ~process_tx:process_input in
                match result with
                | Error _ as error -> Lwt.return error
                | Ok execution ->
                  if not capture then Lwt.return_ok (execution, preverify)
                  else
                    let artifacts = execution.Core.Epoch_exec.artifacts in
                    let index used tx = Hashes.add (hash tx) used in
                    let seen = List.fold_left (fun used (tx, _) -> index used tx) Hashes.empty artifacts.confirmed in
                    let seen = List.fold_left (fun used row -> index used row.Core.Epoch_exec.tx) seen artifacts.rejected in
                    let txs = List.filter (fun tx -> Hashes.mem (Tx.hash tx) seen) plain in
                    let receipts = preverify.Gate.receipts @ List.rev !captured in
                    let selected = List.filter_map (fun tx ->
                      List.find_opt (fun receipt ->
                        receipt.Core.Preverify_receipt.tx_hash = Tx.hash tx) receipts) txs in
                    let preverify = { preverify with Gate.receipts = selected } in
                    let checked = List.filter (fun tx ->
                      tx.Tx.op_type <> Tx.CircleCall
                      || Result.is_ok (Gate.receipt_for_tx preverify tx)) txs in
                    Lwt.return (Result.map (fun () -> execution, preverify)
                      (Gate.check preverify checked))))
                      end
                end
            end
        end
  in
  {
    run = (fun ~epoch_id ~proposal_id ~expected_prev_root ~preverify
        ~parent_commit ~reward ~env ~txs ->
      Lwt.map (Result.map fst)
        (execute Bodies ~capture:false ~epoch_id ~proposal_id ~expected_prev_root
          ~preverify ~parent_commit ~reward ~env ~txs));
    prepare = (fun ~epoch_id ~proposal_id ~expected_prev_root ~preverify ~parent_commit ~reward ~env ~txs ->
      Lwt_result.map (fun (execution, preverify) -> {execution; preverify})
        (execute Bodies ~capture:true ~epoch_id ~proposal_id ~expected_prev_root ~preverify ~parent_commit ~reward ~env ~txs));
    inputs = execute Requests;
  }

let preview form (deps : deps) runner =
  Consensus_driver_wiring.preview_inputs form
    Consensus_driver_wiring.{
      chain_id = deps.chain_id; rules = deps.rules;
      ready_state_root_at = deps.ready_state_root_at;
      ready_max_lag = deps.ready_max_lag;
      warn = deps.warn;
      run_preview = (fun request ~reward ~env ->
        runner
          ~epoch_id:(Int64.to_int request.Consensus_proposal.epoch_id)
          ~proposal_id:request.proposal_id
          ~expected_prev_root:(Some request.expected_prev_root)
          ~preverify:request.preverify
          ~parent_commit:request.parent_commit
          ~reward
          ~env
          ~txs:request.txs);
    }

let run deps = preview Bodies deps deps.backend.run

let prepare deps = preview Bodies deps deps.backend.prepare

let members deps ~capture = preview Requests deps (deps.backend.inputs ~capture)

let prepare_at ~mode deps epoch =
  if epoch < 0L || epoch > Int64.of_int max_int then
    Error "invalid proposal epoch"
  else
    match mode ~epoch:(Int64.to_int epoch) with
    | Error fault -> Error (Core.Rule_graph.fault_message fault)
    | Ok Core.Rule_graph.Prior -> Ok None
    | Ok Core.Rule_graph.Active -> Ok (Some (prepare deps ~catch_exn:true))