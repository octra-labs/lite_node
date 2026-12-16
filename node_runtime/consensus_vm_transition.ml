(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Call_plan = Octra_vm.Call_plan
module Circle_exec = Octra_circle_runtime.Circle_exec
module Program = Octra_vm.Program
module ProgramVM = Octra_vm.Program_vm
module Epoch_exec = Octra_core.Epoch_exec
module Preverify_commit = Octra_core.Preverify_commit
module Preverify_receipt = Octra_core.Preverify_receipt
module Program_trust = Octra_vm.Program_trust
module Receipt_view = Octra_vm.Receipt_view
module Rule_graph = Octra_core.Rule_graph
module Transcript = Octra_core.Circle_hfhe_transcript
module Transaction = Octra_core.Transaction
module Tx_effects = Octra_vm.Tx_effects
module Vm = Consensus_epoch_vm_shell

exception Circle_receipt_mismatch of string

let finish outcome value =
  match !outcome with
  | None ->
    outcome := Some value;
    Lwt.return_unit
  | Some _ ->
    Lwt.fail_with "vm transition completed more than once"

exception Policy_unavailable = Local_fault.Policy_unavailable

let rules_at backend env =
  match backend.Epoch_exec.fold env.Epoch_exec.epoch_id with
  | Ok fold -> fold
  | Error reason -> raise (Policy_unavailable reason)

let call_rate backend env =
  match Octra_core.Fee_state.call_rate ?rules:backend.Epoch_exec.rules ~chain_id:env.Epoch_exec.chain_id
    (Int64.of_int env.epoch_id) backend.prices with
  | Ok rate -> rate
  | Error reason -> raise (Policy_unavailable reason)

let table_rate backend env =
  match Octra_core.Fee_opening.call_rate ?rules:backend.Epoch_exec.rules ~chain_id:env.Epoch_exec.chain_id
    (Int64.of_int env.epoch_id) with
  | Ok rate -> rate
  | Error reason -> raise (Policy_unavailable reason)

let circle_update backend env = match backend.Epoch_exec.rules with
  | None -> false
  | Some graph ->
    begin match Rule_graph.circle_update graph ~epoch:env.Epoch_exec.epoch_id with
    | Ok active -> active
    | Error fault -> raise (Policy_unavailable (Rule_graph.fault_message fault))
    end

let circle_limit ~enhanced_update rate ~(ctx : ProgramVM.exec_ctx)
    (tx : Transaction.t) (call : Call_plan.direct_exec) = match rate with
  | Octra_core.Resource_lanes.Signed _ ->
    Z.to_int (Octra_core.Resource_lanes.circle_reserve ~enhanced_update rate tx.ou)
  | Octra_core.Resource_lanes.Declared -> Octra_vm.Scalar_work.allowance ctx.scalar_work tx.ou call.effort_limit

let scalar_mode fold env =
  Option.value fold.Epoch_exec.scalar_work ~default:(Rule_graph.scalar_work_at
    ~chain_id:env.Epoch_exec.chain_id ~epoch:env.epoch_id = Active)

let float_mode backend env = (rules_at backend env).wasm_float

let inspect_mode backend env = (rules_at backend env).vm_bytes

let tree_hash root =
  match String.length root with
  | 32 -> root
  | 64 | 128 ->
    if not (String.for_all (function
      | '0'..'9' | 'a'..'f' | 'A'..'F' -> true
      | _ -> false) root) then
      raise (Policy_unavailable "previous state root is invalid");
    begin match Digestif.SHA256.of_hex_opt (String.sub root 0 64) with
    | Some hash -> Digestif.SHA256.to_raw_string hash
    | None -> raise (Policy_unavailable "previous state root is invalid")
    end
  | _ -> raise (Policy_unavailable "previous state root is invalid")

let context ?spawn ?checks ~program_trust ~object_cost backend env
    (tx : _ Transaction.body) effects tx_hash =
  let fold = rules_at backend env in
  let checks = match checks, table_rate backend env with
    | None, Octra_core.Resource_lanes.Signed _ -> Some (Octra_vm.Check_meter.closed ~work:Octra_core.Resource_lanes.check_work)
    | _ -> checks in
  Vm.make_live_program_ctx ~rules:backend.Epoch_exec.rules ?spawn ?checks ~slots:fold.slots ~scalar_work:(scalar_mode fold env)
    {
      value_journal = Tx_effects.value effects;
      program_journal = Tx_effects.program effects;
      trusted_program_keys = program_trust;
      store = backend.Epoch_exec.store;
      get_fhe_pubkey = Vm.live_fhe_pubkey ~registered:fold.registered backend.store;
      proof_mode = backend.proof_mode;
      fhe_work = fold.fhe_work;
      proof_exec = fold.proof_exec;
      proof_key = fold.proof_key;
      vm_bytes = fold.vm_bytes;
      wasm_float = fold.wasm_float;
      math = backend.math;
      object_cost;
      current_epoch = env.Epoch_exec.epoch_id;
      epoch_time_ms =
        (match Octra_consensus.Epoch_time.of_seconds env.epoch_ts with
         | Ok value -> value
         | Error _ -> 0L);
      tree_hash = tree_hash env.prev_state_root;
      node_id = tx.Transaction.to_;
      tx_hash;
    }

let paid_methods ~backend ~env ~block ~parent_commit ~program_trust =
  let ( let* ) = Result.bind in
  let parent = Octra_core.Fee_state.parent block in
  match backend.Epoch_exec.rules with
  | Some rules when Rule_graph.chain_id rules = env.Epoch_exec.chain_id && env.epoch_id = parent.epoch_id + 1
      && Octra_core.Head_record.matches_root env.prev_state_root parent.state_root ->
    let epoch = env.epoch_id in
    let* fold = Set_rule.bind rules ~chain_id:env.chain_id ~parent:parent_commit ~epoch in
    let* policy = fold epoch in
    let* mode = Rule_graph.object_cost rules ~epoch |> Result.map_error Rule_graph.fault_message in
    let backend = {backend with fold; proof_mode = policy.standard_mode; math = policy.math} in
    Ok (fun wire -> Program_payment.prepare ~ledger:backend.ledger ~rules ~parent ~block wire (fun order ->
      match order.op_type, order.encrypted_data, order.message with
      | (Transaction.LegacyCall | ProgramExec), Some method_name, Some message when method_name <> "" ->
        begin match Octra_core.Json_tree.read message with
        | `List params -> Ok (fun ~limit ->
          let effects = Tx_effects.create ~ledger:backend.ledger ~store:backend.store in
          Lwt.finalize (fun () ->
            let ctx = context ~program_trust ~object_cost:(mode = Rule_graph.Active) backend env order effects
              (Transaction.request_id (Transaction.Budgeted order)) in
            let open Lwt.Syntax in
            let+ receipt = Program_spawn.call ~table:backend.rules ~trust:program_trust
              ~journal:(Tx_effects.program effects) backend.store order ~method_name ~ctx ~limit ~params in
            if receipt.success then Tx_effects.commit_exn effects;
            receipt)
            (fun () -> Tx_effects.discard effects; Lwt.return_unit))
        | `Assoc fields when order.op_type = Transaction.ProgramExec && List.mem_assoc "program_create" fields ->
          Error (Program_payment.Routing "Program factory execution required")
        | _ | exception Yojson.Json_error _ -> Error (Program_payment.Input "Program method arguments must be a list")
        end
      | (ProgramDeploy | ProgramUpgrade), _, _ -> Error (Program_payment.Routing "Program deployment execution required")
      | _ -> Error (Program_payment.Input "Program method required")))
  | _ -> Error "Program method parent differs"

let method_effect ~record methods order =
  let open Lwt.Syntax in
  match Lazy.force methods with
  | Error why -> Lwt.fail_with why
  | Ok call ->
    let+ result = call (Transaction.request_wire (Transaction.Budgeted order)) in
    match result with
    | Error (Program_payment.Input why) -> Error ("program_input", why)
    | Error (Routing why | Accounting why) -> failwith why
    | Ok ((receipt : Program.exec_result), (bill : Octra_core.Fee_policy.payment)) ->
      record receipt;
      if receipt.success then Ok (Epoch_exec.Confirmed bill.charged)
      else Ok (Epoch_exec.Rejected_after_fee {fee = bill.charged; error_type = "program_exec_failed";
        reason = Option.value receipt.error ~default:"execution reverted"})

let wasm_check_profile = function
  | Rule_graph.Prior -> Octra_core.Circle_wasm_host.Standard
  | Rule_graph.Active -> Octra_core.Circle_wasm_host.Manifest

let wasm_load_profile = function
  | Rule_graph.Prior -> Octra_core.Circle_wasm_host.Compute
  | Rule_graph.Active -> Octra_core.Circle_wasm_host.Manifest

let meter ~slot ~enhanced_update rate prices (tx : Transaction.t) = match rate with
  | Octra_core.Resource_lanes.Signed _ when Octra_core.Resource_lanes.check_call tx.op_type ->
    let price = match Octra_core.Fee_state.check_price prices with
      | Some price -> price
      | None -> raise (Policy_unavailable "PVAC check price unavailable") in
    let grant left =
      let module L = Octra_core.Resource_lanes in
      Z.to_int (if tx.op_type = CircleCall then L.circle_reserve ~enhanced_update rate left
        else L.call_work rate {tx with ou = left}) in
    Some (Octra_vm.Check_meter.create ~work:Octra_core.Resource_lanes.check_work ~price ~ou:tx.ou
      ~grant ~slot:(fun () -> slot Octra_core.Resource_lanes.Pvac))
  | _ -> None

let checked checks (receipt : Program.exec_result) = match Option.bind checks Octra_vm.Check_meter.refusal with
  | Some reason -> {receipt with success = false; return_value = None; events = []; error = Some reason}
  | None -> receipt

let run ?source_create
    ?(hfhe_mode = Transcript.Direct) ?circle_capture ?expected_circle
    ?(save_receipt_raw = (fun ~tx_hash:_ ~json:_ -> ())) ?(slot = fun _ -> true)
    ~circle_mode ~wasm_compute_mode ~program_trust ~object_cost backend env
    (tx : Transaction.t) =
  let historical () = match source_create with
    | Some mode -> mode
    | None -> Rule_graph.source_create_at ~chain_id:env.Epoch_exec.chain_id ~epoch:env.epoch_id in
  let effects =
    Tx_effects.create
      ~ledger:backend.Epoch_exec.ledger
      ~store:backend.store
  in
  let staged_receipts = ref [] in
  let stage_receipt ~tx_hash ~json =
    if List.exists (fun (hash, _) -> String.equal hash tx_hash) !staged_receipts
    then
      raise
        (Tx_effects.Commit_failed
           ("duplicate VM receipt for " ^ tx_hash))
    else
      staged_receipts := (tx_hash, json) :: !staged_receipts
  in
  let stage_direct_receipt ?(program = false) ?checks ~tx_hash ~target ~method_name
      receipt =
    stage_receipt
      ~tx_hash
      ~json:
        (Receipt_view.direct_receipt_json
           ~program
           ?checks
           ~epoch:env.Epoch_exec.epoch_id
           ~now:env.epoch_ts
           ~target
           ~method_name
           receipt)
  in
  let flush_receipts () =
    List.rev !staged_receipts
    |> List.iter (fun (tx_hash, json) -> save_receipt_raw ~tx_hash ~json)
  in
  let outcome = ref None in
  let fee_persisted = ref false in
  let discard () = Tx_effects.discard effects in
  let pays = Octra_core.Fee_state.pays_refusal backend.Epoch_exec.prices tx.op_type in
  let debit fee = Result.map (fun () -> fee_persisted := true) (backend.ops.debit tx.from fee tx.nonce) in
  let paid error_type reason =
    Ok
      (Epoch_exec.Rejected_after_fee {
         fee = tx.ou;
         error_type;
         reason;
       })
  in
  let refusal error_type reason =
    let owed = pays && not !fee_persisted in
    if not owed then Error (error_type, reason)
    else match debit tx.ou with
      | Error _ -> Error (error_type, reason)
      | Ok () -> paid error_type reason
  in
  let reject ?(consume_nonce = false) ?notify_reason
      ?(persist_state = false) error_type reason =
    ignore consume_nonce;
    ignore notify_reason;
    if persist_state && not !fee_persisted then
      Lwt.fail_with "vm transition fee state missing"
    else if persist_state then finish outcome (paid error_type reason)
    else begin
      discard ();
      finish outcome (refusal error_type reason)
    end
  in
  let discard_fee fee =
    discard ();
    match debit fee with
    | Error reason ->
      raise
        (Tx_effects.Commit_failed
           ("vm transition fee failed: " ^ reason))
    | Ok () -> ()
  in
  let rate = if tx.op_type = CircleCall then table_rate backend env
    else if Transaction.compiles_program tx.op_type || Octra_core.Resource_lanes.rated tx.op_type then call_rate backend env
    else Octra_core.Resource_lanes.Declared in
  let enhanced_update = tx.op_type = CircleCall && circle_update backend env in
  let checks = meter ~slot ~enhanced_update rate backend.prices tx in
  let runtime =
    Vm.make_live_call_runtime
      {
        reject;
        debit = Tx_effects.debit effects;
        tx;
        make_ctx = context ?spawn:None ?checks ~program_trust ~object_cost backend env tx effects;
        balance = Tx_effects.balance effects;
        apply_value_effect = (fun effect ->
          ignore (Tx_effects.apply effects effect));
        discard_effects = discard;
        discard_fee;
        commit_effects = (fun () -> Tx_effects.commit_exn effects);
        confirm = (fun () ->
          finish outcome (Ok (Epoch_exec.Confirmed tx.ou)));
      }
  in
  let capacity = if not (Transaction.compiles_program tx.op_type) then None else
    match Rule_graph.deploy_capacity ?rules:backend.rules ~chain_id:env.chain_id env.epoch_id with
    | Ok value -> value | Error reason -> raise (Policy_unavailable reason) in
  let limit = lazy (Program_work.deployment_limit ?capacity ~rate (scalar_mode (rules_at backend env) env) tx) in
  let deploy_and_save ~spent ~admitted ~params ~bytecode ~bytecode_raw =
    let ( let* ) = Octra_core.Exec_resource.bind in
    let* program_addr, receipt =
      Program.deploy_async
        ~spent
        ~limit:(Lazy.force limit)
        ~trusted:(Program_trust.keys program_trust)
        ?admitted
        ~journal:(Tx_effects.program effects)
        ~ctx:(context
          ~program_trust
          ~object_cost
          backend
          env
          tx
          effects
          (Transaction.hash tx))
        ~params
        backend.store
        tx.from
        "CUSTOM"
        bytecode
        bytecode_raw
        tx.nonce
    in
    stage_direct_receipt
      ~program:
        (match tx.op_type with
         | Transaction.ProgramDeploy -> true
         | _ -> false)
      ~tx_hash:(Transaction.hash tx)
      ~target:program_addr
      ~method_name:"constructor"
      receipt;
    Lwt.return {
      Vm.program_addr;
      receipt;
    }
  in
  let deps : Vm.vm_tx_deps =
    {
      runtime;
      trusted_program_keys = program_trust;
      deploy_balance = (fun current ->
        Option.map
          (fun account -> account.Octra_core.Ledger_types.balance)
          (backend.ops.find_opt current.Transaction.from));
      deploy_and_save = (fun _ ~spent ~admitted ~params ~bytecode ~bytecode_raw ->
        deploy_and_save ~spent ~admitted ~params ~bytecode ~bytecode_raw);
      program_prepare = (fun current ->
        match backend.fold env.Epoch_exec.epoch_id with
        | Error reason -> Lwt.fail (Policy_unavailable reason)
        | Ok fold ->
          Vm.prepare_deployment ~rules:backend.rules ~epoch:env.epoch_id ~store:backend.store
            ~journal:(Tx_effects.program effects) ~scalar:(scalar_mode fold env) ~limit:(Lazy.force limit)
            ~ordinary:(fun () -> Vm.prepare_program_package ?capacity ~rate ~slots:fold.slots ~scalar_work:(scalar_mode fold env)
            ~metered:fold.registered
            ~records:fold.program_records
            ~proof_exec:fold.proof_exec
            ~preview:fold.fhe_work
            ~overlap:fold.program_overlap
            ~program_mode:fold.program_mode
            ~point_ops:(backend.proof_mode = Rule_graph.Active)
            current) current);
      program_record = (fun current package ->
        match backend.fold env.Epoch_exec.epoch_id with
        | Error reason -> raise (Policy_unavailable reason)
        | Ok fold -> Vm.stage_program_record ~mode:fold.program_records
          ~journal:(Tx_effects.program effects) current package);
      upgrade_state = (fun _ -> backend.store, Tx_effects.program effects, Lazy.force limit);
      from_opening = Program_launch.from_opening backend.rules ~epoch:env.epoch_id;
      ensure_account = (fun address ->
        match Tx_effects.ensure_account effects address with
        | Ok () -> ()
        | Error reason -> raise (Tx_effects.Commit_failed reason));
      circle_exec = (fun current ~ctx call ->
        let ctx = { ctx with ProgramVM.node_id = current.to_ } in
        let program_result = match Rule_graph.call_result backend.rules ~chain_id:env.chain_id ~epoch:env.epoch_id with
          | Ok mode -> mode = Rule_graph.Active
          | Error reason -> raise (Policy_unavailable reason) in
        let ( let* ) = Octra_core.Exec_resource.bind in
        let* result =
          Circle_exec.execute_call ?rules:backend.rules
            ~inspect_mode:(inspect_mode backend env)
            ~trusted:(Program_trust.keys program_trust)
            ~journal:(Tx_effects.program effects)
            ~ctx
            ~limit:(circle_limit ~enhanced_update rate ~ctx current call)
            ~hfhe_strict:(backend.proof_mode = Rule_graph.Active)
            ~hfhe_mode
            ~update_policy:(circle_mode = Rule_graph.Active)
            ~manifest_profile:(wasm_load_profile wasm_compute_mode)
            ~program_result
            backend.store
            current.to_
            call.method_name
            call.params
            current.from
            current.amount
        in
        let result = {result with receipt = checked checks result.receipt} in
        let* result =
          if program_result
              && not result.receipt.success
              && Circle_exec.hfhe_binding_equal result.hfhe_binding
                (Circle_exec.failed_call_result "").hfhe_binding then
            let* info = Octra_core.Store_irmin.get_circle_info backend.store current.to_ in
            let code_hash, stable_root = match info with
              | Some info -> info.code_hash, info.stable_root
              | None -> String.make 64 '0', String.make 64 '0' in
            let hfhe_binding = {result.hfhe_binding with circle_id = current.to_;
              code_hash; stable_root; public_reads_hash = Circle_exec.public_reads_hash []} in
            Lwt.return {result with hfhe_binding}
          else Lwt.return result in
        Option.iter
          (fun capture -> capture := Some result.Circle_exec.hfhe_binding)
          circle_capture;
        begin
          match expected_circle with
          | None -> Lwt.return result
          | Some expected ->
            let expected_binding : Circle_exec.hfhe_binding = {
              circle_id = expected.Preverify_receipt.circle_id;
              code_hash = expected.code_hash;
              stable_root = expected.stable_root;
              public_reads_hash = expected.public_reads_hash;
              context_hash = expected.context_hash;
              transcript = expected.transcript;
            } in
            if
              Circle_exec.hfhe_binding_equal
                expected_binding
                result.hfhe_binding
            then
              Lwt.return result
            else if ctx.proof_exec = Rule_graph.Active then
              Lwt.fail (Octra_vm.Direct_exec.Receipt_mismatch (Transaction.hash current))
            else
              Lwt.fail
                (Circle_receipt_mismatch
                   ("circle receipt mismatch for "
                    ^ Transaction.hash current))
        end);
      circle_save = (fun current ~tx_hash call result ->
        stage_direct_receipt
          ?checks:(Option.map Octra_vm.Check_meter.count checks)
          ~tx_hash
          ~target:current.Transaction.to_
          ~method_name:call.Call_plan.method_name
          result.Circle_exec.receipt);
      circle_commit = (fun current result ->
        let table_mode = match backend.fold env.Epoch_exec.epoch_id with
          | Ok fold -> fold.proof_key
          | Error reason -> raise (Policy_unavailable reason) in
        Circle_exec.commit_call_result
          ~at:(Option.map (fun graph -> graph, Int64.of_int env.epoch_id) backend.rules)
          ~inspect_mode:(inspect_mode backend env)
          ~deployment_profile:(wasm_check_profile wasm_compute_mode)
          ~float_mode:(float_mode backend env)
          ~table_mode
          ~proof_mode:backend.proof_mode
          backend.store
          current.to_
          result);
      circle_log_ok = (fun _ _ _ _ -> ());
      program_exec = (fun current ~ctx call ->
        let fold = rules_at backend env in
        let ( let* ) = Octra_core.Exec_resource.bind in
        let* receipt = Program_spawn.run ~table:backend.rules ~historical ~metered:fold.registered
          ~rules:(fun () -> fold.program_mode, fold.program_records) ~rate
          ~ctx ~tx:current ~call
          ~make_ctx:(fun spawn -> context ~spawn ?checks ~program_trust ~object_cost
            backend env current effects (Transaction.hash current))
          ~exec:(Program_spawn.call ~table:backend.rules ~trust:program_trust ~journal:(Tx_effects.program effects)
            backend.store current ~method_name:call.method_name) in
        Lwt.return (checked checks receipt));
      program_save = (fun current ~tx_hash call receipt ->
        stage_direct_receipt
          ~program:true
          ?checks:(Option.map Octra_vm.Check_meter.count checks)
          ~tx_hash
          ~target:current.Transaction.to_
          ~method_name:call.Call_plan.method_name
          receipt);
      program_log_ok = (fun _ _ _ _ -> ());
      multi_route = Program_spawn.route ~trust:program_trust ~journal:(Tx_effects.program effects) backend.store
        ~table:(Program_spawn.batch_table rate backend.rules) ~op:Transaction.LegacyCall;
      rate;
      save_receipt_raw = stage_receipt;
      reject_malformed = (fun reason ->
        reject "malformed_transaction" reason);
      max_multi_exec_calls = Vm.max_multi_exec_calls ~env:Sys.getenv_opt;
      proof_mode = backend.proof_mode;
      math = backend.math;
      epoch = env.epoch_id;
      now = (fun () -> env.epoch_ts);
    }
  in
  let ( let* ) = Octra_core.Exec_resource.bind in
  let* result =
    Octra_core.Exec_resource.catch
      (fun () ->
        let* () =
          match tx.op_type with
          | Transaction.LegacyUpgrade ->
            let fold = rules_at backend env in
            Vm.run_program_upgrade_tx ~slots:fold.slots
              ~from_opening:deps.from_opening
              ~scalar_work:(scalar_mode fold env)
              ~metered:fold.registered
              ~records:fold.program_records
              runtime
              ~trusted_program_keys:program_trust
              ~program_journal:(Tx_effects.program effects)
              ~store:backend.store
              tx
          | _ ->
            Vm.run_vm_tx deps tx
        in
        match !outcome with
        | Some value -> Lwt.return value
        | None ->
          discard ();
          Lwt.return
            (Error
               ("vm_transition_incomplete", "VM transition produced no outcome")))
      (fun error ->
        discard ();
        staged_receipts := [];
        match error with
        | Circle_receipt_mismatch _ | Octra_vm.Direct_exec.Receipt_mismatch _ -> Lwt.fail error
        | _ when Local_fault.mem error || hfhe_mode = Transcript.Capture -> Lwt.fail error
        | _ -> Lwt.return (refusal "vm_transition_exception" (Printexc.to_string error)))
  in
  begin
    match result with
    | Ok _ -> flush_receipts ()
    | Error _ -> ()
  end;
  match result, Option.map Octra_vm.Check_meter.count checks with
  | Ok _, Some count when count > 0 ->
    Lwt.bind (Octra_core.Fee_state.note_checks backend.store count) (function
      | Ok () -> Lwt.return result
      | Error reason -> Lwt.fail (Policy_unavailable reason))
  | _ -> Lwt.return result

let circle_receipt preverify tx =
  match preverify with
  | None -> Ok None
  | Some gate ->
    begin
      match Preverify_commit.receipt_for_tx gate tx with
      | Error e -> Error e
      | Ok receipt ->
        begin
          match receipt.Preverify_receipt.circle with
          | Some circle -> Ok (Some circle)
          | None -> Error "circle_receipt_binding_missing"
        end
    end

let circle_cell_transition_hash preverify tx =
  match preverify with
  | None -> Error "circle_cell_preverify_receipt_required"
  | Some gate ->
    begin
      match Preverify_commit.receipt_for_tx gate tx with
      | Error error -> Error error
      | Ok receipt ->
        begin
          match receipt.Preverify_receipt.state, receipt.circle with
          | Some { transition_hash = Some transition_hash; _ }, None ->
            Ok transition_hash
          | _ -> Error "circle_cell_transition_binding_missing"
        end
    end

let capture_circle
    ?slot ?save_receipt_raw
    ~circle_mode
    ~wasm_compute_mode
    ~backend
    ~env
    ~program_trust
    ~object_cost
    tx =
  let open Lwt.Syntax in
  let capture = ref None in
  let* backend = match backend.Epoch_exec.prices, table_rate backend env with
    | None, Octra_core.Resource_lanes.Signed _ ->
      let module Core = Octra_core in
      let head = Core.Head_manifest.get_cached in
      begin match head () with
      | Some parent when Core.Head_record.matches_root env.prev_state_root parent.state_root
          || Result.fold ~ok:(Core.Head_record.matches_root env.prev_state_root) ~error:(fun _ -> false)
            (Core.Head_record.checked_ledger_root parent) ->
        let* prices = Core.Fee_state.execution backend.store ~rules:backend.rules ~chain_id:env.chain_id
          ~epoch:(Int64.of_int env.epoch_id) ~root:parent.state_root
          ~head:(fun () -> if head () = Some parent then Some parent else None) [] in
        begin match prices with
        | Ok (Some _ as prices) -> Lwt.return {backend with prices}
        | Ok None -> Lwt.fail (Policy_unavailable "Circle check price unavailable")
        | Error reason -> Lwt.fail (Policy_unavailable reason)
        end
      | _ -> Lwt.fail (Policy_unavailable "Circle check price parent differs")
      end
    | _ -> Lwt.return backend in
  let* result =
    run
      ?slot ?save_receipt_raw
      ~hfhe_mode:Transcript.Capture
      ~circle_capture:capture
      ~circle_mode
      ~wasm_compute_mode
      ~program_trust
      ~object_cost
      backend
      env
      tx
  in
  Lwt.return (result, !capture)

let preverify_circle
    ~circle_mode
    ~wasm_compute_mode
    ~backend
    ~env
    ~program_trust
    ~object_cost
    tx =
  let open Lwt.Syntax in
  let* result, capture = capture_circle ~circle_mode ~wasm_compute_mode
    ~backend ~env ~program_trust ~object_cost tx in
  match result, capture with
  | Ok (Epoch_exec.Confirmed _), Some binding -> Lwt.return_ok binding
  | Ok (Epoch_exec.Rejected_after_fee rejected), Some binding ->
    begin
      match circle_mode with
      | Rule_graph.Prior ->
        Lwt.return_error
          (rejected.error_type ^ ":" ^ rejected.reason)
      | Rule_graph.Active ->
        Lwt.return_ok binding
    end
  | Ok (Epoch_exec.Rejected_after_fee _), None ->
    Lwt.return_error "circle_rejection_capture_missing"
  | Error (error_type, reason), _ ->
    Lwt.return_error (error_type ^ ":" ^ reason)
  | Ok (Epoch_exec.Confirmed _), None ->
    Lwt.return_error "circle_receipt_capture_missing"

let process_tx ?source_create ?preverify ?save_receipt_raw ?(slot = fun _ -> true) ~backend
    ~(env : Epoch_exec.env) ~circle_mode ~wasm_compute_mode ~program_trust
    ~object_cost tx =
  match tx.Transaction.op_type with
  | Transaction.CircleBalanceCellPut
  | Transaction.CircleRegisterCellPut when not (slot Octra_core.Resource_lanes.Fhe) ->
    Lwt.fail Octra_core.Private_slots.Full
  | Transaction.CircleBalanceCellPut
  | Transaction.CircleRegisterCellPut ->
    begin
      let permission = Octra_core.Tx_envelope.circle_write backend.Epoch_exec.rules ~epoch:env.epoch_id tx in
      match Result.bind permission (fun () -> circle_cell_transition_hash preverify tx
        |> Result.map_error (fun reason -> "circle_cell_preverify_receipt", reason)) with
      | Error error -> Lwt.return_error error
      | Ok expected_transition_hash ->
        let open Lwt.Syntax in
        let* result =
          Epoch_exec.process_circle_operation_tx
            ~expected_transition_hash
            ~backend
            ~current_epoch:env.epoch_id
            tx
        in
        Lwt.return
          (Result.map (fun fee -> Epoch_exec.Confirmed fee) result)
    end
  | Transaction.CircleCall ->
    begin
      match circle_receipt preverify tx with
      | Error e ->
        Lwt.return_error ("circle_preverify_receipt", e)
      | Ok None ->
        run
          ~slot
          ?save_receipt_raw
          ~circle_mode
          ~wasm_compute_mode
          ~program_trust
          ~object_cost
          backend
          env
          tx
      | Ok (Some circle) ->
        run
          ~slot
          ~hfhe_mode:(Transcript.Consume circle.transcript)
          ~expected_circle:circle
          ?save_receipt_raw
          ~circle_mode
          ~wasm_compute_mode
          ~program_trust
          ~object_cost
          backend
          env
          tx
    end
  | Transaction.LegacyDeploy
  | Transaction.ProgramDeploy | Transaction.ProgramUpgrade
  | Transaction.LegacyCall
  | Transaction.ProgramExec
  | Transaction.MultiExec
  | Transaction.LegacyUpgrade ->
    run
      ?source_create
      ?save_receipt_raw
      ~slot
      ~circle_mode
      ~wasm_compute_mode
      ~program_trust
      ~object_cost
      backend
      env
      tx
  | Transaction.CircleDeploy | Transaction.CircleProgramUpdate ->
    let ( let* ) = Octra_core.Exec_resource.bind in
    let fold = rules_at backend env in
    let* admitted = Consensus_circle_code_check.prepare ~fold
      ?at:(Option.map (fun graph -> graph, env.epoch_id) backend.rules)
      ~scalar_work:(scalar_mode fold env)
      ~resource_errors:(fold.proof_exec = Rule_graph.Active)
      ~backend ~point_ops:(backend.proof_mode = Rule_graph.Active) tx in
    begin match admitted with
    | Error error -> Lwt.return_error error
    | Ok compiled ->
      let* result = Epoch_exec.process_circle_operation_tx ?compiled
        ~wasm_profile:(wasm_check_profile wasm_compute_mode)
        ~inspect_mode:fold.vm_bytes ~backend ~current_epoch:env.epoch_id tx in
      Lwt.return (Result.map (fun fee -> Epoch_exec.Confirmed fee) result)
    end
  | Transaction.ProgramOwner | Transaction.CircleOwner -> Epoch_exec.process_owner_effect ~backend ~env tx
  | Transaction.ComputeFund | Transaction.ComputeReturn | Transaction.ComputeSettle ->
    Epoch_exec.process_compute_effect ~backend ~env tx
  | _ ->
    let open Lwt.Syntax in
    let* result =
      Epoch_exec.process_standard_tx_with_wasm_profile
        ~wasm_profile:(wasm_check_profile wasm_compute_mode)
        ~backend
        ~env
        tx in
    Lwt.return (Result.map (fun fee -> Epoch_exec.Confirmed fee) result)