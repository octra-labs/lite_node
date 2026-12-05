(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Transaction = Octra_core.Transaction
module Epoch_exec = Octra_core.Epoch_exec
module Sender = Consensus_epoch_apply_sender
module Sender_live = Consensus_epoch_apply_sender_live

type process =
  Transaction.t ->
  (Epoch_exec.tx_effect, string * string) result Lwt.t

type deps = {
  process : process;
  confirm : Transaction.t -> fee:Z.t -> unit;
  reject : Transaction.t -> error_type:string -> reason:string -> unit;
  reject_after_fee :
    Transaction.t ->
    fee:Z.t ->
    error_type:string ->
    reason:string ->
    unit;
}

type standard_or_sender_deps = {
  log_shared : tx_count:int -> unit;
  shared : deps;
  sender : Sender.deps;
}

type runtime = {
  consensus_mode : bool;
  current_epoch : unit -> int;
  log_shared : tx_count:int -> unit;
  short : string -> string;
  fatal : string -> unit;
  exit : unit -> unit;
  backend : unit -> Epoch_exec.backend;
  env : unit -> Epoch_exec.env;
  max_fhe_per_epoch : int;
  max_stealth_per_epoch : int;
  process_sender : Transaction.t list -> unit Lwt.t;
  confirm_tx : Transaction.t -> fee:Z.t -> unit;
  reject_tx : Transaction.t -> fee:Z.t option -> string -> string -> unit;
  notify_confirmed : Transaction.t -> int -> unit;
  notify_rejected : Transaction.t -> string -> unit;
  program_trust : Octra_vm.Program_trust.t;
  circle_mode : Octra_core.Rule_graph.mode;
  wasm_compute_mode : Octra_core.Rule_graph.mode;
  object_cost : bool;
  owner_migration_mode : Octra_core.Rule_graph.mode;
  cipher_mode : Octra_core.Rule_graph.mode;
  proof_mode : Octra_core.Rule_graph.mode;
  math : bool;
  private_field_policy : Octra_core.Private_ledger.field_policy;
  legacy_replay :
    epoch:int ->
    address:string ->
    cipher:string ->
    Octra_core.Pvac_legacy_public_replay.decision;
  private_result_policy :
    int ->
    Octra_core.Private_result_policy.t;
  advance_validator_set : unit -> unit Lwt.t;
}

type node_runtime = {
  ledger : Octra_core.Ledger.t;
  store : Octra_core.Store_irmin.t;
  chaindata : Octra_core.Store_chaindata.t;
  program_trust : Octra_vm.Program_trust.t;
  rules : Octra_core.Rule_graph.t;
  wallet_addr : string;
  pre_state_hash : string;
  standard_env : unit -> Epoch_exec.env;
  current_epoch : unit -> int;
  consensus_mode : bool;
  max_fhe_per_epoch : int;
  max_stealth_per_epoch : int;
  max_stealth_defer : int;
  stealth_inline_verify_allowed : bool;
  fhe_in_epoch_counter : int ref;
  stealth_in_epoch_counter : int ref;
  stealth_defer_count : (string, int) Hashtbl.t;
  pending_tx_saves : Transaction.request list ref;
  total_tx_count : int ref;
  confirmed_fees : Z.t ref;
  paid_fees : Z.t list ref;
  processed_hashes : string list ref;
  short : string -> string;
  log_shared : tx_count:int -> unit;
  fatal : string -> unit;
  exit : unit -> unit;
  notify_new_account : string -> unit;
  notify_confirmed : Transaction.t -> int -> unit;
  notify_rejected : Transaction.t -> string -> unit;
  legacy_replay :
    epoch:int ->
    address:string ->
    cipher:string ->
    Octra_core.Pvac_legacy_public_replay.decision;
  private_result_policy :
    int ->
    Octra_core.Private_result_policy.t;
}

type node_result = {
  closing : Octra_core.Epoch_exec.closing option;
  deferred_stealth_txs : Transaction.t list ref;
}

let is_shared_bft_tx (tx : Transaction.t) =
  Transaction.bft_consensus_admits_op tx.Transaction.op_type

let all_shared_bft txs =
  List.for_all is_shared_bft_tx txs

let runtime_permits (runtime : runtime) =
  let context = lazy (runtime.backend (), runtime.env ()) in
  fun (tx : Transaction.t) ->
    let backend, env = Lazy.force context in
    (env.chain_id <> "octra-mainnet" || not (Octra_core.Tx_envelope.wallet_payment backend.rules ~epoch:env.epoch_id tx)
      || runtime.consensus_mode && Option.is_some backend.reward_ready && Option.is_some backend.reward_policy)
    && Octra_core.Tx_envelope.permits_tx ?rules:backend.rules ~chain_id:env.chain_id ~epoch:(Int64.of_int env.epoch_id) tx

let consensus_order txs =
  Transaction.consensus_order txs

let worker_retry ?wait apply =
  Octra_core.Private_ledger.worker_retry ?wait
    ~report:(fun delay reason ->
      Log.warn "epoch" "event = proof_worker_retry delay = %.2f reason = %s"
        delay reason) apply

let private_field_policy_at rules epoch =
  Octra_core.Private_ledger.fields_at rules ~epoch

let process_standard ~backend ~env tx =
  let open Lwt.Syntax in
  let* result = Epoch_exec.process_standard_tx ~backend ~env tx in
  match result with
  | Ok _ -> Lwt.return (Ok ())
  | Error e -> Lwt.return (Error e)

let apply_exact deps tx =
  let open Lwt.Syntax in
  let+ result = deps.process tx in
  match result with
  | Ok (Epoch_exec.Confirmed fee) -> deps.confirm tx ~fee
  | Ok (Epoch_exec.Rejected_after_fee row) ->
    deps.reject_after_fee tx ~fee:row.fee ~error_type:row.error_type ~reason:row.reason
  | Error (error_type, reason) -> deps.reject tx ~error_type ~reason

let run deps txs =
  Lwt_list.iter_s (apply_exact deps) (consensus_order txs)

let dispatch permits ~consensus_mode (deps : standard_or_sender_deps) txs =
  if not consensus_mode then Sender.run deps.sender txs else
  match List.find_opt (fun tx -> not (permits tx)) txs with
  | Some tx -> Lwt.fail_with (Transaction.bft_reject_reason tx.Transaction.op_type)
  | None ->
    deps.log_shared ~tx_count:(List.length txs);
    run deps.shared txs

let run_standard_or_sender ~consensus_mode deps txs =
  dispatch is_shared_bft_tx ~consensus_mode deps txs

let runtime_shared ?preverify ?save_receipt_raw (runtime : runtime) =
  let permitted = runtime_permits runtime in
  let private_op tx = Transaction.bft_crypto_op tx.Transaction.op_type && permitted tx in
  let backend = lazy (runtime.backend ()) in
  let env = lazy (runtime.env ()) in
  let private_transition =
    lazy
      (Octra_core.Private_transition.create ~rules:(Lazy.force backend).rules
        ~registered:(Epoch_exec.fold_at (Lazy.force backend) (Lazy.force env).epoch_id).registered
        ~preverify
        ~ledger:(Lazy.force backend).Epoch_exec.ledger
        ~epoch_id:(Lazy.force env).Epoch_exec.epoch_id
        ~owner_migration_mode:runtime.owner_migration_mode
        ~cipher_mode:runtime.cipher_mode
        ~proof_mode:runtime.proof_mode
        ~keyed:((Epoch_exec.fold_at (Lazy.force backend) (Lazy.force env).epoch_id).proof_key = Octra_core.Rule_graph.Active)
        ~math:runtime.math
        ~field_policy:runtime.private_field_policy
        ~result_policy:
          (runtime.private_result_policy
             (Lazy.force env).Epoch_exec.epoch_id)
        ~legacy_replay:runtime.legacy_replay
        ~limits:Octra_core.Private_transition.{
          max_fhe = runtime.max_fhe_per_epoch;
          max_stealth = runtime.max_stealth_per_epoch;
        })
  in
  {
    process = (fun tx ->
      let open Lwt.Syntax in
      let* result =
        worker_retry (fun () ->
          let units, checkpoint = Octra_core.Tx_savepoint.on_use private_transition Octra_core.Private_transition.checkpoint in
          Octra_core.Reward_payout.with_deposit ~timed:(Option.is_some (Lazy.force backend).reward_policy)
            ~checkpoint
            ~ledger:(Lazy.force backend).Epoch_exec.ledger
            ~store:(Lazy.force backend).Epoch_exec.store
            (fun () ->
            let* result =
              if private_op tx then
                let* private_result =
                  Octra_core.Private_transition.process
                    (Lazy.force units)
                    ~backend:(Lazy.force backend)
                    ~env:(Lazy.force env)
                    tx in
                Lwt.return
                  (Result.map
                     (fun fee -> Epoch_exec.Confirmed fee)
                     private_result)
              else
                Consensus_vm_transition.process_tx
                  ?preverify
                  ?save_receipt_raw
                  ~slot:(fun lane -> Octra_core.Private_transition.take (Lazy.force units) lane)
                  ~backend:(Lazy.force backend)
                  ~env:(Lazy.force env)
                  ~circle_mode:runtime.circle_mode
                  ~wasm_compute_mode:runtime.wasm_compute_mode
                  ~program_trust:runtime.program_trust
                  ~object_cost:runtime.object_cost
                  tx
            in
            begin
              match result with
              | Ok (Epoch_exec.Confirmed _) ->
                Epoch_exec.register_confirmed_sender_key
                  ~backend:(Lazy.force backend)
                  ~env:(Lazy.force env)
                  tx
              | Ok (Epoch_exec.Rejected_after_fee _)
              | Error _ -> ()
            end;
            Lwt.return result))
      in
      Lwt.return result);
    confirm = (fun tx ~fee ->
      runtime.confirm_tx tx ~fee;
      runtime.notify_confirmed tx (runtime.current_epoch ()));
    reject = (fun tx ~error_type ~reason ->
      runtime.reject_tx tx ~fee:None error_type reason;
      runtime.notify_rejected tx reason);
    reject_after_fee = (fun tx ~fee ~error_type ~reason ->
      runtime.reject_tx tx ~fee:(Some fee) error_type reason;
      runtime.notify_rejected tx reason);
  }

let runtime_sender (runtime : runtime) =
  {
    Sender.process = runtime.process_sender;
    fatal = (fun ~sender exn ->
      Sender.fatal_lines
        ~short:runtime.short
        ~epoch_id:(runtime.current_epoch ())
        ~sender
        exn
      |> List.iter runtime.fatal;
      runtime.exit ());
  }

let runtime_deps ?preverify ?save_receipt_raw (runtime : runtime) =
  {
    log_shared = runtime.log_shared;
    shared = runtime_shared ?preverify ?save_receipt_raw runtime;
    sender = runtime_sender runtime;
  }

let observed fees deps =
  match fees with
  | None -> deps
  | Some entries ->
    let shared = deps.shared in
    let confirm tx ~fee = shared.confirm tx ~fee; entries := (tx, fee) :: !entries in
    let reject_after_fee tx ~fee ~error_type ~reason =
      shared.reject_after_fee tx ~fee ~error_type ~reason; entries := (tx, fee) :: !entries in
    {deps with shared = {shared with confirm; reject_after_fee}}

let run_observed fees ?preverify ?save_receipt_raw (runtime : runtime) txs =
  let open Lwt.Syntax in
  let* () =
    dispatch (runtime_permits runtime)
      ~consensus_mode:runtime.consensus_mode
      (observed fees (runtime_deps ?preverify ?save_receipt_raw runtime))
      txs
  in
  runtime.advance_validator_set ()

let run_runtime = run_observed None

let run_batch ?compute ?preverify ?parent_commit ?voting_set ?closing_source ~priced (runtime : node_runtime) ordered_txs =
  let open Lwt.Syntax in
  let chain_id = Octra_core.Rule_graph.chain_id runtime.rules in
  let rules = if runtime.consensus_mode then Some runtime.rules else None in
  let epoch_id = runtime.current_epoch () in
  let epoch = Int64.of_int epoch_id in
  let env = lazy (runtime.standard_env ()) in
  let* prices = if not runtime.consensus_mode && (Option.is_some priced || Octra_core.Fee_state.active (Some runtime.rules) epoch) then
      Lwt.fail_with "verification fees require consensus"
    else if Option.is_none priced && not (Octra_core.Fee_state.active rules epoch) then Lwt.return_none else
      let* prices = Octra_core.Fee_state.execution runtime.store ~rules ~chain_id ~epoch
        ~root:(Lazy.force env).prev_state_root ~head:Octra_core.Head_manifest.get_cached
        (match priced with Some (inputs, _) -> inputs | None -> List.map (fun tx -> Transaction.Exact tx) ordered_txs) in
      (match prices with Ok block -> Lwt.return block | Error reason -> Lwt.fail_with reason) in
  let entries = Option.map (fun _ -> ref []) prices in
  let* preverify = match Octra_core.Fee_opening.gate_terms ?rules ~chain_id (Int64.of_int epoch_id) with
    | Ok terms -> Lwt.return (Option.map (Octra_core.Preverify_commit.with_terms terms) preverify)
    | Error reason -> Lwt.fail_with reason in
  let payment tx = chain_id = "octra-mainnet" && Octra_core.Tx_envelope.wallet_payment (Some runtime.rules) ~epoch:epoch_id tx in
  let outside_consensus = not runtime.consensus_mode && Octra_core.Rule_graph.table_started runtime.rules ~epoch:(Int64.of_int epoch_id) in
  let* () = if outside_consensus && List.exists (fun tx -> tx.Transaction.op_type = Transaction.CircleCall) ordered_txs then
    Lwt.fail_with "transaction envelope: circle calls require consensus"
    else if outside_consensus && List.exists (fun tx -> Octra_core.Resource_lanes.direct_program tx.Transaction.op_type) ordered_txs then
    Lwt.fail_with "transaction envelope: program calls require consensus"
    else if not runtime.consensus_mode && List.exists payment ordered_txs then
    Lwt.fail_with "transaction envelope: private transfers not active"
    else match Octra_core.Tx_envelope.check_block_payments ?rules ~chain_id ~epoch:epoch_id ordered_txs with
    | Ok () -> Lwt.return_unit
    | Error reason -> Lwt.fail_with ("transaction envelope: " ^ reason) in
  let* () = match priced, preverify with
    | None, _ -> Lwt.return_unit
    | Some _, None -> Lwt.fail_with "signed execution requires a receipt gate"
    | Some (inputs, _), Some gate ->
      let module Gate = Octra_core.Preverify_commit in
      match Gate.check_room ~hash:Transaction.request_id ~work:Gate.member_work gate inputs with
      | Ok () -> Lwt.return_unit
      | Error why -> Lwt.fail_with ("finalized preverify gate failed: " ^ why) in
  let tx_sink =
    Sender.live_tx_sink
      {
        chaindata = runtime.chaindata;
        current_epoch = runtime.current_epoch;
        pending_tx_saves = runtime.pending_tx_saves;
        total_tx_count = runtime.total_tx_count;
        confirmed_fees = runtime.confirmed_fees;
        paid_fees = runtime.paid_fees;
        processed_hashes = runtime.processed_hashes;
      }
  in
  let log_rejected tx error_type reason =
    tx_sink.reject tx error_type reason
  in
  let deferred_stealth_txs = ref [] in
  let process_sender ~confirm_tx ~closing ~fold ~env ~object_cost ~cipher_mode private_field_policy sender_txs =
    Sender_live.run ~rules:runtime.rules ?closing
      ?compute
      {
        ledger = runtime.ledger;
        store = runtime.store;
        chaindata = runtime.chaindata;
        program_trust = runtime.program_trust;
        object_cost;
        cipher_mode;
        wallet_addr = runtime.wallet_addr;
        pre_state_hash = runtime.pre_state_hash;
        fold;
        standard_env = (fun () -> env);
        current_epoch = runtime.current_epoch;
        max_fhe_per_epoch = runtime.max_fhe_per_epoch;
        max_stealth_per_epoch = runtime.max_stealth_per_epoch;
        max_stealth_defer = runtime.max_stealth_defer;
        stealth_inline_verify_allowed = runtime.stealth_inline_verify_allowed;
        fhe_in_epoch_counter = runtime.fhe_in_epoch_counter;
        stealth_in_epoch_counter = runtime.stealth_in_epoch_counter;
        stealth_defer_count = runtime.stealth_defer_count;
        deferred_stealth_txs;
        confirmed_fees = runtime.confirmed_fees;
        paid_fees = runtime.paid_fees;
        short_addr = runtime.short;
        log_rejected;
        confirm_tx = (fun tx -> confirm_tx tx ~fee:tx.Transaction.ou);
        notify_new_account = runtime.notify_new_account;
        notify_confirmed = runtime.notify_confirmed;
        notify_rejected = runtime.notify_rejected;
        legacy_replay = runtime.legacy_replay;
        private_field_policy;
        private_result_policy = runtime.private_result_policy;
      }
      sender_txs
  in
  let* gate = Octra_core.Preverify_commit.check_inputs ~capture:false ~payment runtime.ledger preverify ordered_txs in
  match gate with
  | Error e ->
    Lwt.fail_with ("finalized preverify gate failed: " ^ e)
  | Ok () ->
    let circle_mode =
      match
        Octra_core.Rule_graph.circle
          runtime.rules
          ~epoch:epoch_id
      with
      | Ok mode -> mode
      | Error fault ->
        failwith (Octra_core.Rule_graph.fault_message fault)
    in
    let owner_migration_mode =
      match
        Octra_core.Rule_graph.owner_migration
          runtime.rules
          ~epoch:epoch_id
      with
      | Ok mode -> mode
      | Error fault ->
        failwith (Octra_core.Rule_graph.fault_message fault)
    in
    let cipher_mode =
      match Octra_core.Rule_graph.cipher_migration runtime.rules ~epoch:epoch_id with
      | Ok mode -> mode
      | Error fault -> failwith (Octra_core.Rule_graph.fault_message fault) in
    let wasm_compute_mode =
      match
        Octra_core.Rule_graph.wasm_compute
          runtime.rules
          ~epoch:epoch_id
      with
      | Ok mode -> mode
      | Error fault ->
        failwith (Octra_core.Rule_graph.fault_message fault)
    in
    let object_cost =
      match
        Octra_core.Rule_graph.object_cost
          runtime.rules
          ~epoch:epoch_id
      with
      | Ok Octra_core.Rule_graph.Active -> true
      | Ok Octra_core.Rule_graph.Prior -> false
      | Error fault ->
        failwith (Octra_core.Rule_graph.fault_message fault)
    in
    let private_field_policy =
      match private_field_policy_at runtime.rules epoch_id with
      | Ok policy -> policy
      | Error fault ->
        failwith (Octra_core.Rule_graph.fault_message fault)
    in
    let env = Lazy.force env in
    let fold =
      match
        Set_rule.bind
          runtime.rules
          ~chain_id:env.chain_id
          ~parent:parent_commit
          ~epoch:epoch_id
      with
      | Ok fold -> fold
      | Error error -> failwith error
    in
    let proof_mode, math =
      match fold epoch_id with
      | Ok ctx -> ctx.Octra_core.Epoch_exec.standard_mode, ctx.math
      | Error error -> failwith error
    in
    let backend = Epoch_exec.make_live_backend ~rules:runtime.rules ~private_result_policy:runtime.private_result_policy
      ?compute ?voting_set ?closing_source ~proof_mode ~math ~fold
      runtime.store runtime.ledger in
    let backend = {backend with prices} in
    let* () = if Option.is_some priced || List.exists payment ordered_txs then
      let reader = Consensus_profile.execution_reader rules Sys.getenv_opt in
      (match reader with
      | Error reason -> Lwt.fail_with reason
      | Ok execution_profile ->
        let* parent = Epoch_exec.check_execution_parent ~backend:{backend with execution_profile} ~env in
        (match parent with Ok () -> Lwt.return_unit | Error reason -> Lwt.fail_with reason))
      else Lwt.return_unit in
    let* backend = Epoch_exec.reward_backend ~backend ~env in
    let timed = Option.is_some backend.reward_ready in
    let* () = if not (Octra_core.Rule_graph.has_table runtime.rules) then Lwt.return_unit
      else match (match priced with
        | None -> Octra_core.Tx_envelope.check_time ~active:timed ordered_txs
        | Some (inputs, _) -> Octra_core.Tx_envelope.check_requests ~timed runtime.rules ~epoch inputs) with
        | Ok () -> Lwt.return_unit
        | Error reason -> Lwt.fail_with ("transaction envelope: " ^ reason) in
    let save_receipt_raw = Octra_core.Store_chaindata.save_receipt_raw runtime.chaindata in
    let listed (tx : Transaction.t) = Octra_core.Fee_state.listed prices tx.op_type in
    let confirm_tx tx ~fee =
      if timed || Option.is_some prices then tx_sink.confirm_paid tx ~fee else tx_sink.confirm tx;
      Option.iter (fun json -> save_receipt_raw ~tx_hash:(Transaction.hash tx) ~json) (Sender.fee_record prices ~epoch_id tx ~fee) in
    let* pinned = Epoch_exec.pin_reward_roots ~backend ~env ordered_txs in
    let env = match pinned with Ok env -> env | Error reason -> failwith reason in
    let* backend = Epoch_exec.prepare_reward_period ~backend ~env in
    let* () = Epoch_exec.prepare_validator_penalties ~backend ~env in
    let shared_runtime : runtime = {
        consensus_mode = runtime.consensus_mode;
        current_epoch = runtime.current_epoch;
        log_shared = runtime.log_shared;
        short = runtime.short;
        fatal = runtime.fatal;
        exit = runtime.exit;
        backend = (fun () -> backend);
        env = (fun () -> env);
        max_fhe_per_epoch = runtime.max_fhe_per_epoch;
        max_stealth_per_epoch = runtime.max_stealth_per_epoch;
        process_sender =
          process_sender ~confirm_tx ~closing:backend.closing ~fold ~env ~object_cost ~cipher_mode private_field_policy;
        confirm_tx;
        reject_tx = (fun tx ~fee -> match fee with
          | Some fee when listed tx -> tx_sink.reject_charged tx ~fee
          | _ -> tx_sink.reject_member (Exact tx) ~fee);
        notify_confirmed = runtime.notify_confirmed;
        notify_rejected = runtime.notify_rejected;
        program_trust = runtime.program_trust;
        circle_mode;
        wasm_compute_mode;
        object_cost;
        owner_migration_mode;
        cipher_mode;
        proof_mode;
        math;
        private_field_policy;
        legacy_replay = runtime.legacy_replay;
        private_result_policy = runtime.private_result_policy;
        advance_validator_set = (fun () -> Epoch_exec.advance_validator_set ~backend ~env);
      } in
    let close_prices () = match prices, entries with
      | None, None -> Lwt.return_unit
      | Some block, Some paid when List.length !paid = List.length ordered_txs ->
        let receipts = Option.fold ~none:[] ~some:(fun gate -> gate.Octra_core.Preverify_commit.receipts) preverify in
        let* result = Octra_core.Fee_state.close runtime.store block ~rules:runtime.rules ~epoch_ts:env.epoch_ts ~paid:!paid receipts in
        (match result with Ok () -> Lwt.return_unit | Error reason -> Lwt.fail_with reason)
      | _ -> Lwt.fail_with "verification fee outcomes differ" in
    let* () = match priced with
      | None ->
        let* () = run_observed entries ?preverify ~save_receipt_raw shared_runtime ordered_txs in
        close_prices ()
      | Some (inputs, notify) ->
        let methods = lazy (match prices with
          | None -> Error "Program price is not assigned"
          | Some block -> Consensus_vm_transition.paid_methods ~backend ~env ~block ~parent_commit
            ~program_trust:runtime.program_trust) in
        let permitted = runtime_permits shared_runtime in
        let* () = match List.find_opt (fun tx -> not (permitted tx)) ordered_txs with
          | Some tx -> Lwt.fail_with (Transaction.bft_reject_reason tx.Transaction.op_type)
          | None -> Lwt.return_unit in
        let deps = observed entries (runtime_deps ?preverify ~save_receipt_raw shared_runtime) in
        runtime.log_shared ~tx_count:(List.length inputs);
        let* () = Lwt_list.iter_s (function
          | Transaction.Exact tx -> apply_exact deps.shared tx
          | Budgeted order as input ->
            let receipt = ref None in
            let* result = worker_retry (fun () -> Octra_core.Reward_payout.with_deposit ~timed:(Option.is_some backend.reward_policy) ~ledger:backend.ledger
              ~store:backend.store (fun () ->
                let+ result = Consensus_vm_transition.method_effect ~record:(fun seen -> receipt := Some seen) methods order in
                (match result with Ok (Epoch_exec.Confirmed _) -> Epoch_exec.register_confirmed_sender_key ~backend ~env order | _ -> ());
                result)) in
            (match result, !receipt with
            | Error (_, why), _ -> failwith ("finalized Program input did not pay: " ^ why)
            | Ok effect, Some receipt ->
              let charged = match effect with Epoch_exec.Confirmed fee -> fee | Rejected_after_fee row -> row.fee in
              let json = Octra_vm.Receipt_view.direct_receipt_json ~program:true ~epoch:epoch_id ~now:env.epoch_ts
                ~target:order.to_ ~method_name:(Option.get order.encrypted_data) receipt in
              let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string json) in
              save_receipt_raw ~tx_hash:(Transaction.request_id input)
                ~json:(Yojson.Safe.to_string (`Assoc (("fee_charged_raw", `String (Z.to_string charged)) :: fields)));
              (match effect with
              | Epoch_exec.Confirmed fee -> tx_sink.confirm_member input ~fee
              | Rejected_after_fee row -> tx_sink.reject_member input ~fee:(Some row.fee) row.error_type row.reason);
              notify order effect;
              Lwt.return_unit
            | Ok _, None -> Lwt.fail_with "finalized Program receipt missing")) (Transaction.request_order inputs) in
        let* () = close_prices () in
        shared_runtime.advance_validator_set () in
    Lwt.return { deferred_stealth_txs; closing = backend.closing }

let run_node ?compute ?preverify ?parent_commit ?voting_set ?closing_source runtime txs =
  run_batch ?compute ?preverify ?parent_commit ?voting_set ?closing_source ~priced:None runtime txs

let run_members ?compute ~preverify ?parent_commit ?voting_set ?closing_source ~notify runtime inputs =
  let exact, measured = List.fold_right (fun input (exact, measured) -> match input with
    | Transaction.Exact tx -> tx :: exact, measured | Budgeted _ -> exact, true) inputs ([], false) in
  run_batch ?compute ~preverify ?parent_commit ?voting_set ?closing_source
    ~priced:(if measured then Some (inputs, notify) else None) runtime exact