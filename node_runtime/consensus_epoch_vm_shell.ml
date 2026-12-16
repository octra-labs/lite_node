(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Program = Octra_vm.Program
module ProgramVM = Octra_vm.Program_vm
module Code_check = Octra_vm.Code_check
module Call_plan = Octra_vm.Call_plan
module Direct_exec = Octra_vm.Direct_exec
module Multi_exec = Octra_vm.Multi_exec
module Check_meter = Octra_vm.Check_meter
module Receipt_view = Octra_vm.Receipt_view
module Transaction = Octra_core.Transaction
module Circle_exec = Octra_circle_runtime.Circle_exec
module Ledger = Octra_core.Ledger
module Store_chaindata = Octra_core.Store_chaindata
module Value_journal = Octra_vm.Value_journal
module Program_journal = Octra_vm.Program_journal
module Program_package = Octra_vm.Program_package
module Program_record = Octra_vm.Program_record
module Program_upgrade = Octra_vm.Program_upgrade
module Program_trust = Octra_vm.Program_trust
module Tx_effects = Octra_vm.Tx_effects

type ('value_snapshot, 'program_snapshot) deps = {
  get_balance : string -> Z.t;
  transfer : from_addr:string -> to_addr:string -> amount:Z.t -> bool;
  snapshot_value : unit -> 'value_snapshot;
  restore_value : 'value_snapshot -> unit;
  snapshot_program : unit -> 'program_snapshot;
  restore_program : 'program_snapshot -> unit;
  execute_call :
    ctx:ProgramVM.exec_ctx ->
    depth:int ->
    limit:int option ->
    target:string ->
    method_name:string ->
    params:Yojson.Safe.t list ->
    caller:string ->
    amount:Z.t ->
    Program.exec_result;
  deploy_internal :
    ctx:ProgramVM.exec_ctx ->
    depth:int ->
    limit:int option ->
    params:ProgramVM.v list ->
    deployer:string ->
    bytecode_raw:string ->
    nonce:int ->
    (ProgramVM.spawn_result, string) result;
  get_fhe_pubkey : string -> ProgramVM.fhe_key option;
  point_ops : bool;
  math : bool;
  object_cost : bool;
  int_work : Octra_vm.Int_work.mode;
  fhe_work : Octra_core.Rule_graph.mode;
  proof_exec : Octra_core.Rule_graph.mode;
  proof_key : Octra_core.Rule_graph.mode;
  wasm_float : Octra_core.Rule_graph.mode;
  current_epoch : int;
  epoch_time_ms : int64;
  tree_hash : string;
  node_id : string;
  tx_hash : string;
}

type deploy_result = {
  program_addr : string;
  receipt : Program.exec_result;
}

type receipt_deps = {
  save :
    tx_hash:string ->
    program_addr:string ->
    method_name:string ->
    success:bool ->
    effort_used:int ->
    events_json:Yojson.Safe.t ->
    error:string option ->
    epoch_id:int ->
    unit;
  epoch : unit -> int;
}

type tx_reject =
  ?consume_nonce:bool ->
  ?notify_reason:string ->
  ?persist_state:bool ->
  string ->
  string ->
  unit Lwt.t

type multi_exec_deps = {
  with_debited_fee : Z.t -> (unit -> unit Lwt.t) -> unit Lwt.t;
  make_ctx : string -> ProgramVM.exec_ctx;
  balance : string -> Z.t;
  apply_value_effect : Call_plan.value_effect -> unit;
  route : ctx:ProgramVM.exec_ctx -> string -> (Program_spawn.runner, string) result;
  limit : ProgramVM.exec_ctx -> int;
  save_receipt_raw : tx_hash:string -> json:string -> unit;
  commit_effects : unit -> unit;
  log_success : calls:int -> effort:int -> unit;
  log_failed : string -> unit;
  reject_malformed : string -> unit Lwt.t;
  reject_after_fee : Z.t -> string -> string -> unit Lwt.t;
  confirm : unit -> unit Lwt.t;
  now : unit -> float;
}

type 'result direct_call_deps = {
  with_debited_fee : Z.t -> (unit -> unit Lwt.t) -> unit Lwt.t;
  make_ctx : string -> ProgramVM.exec_ctx;
  balance : string -> Z.t;
  apply_value_effect : Call_plan.value_effect -> unit;
  log_failed : Receipt_view.direct_call_meta -> string -> string -> string -> unit;
  reject_after_fee : Z.t -> string -> string -> unit Lwt.t;
  reject : Call_plan.direct_exec_reject -> unit Lwt.t;
  exec : ctx:ProgramVM.exec_ctx -> Call_plan.direct_exec -> 'result Lwt.t;
  receipt_of_result : 'result -> Program.exec_result;
  save : tx_hash:string -> Call_plan.direct_exec -> 'result -> unit;
  ok : Receipt_view.direct_call_meta -> Call_plan.direct_exec -> 'result -> unit Lwt.t;
}

type circle_call_deps = {
  with_debited_fee : Z.t -> (unit -> unit Lwt.t) -> unit Lwt.t;
  make_ctx : string -> ProgramVM.exec_ctx;
  balance : string -> Z.t;
  apply_value_effect : Call_plan.value_effect -> unit;
  log_failed : Receipt_view.direct_call_meta -> string -> string -> string -> unit;
  reject_after_fee : Z.t -> string -> string -> unit Lwt.t;
  reject : Call_plan.direct_exec_reject -> unit Lwt.t;
  exec : ctx:ProgramVM.exec_ctx -> Call_plan.direct_exec -> Circle_exec.call_result Lwt.t;
  save : tx_hash:string -> Call_plan.direct_exec -> Circle_exec.call_result -> unit;
  commit : Circle_exec.call_result -> (unit, string) result Lwt.t;
  commit_effects : unit -> unit;
  log_ok : Receipt_view.direct_call_meta -> Call_plan.direct_exec -> Circle_exec.call_result -> unit;
  confirm : unit -> unit Lwt.t;
}

type program_call_deps = {
  with_debited_fee : Z.t -> (unit -> unit Lwt.t) -> unit Lwt.t;
  make_ctx : string -> ProgramVM.exec_ctx;
  balance : string -> Z.t;
  apply_value_effect : Call_plan.value_effect -> unit;
  log_failed : Receipt_view.direct_call_meta -> string -> string -> string -> unit;
  reject_after_fee : Z.t -> string -> string -> unit Lwt.t;
  reject : Call_plan.direct_exec_reject -> unit Lwt.t;
  exec : ctx:ProgramVM.exec_ctx -> Call_plan.direct_exec -> Program.exec_result Lwt.t;
  save : tx_hash:string -> Call_plan.direct_exec -> Program.exec_result -> unit;
  commit_effects : unit -> unit;
  log_ok : Receipt_view.direct_call_meta -> Call_plan.direct_exec -> Program.exec_result -> unit;
  confirm : unit -> unit Lwt.t;
}

type call_runtime = {
  handle_deploy_reject : Call_plan.deploy_reject -> unit Lwt.t;
  with_debited_fee : Z.t -> (unit -> unit Lwt.t) -> unit Lwt.t;
  make_ctx : string -> ProgramVM.exec_ctx;
  balance : string -> Z.t;
  apply_value_effect : Call_plan.value_effect -> unit;
  log_failed : Receipt_view.direct_call_meta -> string -> string -> string -> unit;
  reject_after_fee : Z.t -> string -> string -> unit Lwt.t;
  reject : Call_plan.direct_exec_reject -> unit Lwt.t;
  commit_effects : unit -> unit;
  confirm : unit -> unit Lwt.t;
  log_deployed : string -> int -> unit;
  log_constructor_failed : string -> string -> unit;
}

type vm_tx_deps = {
  runtime : call_runtime;
  trusted_program_keys : Program_trust.t;
  deploy_balance : Transaction.t -> Z.t option;
  deploy_and_save :
    Transaction.t ->
    spent:int ->
    admitted:Code_check.t option ->
    params:Yojson.Safe.t list ->
    bytecode:ProgramVM.instr array ->
    bytecode_raw:string ->
    deploy_result Lwt.t;
  program_prepare :
    Transaction.t ->
    (Program_package.admitted * int, string) result Lwt.t;
  program_record : Transaction.t -> Program_package.admitted -> (unit, string) result;
  upgrade_state : Transaction.t -> Octra_core.Store_irmin.t * Program_journal.t * int;
  from_opening : string -> bool;
  ensure_account : string -> unit;
  circle_exec :
    Transaction.t ->
    ctx:ProgramVM.exec_ctx ->
    Call_plan.direct_exec ->
    Circle_exec.call_result Lwt.t;
  circle_save :
    Transaction.t ->
    tx_hash:string ->
    Call_plan.direct_exec ->
    Circle_exec.call_result ->
    unit;
  circle_commit :
    Transaction.t ->
    Circle_exec.call_result ->
    (unit, string) result Lwt.t;
  circle_log_ok :
    Transaction.t ->
    Receipt_view.direct_call_meta ->
    Call_plan.direct_exec ->
    Circle_exec.call_result ->
    unit;
  program_exec :
    Transaction.t ->
    ctx:ProgramVM.exec_ctx ->
    Call_plan.direct_exec ->
    Program.exec_result Lwt.t;
  program_save :
    Transaction.t ->
    tx_hash:string ->
    Call_plan.direct_exec ->
    Program.exec_result ->
    unit;
  program_log_ok :
    Transaction.t ->
    Receipt_view.direct_call_meta ->
    Call_plan.direct_exec ->
    Program.exec_result ->
    unit;
  multi_route : ctx:ProgramVM.exec_ctx -> string -> (Program_spawn.runner, string) result;
  rate : Octra_core.Resource_lanes.call_rate;
  save_receipt_raw : tx_hash:string -> json:string -> unit;
  reject_malformed : string -> unit Lwt.t;
  max_multi_exec_calls : int;
  proof_mode : Octra_core.Rule_graph.mode;
  math : bool;
  epoch : int;
  now : unit -> float;
}

type live_vm_tx_args = {
  runtime : call_runtime;
  trusted_program_keys : Program_trust.t;
  program_journal : Program_journal.t;
  ledger : Ledger.t;
  store : Octra_core.Store_irmin.t;
  chaindata : Store_chaindata.t;
  receipt_epoch : unit -> int;
  ctx_for_hash : string -> ProgramVM.exec_ctx;
  ensure_account : string -> unit;
  reject_malformed : string -> unit Lwt.t;
  max_multi_exec_calls : int;
  proof_mode : Octra_core.Rule_graph.mode;
  program_mode : Octra_core.Rule_graph.mode;
  preview : Octra_core.Rule_graph.mode;
  program_overlap : bool;
  math : bool;
  epoch : int;
  now : unit -> float;
}

type live_call_runtime_args = {
  reject : tx_reject;
  debit : string -> Z.t -> int -> (unit, string) result;
  tx : Transaction.t;
  make_ctx : string -> ProgramVM.exec_ctx;
  balance : string -> Z.t;
  apply_value_effect : Call_plan.value_effect -> unit;
  discard_effects : unit -> unit;
  discard_fee : Z.t -> unit;
  commit_effects : unit -> unit;
  confirm : unit -> unit Lwt.t;
}

type live_program_ctx_args = {
  value_journal : Value_journal.t;
  program_journal : Program_journal.t;
  trusted_program_keys : Program_trust.t;
  store : Octra_core.Store_irmin.t;
  get_fhe_pubkey : string -> ProgramVM.fhe_key option;
  proof_mode : Octra_core.Rule_graph.mode;
  fhe_work : Octra_core.Rule_graph.mode;
  proof_exec : Octra_core.Rule_graph.mode;
  proof_key : Octra_core.Rule_graph.mode;
  vm_bytes : Octra_core.Rule_graph.mode;
  wasm_float : Octra_core.Rule_graph.mode;
  math : bool;
  object_cost : bool;
  current_epoch : int;
  epoch_time_ms : int64;
  tree_hash : string;
  node_id : string;
  tx_hash : string;
}

type live_value_effects = {
  value_journal : Value_journal.t;
  program_journal : Program_journal.t;
  balance : string -> Z.t;
  ensure_account : string -> unit;
  discard : unit -> unit;
  discard_fee : Z.t -> unit;
  commit : unit -> unit;
  apply : Call_plan.value_effect -> unit;
}

type live_value_effect_args = {
  ledger : Ledger.t;
  store : Octra_core.Store_irmin.t;
  add_fee : Z.t -> unit;
}

type live_sender_vm_tx_args = {
  program_inputs : bool;
  value_journal : Value_journal.t;
  program_journal : Program_journal.t;
  trusted_program_keys : Program_trust.t;
  ledger : Ledger.t;
  store : Octra_core.Store_irmin.t;
  chaindata : Store_chaindata.t;
  tx : Transaction.t;
  object_cost : bool;
  proof_mode : Octra_core.Rule_graph.mode;
  fhe_work : Octra_core.Rule_graph.mode;
  proof_exec : Octra_core.Rule_graph.mode;
  proof_key : Octra_core.Rule_graph.mode;
  vm_bytes : Octra_core.Rule_graph.mode;
  program_records : Octra_core.Rule_graph.mode;
  wasm_float : Octra_core.Rule_graph.mode;
  program_mode : Octra_core.Rule_graph.mode;
  program_overlap : bool;
  math : bool;
  current_epoch : unit -> int;
  epoch_time_ms : int64;
  pre_state_hash : string;
  node_id : string;
  reject : tx_reject;
  balance : string -> Z.t;
  ensure_account : string -> unit;
  apply_value_effect : Call_plan.value_effect -> unit;
  discard_effects : unit -> unit;
  discard_fee : Z.t -> unit;
  commit_effects : unit -> unit;
  confirm : unit -> unit Lwt.t;
}

let make_circle_call_deps (runtime : call_runtime) ~exec ~save ~commit ~log_ok :
    circle_call_deps =
  {
    with_debited_fee = runtime.with_debited_fee;
    make_ctx = runtime.make_ctx;
    balance = runtime.balance;
    apply_value_effect = runtime.apply_value_effect;
    log_failed = runtime.log_failed;
    reject_after_fee = runtime.reject_after_fee;
    reject = runtime.reject;
    exec;
    save;
    commit;
    commit_effects = runtime.commit_effects;
    log_ok;
    confirm = runtime.confirm;
  }

let make_program_call_deps (runtime : call_runtime) ~exec ~save ~log_ok :
    program_call_deps =
  {
    with_debited_fee = runtime.with_debited_fee;
    make_ctx = runtime.make_ctx;
    balance = runtime.balance;
    apply_value_effect = runtime.apply_value_effect;
    log_failed = runtime.log_failed;
    reject_after_fee = runtime.reject_after_fee;
    reject = runtime.reject;
    exec;
    save;
    commit_effects = runtime.commit_effects;
    log_ok;
    confirm = runtime.confirm;
  }

let make_multi_exec_deps (runtime : call_runtime) ~route ~limit
    ~save_receipt_raw ~log_success ~log_failed ~reject_malformed ~now :
    multi_exec_deps =
  {
    with_debited_fee = runtime.with_debited_fee;
    make_ctx = runtime.make_ctx;
    balance = runtime.balance;
    apply_value_effect = runtime.apply_value_effect;
    route;
    limit;
    save_receipt_raw;
    commit_effects = runtime.commit_effects;
    log_success;
    log_failed;
    reject_malformed;
    reject_after_fee = runtime.reject_after_fee;
    confirm = runtime.confirm;
    now;
  }

let restore deps value program =
  deps.restore_value value;
  deps.restore_program program

let subcall_result (r : Program.exec_result) =
  match Program.exec_result_to_result r with
  | Ok value ->
    Ok {
      ProgramVM.return_value = value;
      effort_used = r.effort_used;
      events = r.events;
    }
  | Error e ->
    Error e

let make_program_ctx ?(program_bytes = false) ?(program_xcalls = false) ?archived_image ?(slots = false) ?(scalar_work = false) ?(wallet_keys = false) ?bytes (deps : (_, _) deps) =
  let fhe_memory = match deps.fhe_work with
    | _ when wallet_keys -> Some (Octra_vm.Fhe_memory.create ())
    | Octra_core.Rule_graph.Prior -> None
    | Octra_core.Rule_graph.Active -> Some (Octra_vm.Fhe_memory.create ()) in
  let rec ctx : ProgramVM.exec_ctx =
    {
      ProgramVM.default_ctx with
      archived_image;
      program_bytes;
      program_xcalls;
      get_balance = deps.get_balance;
      do_transfer = (fun from_addr to_addr amount ->
        deps.transfer ~from_addr ~to_addr ~amount);
      call_contract = (fun caller target method_name args scope ->
        let value = deps.snapshot_value () in
        let program = deps.snapshot_program () in
        let params = List.map (Receipt_view.nested_call_arg_json
          ~typed:(ctx.proof_exec = Octra_core.Rule_graph.Active)) args in
        let r =
          deps.execute_call
            ~ctx:{ctx with fhe_memory = scope.memory; byte_work = scope.bytes}
            ~depth:scope.depth
            ~limit:scope.limit
            ~target
            ~method_name
            ~params
            ~caller
            ~amount:Z.zero
        in
        if not r.success then
          restore deps value program;
        subcall_result r);
      deploy_contract = (fun deployer bytecode_raw nonce scope params ->
        let value = deps.snapshot_value () in
        let program = deps.snapshot_program () in
        match
          deps.deploy_internal
            ~ctx:{ctx with fhe_memory = scope.memory; byte_work = scope.bytes}
            ~depth:scope.depth
            ~limit:scope.limit
            ~params
            ~deployer
            ~bytecode_raw
            ~nonce
        with
        | Ok spawn ->
          Ok spawn
        | Error e ->
          restore deps value program;
          Error e);
      get_fhe_pubkey = deps.get_fhe_pubkey;
      wallet_keys;
      get_fhe_keypair = (fun _ -> None);
      allow_fhe_capability = (fun _ -> true);
      point_ops = deps.point_ops;
      math = deps.math;
      object_cost = deps.object_cost;
      int_work = deps.int_work;
      scalar_work;
      slots;
      fhe_work = deps.fhe_work;
      proof_exec = deps.proof_exec;
      proof_key = deps.proof_key;
      wasm_float = deps.wasm_float;
      fhe_memory;
      byte_work = bytes;
      current_epoch = deps.current_epoch;
      epoch_time_ms = deps.epoch_time_ms;
      tree_hash = deps.tree_hash;
      node_id = deps.node_id;
      tx_hash = deps.tx_hash;
    }
  in
  ctx

let live_fhe_pubkey ?(registered = false) store addr =
  match Octra_core.Exec_resource.await (Octra_core.Store_irmin.get_pvac_pubkey ~registered store addr) with
  | None -> None
  | Some blob -> Some (ProgramVM.Key_bytes blob)

let make_live_program_ctx ~rules ?spawn ?linked ?(slots = false) ?(scalar_work = false) ?checks (args : live_program_ctx_args) =
  let source_only = Option.fold ~none:false ~some:(fun graph ->
    Octra_core.Rule_graph.table_started graph ~epoch:(Int64.of_int args.current_epoch)) rules in
  let factory = Program_child.key rules ~epoch:args.current_epoch in
  let child_call address ordinary checked =
    match rules with
    | Some graph when source_only ->
      (match Octra_core.Tx_envelope.program_image graph ~epoch:args.current_epoch address, factory with
       | Error why, _ -> Lwt.return_error why
       | Ok Active, _ -> Lwt.return_ok ordinary
       | Ok Prior, None -> Lwt.return_ok checked
       | Ok Prior, Some key ->
         let open Lwt.Syntax in
         let+ created = Program_child.created ~key ~journal:args.program_journal args.store address in
         Ok (if created then ordinary else checked))
    | _ -> Lwt.return_ok ordinary in
  let create key = Program_child.spawn ~key ~trusted:(Program_trust.keys args.trusted_program_keys)
    ~journal:args.program_journal in
  let bytes = match args.vm_bytes with
    | Octra_core.Rule_graph.Prior -> None
    | Octra_core.Rule_graph.Active ->
      Some (Octra_vm.Byte_work.create Octra_vm.Byte_work.consensus_limits) in
  let wallet_keys = Option.fold ~none:false
    ~some:(fun graph -> Octra_core.Wallet_material.vm_keys graph ~epoch:args.current_epoch) rules in
  let archived_image = Option.bind rules (fun graph ->
    Local_fault.rule (Octra_core.Rule_graph.archived_reader graph ~epoch:args.current_epoch)) in
  let program_bytes = Option.fold ~none:false ~some:(fun graph ->
    Local_fault.rule (Octra_core.Rule_graph.program_bytes graph ~epoch:args.current_epoch) = Active) rules in
  let program_xcalls = Option.fold ~none:false ~some:(fun graph ->
    Local_fault.rule (Octra_core.Rule_graph.program_xcalls graph ~epoch:args.current_epoch) = Active) rules in
  let ctx = make_program_ctx ~program_bytes ~program_xcalls ?archived_image ~slots ~scalar_work ~wallet_keys ?bytes
    {
      get_balance = Value_journal.effective args.value_journal;
      transfer = (fun ~from_addr ~to_addr ~amount ->
        Value_journal.transfer args.value_journal ~from_addr ~to_addr ~amount);
      snapshot_value = (fun () -> Value_journal.snapshot args.value_journal);
      restore_value = (fun snapshot ->
        Value_journal.restore args.value_journal snapshot);
      snapshot_program = (fun () ->
        Program_journal.snapshot args.program_journal);
      restore_program = (fun snapshot ->
        Program_journal.restore args.program_journal snapshot);
      execute_call = (fun ~ctx ~depth ~limit ~target ~method_name ~params ~caller
          ~amount ->
        match Program.run_s (child_call target Program.execute_call Program.checked_call) with
        | Error why -> Program.refused 0 why
        | Ok call -> call ~trusted:(Program_trust.keys args.trusted_program_keys)
            ~journal:args.program_journal ~ctx ~depth ?limit args.store target method_name params caller amount);
      deploy_internal = (fun ~ctx ~depth ~limit ~params ~deployer ~bytecode_raw
          ~nonce ->
        match factory with
        | Some key -> Program.run_s (create key ~ctx ~depth ~limit:(Option.value ~default:1_000_000 limit)
            ~params args.store ~deployer ~bytecode_raw ~nonce)
        | None when source_only -> Error "program child requires checked source"
        | None -> Program.deploy_internal
          ~trusted:(Program_trust.keys args.trusted_program_keys)
          ~journal:args.program_journal ~ctx ~depth ?limit
          ~params args.store ~deployer ~bytecode_raw ~nonce);
      get_fhe_pubkey = (if wallet_keys then (fun address ->
        Octra_core.Exec_resource.await (ProgramVM.stored_key args.store address)) else args.get_fhe_pubkey);
      math = args.math;
      fhe_work = args.fhe_work;
      proof_exec = args.proof_exec;
      proof_key = args.proof_key;
      wasm_float = args.wasm_float;
      point_ops =
        (match args.proof_mode with
         | Octra_core.Rule_graph.Prior -> false
         | Octra_core.Rule_graph.Active -> true);
      object_cost = args.object_cost;
      int_work =
        (match args.proof_mode with
         | Octra_core.Rule_graph.Prior -> Octra_vm.Int_work.Prior
         | Octra_core.Rule_graph.Active -> Octra_vm.Int_work.Active);
      current_epoch = args.current_epoch;
      epoch_time_ms = args.epoch_time_ms;
      tree_hash = args.tree_hash;
      node_id = args.node_id;
      tx_hash = args.tx_hash;
    }
  in
  let protect (scope : ProgramVM.call_scope) action price =
    let active = args.proof_exec = Octra_core.Rule_graph.Active in
    let limit = Option.value ~default:1_000_000 scope.limit in
    let work = if active then Z.add
      (Program_journal.snapshot_effort args.program_journal)
      (Value_journal.snapshot_effort args.value_journal)
    else Z.zero in
    match Octra_vm.Cost.charge_z ~used:0 ~cost:work ~limit:(if active then limit else max_int) with
    | None -> Lwt.return (Error "call journal effort exceeds limit")
    | Some spent ->
    let scope = if active then {scope with limit = Some (limit - spent)} else scope in
    let value = Value_journal.snapshot args.value_journal in
    let program = Program_journal.snapshot args.program_journal in
    let saved = if args.proof_exec = Octra_core.Rule_graph.Active &&
        Octra_core.Store_irmin.batch_open args.store then
      match Octra_core.Store_irmin.save_batch args.store with
      | Ok saved -> Some saved
      | Error error -> failwith error
    else None in
    let restore () =
      Value_journal.restore args.value_journal value;
      Program_journal.restore args.program_journal program;
      match saved with
      | None -> ()
      | Some saved ->
        match Octra_core.Store_irmin.restore_batch args.store saved with
        | Ok () -> ()
        | Error error -> failwith error
    in
    Octra_core.Exec_resource.catch (fun () ->
      let ( let* ) = Octra_core.Exec_resource.bind in
      let* result = action scope in
      let result = if active then price ~spent ~limit result else result in
      if Result.is_error result then restore ();
      Lwt.return result)
      (fun error -> restore (); Lwt.fail error)
  in
  let base = {ctx with checks} in
  let rec ctx : ProgramVM.exec_ctx = { base with
    call_async = (fun caller target method_name values scope ->
      protect scope (fun scope ->
        let ( let* ) = Octra_core.Exec_resource.bind in
        let scoped = { ctx with
          fhe_memory = scope.memory;
          byte_work = scope.bytes;
          node_id = if args.proof_exec = Octra_core.Rule_graph.Active
            then target else ctx.node_id;
        } in
        let* circle = if args.proof_exec = Octra_core.Rule_graph.Active then
          Octra_core.Store_irmin.get_circle_info args.store target
        else Lwt.return_none in
        let params = List.map (Receipt_view.nested_call_arg_json
          ~typed:(ctx.proof_exec = Octra_core.Rule_graph.Active)) values in
        match circle with
        | Some _ when not (Octra_core.Store_irmin.batch_open args.store) ->
          Lwt.return (Error "circle call requires store batch")
        | Some info ->
          let* enabled = Octra_core.Circle_deploy.calls_enabled args.store info in
          if not enabled then Lwt.return (Error "circle code update required") else
          let* result = Circle_exec.execute_call ?rules
            ~inspect_mode:args.vm_bytes
            ~trusted:(Program_trust.keys args.trusted_program_keys)
            ~journal:args.program_journal ~ctx:scoped
            ~depth:scope.depth ?limit:scope.limit
            ~hfhe_strict:(args.proof_mode = Octra_core.Rule_graph.Active)
            ~update_policy:true
            ~manifest_profile:Octra_core.Circle_wasm_host.Manifest
            args.store target method_name params caller Z.zero in
          begin match subcall_result result.receipt with
          | Error _ as error -> Lwt.return error
          | Ok receipt ->
            let* committed = Circle_exec.commit_call_result
              ~at:(Option.map (fun graph -> graph, Int64.of_int args.current_epoch) rules)
              ~inspect_mode:args.vm_bytes
              ~deployment_profile:Octra_core.Circle_wasm_host.Manifest
              ~table_mode:args.proof_key
              ~proof_mode:args.proof_mode ~float_mode:args.wasm_float
              args.store target result in
            Lwt.return (Result.map (fun () -> receipt) committed)
          end
        | None ->
          let* picked = child_call target Program.execute_call_async Program.checked_call_async in
          match picked with
          | Error why -> Lwt.return_error why
          | Ok call ->
            let* result = call ~trusted:(Program_trust.keys args.trusted_program_keys)
              ~journal:args.program_journal ~ctx:scoped ~depth:scope.depth ?limit:scope.limit
              args.store target method_name params caller Z.zero in
            Lwt.return (subcall_result result)) (fun ~spent ~limit result -> Result.bind result (fun
          (result : ProgramVM.subcall_result) ->
          match Octra_vm.Cost.charge ~used:spent ~cost:result.effort_used ~limit with
          | None -> Error "call effort exceeds limit"
          | Some effort_used -> Ok {result with effort_used})));
    deploy_async = (fun deployer bytecode_raw nonce scope params ->
      protect scope (fun scope -> match spawn, factory with
      | Some checked, key when key = None || Program_spawn.selects checked ~depth:scope.depth ~deployer ~bytecode_raw -> Program_spawn.execute checked
        ~journal:args.program_journal
        ~ctx:{ctx with fhe_memory = scope.memory; byte_work = scope.bytes}
        ~depth:scope.depth ~limit:(Option.value ~default:1_000_000 scope.limit)
        ~params args.store ~deployer ~bytecode_raw ~nonce
      | _, Some key -> create key ~ctx:{ctx with fhe_memory = scope.memory; byte_work = scope.bytes}
        ~depth:scope.depth ~limit:(Option.value ~default:1_000_000 scope.limit)
        ~params args.store ~deployer ~bytecode_raw ~nonce
      | _, None when source_only -> Lwt.return_error "program child requires checked source"
      | _, None -> Program.deploy_inner_async
        ~trusted:(Program_trust.keys args.trusted_program_keys)
        ~journal:args.program_journal
        ~ctx:{ ctx with fhe_memory = scope.memory; byte_work = scope.bytes }
        ~depth:scope.depth ?limit:scope.limit ~params args.store
        ~deployer ~bytecode_raw ~nonce) (fun ~spent ~limit result -> Result.bind result (fun
          (result : ProgramVM.spawn_result) ->
          match Octra_vm.Cost.charge ~used:spent ~cost:result.effort_used ~limit with
          | None -> Error "spawn effort exceeds limit"
          | Some effort_used -> Ok {result with effort_used})));
  } in
  let ctx = {ctx with epoch_time_ms = args.epoch_time_ms} in
  match linked with
  | None -> ctx
  | Some (caller, link) -> Program_link.context link ~caller ~store:args.store ~journal:args.program_journal ctx

let make_live_value_effects (args : live_value_effect_args) =
  let tx = Tx_effects.create ~ledger:args.ledger ~store:args.store in
  let value_journal = Tx_effects.value tx in
  let program_journal = Tx_effects.program tx in
  let discard () = Tx_effects.discard tx in
  {
    value_journal;
    program_journal;
    balance = Tx_effects.balance tx;
    ensure_account = (fun address ->
      match Tx_effects.ensure_account tx address with
      | Ok () -> ()
      | Error error -> raise (Tx_effects.Commit_failed error));
    discard;
    discard_fee = (fun fee ->
      discard ();
      args.add_fee fee);
    commit = (fun () -> Tx_effects.commit_exn tx);
    apply = (fun effect -> ignore (Tx_effects.apply tx effect));
  }

let direct_exec_spec_of_tx ~domain ~reject_domain ~balance (tx : Transaction.t) =
  {
    Direct_exec.domain;
    reject_domain;
    method_name = tx.encrypted_data;
    params_json = tx.message;
    from_addr = tx.from;
    target = tx.to_;
    amount = tx.amount;
    balance;
    ou = tx.ou;
  }

let run_direct_exec spec ~fee ~target ~apply_value_effect ~log_failed
    ~reject_after_fee ~reject ~exec ~receipt ~save ~ok =
  Direct_exec.run spec {
    Direct_exec.apply = apply_value_effect;
    exec;
    receipt;
    save;
    ok;
    fail = (fun meta call error ->
      log_failed meta target call.method_name error;
      reject_after_fee fee meta.failure_type error);
    reject;
    crash = (fun meta error ->
      if Local_fault.mem error then Lwt.fail error
      else reject_after_fee fee meta.exception_type (Printexc.to_string error));
  }

let run_direct_call (deps : 'result direct_call_deps) ~domain ~reject_domain
    (tx : Transaction.t) =
  let fee = tx.ou in
  deps.with_debited_fee fee (fun () ->
    let tx_hash = Transaction.hash tx in
    let ctx = deps.make_ctx tx_hash in
    run_direct_exec
      (direct_exec_spec_of_tx
         ~domain
         ~reject_domain
         ~balance:(deps.balance tx.from)
         tx)
      ~fee
      ~target:tx.to_
      ~apply_value_effect:deps.apply_value_effect
      ~log_failed:deps.log_failed
      ~reject_after_fee:deps.reject_after_fee
      ~reject:deps.reject
      ~exec:(Octra_core.Exec_resource.protect (deps.exec ~ctx))
      ~receipt:deps.receipt_of_result
      ~save:(fun call result -> deps.save ~tx_hash call result)
      ~ok:deps.ok)

let run_circle_call_tx (deps : circle_call_deps) tx =
  run_direct_call
    {
      with_debited_fee = deps.with_debited_fee;
      make_ctx = deps.make_ctx;
      balance = deps.balance;
      apply_value_effect = deps.apply_value_effect;
      log_failed = deps.log_failed;
      reject_after_fee = deps.reject_after_fee;
      reject = deps.reject;
      exec = deps.exec;
      receipt_of_result = (fun result -> result.Circle_exec.receipt);
      save = deps.save;
      ok = (fun meta call result ->
        let ( let* ) = Octra_core.Exec_resource.bind in
        let* commit_result = deps.commit result in
        match commit_result with
        | Ok _ ->
          deps.commit_effects ();
          deps.log_ok meta call result;
          deps.confirm ()
        | Error e ->
          deps.reject_after_fee tx.Transaction.ou "circle_call_commit_failed" e);
    }
    ~domain:Receipt_view.Circle_call
    ~reject_domain:Call_plan.Circle_exec
    tx

let run_program_call_tx (deps : program_call_deps) tx =
  run_direct_call
    {
      with_debited_fee = deps.with_debited_fee;
      make_ctx = deps.make_ctx;
      balance = deps.balance;
      apply_value_effect = deps.apply_value_effect;
      log_failed = deps.log_failed;
      reject_after_fee = deps.reject_after_fee;
      reject = deps.reject;
      exec = deps.exec;
      receipt_of_result = (fun receipt -> receipt);
      save = deps.save;
      ok = (fun meta call receipt ->
        deps.commit_effects ();
        deps.log_ok meta call receipt;
        deps.confirm ());
    }
    ~domain:Receipt_view.Program_call
    ~reject_domain:Call_plan.Program_exec
    tx

let run_program_source_tx ~slots ~scalar_work ~metered (runtime : call_runtime) ~program_journal ~store
    (tx : Transaction.t) =
  let open Lwt.Syntax in
  let reject reason = runtime.reject_after_fee tx.ou "program_source_rejected" reason in
  match Program_upgrade.source_request tx with
  | Error reason -> reject reason
  | Ok (_, sources) when Z.lt tx.ou (Program_record.source_fee sources) ->
    reject "program source fee below byte cost"
  | Ok (_, sources) when scalar_work && not (Option.fold ~none:false
      ~some:(fun cost -> Z.leq cost tx.ou) (Program_record.work_fee sources ~encoded_bytes:0)) ->
    reject "program source work refused"
  | Ok (expected, sources) ->
    let* meta = Octra_core.Store_irmin.get_program_meta store tx.to_ in
    begin match meta with
    | None -> reject "program not found"
    | Some meta when meta.owner <> tx.from -> reject "only the program owner can publish source"
    | Some meta when meta.code_hash <> expected -> reject "program source code hash mismatch"
    | Some meta ->
      let* stored = Octra_core.Store_irmin.read store ["contracts"; tx.to_; "bytecode"] in
      begin match stored with
      | None -> Lwt.fail (Octra_core.Exec_resource.Unavailable Host)
      | Some encoded when scalar_work && not (Option.fold ~none:false
          ~some:(fun cost -> Z.leq cost tx.ou)
          (Program_record.work_fee sources ~encoded_bytes:(String.length encoded))) ->
        reject "program source work refused"
      | Some encoded ->
        let* checked = Octra_core.Exec_resource.detach (fun () ->
          match Base64.decode encoded with
          | Error _ -> raise (Octra_core.Exec_resource.Unavailable Host)
          | Ok stored when Base64.encode_exn stored <> encoded
              || Digestif.SHA256.(digest_string stored |> to_hex) <> meta.code_hash ->
            raise (Octra_core.Exec_resource.Unavailable Host)
          | Ok stored ->
            Program_record.verify ~slots ~metered sources ~exact:(meta.check = "source") ~stored) () in
        begin match checked with
        | Error reason -> reject reason
        | Ok record ->
          begin match Program_record.check record with
          | Error reason -> reject reason
          | Ok () when Z.lt tx.ou (Program_record.fee record) ->
            reject "program source fee below byte cost"
          | Ok () ->
            Program_journal.add_record program_journal tx.to_ record;
            runtime.commit_effects ();
            runtime.confirm ()
          end
        end
      end
    end

let run_program_upgrade_tx ~slots ~from_opening ?(scalar_work = false) ?(metered = false) ?(records = Octra_core.Rule_graph.Prior)
    (runtime : call_runtime) ~trusted_program_keys
    ~program_journal ~store (tx : Transaction.t) =
  runtime.with_debited_fee tx.ou (fun () ->
    if records = Octra_core.Rule_graph.Active && Program_upgrade.is_source tx then
      run_program_source_tx ~slots ~scalar_work ~metered runtime ~program_journal ~store tx
    else if from_opening tx.to_ then
      runtime.reject_after_fee tx.ou "program_upgrade_rejected" Octra_core.Program_message.stopped
    else if scalar_work then
      runtime.reject_after_fee tx.ou "program_upgrade_rejected" "ProgramUpgrade is required"
    else
    match Program_upgrade.parse tx with
    | Error error ->
      runtime.reject_after_fee tx.ou "program_upgrade_rejected" error
    | Ok payload ->
      begin
        match
          Program.upgrade
            ~journal:program_journal
            ~trusted:(Program_trust.keys trusted_program_keys)
            ~ctx:(runtime.make_ctx (Transaction.hash tx))
            store
            ~address:tx.to_
            ~caller:tx.from
            ~expected_code_hash:payload.expected_code_hash
            ~bytecode_raw:payload.bytecode_raw
        with
        | Error error ->
          runtime.reject_after_fee tx.ou "program_upgrade_rejected" error
        | Ok result ->
          runtime.commit_effects ();
          Octra_log.info
            "program"
            "event = program_upgraded addr = %s old = %s new = %s"
            tx.to_
            result.old_code_hash
            result.new_code_hash;
          runtime.confirm ()
      end)

let run_legacy_deploy ~trusted_program_keys ~point_ops ~fee ~balance
    ~bytecode_b64_opt ~deployer ~nonce
    ~target ~message ~handle_reject ~with_debited_fee ~reject_after_fee
    ~deploy_and_save ~ensure_account ~commit_effects ~log_deployed
    ~log_constructor_failed ~confirm =
  match Call_plan.plan_deploy_fee ~balance ~fee with
  | Call_plan.Deploy_fee_rejected reject ->
    handle_reject reject
  | Call_plan.Deploy_fee_ready ->
    with_debited_fee fee (fun () ->
      match
        Call_plan.plan_deploy_input_with_keys
          ~trusted:(Program_trust.keys trusted_program_keys)
          ~point_ops
          ~bytecode_b64_opt
          ~deployer
          ~nonce
          ~target
      with
      | Call_plan.Deploy_input_rejected reject ->
        handle_reject reject
      | Call_plan.Deploy_input_exception err ->
        reject_after_fee fee "contract_deploy_failed" err
      | Call_plan.Deploy_input_ready deploy ->
        let params = Call_plan.parse_deploy_params message in
        let ( let* ) = Octra_core.Exec_resource.bind in
        let* result =
          deploy_and_save
            ~params
            ~bytecode:deploy.bytecode
            ~bytecode_raw:deploy.bytecode_raw
        in
        if result.receipt.success then begin
          ensure_account result.program_addr;
          commit_effects ();
          log_deployed result.program_addr result.receipt.effort_used;
          confirm ()
        end else
          let err =
            Receipt_view.constructor_revert_message
              result.receipt.events
              result.receipt.error
          in
          log_constructor_failed result.program_addr err;
          reject_after_fee fee "constructor_failed" err)

let run_deploy_tx ~trusted_program_keys ~point_ops ~balance (tx : Transaction.t)
    ~handle_reject
    ~with_debited_fee ~reject_after_fee ~deploy_and_save ~ensure_account
    ~commit_effects ~log_deployed ~log_constructor_failed ~confirm =
  run_legacy_deploy
    ~trusted_program_keys
    ~point_ops
    ~fee:tx.ou
    ~balance
    ~bytecode_b64_opt:tx.encrypted_data
    ~deployer:tx.from
    ~nonce:tx.nonce
    ~target:tx.to_
    ~message:tx.message
    ~handle_reject
    ~with_debited_fee
    ~reject_after_fee
    ~deploy_and_save
    ~ensure_account
    ~commit_effects
    ~log_deployed
    ~log_constructor_failed
    ~confirm

let run_deploy_tx_runtime ~trusted_program_keys ~point_ops
    (runtime : call_runtime) ~balance tx ~deploy_and_save
    ~ensure_account =
  run_deploy_tx
    ~trusted_program_keys
    ~point_ops
    ~balance
    tx
    ~handle_reject:runtime.handle_deploy_reject
    ~with_debited_fee:runtime.with_debited_fee
    ~reject_after_fee:runtime.reject_after_fee
    ~deploy_and_save
    ~ensure_account
    ~commit_effects:runtime.commit_effects
    ~log_deployed:runtime.log_deployed
    ~log_constructor_failed:runtime.log_constructor_failed
    ~confirm:runtime.confirm

let run_program_deploy_tx (deps : vm_tx_deps) tx =
  let runtime = deps.runtime in
  match Call_plan.plan_deploy_fee
    ~balance:(deps.deploy_balance tx)
    ~fee:tx.Transaction.ou with
  | Call_plan.Deploy_fee_rejected reject ->
    runtime.handle_deploy_reject reject
  | Call_plan.Deploy_fee_ready ->
    runtime.with_debited_fee tx.ou (fun () ->
      let ( let* ) = Octra_core.Exec_resource.bind in
      let* prepared = deps.program_prepare tx in
      match prepared with
      | Error reason ->
        runtime.reject_after_fee tx.ou "program_deploy_rejected" reason
      | Ok (package, spent) ->
        let expected =
          Program.addr_from_code package.envelope tx.from tx.nonce
        in
        if not (String.equal expected tx.to_) then
          runtime.reject_after_fee
            tx.ou
            "program_address_mismatch"
            "Program address does not match source package"
        else match deps.program_record tx package with
        | Error reason -> runtime.reject_after_fee tx.ou "program_source_rejected" reason
        | Ok () ->
          let params = Call_plan.parse_deploy_params tx.message in
          let* result =
            Octra_core.Exec_resource.protect (fun () ->
              deps.deploy_and_save
                tx
                ~spent
                ~admitted:(Some package.program)
                ~params
                ~bytecode:(Code_check.code package.program)
                ~bytecode_raw:package.envelope) ()
          in
          if result.receipt.success then begin
            deps.ensure_account result.program_addr;
            runtime.commit_effects ();
            runtime.log_deployed
              result.program_addr
              result.receipt.effort_used;
            runtime.confirm ()
          end else
            let reason =
              Receipt_view.constructor_revert_message
                result.receipt.events
                result.receipt.error
            in
            runtime.log_constructor_failed result.program_addr reason;
            runtime.reject_after_fee tx.ou "constructor_failed" reason)

let deployment_spent active (tx : Transaction.t) =
  if not active || not (Transaction.compiles_program tx.op_type) then 0
  else match Option.bind tx.encrypted_data Program_package.scalar_cost with
    | Some cost when Z.fits_int cost -> Z.to_int cost
    | _ -> max_int

let prepare_deployment ~rules ~epoch ~store ~journal ~scalar ~limit ~ordinary (tx : Transaction.t) =
  let prior () = Lwt.map (Result.map (fun package -> package, deployment_spent scalar tx)) (ordinary ()) in
  match rules, tx.encrypted_data with
  | Some graph, Some encoded when Program_link_input.json_payload encoded ->
    (match Local_fault.rule (Octra_core.Rule_graph.program_xcalls graph ~epoch) with
     | Prior -> prior ()
     | Active ->
       Lwt.return (Result.map (fun (checked : Program_link_input.checked) -> checked.package, Z.to_int checked.spent)
         (Program_link_input.check_signed ~upgrade:(tx.op_type = Transaction.ProgramUpgrade)
            ~rules:graph ~epoch ~store ~journal ~scalar ~limit:(Z.of_int limit) tx)))
  | _ -> prior ()

let prepare_program_package ?capacity ?rate ?(slots = false) ?(scalar_work = false) ?(metered = false)
    ?(preview = Octra_core.Rule_graph.Prior)
    ?(proof_exec = Octra_core.Rule_graph.Prior)
    ?(records = Octra_core.Rule_graph.Prior)
    ~overlap ~program_mode ~point_ops (tx : Transaction.t) =
  match tx.encrypted_data with
  | None -> Lwt.return_error "Program package missing"
  | Some encoded ->
    if scalar_work && not (Program_package.scalar_check
      ~limit:(Z.of_int (Program_work.deployment_limit ?capacity ?rate true tx)) encoded) then
      Lwt.return_error "Program compilation work exceeds limit" else
    let compiler = Program_package.compiler_mode ~preview program_mode in
    let loops = proof_exec = Octra_core.Rule_graph.Active in
    let consts = records = Octra_core.Rule_graph.Active in
    let admit =
      if overlap && compiler = Program_package.Source then
        Program_package.admit_transition ~slots ~metered ~point_ops ~loops ~consts
      else Program_package.admit_base64 ~slots ~metered ~compiler ~point_ops ~loops ~consts
    in
    Octra_core.Exec_resource.detach
      (fun () ->
        match admit encoded with
        | Ok package when consts && not loops && not (Program_record.scope_matches
            (Program_record.scope_check ~metered ~main:package.main ~files:package.sources)
            package.result.bytecode) -> Error "program source scope differs"
        | Ok package -> Ok package
        | Error error -> Error (Program_package.error_message error))
      ()

let run_multi_exec (deps : multi_exec_deps) ~max_calls ~epoch ~tx_hash
    ~from_addr ~message ~fee =
  match Program_input.calls ~scalar_work:(lazy (deps.make_ctx tx_hash).scalar_work) ~max_calls message with
  | Error err ->
    deps.reject_malformed err
  | Ok calls ->
    deps.with_debited_fee fee (fun () ->
      let ctx = deps.make_ctx tx_hash in
      let receipt_json (trace : Receipt_view.multi_exec_trace) success error =
        Receipt_view.multi_exec_receipt_json
          ~checks:(Option.bind ctx.checks Check_meter.counted)
          ~epoch
          ~now:(deps.now ())
          ~effort:trace.effort
          ~calls:trace.calls
          ~events:trace.events
          ~success
          ~error
      in
      let refuse trace err =
        deps.save_receipt_raw ~tx_hash ~json:(receipt_json trace false (Some err));
        deps.log_failed err;
        deps.reject_after_fee fee "multi_exec_failed" err
      in
      let rec routes index = function
        | [] -> Ok []
        | (call : Call_plan.call) :: rest ->
          match deps.route ~ctx call.target with
          | Error why -> Error (Printf.sprintf "call %d failed: %s" index why)
          | Ok runner -> Result.map (List.cons runner) (routes (index + 1) rest)
      in
      Octra_core.Exec_resource.catch (fun () ->
        match routes 0 calls with
        | Error err -> refuse Receipt_view.empty_multi_exec_trace err
        | Ok runners ->
        let ( let* ) = Octra_core.Exec_resource.bind in
        let* result =
          Multi_exec.run_async
            ~from_addr
            ~calls
            ~effort_limit:(deps.limit ctx)
            ~balance:deps.balance
            ~exec:(fun step ->
              deps.apply_value_effect step.value_effect;
              let call = step.call in
              List.nth runners step.index
                ~limit:(step.remaining_effort - Option.fold ~none:0 ~some:Check_meter.cut ctx.checks)
                ~method_name:call.method_name
                ~params:call.params
                ~caller:from_addr
                ~amount:call.amount)
        in
        match Option.bind ctx.checks Check_meter.refusal, result.outcome with
        | Some reason, _ -> refuse result.trace reason
        | None, Ok () ->
          deps.save_receipt_raw ~tx_hash ~json:(receipt_json result.trace true None);
          deps.commit_effects ();
          deps.log_success ~calls:(List.length calls) ~effort:result.trace.effort;
          deps.confirm ()
        | None, Error err -> refuse result.trace err
      ) (fun error ->
        if Local_fault.mem error then Lwt.fail error
        else deps.reject_after_fee fee "multi_exec_exception" (Printexc.to_string error)))

let run_multi_exec_tx deps ~max_calls ~epoch (tx : Transaction.t) =
  run_multi_exec
    deps
    ~max_calls
    ~epoch
    ~tx_hash:(Transaction.hash tx)
    ~from_addr:tx.from
    ~message:tx.message
    ~fee:tx.ou

let handle_deploy_reject ~(reject : tx_reject) r =
  reject
    ~consume_nonce:r.Call_plan.deploy_consume_nonce
    ~notify_reason:r.deploy_notify_reason
    r.deploy_error_type
    r.deploy_log_reason

let handle_direct_exec_reject ~discard ~(reject : tx_reject) r =
  if r.Call_plan.discard_effects then
    discard ();
  reject
    ~consume_nonce:r.consume_nonce
    ~notify_reason:r.notify_reason
    r.error_type
    r.log_reason

let with_debited_fee ~debit ~reject tx fee on_ok =
  match debit tx.Transaction.from fee tx.nonce with
  | Error err ->
    reject "insufficient_balance" err
  | Ok () ->
    on_ok ()

let reject_after_fee ~discard_fee ~(reject : tx_reject) fee error_type reason =
  discard_fee fee;
  reject ~consume_nonce:true ~persist_state:true error_type reason

let save_receipt (deps : receipt_deps) ?(program = false) ~tx_hash ~program_addr
    ~method_name receipt =
  let receipt_save = Receipt_view.receipt_save ~program receipt in
  deps.save
    ~tx_hash
    ~program_addr
    ~method_name
    ~success:receipt_save.success
    ~effort_used:receipt_save.effort_used
    ~events_json:receipt_save.events_json
    ~error:receipt_save.error
    ~epoch_id:(deps.epoch ())

let log_deployed addr effort =
  Log.info "program" "event = deployed addr = %s effort = %d" addr effort

let log_constructor_failed addr reason =
  Log.warn "program"
    "event = deploy_constructor_failed addr = %s reason = %s"
    addr reason

let log_multi_exec_success ~calls ~effort =
  Log.info "program" "event = multi_exec_ok calls = %d effort = %d"
    calls effort

let log_multi_exec_failed err =
  Log.warn "program" "event = multi_exec_failed err = %s" err

let program_log_scope meta =
  if String.equal meta.Receipt_view.scope "contract" then "program"
  else meta.Receipt_view.scope

let log_direct_call_ok meta target method_name effort =
  Log.info (program_log_scope meta)
    "event = call_ok %s = %s method = %s effort = %d"
    meta.target_key target method_name effort

let log_direct_call_failed meta target method_name error =
  Log.warn (program_log_scope meta)
    "event = call_failed %s = %s method = %s err = %s"
    meta.target_key target method_name error

let log_program_call_ok target meta call receipt =
  log_direct_call_ok meta target call.Call_plan.method_name receipt.Program.effort_used

let log_circle_call_ok target meta call call_result =
  log_direct_call_ok meta target call.Call_plan.method_name
    call_result.Circle_exec.receipt.Program.effort_used

let make_live_call_runtime (args : live_call_runtime_args) =
  {
    handle_deploy_reject = handle_deploy_reject ~reject:args.reject;
    with_debited_fee =
      with_debited_fee
        ~debit:args.debit
        ~reject:(fun tag reason -> args.reject tag reason)
        args.tx;
    make_ctx = args.make_ctx;
    balance = args.balance;
    apply_value_effect = args.apply_value_effect;
    log_failed = log_direct_call_failed;
    reject_after_fee =
      reject_after_fee
        ~discard_fee:args.discard_fee
        ~reject:args.reject;
    reject =
      handle_direct_exec_reject
        ~discard:args.discard_effects
        ~reject:args.reject;
    commit_effects = args.commit_effects;
    confirm = args.confirm;
    log_deployed;
    log_constructor_failed;
  }

let stage_program_record ~mode ~journal tx package =
  if mode = Octra_core.Rule_graph.Prior then Ok ()
  else
    let record = Program_record.of_package package in
    match Program_record.check record with
    | Error _ as error -> error
    | Ok () when Z.lt tx.Transaction.ou (Program_record.fee record) ->
      Error "program source fee below byte cost"
    | Ok () ->
      Program_journal.add_record journal tx.to_ record;
      Ok ()

let make_live_vm_tx_deps ~rules ~receipt_at ?capacity ?(source_create = fun () -> Octra_core.Rule_graph.Prior) ?spawn_ctx
    ?(metered = false) ?(inspect_mode = Octra_core.Rule_graph.Prior)
    ?(records = Octra_core.Rule_graph.Prior)
    (args : live_vm_tx_args) =
  let save_receipt ?(program = false) ~tx_hash ~program_addr ~method_name receipt =
    match receipt_at with
    | Some (epoch, now) ->
      let json = Receipt_view.direct_receipt_json ~program ~epoch ~now ~target:program_addr ~method_name receipt in
      Store_chaindata.save_receipt_raw args.chaindata ~tx_hash ~json
    | None ->
      save_receipt {save = Store_chaindata.save_receipt args.chaindata; epoch = args.receipt_epoch}
        ~program ~tx_hash ~program_addr ~method_name receipt
  in
  let limit = Program_work.deployment_limit ?capacity in
  let rate = Octra_core.Resource_lanes.Declared in
  {
    runtime = args.runtime;
    trusted_program_keys = args.trusted_program_keys;
    deploy_balance = (fun tx ->
      Option.map (fun acc -> acc.Ledger.balance)
        (Ledger.find_opt args.ledger tx.Transaction.from));
    deploy_and_save = (fun tx ~spent ~admitted ~params ~bytecode ~bytecode_raw ->
      let tx_hash = Transaction.hash tx in
      let ctx_for_tx = args.ctx_for_hash tx_hash in
      let ( let* ) = Octra_core.Exec_resource.bind in
      let* program_addr, receipt =
        Program.deploy_async
          ~spent
          ~limit:(limit ctx_for_tx.scalar_work tx)
          ~trusted:(Program_trust.keys args.trusted_program_keys)
          ?admitted
          ~journal:args.program_journal ~ctx:ctx_for_tx ~params
          args.store tx.from "CUSTOM" bytecode bytecode_raw tx.nonce
      in
      save_receipt ~program:(Option.is_some receipt_at && tx.op_type = Transaction.ProgramDeploy)
        ~tx_hash ~program_addr ~method_name:"constructor" receipt;
      Lwt.return { program_addr; receipt });
    program_prepare = (fun tx ->
      let ctx = args.ctx_for_hash (Transaction.hash tx) in
      prepare_deployment ~rules ~epoch:ctx.current_epoch ~store:args.store ~journal:args.program_journal
        ~scalar:ctx.scalar_work ~limit:(limit ctx.scalar_work tx) ~ordinary:(fun () -> prepare_program_package ?capacity ~slots:ctx.slots ~scalar_work:ctx.scalar_work
      ~metered
      ~records
      ~proof_exec:(args.ctx_for_hash (Transaction.hash tx)).proof_exec
      ~preview:args.preview
      ~overlap:args.program_overlap
      ~program_mode:args.program_mode
      ~point_ops:
        (match args.proof_mode with
         | Octra_core.Rule_graph.Prior -> false
         | Octra_core.Rule_graph.Active -> true) tx) tx);
    program_record = stage_program_record ~mode:records ~journal:args.program_journal;
    upgrade_state = (fun tx -> args.store, args.program_journal,
      limit (args.ctx_for_hash (Transaction.hash tx)).scalar_work tx);
    from_opening = Program_launch.from_opening rules ~epoch:args.epoch;
    ensure_account = args.ensure_account;
    circle_exec = (fun tx ~ctx call ->
      let ctx = { ctx with ProgramVM.node_id = tx.to_ } in
      Circle_exec.execute_call ?rules
        ~inspect_mode
        ~trusted:(Program_trust.keys args.trusted_program_keys)
        ~journal:args.program_journal
        ~ctx
        ~limit:(Octra_vm.Scalar_work.allowance ctx.scalar_work tx.ou call.effort_limit)
        ~hfhe_strict:(args.proof_mode = Octra_core.Rule_graph.Active)
        args.store tx.to_
        call.method_name call.params tx.from tx.amount);
    circle_save = (fun tx ~tx_hash call call_result ->
      save_receipt ~tx_hash ~program_addr:tx.to_
        ~method_name:call.method_name call_result.receipt);
    circle_commit = (fun tx call_result ->
      let ctx = args.ctx_for_hash (Transaction.hash tx) in
      Circle_exec.commit_call_result
        ~at:(Option.map (fun graph -> graph, Int64.of_int args.epoch) rules)
        ~inspect_mode
        ~proof_mode:args.proof_mode
        ~float_mode:ctx.wasm_float
        ~table_mode:ctx.proof_key
        args.store
        tx.to_
        call_result);
    circle_log_ok = (fun tx -> log_circle_call_ok tx.to_);
    program_exec = (fun tx ~ctx call ->
      Program_spawn.run ~table:rules ~historical:source_create ~metered ~rate ~ctx ~tx ~call
        ~rules:(fun () -> args.program_mode, records)
        ~make_ctx:(fun checked -> match spawn_ctx with
          | Some make -> make checked
          | None -> raise (Octra_core.Exec_resource.Unavailable Host))
        ~exec:(Program_spawn.call ~table:rules ~trust:args.trusted_program_keys ~journal:args.program_journal args.store tx ~method_name:call.method_name));
    program_save = (fun tx ~tx_hash call receipt ->
      save_receipt ~program:true ~tx_hash ~program_addr:tx.to_
        ~method_name:call.method_name receipt);
    program_log_ok = (fun tx -> log_program_call_ok tx.to_);
    multi_route = Program_spawn.route ~table:(Program_spawn.batch_table rate rules) ~trust:args.trusted_program_keys
      ~journal:args.program_journal args.store ~op:Transaction.LegacyCall;
    rate;
    save_receipt_raw = Store_chaindata.save_receipt_raw args.chaindata;
    reject_malformed = args.reject_malformed;
    max_multi_exec_calls = args.max_multi_exec_calls;
    proof_mode = args.proof_mode;
    math = args.math;
    epoch = (match receipt_at with Some (epoch, _) -> epoch | None -> args.epoch);
    now = (match receipt_at with Some (_, now) -> (fun () -> now) | None -> args.now);
  }

let run_package_upgrade (deps : vm_tx_deps) (tx : Transaction.t) =
  let ( let* ) = Octra_core.Exec_resource.bind in
  let runtime = deps.runtime in
  let reject = runtime.reject_after_fee tx.ou "program_upgrade_rejected" in
  let ctx = runtime.make_ctx (Transaction.hash tx) in
  if not ctx.scalar_work then deps.reject_malformed "ProgramUpgrade is not active"
  else runtime.with_debited_fee tx.ou (fun () ->
    if deps.from_opening tx.to_ then reject Octra_core.Program_message.stopped
    else if not (Z.equal tx.amount Z.zero) then reject "program upgrade value must be zero"
    else match Option.to_result ~none:"program upgrade payload missing" tx.message
        |> Fun.flip Result.bind Octra_core.Program_message.expected with
    | Error reason -> reject reason
    | Ok expected_code_hash ->
      let store, journal, limit = deps.upgrade_state tx in
      let address = tx.to_ and caller = tx.from in
      match Program.upgrade_owner ~journal store ~address ~caller ~expected_code_hash with
      | Error reason -> reject reason
      | Ok _ ->
        let* prepared = deps.program_prepare tx in
        match prepared with
        | Error reason -> reject reason
        | Ok (package, spent) ->
          let raw = package.envelope in
          if spent < 0 || spent > limit ||
              Program.creation_work ctx.scalar_work (limit - spent) raw [] = None then
            reject "program upgrade work refused"
          else match Program.upgrade ~journal ~admitted:package ~ctx store ~address ~caller
              ~expected_code_hash ~bytecode_raw:raw with
          | Error reason -> reject reason
          | Ok _ ->
            match deps.program_record tx package with
            | Error reason -> reject reason
            | Ok () -> runtime.commit_effects (); runtime.confirm ())

let run_vm_tx (deps : vm_tx_deps) tx =
  match tx.Transaction.op_type with
  | Transaction.LegacyDeploy when
      (deps.runtime.make_ctx (Transaction.hash tx)).scalar_work ->
    deps.runtime.with_debited_fee tx.ou (fun () ->
      deps.runtime.reject_after_fee tx.ou "program_profile_required"
        "ProgramDeploy is required for new programs")
  | Transaction.ProgramDeploy ->
    run_program_deploy_tx deps tx
  | Transaction.ProgramUpgrade -> run_package_upgrade deps tx
  | Transaction.LegacyDeploy ->
    run_deploy_tx_runtime
      ~trusted_program_keys:deps.trusted_program_keys
      ~point_ops:
        (match deps.proof_mode with
         | Octra_core.Rule_graph.Prior -> false
         | Octra_core.Rule_graph.Active -> true)
      deps.runtime
      ~balance:(deps.deploy_balance tx)
      tx
      ~deploy_and_save:(fun ~params ~bytecode ~bytecode_raw ->
        deps.deploy_and_save
          tx
          ~spent:0
          ~admitted:None
          ~params
          ~bytecode
          ~bytecode_raw)
      ~ensure_account:deps.ensure_account
  | Transaction.CircleCall ->
    run_circle_call_tx
      (make_circle_call_deps
         deps.runtime
         ~exec:(deps.circle_exec tx)
         ~save:(deps.circle_save tx)
         ~commit:(deps.circle_commit tx)
         ~log_ok:(deps.circle_log_ok tx))
      tx
  | Transaction.LegacyCall | Transaction.ProgramExec ->
    run_program_call_tx
      (make_program_call_deps
         deps.runtime
         ~exec:(deps.program_exec tx)
         ~save:(deps.program_save tx)
         ~log_ok:(deps.program_log_ok tx))
      tx
  | Transaction.MultiExec ->
    run_multi_exec_tx
      (make_multi_exec_deps
         deps.runtime
         ~route:deps.multi_route
         ~limit:(fun ctx -> Program_spawn.limit ~rate:deps.rate ~ctx tx)
         ~save_receipt_raw:deps.save_receipt_raw
         ~log_success:log_multi_exec_success
         ~log_failed:log_multi_exec_failed
         ~reject_malformed:deps.reject_malformed
         ~now:deps.now)
      ~max_calls:deps.max_multi_exec_calls
      ~epoch:deps.epoch
      tx
  | _ ->
    deps.reject_malformed "invalid vm operation"

let max_multi_exec_calls ~env =
  Startup_runtime_limits.multi_exec_max {
    int_value = (fun name default ->
      match env name with
      | Some raw -> (try int_of_string raw with _ -> default)
      | None -> default);
    opt = env;
  }

let make_live_sender_vm_tx_deps ~rules ~receipt_at ?capacity ?(source_create = fun () -> Octra_core.Rule_graph.Prior)
    ?(slots = false) ?(scalar_work = false) (args : live_sender_vm_tx_args) =
  let context ?spawn tx_hash =
    make_live_program_ctx ~rules ?spawn ~slots ~scalar_work
      {
        value_journal = args.value_journal;
        program_journal = args.program_journal;
        trusted_program_keys = args.trusted_program_keys;
        store = args.store;
        get_fhe_pubkey = live_fhe_pubkey ~registered:args.program_inputs args.store;
        proof_mode = args.proof_mode;
        fhe_work = args.fhe_work;
        proof_exec = args.proof_exec;
        proof_key = args.proof_key;
        vm_bytes = args.vm_bytes;
        wasm_float = args.wasm_float;
        math = args.math;
        object_cost = args.object_cost;
        current_epoch = args.current_epoch ();
        epoch_time_ms = args.epoch_time_ms;
        tree_hash = args.pre_state_hash;
        node_id = args.node_id;
        tx_hash;
      }
  in
  let ctx_for_hash = context ?spawn:None in
  let runtime =
    make_live_call_runtime {
      reject = args.reject;
      debit = Ledger.debit args.ledger;
      tx = args.tx;
      make_ctx = ctx_for_hash;
      balance = args.balance;
      apply_value_effect = args.apply_value_effect;
      discard_effects = args.discard_effects;
      discard_fee = args.discard_fee;
      commit_effects = args.commit_effects;
      confirm = args.confirm;
    }
  in
  make_live_vm_tx_deps ~rules ~receipt_at ?capacity ~source_create
    ~spawn_ctx:(fun spawn -> context ~spawn (Transaction.hash args.tx))
    ~metered:args.program_inputs ~inspect_mode:args.vm_bytes ~records:args.program_records {
    runtime;
    trusted_program_keys = args.trusted_program_keys;
    program_journal = args.program_journal;
    ledger = args.ledger;
    store = args.store;
    chaindata = args.chaindata;
    receipt_epoch = args.current_epoch;
    ctx_for_hash;
    ensure_account = args.ensure_account;
    reject_malformed = (fun reason ->
      args.reject "malformed_transaction" reason);
    max_multi_exec_calls = max_multi_exec_calls ~env:Sys.getenv_opt;
    proof_mode = args.proof_mode;
    program_mode = args.program_mode;
    preview = args.fhe_work;
    program_overlap = args.program_overlap;
    math = args.math;
    epoch = args.current_epoch ();
    now = Unix.gettimeofday;
  }