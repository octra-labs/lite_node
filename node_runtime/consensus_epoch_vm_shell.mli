(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Program = Octra_vm.Program
module ProgramVM = Octra_vm.Program_vm
module Call_plan = Octra_vm.Call_plan
module Direct_exec = Octra_vm.Direct_exec
module Multi_exec = Octra_vm.Multi_exec
module Receipt_view = Octra_vm.Receipt_view
module Transaction = Octra_core.Transaction
module Circle_exec = Octra_circle_runtime.Circle_exec
module Program_journal = Octra_vm.Program_journal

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
  trusted_program_keys : Octra_vm.Program_trust.t;
  deploy_balance : Transaction.t -> Z.t option;
  deploy_and_save :
    Transaction.t ->
    spent:int ->
    admitted:Octra_vm.Code_check.t option ->
    params:Yojson.Safe.t list ->
    bytecode:ProgramVM.instr array ->
    bytecode_raw:string ->
    deploy_result Lwt.t;
  program_prepare :
    Transaction.t ->
    (Octra_vm.Program_package.admitted * int, string) result Lwt.t;
  program_record : Transaction.t -> Octra_vm.Program_package.admitted -> (unit, string) result;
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

val prepare_program_package :
  ?capacity:int ->
  ?rate:Octra_core.Resource_lanes.call_rate ->
  ?slots:bool ->
  ?scalar_work:bool ->
  ?metered:bool ->
  ?preview:Octra_core.Rule_graph.mode ->
  ?proof_exec:Octra_core.Rule_graph.mode ->
  ?records:Octra_core.Rule_graph.mode ->
  overlap:bool ->
  program_mode:Octra_core.Rule_graph.mode ->
  point_ops:bool ->
  Transaction.t ->
  (Octra_vm.Program_package.admitted, string) result Lwt.t

type live_vm_tx_args = {
  runtime : call_runtime;
  trusted_program_keys : Octra_vm.Program_trust.t;
  program_journal : Program_journal.t;
  ledger : Octra_core.Ledger.t;
  store : Octra_core.Store_irmin.t;
  chaindata : Octra_core.Store_chaindata.t;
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
  value_journal : Octra_vm.Value_journal.t;
  program_journal : Program_journal.t;
  trusted_program_keys : Octra_vm.Program_trust.t;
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
  value_journal : Octra_vm.Value_journal.t;
  program_journal : Program_journal.t;
  balance : string -> Z.t;
  ensure_account : string -> unit;
  discard : unit -> unit;
  discard_fee : Z.t -> unit;
  commit : unit -> unit;
  apply : Call_plan.value_effect -> unit;
}

type live_value_effect_args = {
  ledger : Octra_core.Ledger.t;
  store : Octra_core.Store_irmin.t;
  add_fee : Z.t -> unit;
}

type live_sender_vm_tx_args = {
  program_inputs : bool;
  value_journal : Octra_vm.Value_journal.t;
  program_journal : Program_journal.t;
  trusted_program_keys : Octra_vm.Program_trust.t;
  ledger : Octra_core.Ledger.t;
  store : Octra_core.Store_irmin.t;
  chaindata : Octra_core.Store_chaindata.t;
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

val make_live_vm_tx_deps :
  rules:Octra_core.Rule_graph.t option ->
  receipt_at:(int * float) option ->
  ?capacity:int ->
  ?source_create:(unit -> Octra_core.Rule_graph.mode) ->
  ?spawn_ctx:(Program_spawn.t -> ProgramVM.exec_ctx) ->
  ?metered:bool ->
  ?inspect_mode:Octra_core.Rule_graph.mode ->
  ?records:Octra_core.Rule_graph.mode ->
  live_vm_tx_args ->
  vm_tx_deps

val stage_program_record :
  mode:Octra_core.Rule_graph.mode ->
  journal:Program_journal.t ->
  Transaction.t -> Octra_vm.Program_package.admitted -> (unit, string) result

val make_live_call_runtime :
  live_call_runtime_args ->
  call_runtime

val make_live_program_ctx :
  rules:Octra_core.Rule_graph.t option ->
  ?spawn:Program_spawn.t ->
  ?linked:(string * Program_link.caller) ->
  ?slots:bool ->
  ?scalar_work:bool ->
  ?checks:Octra_vm.Check_meter.t ->
  live_program_ctx_args ->
  ProgramVM.exec_ctx

val live_fhe_pubkey :
  ?registered:bool ->
  Octra_core.Store_irmin.t ->
  string ->
  ProgramVM.fhe_key option

val make_live_value_effects :
  live_value_effect_args ->
  live_value_effects

val make_live_sender_vm_tx_deps :
  rules:Octra_core.Rule_graph.t option ->
  receipt_at:(int * float) option ->
  ?capacity:int ->
  ?source_create:(unit -> Octra_core.Rule_graph.mode) ->
  ?slots:bool ->
  ?scalar_work:bool ->
  live_sender_vm_tx_args ->
  vm_tx_deps

val make_program_ctx :
  ?program_bytes:bool ->
  ?program_xcalls:bool ->
  ?archived_image:(address:string -> mode:string -> string -> bool) ->
  ?slots:bool ->
  ?scalar_work:bool ->
  ?wallet_keys:bool ->
  ?bytes:Octra_vm.Byte_work.t ->
  ('value_snapshot, 'program_snapshot) deps ->
  ProgramVM.exec_ctx

val direct_exec_spec_of_tx :
  domain:Receipt_view.direct_call_domain ->
  reject_domain:Call_plan.direct_exec_domain ->
  balance:Z.t ->
  Transaction.t ->
  Direct_exec.spec

val run_direct_exec :
  Direct_exec.spec ->
  fee:Z.t ->
  target:string ->
  apply_value_effect:(Call_plan.value_effect -> unit) ->
  log_failed:(Receipt_view.direct_call_meta -> string -> string -> string -> unit) ->
  reject_after_fee:(Z.t -> string -> string -> unit Lwt.t) ->
  reject:(Call_plan.direct_exec_reject -> unit Lwt.t) ->
  exec:(Call_plan.direct_exec -> 'a Lwt.t) ->
  receipt:('a -> Program.exec_result) ->
  save:(Call_plan.direct_exec -> 'a -> unit) ->
  ok:(Receipt_view.direct_call_meta -> Call_plan.direct_exec -> 'a -> unit Lwt.t) ->
  unit Lwt.t

val run_direct_call :
  'result direct_call_deps ->
  domain:Receipt_view.direct_call_domain ->
  reject_domain:Call_plan.direct_exec_domain ->
  Transaction.t ->
  unit Lwt.t

val run_circle_call_tx :
  circle_call_deps ->
  Transaction.t ->
  unit Lwt.t

val run_program_call_tx :
  program_call_deps ->
  Transaction.t ->
  unit Lwt.t

val run_program_upgrade_tx :
  slots:bool ->
  from_opening:(string -> bool) ->
  ?scalar_work:bool ->
  ?metered:bool ->
  ?records:Octra_core.Rule_graph.mode ->
  call_runtime ->
  trusted_program_keys:Octra_vm.Program_trust.t ->
  program_journal:Program_journal.t ->
  store:Octra_core.Store_irmin.t ->
  Transaction.t ->
  unit Lwt.t

val deployment_spent : bool -> Transaction.t -> int
val prepare_deployment : rules:Octra_core.Rule_graph.t option -> epoch:int -> store:Octra_core.Store_irmin.t ->
  journal:Program_journal.t -> scalar:bool -> limit:int -> ordinary:(unit -> (Octra_vm.Program_package.admitted, string) result Lwt.t) ->
  Transaction.t -> (Octra_vm.Program_package.admitted * int, string) result Lwt.t

val make_circle_call_deps :
  call_runtime ->
  exec:(ctx:ProgramVM.exec_ctx -> Call_plan.direct_exec -> Circle_exec.call_result Lwt.t) ->
  save:(tx_hash:string -> Call_plan.direct_exec -> Circle_exec.call_result -> unit) ->
  commit:(Circle_exec.call_result -> (unit, string) result Lwt.t) ->
  log_ok:(Receipt_view.direct_call_meta -> Call_plan.direct_exec -> Circle_exec.call_result -> unit) ->
  circle_call_deps

val make_program_call_deps :
  call_runtime ->
  exec:(ctx:ProgramVM.exec_ctx -> Call_plan.direct_exec -> Program.exec_result Lwt.t) ->
  save:(tx_hash:string -> Call_plan.direct_exec -> Program.exec_result -> unit) ->
  log_ok:(Receipt_view.direct_call_meta -> Call_plan.direct_exec -> Program.exec_result -> unit) ->
  program_call_deps

val make_multi_exec_deps :
  call_runtime ->
  route:(ctx:ProgramVM.exec_ctx -> string -> (Program_spawn.runner, string) result) ->
  limit:(ProgramVM.exec_ctx -> int) ->
  save_receipt_raw:(tx_hash:string -> json:string -> unit) ->
  log_success:(calls:int -> effort:int -> unit) ->
  log_failed:(string -> unit) ->
  reject_malformed:(string -> unit Lwt.t) ->
  now:(unit -> float) ->
  multi_exec_deps

val run_legacy_deploy :
  trusted_program_keys:Octra_vm.Program_trust.t ->
  point_ops:bool ->
  fee:Z.t ->
  balance:Z.t option ->
  bytecode_b64_opt:string option ->
  deployer:string ->
  nonce:int ->
  target:string ->
  message:string option ->
  handle_reject:(Call_plan.deploy_reject -> unit Lwt.t) ->
  with_debited_fee:(Z.t -> (unit -> unit Lwt.t) -> unit Lwt.t) ->
  reject_after_fee:(Z.t -> string -> string -> unit Lwt.t) ->
  deploy_and_save:(
    params:Yojson.Safe.t list ->
    bytecode:ProgramVM.instr array ->
    bytecode_raw:string ->
    deploy_result Lwt.t) ->
  ensure_account:(string -> unit) ->
  commit_effects:(unit -> unit) ->
  log_deployed:(string -> int -> unit) ->
  log_constructor_failed:(string -> string -> unit) ->
  confirm:(unit -> unit Lwt.t) ->
  unit Lwt.t

val run_deploy_tx :
  trusted_program_keys:Octra_vm.Program_trust.t ->
  point_ops:bool ->
  balance:Z.t option ->
  Transaction.t ->
  handle_reject:(Call_plan.deploy_reject -> unit Lwt.t) ->
  with_debited_fee:(Z.t -> (unit -> unit Lwt.t) -> unit Lwt.t) ->
  reject_after_fee:(Z.t -> string -> string -> unit Lwt.t) ->
  deploy_and_save:(
    params:Yojson.Safe.t list ->
    bytecode:ProgramVM.instr array ->
    bytecode_raw:string ->
    deploy_result Lwt.t) ->
  ensure_account:(string -> unit) ->
  commit_effects:(unit -> unit) ->
  log_deployed:(string -> int -> unit) ->
  log_constructor_failed:(string -> string -> unit) ->
  confirm:(unit -> unit Lwt.t) ->
  unit Lwt.t

val run_deploy_tx_runtime :
  trusted_program_keys:Octra_vm.Program_trust.t ->
  point_ops:bool ->
  call_runtime ->
  balance:Z.t option ->
  Transaction.t ->
  deploy_and_save:(
    params:Yojson.Safe.t list ->
    bytecode:ProgramVM.instr array ->
    bytecode_raw:string ->
    deploy_result Lwt.t) ->
  ensure_account:(string -> unit) ->
  unit Lwt.t

val run_vm_tx :
  vm_tx_deps ->
  Transaction.t ->
  unit Lwt.t

val run_multi_exec :
  multi_exec_deps ->
  max_calls:int ->
  epoch:int ->
  tx_hash:string ->
  from_addr:string ->
  message:string option ->
  fee:Z.t ->
  unit Lwt.t

val run_multi_exec_tx :
  multi_exec_deps ->
  max_calls:int ->
  epoch:int ->
  Transaction.t ->
  unit Lwt.t

val handle_deploy_reject :
  reject:tx_reject ->
  Call_plan.deploy_reject ->
  unit Lwt.t

val handle_direct_exec_reject :
  discard:(unit -> unit) ->
  reject:tx_reject ->
  Call_plan.direct_exec_reject ->
  unit Lwt.t

val with_debited_fee :
  debit:(string -> Z.t -> int -> (unit, string) result) ->
  reject:(string -> string -> unit Lwt.t) ->
  Transaction.t ->
  Z.t ->
  (unit -> unit Lwt.t) ->
  unit Lwt.t

val reject_after_fee :
  discard_fee:(Z.t -> unit) ->
  reject:tx_reject ->
  Z.t ->
  string ->
  string ->
  unit Lwt.t

val save_receipt :
  receipt_deps ->
  ?program:bool ->
  tx_hash:string ->
  program_addr:string ->
  method_name:string ->
  Program.exec_result ->
  unit

val log_deployed : string -> int -> unit
val log_constructor_failed : string -> string -> unit
val log_multi_exec_success : calls:int -> effort:int -> unit
val log_multi_exec_failed : string -> unit

val log_direct_call_ok :
  Receipt_view.direct_call_meta ->
  string ->
  string ->
  int ->
  unit

val log_direct_call_failed :
  Receipt_view.direct_call_meta ->
  string ->
  string ->
  string ->
  unit

val log_program_call_ok :
  string ->
  Receipt_view.direct_call_meta ->
  Call_plan.direct_exec ->
  Program.exec_result ->
  unit

val log_circle_call_ok :
  string ->
  Receipt_view.direct_call_meta ->
  Call_plan.direct_exec ->
  Circle_exec.call_result ->
  unit

val max_multi_exec_calls : env:(string -> string option) -> int