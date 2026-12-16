(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type mode = Prior | Active

type bond_release = After_election | Roster_only | Public_at of int64 | Stepped_at of int64 | Paced_at of int64

type root_read = Missing | Root of string | Unreadable of string

type fault =
  | Program_stamp_differs
  | Anchor_missing of int
  | Anchor_mismatch of {
      epoch : int;
      expected : string;
      actual : string;
    }
  | Anchor_unreadable of {
      epoch : int;
      reason : string;
    }

type activation = {
  anchor_epoch : int;
  anchor_state_root : string;
  activation_epoch : int;
}

type t
type output_origin = {head_hash : string; height : int; first : int64}

type opening_ledger = { ledger : string; money : string; amounts : string }
type stopped = private {head : Head_record.t; bytes : string; previous : string; voters : Octra_consensus.C_types.validator_set;
  files : Stopped_files.t option}
val bind_stopped : ?files:Stopped_files.t -> t -> head:string -> sha256:string -> voters:Octra_consensus.C_types.validator_set -> (t, string) result
val stopped_parent : t -> stopped option
val successor_height : stopped -> int64
val first_parent : t option -> epoch:int64 -> stopped option

type check = {
  name : string;
  activation : activation option;
  evaluate : epoch:int -> (mode, fault) result;
}

type start = Awaiting of activation | Checked of mode

val startup_checks : t -> check list
val check_start : check -> epoch:int -> (start, fault) result

val activation_mode : root_at:(int -> root_read) -> activation option ->
  epoch:int -> (mode, fault) result

val fhe_work_activation_for_chain : string -> activation option
val fhe_work : t -> epoch:int -> (mode, fault) result
val fhe_work_at : chain_id:string -> epoch:int -> mode

val wasm_float_activation_for_chain : string -> activation option
val wasm_float : t -> epoch:int -> (mode, fault) result
val wasm_float_at : chain_id:string -> epoch:int -> mode

val batch_activation_for_chain : string -> activation option
val circle_batch : t -> epoch:int -> (mode, fault) result

val proof_activation_for_chain : string -> activation option
val proof_exec : t -> epoch:int -> (mode, fault) result
val proof_exec_at : chain_id:string -> epoch:int -> mode

val vm_bytes_activation_for_chain : string -> activation option
val vm_bytes : t -> epoch:int -> (mode, fault) result
val vm_bytes_at : chain_id:string -> epoch:int -> mode
val scalar_work_activation_for_chain : string -> activation option
val scalar_work : t -> epoch:int -> (mode, fault) result
val scalar_work_at : chain_id:string -> epoch:int -> mode
val source_create_activation_for_chain : string -> activation option
val source_order :
  source:activation option -> program:activation option -> records:activation option ->
  scalar:activation option -> proof:activation option -> fhe:activation option ->
  bytes:activation option -> points:activation option -> (unit, string) result
val source_create : t -> epoch:int -> (mode, fault) result
val source_create_at : chain_id:string -> epoch:int -> mode
val program_result_activation_for_chain : string -> activation option
val program_result_order : result:activation option -> program:activation option ->
  envelope:activation option -> bytes:activation option -> (unit, string) result
val program_result : t -> epoch:int -> (mode, fault) result
val program_result_at : chain_id:string -> epoch:int -> mode
val call_result : t option -> chain_id:string -> epoch:int -> (mode, string) result

val settle_activation_for_chain : string -> activation option
val settle : t -> epoch:int -> (mode, fault) result
val settle_at : chain_id:string -> epoch:int -> mode

val create :
  chain_id:string ->
  root_at:(int -> root_read) ->
  t

val create_ready :
  ready_config_hash:string ->
  chain_id:string ->
  root_at:(int -> root_read) ->
  t

val restore_ready : t -> chain_id:string -> ready_config_hash:string -> root_at:(int -> root_read) -> (t, string) result

val circle_activation : t -> activation option
val wasm_compute_activation : t -> activation option
val validator_quorum_activation : t -> activation option
val epoch_time_activation : t -> activation option
val owner_migration_activation : t -> activation option
val private_payload_activation : t -> activation option
val set_fold_activation : t -> activation option
val validator_ready_activation : t -> activation option
val ready_ref_activation : t -> activation option
val set_live_activation : t -> activation option
val set_fold_cap_activation : t -> activation option
val set_open_activation : t -> activation option
val object_cost_activation : t -> activation option
val account_pack_activation : t -> activation option
val standard_activation : t -> activation option
val set_plan_activation : t -> activation option
val math_activation : t -> activation option
val exit_activation : t -> activation option
val exit_activation_for_chain : string -> activation option
val ready_exec_activation_for_chain : string -> activation option
val ready_exec : t -> epoch:int -> (mode, fault) result
val ready_exec_at : chain_id:string -> epoch:int -> mode
val program_source_activation_for_chain : string -> activation option
val tx_envelope_activation_for_chain : string -> activation option
val tx_envelope : t -> epoch:int -> (mode, fault) result
val tx_envelope_at : chain_id:string -> epoch:int64 -> mode
val chain_id : t -> string
val tx_network_activation_for_chain : string -> activation option
val control_network : (string -> activation option) -> string -> (int64 option, string) result
val tx_network : t -> epoch:int -> (mode, fault) result
val program_source : t -> epoch:int -> (mode, fault) result
val program_overlap_epochs : int
val program_overlap : t -> epoch:int -> (bool, fault) result
val program_source_at : chain_id:string -> epoch:int -> mode
val stake_activation_for_chain : string -> activation option
val stake : t -> epoch:int -> (mode, fault) result
val seatless_activation_for_chain : string -> activation option
val seatless : t -> epoch:int -> (mode, fault) result
val seatless_at : chain_id:string -> epoch:int -> mode
val program_records_activation_for_chain : string -> activation option
val program_records : t -> epoch:int -> (mode, fault) result
val program_records_at : chain_id:string -> epoch:int -> mode
val program_inputs_at : chain_id:string -> epoch:int -> mode
val program_inputs : t -> epoch:int -> (mode, fault) result
val program_inputs_id : string

val duty_marks_activation_for_chain : string -> activation option
val duty_marks : t -> epoch:int -> (mode, fault) result
val duty_marks_at : chain_id:string -> epoch:int -> mode
val ready_config_hash : t -> string option
val result_epoch : t -> int option

val consensus_id : chain_id:string -> epoch:int -> string

val check_chain : chain_id:string -> (unit, string) result
val live_chain : chain_id:string -> bool
val mainnet_plan : unit -> (activation, string) result
val continuation_plan :
  (string * activation option) list -> round_epoch:int64 option ->
  (activation, string) result

val valid_output : int64 -> bool
val program_directory : string list -> string
val terms_limit : int
val open_table : ?source_names:Opening_labels.t -> ?tx_domain:string -> ?bonded_entry:bool -> ?paid_marks:bool -> ?founder_entry:bool -> ?bond_release:bond_release -> ?unearned_burn:bool -> ?slot_stamp:string -> ?circle_calls:bool -> ?circle_writes:string list -> ?circle_hosts:Circle_host_names.t -> ?circle_images:(string * (address:string -> string -> bool)) -> ?shared_calls:bool -> ?program_calls:bool -> ?program_factory:bool -> ?archived_calls:bool -> ?program_bytes:bool -> ?program_xcalls:bool -> ?stored_programs:(string list * (string -> (mode:string -> string -> bool) option)) -> ?private_work:int -> ?fee_rows:string -> ?set_terms:string -> ?opening:opening_ledger -> ?circle_code:bool -> ?public_debit:bool -> ?first_output:int64 -> ?wallet_outputs:bool -> ?wallet_entry:bool -> ?deploy_capacity:int -> ?result_epoch:int ->
  chain_id:string -> table_hash:string -> root_at:(int -> root_read) ->
  (string * activation option) list -> round_epoch:int64 option -> (t, string) result

val bind_balance : ?profile:string -> ?head:string -> ?renew:bool -> t -> continuation_hash:string -> old_head_hash:string ->
  ready_config_hash:string -> money_profile_hash:string -> encrypt:bool -> decrypt:bool ->
  (t, string) result
val balance_mode : t -> epoch:int -> [ `Encrypt | `Decrypt | `Renew ] -> mode
val balance_profile : t -> string option
val founder_entry : t -> bool
val roster_bonds : t -> epoch:int64 -> bool
val paced_bonds : t -> epoch:int64 -> bool
val planned_bonds : t -> bool
val unearned_burn : t -> bool
val bonded_plan : t -> activation option
val bonded_entry : t -> epoch:int -> (mode, fault) result
val opening_prices : t -> (activation * string) option
val prices_at : t -> epoch:int -> string option
val set_terms : t -> string option
val set_terms_at : t -> epoch:int -> string option
val balance_record : t -> string option
val opening_profile : t -> string option
val source_names : t -> Opening_labels.t option
val output_origin : t -> output_origin option
val opening_ledger : t -> (Head_record.t * opening_ledger) option
val wallet_outputs : t -> epoch:int -> output_origin option
val paid_marks : (t * int64) option -> bool
val has_table : t -> bool
val table_started : t -> epoch:int64 -> bool
val signing_plan : t -> (activation * string) option
val table_hash : t -> string option
val table_hash_at : t -> epoch:int -> string option
val stored_table : t -> epoch:int -> (t, string) result
val table_view : t -> bool
val marked_bytes : t -> (string, string) result
val table_changes : t -> (int * string) list
val assign_table : t -> chain_id:string -> domain:string -> packet:string -> prior:string -> next:string ->
  height:int -> check:(t -> (unit, string) result) -> [ `Paid_marks | `Table of t ] -> (t, string) result
val schedule_marks : t -> chain_id:string -> domain:string -> packet:string -> prior:string -> next:string ->
  height:int -> (t, string) result
val table_quorum : t -> Octra_consensus.C_quorum_policy.t option
val proposal_clock : t option -> chain_id:string ->
  (epoch_id:int64 -> Octra_consensus.Epoch_time.rule, string) result
val table_at : ?rules:t -> chain_id:string -> int64 -> (t option, string) result
val ready_modes : t option -> chain_id:string -> int64 -> (mode * mode, string) result
val quorum_at : ?rules:t -> chain_id:string -> int64 -> (Octra_consensus.C_quorum_policy.t option, string) result
val vm_floor : int
val pvac_capacity : int
val private_work : ?rules:t -> chain_id:string -> int64 -> (int option, string) result
val receipt_terms : ?rules:t -> chain_id:string -> int64 -> (mode * int option, string) result
val deploy_capacity : ?rules:t -> chain_id:string -> int -> (int option, string) result
val shared_calls : t -> epoch:int -> (mode, fault) result
val factory_key : t -> epoch:int -> (string option, fault) result
val program_calls : t -> epoch:int -> (mode, fault) result
val stored_program : t -> epoch:int -> string -> (mode, fault) result
val stored_image : t -> epoch:int -> address:string -> mode:string -> string -> (bool, fault) result
val program_xcalls : t -> epoch:int -> (mode, fault) result
val program_bytes : t -> epoch:int -> (mode, fault) result
val circle_reader : t -> epoch:int -> ((address:string -> string -> bool) option, fault) result
val archived_reader : t -> epoch:int -> ((address:string -> mode:string -> string -> bool) option, fault) result
val calls_at : ?rules:t -> chain_id:string -> int64 -> (mode, string) result
val circle_calls : t -> epoch:int -> (mode, fault) result
val circle_update : t -> epoch:int -> (bool, fault) result
val circle_host_names : t -> epoch:int -> (Circle_host_names.t option, fault) result
val host_names_at : ?rules:t -> chain_id:string -> int64 -> (Circle_host_names.t option, string) result
val circle_write : t -> string -> epoch:int -> (mode, fault) result
val public_debit : t -> epoch:int -> (mode, fault) result
val wallet_entry : t -> epoch:int -> (mode, fault) result
val circle_code : t -> epoch:int -> (mode, fault) result
val program_slots : t -> epoch:int -> stamp:string -> (mode, fault) result

val profile_epochs : chain_id:string -> int list

val root_after_floor :
  chain_id:string ->
  floor_epoch:int ->
  epoch:int ->
  string option

val circle :
  t ->
  epoch:int ->
  (mode, fault) result

val wasm_compute :
  t ->
  epoch:int ->
  (mode, fault) result

val validator_quorum :
  t ->
  epoch:int ->
  (mode, fault) result

val epoch_time :
  t ->
  epoch:int ->
  (mode, fault) result

val owner_migration :
  t ->
  epoch:int ->
  (mode, fault) result

val private_payload :
  t ->
  epoch:int ->
  (mode, fault) result

val set_fold :
  t ->
  epoch:int ->
  (mode, fault) result

val validator_ready :
  t ->
  epoch:int ->
  (mode, fault) result

val ready_ref :
  t ->
  epoch:int ->
  (mode, fault) result

val set_live :
  t ->
  epoch:int ->
  (mode, fault) result

val set_fold_cap :
  t ->
  epoch:int ->
  (mode, fault) result

val set_open :
  t ->
  epoch:int ->
  (mode, fault) result

val object_cost :
  t ->
  epoch:int ->
  (mode, fault) result

val account_pack :
  t ->
  epoch:int ->
  (mode, fault) result

val standard :
  t ->
  epoch:int ->
  (mode, fault) result

val standard_at :
  chain_id:string ->
  epoch:int ->
  mode

val set_plan : t -> epoch:int -> (mode, fault) result

val set_plan_at : chain_id:string -> epoch:int -> mode

val math : t -> epoch:int -> (mode, fault) result

val math_at : chain_id:string -> epoch:int -> mode

val exit : t -> epoch:int -> (mode, fault) result
val exit_at : chain_id:string -> epoch:int -> mode

val fault_message : fault -> string

val cipher_migration : t -> epoch:int -> (mode, fault) result
val cipher_activation_for_chain : string -> activation option
val cipher_migration_at : chain_id:string -> epoch:int -> mode

val proof_key_activation_for_chain : string -> activation option
val proof_key : t -> epoch:int -> (mode, fault) result
val proof_key_at : chain_id:string -> epoch:int -> mode