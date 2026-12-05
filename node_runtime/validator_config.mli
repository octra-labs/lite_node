(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type transition =
  | No_transition
  | Already_active of {
      activate_epoch : int64;
    }
  | Scheduled of {
      activate_epoch : int64;
      n : int;
      quorum : int;
      fingerprint : string;
    }

type t = {
  allowed_pubkeys : string list;
  identity_errors : string list;
  program_trust_hash : string option;
  runtime_profile_hash : string option;
  current_validator_list : Octra_consensus.C_types.validator_info list;
  next_validator_list : Octra_consensus.C_types.validator_info list;
  active_validator_list : Octra_consensus.C_types.validator_info list;
  stake_vs : Octra_consensus.C_types.validator_set;
  active_vs : Octra_consensus.C_types.validator_set;
  active_update : Octra_core.Validator_set_update.t option;
  scheduled_driver_config : Octra_consensus.C_driver.scheduled_validator_set_config option;
  light_scheduled_validator_set : Octra_consensus.C_config.scheduled option;
  consensus_config_hash : string;
  transition : transition;
}

type persistent_update_deps = {
  read_pending : unit -> string option Lwt.t;
  log_invalid : string -> unit;
}

type persistent_update_node_deps = {
  read_pending : unit -> string option Lwt.t;
  warn : string -> unit;
}

type self_membership =
  | Self_active
  | Self_scheduled
  | Self_observer of string
  | Self_refused of string

type quorum_check =
  | Quorum_ok
  | Quorum_refused of string list
  | Quorum_unsafe_allowed of string

type startup_event =
  | Startup_info of string
  | Startup_warn of string
  | Startup_refuse of string list

type startup_event_deps = {
  info : string -> unit;
  warn : string -> unit;
  refuse : string list -> unit;
}

val validator_info_of_entry :
  string ->
  Octra_consensus.C_types.validator_info option

val validator_list_of_entries :
  string list ->
  Octra_consensus.C_types.validator_info list

val driver_config_of_update :
  Octra_core.Validator_set_update.t ->
  Octra_consensus.C_driver.scheduled_validator_set_config option

val pending_entries_of_raw :
  string option ->
  string list

val load_persistent_update :
  ?check:(Octra_consensus.C_driver.scheduled_validator_set_config -> (unit, string) result) ->
  persistent_update_deps ->
  Octra_consensus.C_driver.scheduled_validator_set_config option Lwt.t

val load_node_persistent_update :
  ?check:(Octra_consensus.C_driver.scheduled_validator_set_config -> (unit, string) result) ->
  persistent_update_node_deps ->
  Octra_consensus.C_driver.scheduled_validator_set_config option Lwt.t

val fingerprint_of_validator_set :
  Octra_consensus.C_types.validator_set ->
  string

val light_scheduled_of_driver :
  ?policy:Octra_consensus.C_quorum_policy.t ->
  chain_id:string ->
  Octra_consensus.C_driver.scheduled_validator_set_config option ->
  Octra_consensus.C_config.scheduled option

val checked_update_set :
  ?policy:Octra_consensus.C_quorum_policy.t ->
  chain_id:string ->
  epoch:int64 ->
  Octra_core.Validator_set_update.t ->
  (Octra_consensus.C_types.validator_set, string) result

val bind_persistent_updates :
  ?policy:Octra_consensus.C_quorum_policy.t ->
  ?eviction_source:(int64 -> (Octra_consensus.C_types.validator_set, string) result) ->
  chain_id:string ->
  consensus_mode:bool ->
  current_height:int64 ->
  active_raw:string option ->
  pending_raw:string option ->
  t ->
  (t, string) result

val transition_message :
  current_height:int64 ->
  t ->
  string option

val self_membership :
  ?permissionless:bool ->
  address:string ->
  voting:bool ->
  role_label:string ->
  t ->
  self_membership

val scheduled_self_warning :
  address:string ->
  voting:bool ->
  t ->
  string option

val quorum_check :
  allow_unsafe:bool ->
  t ->
  quorum_check

val startup_check :
  ?permissionless:bool ->
  address:string ->
  voting:bool ->
  role_label:string ->
  allow_unsafe_quorum:bool ->
  next_activation_epoch:int64 option ->
  t ->
  startup_event list

val node_startup_check :
  ?enrollment:Octra_core.Validator_policy.t ->
  getenv:(string -> string option) ->
  activation_epoch:(unit -> int64 option) ->
  address:string ->
  voting:bool ->
  role_label:string ->
  t ->
  startup_event list

val emit_startup_events :
  startup_event_deps ->
  startup_event list ->
  unit

val build :
  chain_id:string ->
  consensus_mode:bool ->
  current_height:int64 ->
  current_entries:string list ->
  next_entries:string list ->
  chain_pending_entries:string list ->
  next_activation_epoch:int64 option ->
  program_trust_hash:string option ->
  t

val from_opening :
  ?program_trust_hash:string -> ?runtime_profile_hash:string ->
  policy:Octra_consensus.C_quorum_policy.t option -> chain_id:string -> current_height:int64 ->
  chain_pending_entries:string list -> Octra_consensus.C_types.validator_set -> t

val build_full :
  policy:Octra_consensus.C_quorum_policy.t option ->
  chain_id:string ->
  consensus_mode:bool ->
  current_height:int64 ->
  current_entries:string list ->
  next_entries:string list ->
  chain_pending_entries:string list ->
  next_activation_epoch:int64 option ->
  program_trust_hash:string option ->
  runtime_profile_hash:string option ->
  t