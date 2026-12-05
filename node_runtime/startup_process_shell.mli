(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type gc_config = {
  max_overhead : int;
  space_overhead : int;
  minor_heap_size : int;
}

type network_config = {
  api_port : int;
  p2p_port : int;
  consensus_port : int;
  consensus_peers : string list;
  chain_id : string;
}

type local_wallet_check =
  | Wallet_admitted
  | Missing_voting_validator
  | Missing_non_voting_validator
  | Pubkey_mismatch_voting
  | Pubkey_mismatch_non_voting

val gc_config :
  env:(string -> string option) ->
  gc_config

val network_config :
  env:(string -> string option) ->
  network_config

val operator_rpc : env:(string -> string option) -> network_config -> (string option, string) result

val parse_int :
  default:int ->
  string ->
  int

val parse_int64 :
  default:int64 ->
  string ->
  int64

val parse_float :
  default:float ->
  string ->
  float

val epoch_duration : float

val node_start_messages :
  version:string ->
  validator:string ->
  storage:string ->
  store_path:string ->
  network_config ->
  string list

val log_node_start :
  info:(string -> unit) ->
  version:string ->
  validator:string ->
  storage:string ->
  store_path:string ->
  network_config ->
  unit

val data_dir :
  env:(string -> string option) ->
  string

val ensure_data_dir :
  init_mode:bool ->
  data_dir:string ->
  exit_fatal:(unit -> unit) ->
  unit

val check_mainnet :
  role:Octra_consensus.C_role.t ->
  init_mode:bool ->
  string ->
  (Octra_net.P2p_advertise.t, string) result

val load_wallet :
  path:string ->
  ensure:(string -> 'a) ->
  address:('a -> string) ->
  exit_fatal:(unit -> unit) ->
  'a

val validator_pubkeys_boot :
  current:(string * string) list ->
  next:(string * string) list ->
  fallback:(string * string) list ->
  (string * string) list

val local_wallet_check :
  permissionless:bool ->
  validator_env_present:bool ->
  validators:(string * string) list ->
  wallet_addr:string ->
  wallet_pub:string ->
  voting_consensus_mode:bool ->
  consensus_mode:bool ->
  local_wallet_check

val admit_local_wallet :
  permissionless:bool ->
  validator_env_present:bool ->
  validators:(string * string) list ->
  wallet_addr:string ->
  wallet_pub:string ->
  voting_consensus_mode:bool ->
  consensus_mode:bool ->
  role_label:string ->
  exit_fatal:(unit -> unit) ->
  unit

val admit_wallet_validators :
  permissionless:bool ->
  validator_env_present:bool ->
  current:(string * string) list ->
  next:(string * string) list ->
  fallback:(string * string) list ->
  wallet_addr:string ->
  wallet_pub:string ->
  voting_consensus_mode:bool ->
  consensus_mode:bool ->
  role_label:string ->
  exit_fatal:(unit -> unit) ->
  (string * string) list

val configure_process :
  exit_fatal:(unit -> unit) ->
  unit

val configure_lwt :
  exit_fatal:(unit -> unit) ->
  exit_refused:(unit -> unit) ->
  unit

val set_async_exception_hook :
  (exn -> unit) ->
  unit

val apply_gc_config :
  gc_config ->
  unit

val start_gc_reporter :
  prune:(unit -> unit) ->
  unit