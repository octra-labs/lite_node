(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type prepared = {
  head : Octra_core.Head_manifest.t;
  checkpoint : Octra_bootstrap.State_sync_checkpoint.body;
  checkpoint_hash : string;
  anchor : Octra_bootstrap.Sync_anchor.t;
  trusted_validator_set : Octra_consensus.C_types.validator_set;
  roots : Octra_consensus.C_types.finalize list;
}

type deps = {
  rules : Octra_core.Rule_graph.t option;
  migration : string option;
  data_dir : string;
  chain_id : string;
  store : Octra_core.Store_irmin.t;
  chaindata : Octra_core.Store_chaindata.t;
  wallet : Octra_core.Crypto.Wallet.t;
  force_publish : bool;
  config_hash : unit -> (string, string) result;
  trusted_validator_set :
    unit ->
    (Octra_consensus.C_types.validator_set, string) result;
  head : unit -> Octra_core.Head_manifest.t option;
  read_finality :
    int64 ->
    Consensus_finality_journal.read_result;
  read_root :
    int64 ->
    Consensus_finality_journal.read_result;
  exporter_set :
    unit ->
    (Octra_consensus.C_types.validator_set, string) result;
  certificate_path : unit -> string;
  now : unit -> float;
  sleep : float -> unit Lwt.t;
  info : string -> unit;
  warn : string -> unit;
}

val epoch_head :
  store:Octra_core.Store_irmin.t ->
  chaindata:Octra_core.Store_chaindata.t ->
  int64 ->
  Consensus_finality_journal.record ->
  (Octra_core.Head_manifest.t, string) result Lwt.t

val prepare :
  ?policy:Octra_consensus.C_quorum_policy.t ->
  chain_id:string ->
  config_hash:string ->
  trusted_validator_set:Octra_consensus.C_types.validator_set ->
  validator_set:Octra_consensus.C_types.validator_set ->
  steps:Octra_bootstrap.Sync_anchor.step list ->
  head:Octra_core.Head_manifest.t ->
  Consensus_finality_journal.record ->
  (prepared, string) result Lwt.t

val retention_plan :
  retain:int ->
  current:string ->
  (string * int) list ->
  string list

val remove_snapshots :
  string ->
  string list ->
  (string * string) list

val retain :
  string ->
  retain:int ->
  current:(unit -> string) ->
  (string * string) list

val clear_stage :
  Octra_bootstrap.Sync_archive.t -> string -> unit Lwt.t

val clear_incomplete :
  Octra_bootstrap.Sync_archive.t -> string -> (string * string) list Lwt.t

val publisher_addresses :
  Octra_consensus.C_types.validator_set ->
  string list

val publisher_override :
  string option ->
  ([ `Default | `Force | `Off ], string) result

val exporter_wallet :
  force:bool ->
  Octra_consensus.C_types.validator_set ->
  Octra_core.Crypto.Wallet.t ->
  (unit, string) result

val capture_epochs :
  ?changes:int64 list ->
  target:int64 ->
  Octra_core.Head_manifest.t option ->
  int64 list

type received

val capture : deps -> force:bool -> Octra_consensus.C_types.validator_set -> int64 -> (int64, string) result Lwt.t

val opening_parent : ?received:received -> ?later:int64 option Lazy.t -> head:int64 ->
  read:(int64 -> Consensus_finality_journal.read_result) ->
  saved:(int64 -> (Octra_consensus.C_types.parent_commit, string) result) ->
  int64 -> (Octra_consensus.C_types.parent_commit, string) result

val parent_reader : ?received:received -> rules:Octra_core.Rule_graph.t -> data_dir:string -> head:int64 -> plan:Octra_core.Rule_graph.activation ->
  read:(int64 -> Consensus_finality_journal.read_result) ->
  (unit -> (Octra_bootstrap.State_sync_manifest.certificate, string) result Lwt.t) ->
  (int64 -> (Octra_consensus.C_types.parent_commit, string) result) Lwt.t

val cycle_event :
  rules:Octra_core.Rule_graph.t option -> chain_id:string -> epoch:int64 -> Octra_bootstrap.Sync_cycle.event

val monitor_capture :
  deps -> prepared -> string ->
  ('a, string) result Lwt.t -> ('a, string) result Lwt.t

val run_loop :
  deps -> force:bool -> Octra_consensus.C_types.validator_set ->
  Octra_bootstrap.Sync_cycle.t -> unit Lwt.t

val run :
  deps ->
  unit Lwt.t