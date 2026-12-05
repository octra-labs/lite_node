(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type source = {
  rules : Octra_core.Rule_graph.t option;
  getenv : string -> string option;
  chain_id : string;
  current_height : unit -> int64;
  active_raw : unit -> string option;
  pending_raw : unit -> string option;
  relief : int64 -> (Octra_consensus.C_relief.mark option, string) result;
}

val expected_set :
  ?opening:Octra_consensus.C_types.validator_set ->
  ?eviction_source:(int64 -> (Octra_consensus.C_types.validator_set, string) result) ->
  ?round:int ->
  source ->
  epoch:int64 ->
  (Octra_consensus.C_types.validator_set, string) result

val stake_set :
  ?opening:Octra_consensus.C_types.validator_set ->
  ?eviction_source:(int64 -> (Octra_consensus.C_types.validator_set, string) result) ->
  source ->
  epoch:int64 ->
  (Octra_consensus.C_types.validator_set, string) result