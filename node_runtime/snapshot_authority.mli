(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t
val create : chain:string -> rules:Octra_core.Rule_graph.t option -> Sync_cert.trust option -> (t, string) result
val validators : t -> (Octra_consensus.C_types.validator_set, string) result
val opening_voters : t -> (Octra_consensus.C_types.validator_set option, string) result
val exporters : t -> (Octra_consensus.C_types.validator_set, string) result
val config : t -> (string, string) result
val local_config : unit -> (string, string) result
val certificate : t -> unit -> (Sync_cert.trust, string) result