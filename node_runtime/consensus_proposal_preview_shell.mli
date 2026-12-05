(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type prepared = Consensus_proposal.prepared = {
  execution : Octra_core.Epoch_exec.exec_result;
  preverify : Octra_core.Preverify_commit.t;
}

type ('tx, 'a) input_runner =
    epoch_id:int ->
    proposal_id:string ->
    expected_prev_root:string option ->
    preverify:Octra_core.Preverify_commit.t ->
    parent_commit:Octra_consensus.C_types.parent_commit option ->
    reward:Consensus_reward_attribution.t ->
    env:Octra_core.Epoch_exec.env ->
    txs:'tx list ->
    ('a, string) result Lwt.t

type 'a runner = (Octra_core.Transaction.t, 'a) input_runner

type backend = {
  run : Octra_core.Epoch_exec.exec_result runner;
  prepare : prepared runner;
  inputs : capture:bool -> (Octra_core.Transaction.request, Octra_core.Transaction.request Octra_core.Epoch_exec.executed * Octra_core.Preverify_commit.t) input_runner;
}

type deps = {
  chain_id : string;
  rules : Octra_core.Rule_graph.t;
  backend : backend;
  ready_state_root_at : int -> string option Lwt.t;
  ready_max_lag : int;
  warn : string -> unit;
}

val host_reason : string -> string
val tx_work : epoch:int -> tx:Octra_core.Transaction.t -> capture:bool ->
  circle:(unit -> 'a Lwt.t) -> (unit -> 'a Lwt.t) -> 'a Lwt.t

val node_backend :
  ?opening_at:(int -> Opening_frame.t option) ->
  ?closing_parent:(epoch:int -> root:string -> Octra_consensus.C_types.parent_commit option -> Octra_core.Epoch_exec.closing_source) ->
  ?compute:Octra_core.Compute_bill.verifier ->
  ?voting_set:
    (epoch:int -> (Octra_consensus.C_types.validator_set option, string) result) ->
  ?private_artifacts:
    (Octra_core.Transaction.t list ->
     (string * Octra_core.Private_ledger.private_artifact) list) ->
  ?key_artifacts:
    (Octra_core.Transaction.t list ->
     (string * Octra_core.Private_ledger.key_switch_artifact) list) ->
  program_trust:Octra_vm.Program_trust.t ->
  rules:Octra_core.Rule_graph.t ->
  legacy_replay:
    (epoch:int ->
     address:string ->
     cipher:string ->
     Octra_core.Pvac_legacy_public_replay.decision) ->
  private_result_policy:
    (int -> Octra_core.Private_result_policy.t) ->
  max_fhe:int ->
  max_stealth:int ->
  Octra_core.Store_irmin.t ->
  Octra_core.Ledger.t ->
  backend

val run :
  deps ->
  ?catch_exn:bool ->
  Consensus_proposal.build_preview_request ->
  (Octra_core.Epoch_exec.exec_result, string) result Lwt.t

val prepare :
  deps ->
  ?catch_exn:bool ->
  Consensus_proposal.prepare

val members :
  deps ->
  capture:bool ->
  ?catch_exn:bool ->
  Octra_core.Transaction.request Consensus_proposal.preview_request ->
  (Octra_core.Transaction.request Octra_core.Epoch_exec.executed * Octra_core.Preverify_commit.t, string) result Lwt.t

val prepare_at :
  mode:(epoch:int -> (Octra_core.Rule_graph.mode, Octra_core.Rule_graph.fault) result) ->
  deps ->
  Consensus_driver_wiring.prepare_at