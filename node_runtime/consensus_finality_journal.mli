(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type bundle = {
  tx_hashes : string list;
  txs : Octra_core.Transaction.request list;
  receipts_json : string list;
}

val quorum :
  ?rules:Octra_core.Rule_graph.t -> ?policy:Octra_consensus.C_quorum_policy.t ->
  chain_id:string -> int64 -> (Octra_consensus.C_quorum_policy.t option, string) result

val validate_bundle :
  ?rules:Octra_core.Rule_graph.t ->
  Octra_consensus.C_types.finalize -> bundle -> (unit, string) result

type record = {
  finalize : Octra_consensus.C_types.finalize;
  validator_set : Octra_consensus.C_types.validator_set;
  bundle : bundle option;
}

type read_result =
  | Missing
  | Valid of record
  | Invalid of string

type read_error =
  | Read_set of string
  | Read_record of string
  | Read_bundle of string

type rebind_result =
  | Rewritten
  | Unchanged

type proof_result =
  | Proof_repaired
  | Proof_current

type seed_result =
  | Seeded
  | Seed_current

type seed_fault =
  | Seed_pending
  | Seed_invalid of string
  | Seed_conflict of string
  | Seed_io of string

type conflict =
  | History
  | Committed
  | Proof
  | Certificate
  | Bundle

val classify_conflict : exn -> conflict option

val conflict_label : conflict -> string

val guard : string -> Octra_consensus.C_types.finalize -> (unit -> 'a) -> 'a

val history_limit : int64

val same_block :
  Octra_consensus.C_types.finalize ->
  Octra_consensus.C_types.finalize ->
  bool

val persist_certificate :
  string ->
  validator_set:Octra_consensus.C_types.validator_set ->
  Octra_consensus.C_types.finalize ->
  unit

val persist_bundle :
  ?rules:Octra_core.Rule_graph.t ->
  string ->
  Octra_consensus.C_types.finalize ->
  bundle ->
  unit

val read_validated :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  validator_set:Octra_consensus.C_types.validator_set ->
  string ->
  read_result

val read_pending_epoch :
  string ->
  (int64 option, string) result

val read_selected :
  ?rules:Octra_core.Rule_graph.t ->
  ?repair:(int * string) ->
  chain_id:string ->
  expected_set:(int64 -> (Octra_consensus.C_types.validator_set, string) result) ->
  string ->
  (read_result, read_error) result

val seed :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  validator_set:Octra_consensus.C_types.validator_set ->
  finalize:Octra_consensus.C_types.finalize ->
  string ->
  (seed_result, seed_fault) result

val read_committed_validated :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  entry:Octra_consensus.Finality_log.entry ->
  string ->
  read_result

val attested_root :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  validator_set:Octra_consensus.C_types.validator_set ->
  head:int ->
  root:string ->
  entry:Octra_consensus.Finality_log.entry ->
  string ->
  (string, string) result

val read_committed_epoch :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  epoch:int64 ->
  string ->
  read_result

val read_committed_epoch_validated :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  validator_set:Octra_consensus.C_types.validator_set ->
  epoch:int64 ->
  string ->
  read_result

val read_at_head :
  ?rules:Octra_core.Rule_graph.t ->
  ?policy:Octra_consensus.C_quorum_policy.t ->
  ?on_prepared:(string -> unit) ->
  chain_id:string ->
  epoch:int64 ->
  state_root:string ->
  txid_hi:int64 ->
  string ->
  read_result

val rebind_committed :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  validator_set:Octra_consensus.C_types.validator_set ->
  entry:Octra_consensus.Finality_log.entry ->
  string ->
  (rebind_result, string) result

val proof_needed :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  validator_set:Octra_consensus.C_types.validator_set ->
  entry:Octra_consensus.Finality_log.entry ->
  string ->
  bool

val check_proof :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  validator_set:Octra_consensus.C_types.validator_set ->
  entry:Octra_consensus.Finality_log.entry ->
  finalize:Octra_consensus.C_types.finalize ->
  string ->
  (unit, string) result

val repair_committed :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  validator_set:Octra_consensus.C_types.validator_set ->
  entry:Octra_consensus.Finality_log.entry ->
  finalize:Octra_consensus.C_types.finalize ->
  string ->
  (proof_result, string) result

val check_file :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  validator_set_hash:string ->
  entry:Octra_consensus.Finality_log.entry ->
  proof:string ->
  string ->
  (unit, string) result

val repair_file :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  validator_set_hash:string ->
  entry:Octra_consensus.Finality_log.entry ->
  proof:string ->
  string ->
  (proof_result, string) result

val read_history_epoch_validated :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  validator_set:Octra_consensus.C_types.validator_set ->
  epoch:int64 ->
  string ->
  read_result

val replayable :
  record ->
  (record, string) result

val read_replay_backlog :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  expected_set:(int64 -> (Octra_consensus.C_types.validator_set, string) result) ->
  head_epoch:int64 ->
  head_root:string ->
  string ->
  (record list, string) result

val committed_for :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  entry:Octra_consensus.Finality_log.entry ->
  string ->
  (unit, string) result

val rewind_committed :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  entry:Octra_consensus.Finality_log.entry ->
  string ->
  (unit, string) result

val restore_committed_from_history :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  validator_set:Octra_consensus.C_types.validator_set ->
  epoch:int64 ->
  string ->
  (record, string) result

val remove :
  string ->
  unit

val drop_invalid_unapplied :
  ?rules:Octra_core.Rule_graph.t ->
  string ->
  head:int ->
  (int, string) result

val path : string -> string

val pending :
  string ->
  bool

val promote :
  ?rules:Octra_core.Rule_graph.t ->
  string ->
  unit

val promote_applied :
  ?rules:Octra_core.Rule_graph.t ->
  string ->
  epoch:int64 ->
  state_root:string ->
  unit

val resume_join :
  ?rules:Octra_core.Rule_graph.t ->
  chain_id:string ->
  set_hash:(int64 -> (string, string) result) ->
  head:int ->
  root:string ->
  txid:int64 ->
  string ->
  unit

val prepare :
  ?rules:Octra_core.Rule_graph.t ->
  string ->
  chain_id:string ->
  validator_set:Octra_consensus.C_types.validator_set ->
  Octra_consensus.C_types.finalize ->
  Octra_consensus.C_types.finalize

val stage :
  ?rules:Octra_core.Rule_graph.t ->
  string ->
  chain_id:string ->
  validator_set:Octra_consensus.C_types.validator_set ->
  bundle:bundle ->
  Octra_consensus.C_types.finalize ->
  Octra_consensus.C_types.finalize

val committed :
  string ->
  bool