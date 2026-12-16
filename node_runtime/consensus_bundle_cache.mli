(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Transaction = Octra_core.Transaction

type encoded = string list * string list * string list

type decoded = {
  tx_hashes : string list;
  txs : Transaction.t list;
  receipts_json : string list;
  rejections : Octra_core.Tx_outcome.rejection list;
}

type 'a frozen_block = {
  header : Octra_consensus.C_types.epoch_header;
  tx_hashes : string list;
  txs : 'a list;
  receipts_json : string list;
}

type frozen = Transaction.t frozen_block

type stats = {
  stores : int;
  hits : int;
  misses : int;
  evictions : int;
  cache_size : int;
  cache_bytes : int;
  fifo_size : int;
  preverify_size : int;
  preverify_queue : int;
  preverify_bytes : int;
}

type cached =
  | Missing
  | Decode_error of string
  | Cached of decoded

type t

type node_runtime = {
  saved_members : Octra_consensus.C_types.epoch_header -> (string list * Transaction.request list * string list) option;
  checked_members :
    rules:Octra_core.Rule_graph.t option ->
    Octra_consensus.C_types.epoch_header ->
    (string list * Transaction.request list * string list) option;
  wait_members : Octra_consensus.C_types.epoch_header -> unit Lwt.t;
  restore_members : proposal_id:string -> tx_hashes:string list -> txs:Transaction.request list -> receipts_json:string list -> unit;
  cached_bundle : Octra_consensus.C_types.epoch_header -> (string list * Transaction.t list * string list) option;
  wait_bundle : Octra_consensus.C_types.epoch_header -> unit Lwt.t;
  store_bundle :
    proposal_id:string ->
    tx_hashes:string list ->
    txs:Transaction.t list ->
    receipts_json:string list ->
    unit;
  receipt_root_matches :
    Octra_consensus.C_types.epoch_header ->
    string list ->
    bool;
  header_has_empty_bundle :
    Octra_consensus.C_types.epoch_header ->
    bool;
  store_empty_bundle :
    Octra_consensus.C_types.epoch_header ->
    unit;
  store_empty_proposal : proposal_id:string -> unit;
  lookup_raw : string -> encoded option;
}

val create : cap:int -> t

val create_with_limits :
  cap:int ->
  check_limit:int ->
  shared_cap:int ->
  shared_limit:int ->
  t

val share :
  t ->
  Transaction.t list ->
  string list

val find_shared :
  t ->
  string ->
  Transaction.t option

val stats : t -> stats

val store :
  t ->
  pid:string ->
  tx_hashes:string list ->
  txs:Transaction.t list ->
  receipts_json:string list ->
  stats option

val peek_raw : t -> string -> encoded option

val publish_block : t -> member:('a -> Transaction.request) -> 'a frozen_block -> (unit, string) result

val lookup_raw : t -> string -> encoded option

val cached : t -> string -> cached

val store_with_log :
  t ->
  pid:string ->
  tx_hashes:string list ->
  txs:Transaction.t list ->
  receipts_json:string list ->
  unit

val cached_with_log :
  t ->
  string ->
  decoded option

val receipt_root_matches :
  Octra_consensus.C_types.epoch_header ->
  string list ->
  bool

val header_has_empty_bundle :
  Octra_consensus.C_types.epoch_header ->
  bool

val store_empty_header_with_log :
  t ->
  Octra_consensus.C_types.epoch_header ->
  unit

val cached_header :
  ?rules:Octra_core.Rule_graph.t -> t -> Octra_consensus.C_types.epoch_header ->
  Consensus_bundle_validation.accepted option

val node_runtime :
  ?rules:Octra_core.Rule_graph.t ->
  t ->
  node_runtime

val decode : ?hosts:Octra_core.Circle_host_names.t -> encoded -> (decoded, string) result

val parse_txs : encoded -> (Transaction.t list, string) result

val freeze_key : epoch_id:int64 -> round:int -> string

val freeze : t -> string -> Transaction.request frozen_block -> unit

val find_frozen : t -> string -> Transaction.request frozen_block option

val prune_frozen : t -> finalized_epoch:int64 -> unit

type preverify_purpose =
  | Build_proposal
  | Validate_proposal

val preverify_item_key :
  epoch:int ->
  purpose:preverify_purpose ->
  state_root:string ->
  tx_hash:string ->
  string

val run_preverify_once :
  ?epoch:int ->
  t ->
  purpose:preverify_purpose ->
  state_root:string ->
  tx_hashes:string list ->
  txs:Transaction.t list ->
  (string ->
   Transaction.t list ->
   Octra_core.Preverify_worker.batch Lwt.t) ->
  Octra_core.Preverify_worker.batch Lwt.t