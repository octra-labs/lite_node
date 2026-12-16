(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t = {
  mutable latest : int;
  finalized : (int, Octra_consensus.C_types.finalize) Hashtbl.t;
  finalized_sets :
    (int, Octra_consensus.C_types.validator_set) Hashtbl.t;
  proposers : (int, Octra_core.Epochlog.proposer_info) Hashtbl.t;
  expected_roots : (int, string) Hashtbl.t;
  mutable apply_error : (int * string) option;
}

type callbacks = {
  find_finalized : int -> Octra_consensus.C_types.finalize option;
  find_finalized_with_set :
    int ->
    (Octra_consensus.C_types.finalize
     * Octra_consensus.C_types.validator_set) option;
  has_finalized : int -> bool;
  store_finalized : epoch:int -> Octra_consensus.C_types.finalize -> unit;
  store_finalized_with_set :
    epoch:int ->
    validator_set:Octra_consensus.C_types.validator_set ->
    Octra_consensus.C_types.finalize ->
    unit;
  store_proposer : int -> Octra_core.Epochlog.proposer_info -> unit;
  store_flow_proposer : Consensus_finalized_flow.proposer_info -> unit;
  store_expected_root : epoch:int -> root:string -> unit;
  remove_finalized : epoch:int -> unit;
  remove_proposer : epoch:int -> unit;
  prune_after_epoch : int -> unit;
  defer_apply : epoch:int -> reason:string -> unit;
  clear_apply : epoch:int -> unit;
  apply_error : int -> string option;
}

let create () = {
  latest = 0;
  finalized = Hashtbl.create 16;
  finalized_sets = Hashtbl.create 16;
  proposers = Hashtbl.create 16;
  expected_roots = Hashtbl.create 16;
  apply_error = None;
}

let defer_apply (t : t) ~epoch ~reason =
  t.apply_error <- Some (epoch, reason)

let clear_apply (t : t) ~epoch =
  match t.apply_error with
  | Some (at, _) when at = epoch -> t.apply_error <- None
  | _ -> ()

let apply_error (t : t) epoch =
  match t.apply_error with
  | Some (at, reason) when at = epoch -> Some reason
  | _ -> None

let latest t = t.latest

let find_finalized t epoch =
  Hashtbl.find_opt t.finalized epoch

let find_finalized_with_set t epoch =
  match
    Hashtbl.find_opt t.finalized epoch,
    Hashtbl.find_opt t.finalized_sets epoch
  with
  | Some finalize, Some validator_set -> Some (finalize, validator_set)
  | Some _, None
  | None, Some _ ->
    None
  | None, None ->
    None

let has_finalized t epoch =
  Hashtbl.mem t.finalized epoch

let store_finalized t epoch finalize =
  Hashtbl.replace t.finalized epoch finalize;
  Hashtbl.remove t.finalized_sets epoch

let store_finalized_with_set t epoch validator_set finalize =
  t.latest <- max t.latest epoch;
  Hashtbl.replace t.finalized epoch finalize;
  Hashtbl.replace t.finalized_sets epoch validator_set

let remove_finalized t epoch =
  clear_apply t ~epoch;
  Hashtbl.remove t.finalized epoch;
  Hashtbl.remove t.finalized_sets epoch

let find_proposer t epoch =
  Hashtbl.find_opt t.proposers epoch

let store_proposer t epoch proposer =
  Hashtbl.replace t.proposers epoch proposer

let store_flow_proposer t (proposer : Consensus_finalized_flow.proposer_info) =
  store_proposer
    t
    proposer.epoch
    {
      Octra_core.Epochlog.creator_addr = proposer.creator_addr;
      commit_round = proposer.commit_round;
    }

let remove_proposer t epoch =
  Hashtbl.remove t.proposers epoch

let prune_before table epoch =
  Hashtbl.filter_map_inplace (fun key value ->
    if key < epoch then None else Some value
  ) table

let prune_proposers_before t epoch =
  prune_before t.proposers epoch

let find_expected_root t epoch =
  Hashtbl.find_opt t.expected_roots epoch

let store_expected_root t epoch root =
  Hashtbl.replace t.expected_roots epoch root

let remove_expected_root t epoch =
  Hashtbl.remove t.expected_roots epoch

let prune_expected_roots_before t epoch =
  prune_before t.expected_roots epoch

let prune_after table epoch =
  Hashtbl.filter_map_inplace (fun key value ->
    if key > epoch then None else Some value
  ) table

let prune_after_epoch (t : t) epoch =
  t.latest <- min t.latest epoch;
  (match t.apply_error with
   | Some (at, _) when at > epoch -> t.apply_error <- None
   | _ -> ());
  prune_after t.finalized epoch;
  prune_after t.finalized_sets epoch;
  prune_after t.proposers epoch;
  prune_after t.expected_roots epoch

let callbacks t =
  {
    find_finalized = find_finalized t;
    find_finalized_with_set = find_finalized_with_set t;
    has_finalized = has_finalized t;
    store_finalized = (fun ~epoch finalize ->
      store_finalized t epoch finalize);
    store_finalized_with_set = (fun ~epoch ~validator_set finalize ->
      store_finalized_with_set t epoch validator_set finalize);
    store_proposer = store_proposer t;
    store_flow_proposer = store_flow_proposer t;
    store_expected_root = (fun ~epoch ~root ->
      store_expected_root t epoch root);
    remove_finalized = (fun ~epoch -> remove_finalized t epoch);
    remove_proposer = (fun ~epoch -> remove_proposer t epoch);
    prune_after_epoch = prune_after_epoch t;
    defer_apply = defer_apply t;
    clear_apply = clear_apply t;
    apply_error = apply_error t;
  }