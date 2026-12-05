(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type atomic_deps = {
  skip_recovery : unit -> bool;
  run_recovery : unit -> Octra_core.Startup_recovery.result;
  txlog_position : unit -> int * int;
  tx_count : unit -> int;
  set_total_tx_count : int -> unit;
}

type index_match =
  | Index_matched of int
  | Index_match_skipped of {
      irmin_last_epoch : int;
      chain_last_epoch : int;
    }
  | Index_mismatch of {
      irmin_last_epoch : int;
      chain_last_epoch : int;
    }

type index_match_deps = {
  irmin_last_epoch : unit -> int;
  chain_last_epoch : unit -> int;
  skip_index_match : unit -> bool;
  exit_fatal : unit -> unit;
}

val marker_label :
  string option ->
  string

val index_match :
  irmin_last_epoch:int ->
  chain_last_epoch:int ->
  skip_index_match:bool ->
  index_match

val run_atomic_recovery :
  atomic_deps ->
  unit

val run_index_match :
  index_match_deps ->
  unit