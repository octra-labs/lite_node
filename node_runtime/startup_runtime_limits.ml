(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type env = {
  int_value : string -> int -> int;
  opt : string -> string option;
}

type private_limits = {
  max_stealth_defer : int;
  max_stealth_per_epoch : int;
  max_fhe_per_epoch : int;
  stealth_inline_verify_allowed : bool;
}

type consensus_limits = {
  quarantine_mismatch_threshold : int;
  quarantine_poll_sec : float;
  quarantine_ahead_streak_threshold : int;
  quarantine_ahead_grace_epochs : int;
  quarantine_ahead_drift_tolerance : int;
  soft_catchup_max_lag : int;
  consensus_liveness_stall_sec : float;
  bundle_cache_cap : int;
}

let bool_flag = function
  | Some "1" | Some "true" -> true
  | _ -> false

let z_value raw ~default =
  match raw with
  | Some s -> (try Z.of_string s with _ -> default)
  | None -> default

let limited_int env name ~default ~low ~high =
  let value = env.int_value name default in
  if value < low || value > high then default else value

let limited_z raw ~default ~high =
  let value = z_value raw ~default:default in
  if Z.sign value <= 0 || Z.gt value high then default else value

let private_limits env =
  {
    max_stealth_defer =
      limited_int env "OCTRA_STEALTH_MAX_DEFER" ~default:30 ~low:0 ~high:10_000;
    max_stealth_per_epoch =
      limited_int env "OCTRA_STEALTH_MAX_PER_EPOCH" ~default:4 ~low:0 ~high:128;
    max_fhe_per_epoch =
      limited_int env "OCTRA_FHE_MAX_PER_EPOCH" ~default:8 ~low:0 ~high:128;
    stealth_inline_verify_allowed =
      bool_flag (env.opt "OCTRA_STEALTH_INLINE_VERIFY");
  }

let consensus_limits env =
  let liveness_floor =
    (Octra_consensus.C_engine.max_timeout_ms / 1000) + 30
  in
  {
    quarantine_mismatch_threshold =
      limited_int env "OCTRA_QUARANTINE_MISMATCH_THRESHOLD"
        ~default:3 ~low:1 ~high:100;
    quarantine_poll_sec =
      float_of_int (limited_int env "OCTRA_QUARANTINE_POLL_SEC"
        ~default:15 ~low:1 ~high:300);
    quarantine_ahead_streak_threshold =
      limited_int env "OCTRA_QUARANTINE_AHEAD_STREAK_THRESHOLD"
        ~default:5 ~low:1 ~high:100;
    quarantine_ahead_grace_epochs =
      limited_int env "OCTRA_QUARANTINE_AHEAD_GRACE_EPOCHS"
        ~default:32 ~low:0 ~high:100_000;
    quarantine_ahead_drift_tolerance =
      limited_int env "OCTRA_QUARANTINE_AHEAD_DRIFT_TOLERANCE"
        ~default:2 ~low:0 ~high:10_000;
    soft_catchup_max_lag =
      limited_int env "OCTRA_CATCHUP_SOFT_MAX_LAG"
        ~default:4 ~low:0 ~high:10_000;
    consensus_liveness_stall_sec =
      float_of_int (limited_int env "OCTRA_BFT_LIVENESS_STALL_SEC"
        ~default:liveness_floor ~low:liveness_floor ~high:3_600);
    bundle_cache_cap =
      limited_int env "OCTRA_BUNDLE_CACHE_CAP"
        ~default:4096 ~low:64 ~high:65_536;
  }

let proposal_limits env ~default_max_ou =
  let max_txs = limited_int env "OCTRA_BFT_PROPOSAL_MAX_TXS"
    ~default:1000 ~low:1 ~high:10_000 in
  let max_bytes = limited_int env "OCTRA_BFT_PROPOSAL_MAX_BYTES"
    ~default:5_000_000 ~low:1024 ~high:(32 * 1024 * 1024) in
  let max_ou =
    limited_z (env.opt "OCTRA_BFT_PROPOSAL_MAX_OU")
      ~default:default_max_ou ~high:default_max_ou
  in
  Consensus_proposal.limits ~max_txs ~max_bytes ~max_ou

let multi_exec_max env =
  limited_int env "OCTRA_MULTI_EXEC_MAX_CALLS" ~default:8 ~low:1 ~high:64