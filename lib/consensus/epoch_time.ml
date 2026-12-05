(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t = int64

type proposal_kind = Fresh | Reproposal

type rule = Historical | Uniform | Ready

let interval_ms = 10_000L
let interval_seconds = 10.0
let initial_drift_ms = 300_000L
let max_future_ms = 5_000L
let proposal_wait_budget_ms = Int64.add interval_ms max_future_ms
let max_seconds = 9.22e15

let of_seconds seconds =
  match classify_float seconds with
  | FP_nan | FP_infinite -> Error "epoch time is not finite"
  | FP_normal | FP_subnormal | FP_zero ->
    if seconds < 0. || seconds > max_seconds then
      Error "epoch time is out of range"
    else
      Ok (Int64.of_float (Float.floor (seconds *. 1000.)))

let to_z value = Z.of_int64 value

let minimum_ms = function
  | Historical | Uniform -> interval_ms
  | Ready -> 0L

let delay_ms ~rule ~now ~previous =
  match of_seconds now, of_seconds previous with
  | Ok now_ms, Ok previous_ms ->
    let target_ms = Int64.add previous_ms (minimum_ms rule) in
    if now_ms >= target_ms then 0L
    else Int64.sub target_ms now_ms
  | Error _, _ | _, Error _ ->
    interval_ms

let next_delay_ms ~now ~previous = delay_ms ~rule:Uniform ~now ~previous

let check_entry ~rule ~previous ~entry =
  match of_seconds entry with
  | Error error -> Error error
  | Ok entry_ms ->
    match previous with
    | Some previous_ms when entry_ms < previous_ms ->
      Error "epoch time is not monotonic"
    | Some previous_ms
      when Int64.sub entry_ms previous_ms < minimum_ms rule ->
      Error "epoch time interval is below protocol minimum"
    | _ -> Ok entry_ms

let check_time ~rule ~now ~previous ~entry =
  match of_seconds now, check_entry ~rule ~previous ~entry with
  | Error error, _ | _, Error error -> Error error
  | Ok now_ms, Ok entry_ms ->
    begin
      match previous with
      | None ->
        let drift = Int64.abs (Int64.sub entry_ms now_ms) in
        if drift > initial_drift_ms then
          Error "initial epoch time drift exceeds limit"
        else
          Ok entry_ms
      | Some _ ->
        let future =
          if entry_ms > now_ms then
            Int64.sub entry_ms now_ms
          else
            0L
        in
        if future > max_future_ms then
          Error "epoch time is too far in the future"
        else
          Ok entry_ms
    end

let check ~now ~previous ~entry = check_time ~rule:Uniform ~now ~previous ~entry

let check_reproposal ~previous ~entry =
  check_entry ~rule:Historical ~previous ~entry

let check_proposal ~rule ~kind ~now ~previous ~entry =
  match rule, kind with
  | Historical, Reproposal -> check_reproposal ~previous ~entry
  | Historical, Fresh
  | Uniform, Fresh
  | Uniform, Reproposal
  | Ready, Fresh
  | Ready, Reproposal -> check_time ~rule ~now ~previous ~entry