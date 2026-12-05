(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type policy = {
  interval : int64;
  retain : int;
}

type outcome =
  | Published of int64
  | Failed

type event =
  | Finalized of int64
  | Table_changed of { epoch : int64; height : int64 }
  | Finalized_after of {
      epoch : int64;
      minimum : int64;
    }
  | Completed of {
      epoch : int64;
      outcome : outcome;
    }

type effect =
  | Capture of int64
  | Retain of int

type t = {
  published : int64 option;
  running : (int64 * bool) option;
  seen : int64 option;
  missed : int64 option;
}

let policy ~interval ~retain =
  if Int64.compare interval 1L < 0 then
    Error "sync interval must be positive"
  else if retain < 2 then
    Error "sync retention must be at least two"
  else
    Ok { interval; retain }

let default =
  match policy ~interval:360L ~retain:2 with
  | Ok value -> value
  | Error reason -> invalid_arg reason

let interval policy = policy.interval
let retention policy = policy.retain

let init ~published = {
  published;
  running = None;
  seen = published;
  missed = None;
}

let published t = t.published
let running t = Option.map fst t.running

let target policy epoch =
  Int64.sub epoch (Int64.rem epoch policy.interval)

let due published epoch =
  match published with
  | None -> true
  | Some prior -> Int64.compare epoch prior > 0

let finalized ~change policy t epoch minimum =
  if Int64.compare epoch 0L < 0 then
    Error "finalized epoch is negative"
  else if Int64.compare minimum 0L < 0 then
    Error "sync minimum epoch is negative"
  else if Int64.compare minimum epoch > 0 then
    Error "sync minimum epoch exceeds finalized head"
  else
    match t.seen with
    | Some seen when Int64.compare epoch seen < 0 -> Ok (t, [])
    | _ ->
        let next = { t with seen = Some epoch } in
        let pending = change && due t.published minimum in
        let exact = pending && t.missed <> Some minimum in
        let target = if exact then minimum else if pending then epoch
          else Int64.max minimum (target policy epoch) in
        begin
          match t.running with
          | Some _ -> Ok (next, [])
          | None when due t.published target ->
              Ok ({ next with running = Some (target, exact) }, [Capture target])
          | None -> Ok (next, [])
        end

let completed policy t epoch outcome =
  match t.running with
  | None -> Error "sync completion has no active capture"
  | Some (running, _) when running <> epoch ->
      Error "sync completion epoch mismatch"
  | Some (_, exact) ->
      begin
        match outcome with
        | Failed ->
            let missed = if exact then Some epoch else t.missed in
            Ok ({ t with running = None; missed }, [])
        | Published height when exact && height <> epoch ->
            Error "table snapshot height differs"
        | Published published_epoch ->
            if Int64.compare published_epoch epoch < 0 then
              Error "sync published epoch precedes capture target"
            else
            let published =
              match t.published with
              | None -> published_epoch
              | Some prior -> Int64.max prior published_epoch
            in
            Ok ({ t with published = Some published; running = None; missed = None }, [Retain policy.retain])
      end

let step policy t = function
  | Finalized epoch -> finalized ~change:false policy t epoch 0L
  | Finalized_after { epoch; minimum } -> finalized ~change:false policy t epoch minimum
  | Table_changed { epoch; height } -> finalized ~change:true policy t epoch height
  | Completed { epoch; outcome } -> completed policy t epoch outcome