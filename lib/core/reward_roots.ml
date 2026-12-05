(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Heights = Map.Make (Int)

type point = Outside | Parent | Earlier of int

let depth = 64
let missing = "reward finalized history unavailable"

let point ~epoch height =
  if epoch <= 0L || height < 0L || height >= epoch then Outside else
  let lag = Int64.sub (Int64.pred epoch) height in
  if lag = 0L then Parent
  else if lag > Int64.of_int depth || height > Int64.of_int max_int then Outside
  else Earlier (Int64.to_int height)

let known = Option.fold ~none:false ~some:(fun root -> Result.is_ok (Octra_net.Oce1.hash32_bytes root))

let assigned rules chain_id =
  chain_id = "octra-mainnet" && Option.fold ~none:false ~some:Rule_graph.has_table rules

let resolve ?rules ~epoch ~parent height =
  match point ~epoch height, Option.bind rules Rule_graph.stopped_parent with
  | Outside, _ -> `Outside
  | _, Some s when epoch > Int64.of_int s.head.epoch_id && height <= Int64.of_int s.head.epoch_id ->
    if height = Int64.of_int s.head.epoch_id then `Root (String.sub s.head.state_root 0 64) else `Outside
  | Parent, _ -> `Root parent
  | Earlier at, _ -> `Read at

let prepare ?rules ~epoch ~parent ~read txs =
  let open Lwt.Syntax in
  let rec load rows = function
    | [] -> Lwt.return_ok (fun at -> match Heights.find_opt at rows with
      | Some raw -> Lwt.return_some raw | None -> read at)
    | tx :: rest ->
      if tx.Transaction.op_type <> Transaction.ValidatorReady then load rows rest else
      match Reward_ready.decode tx.message with
      | Error _ -> load rows rest
      | Ok mark -> match resolve ?rules ~epoch ~parent mark.head.height with
        | `Root value when not (known (Some value)) -> Lwt.return_error missing
        | `Read at when not (Heights.mem at rows) ->
          let* root = read at in
          begin match root with
          | Some raw when known root -> load (Heights.add at raw rows) rest
          | _ -> Lwt.return_error missing
          end
        | `Outside | `Root _ | `Read _ -> load rows rest in
  load Heights.empty txs