(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_core
module G = C.Rule_graph
module E = C.Emission_policy

type t = { public : Z.t; hidden : Z.t; funds : (Z.t * Z.t, string) result }
type reading = Measured of t | Unknown_total
type reader = unit -> (reading, string) result Lwt.t
type period = Historical | Stored | Timed of int
let ( let* ) = Result.bind

let period rules ~chain_id head =
  if G.chain_id rules <> chain_id then Error "supply network differs"
  else if not (G.has_table rules) then Ok Historical else
  let* epoch = Option.to_result ~none:"supply head missing" (head ()) in
  let* _ = G.table_at ~rules ~chain_id (Int64.of_int epoch) in
  let state f = f rules ~epoch |> Result.map_error G.fault_message in
  let* standard = state G.standard in
  let* clock = state G.epoch_time in
  match standard, clock with
  | _, G.Active -> Ok (Timed epoch)
  | G.Active, G.Prior -> Ok Stored
  | G.Prior, G.Prior -> Ok Historical

let view public total funds =
  let* hidden = E.hidden_supply ~total_supply:total ~public_supply:public in
  Ok (Measured {public; hidden; funds})

let unknown_total = "historical total supply is unknown"

let public_within_ceiling state public =
  Z.sign public >= 0 && Z.leq public (C.Reward_cycle.ceiling state)

let amounts reserve retired =
  let number raw =
    let* value = E.remaining raw in
    if Z.sign value < 0 then Error "negative supply amount" else Ok value in
  let* reserve = number reserve in
  let* retired = number retired in
  Ok (reserve, retired)

let rpc read action =
  let open Lwt.Syntax in
  let* result = read () in
  match result with
  | Ok (Measured view) -> action view
  | Ok Unknown_total -> Lwt.return_error (C.Rpc.err 110 unknown_total None)
  | Error _ -> Lwt.return_error C.Rpc.supply_violation

let create ~rules ~chain_id ~head ~read ~public getenv =
  let policy = lazy (
    let* raw = Option.to_result ~none:"supply profile missing" (G.opening_profile rules) in
    let* profile = C.Reward_profile.decode ~chain_id:(G.chain_id rules) raw in
    Ok profile.policy) in
  fun () ->
    let open Lwt_result.Syntax in
    let* source = Lwt.return (period rules ~chain_id head) in
    let public = public () in
    let field key = Lwt_result.ok (read key) in
    match source with
    | Historical | Stored ->
      let* total = field "total_supply" in
      let* reserve = field "emission_remaining" in
      let* retired = field C.Emission_schedule.retired_key in
      let policy, legacy = match source with
        | Historical -> E.of_env getenv, E.legacy_total getenv
        | _ -> E.Allow, None in
      let* sum = Lwt.return (E.resolve_total ~policy ~stored:total ~legacy ~public_supply:public) in
      Lwt.return (view public sum (amounts reserve retired))
    | Timed epoch ->
      let* policy = Lwt.return (Lazy.force policy) in
      let* money = C.Reward_restart.money ~rules ~read ~epoch policy in
      match C.Reward_cycle.total money with
      | None when public_within_ceiling money public -> Lwt.return_ok Unknown_total
      | None -> Lwt.return_error "public balances exceed observed ceiling"
      | Some total -> Lwt.return (view public total (Ok (money.remaining, money.retired)))