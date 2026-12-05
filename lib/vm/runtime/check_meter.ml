(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type t = {
  work : int;
  price : Z.t;
  ou : Z.t;
  grant : Z.t -> int;
  slot : unit -> bool;
  first : int;
  priced : bool;
  mutable count : int;
  mutable limit : int;
  mutable refusal : string option;
}

type step = Refused of string | Started of { count : int; limit : int; cut : int }

let reason = "program check fee exceeds ou"

let unpriced = "program check outside a priced call"

let create ~work ~price ~ou ~grant ~slot =
  let first = grant ou in
  {work; price; ou; grant; slot; first; priced = true; count = 0; limit = first; refusal = None}

let closed ~work =
  {work; price = Z.zero; ou = Z.zero; grant = (fun _ -> 0); slot = (fun () -> false); first = 0; priced = false;
    count = 0; limit = 0; refusal = None}

let next ~price ~ou ~grant ~count ~limit ~used ~frame =
  let count = count + 1 in
  let left = Z.sub ou (Z.mul (Z.of_int count) price) in
  if Z.sign left < 0 then Refused reason
  else
    let next = min limit (grant left) in
    let cut = limit - next in
    if used > frame - cut then Refused reason else Started {count; limit = next; cut}

let start meter ~used ~frame =
  match meter.refusal with
  | Some _ -> false
  | None when not meter.priced ->
    meter.refusal <- Some unpriced;
    false
  | None ->
    match next ~price:meter.price ~ou:meter.ou ~grant:meter.grant ~count:meter.count ~limit:meter.limit ~used ~frame with
    | Refused why ->
      meter.refusal <- Some why;
      false
    | Started {count; limit; _} ->
      if not (meter.slot ()) then raise Octra_core.Private_slots.Full;
      meter.count <- count;
      meter.limit <- limit;
      true

let work meter = meter.work

let count meter = meter.count

let counted meter = if meter.priced then Some meter.count else None

let cut meter = meter.first - meter.limit

let refusal meter = meter.refusal