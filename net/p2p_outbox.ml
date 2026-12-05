(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module B = P2p_frame_budget

type route = Original | Copy

type charge = { route : route; final : bool; bytes : int }
type count = { mutable frames : int; mutable bytes : int }
type usage = { all : count; copies : count; ordinary : count; ordinary_copies : count }
type t = {
  used : usage;
  written : usage;
  recent : (float * charge * string option) Queue.t;
  firsts : (string, unit) Hashtbl.t;
  burst : count;
  mutable burst_start : float;
  mutable next_log : float;
  mutable relay_skips : int;
  mutable finalize_skips : int;
}

let count () = {frames = 0; bytes = 0}
let usage () = {all = count (); copies = count (); ordinary = count (); ordinary_copies = count ()}
let create () = {used = usage (); written = usage (); recent = Queue.create (); firsts = Hashtbl.create 32;
  burst = count (); burst_start = neg_infinity; next_log = neg_infinity;
  relay_skips = 0; finalize_skips = 0}

let clear used = List.iter (fun row -> row.frames <- 0; row.bytes <- 0)
  [used.all; used.copies; used.ordinary; used.ordinary_copies]

let limit local confirmed = match local, confirmed with
  | B.Validator, B.Validator -> B.validator_consensus_limit
  | _ -> B.observer_consensus_limit

let change used (item : charge) sign =
  let add row =
    row.frames <- row.frames + sign;
    row.bytes <- row.bytes + sign * item.bytes in
  add used.all;
  if item.route = Copy then add used.copies;
  if not item.final then begin
    add used.ordinary;
    if item.route = Copy then add used.ordinary_copies
  end

let fits ?(reliable = false) used (item : charge) ~frames ~bytes =
  let share n parts = n / 32 * parts + n mod 32 * parts / 32 in
  let room total copies parts =
    let own field = if item.route = Copy then field copies else field total - field copies in
    own (fun c -> c.frames) < share frames parts
    && item.bytes <= share bytes parts - own (fun c -> c.bytes) in
  let headroom = if reliable then 1 else 0 in
  let total = 30 + 2 * headroom in
  item.bytes >= 0 && used.all.frames < share frames total
  && item.bytes <= share bytes total - used.all.bytes && room used.all used.copies (15 + headroom)
  && (item.final || room used.ordinary used.ordinary_copies (12 + headroom))

let fresh t = function Some id -> not (Hashtbl.mem t.firsts id) | None -> false

let count_room t (limit : B.limit) proof =
  limit.max_frames > B.observer_consensus_limit.max_frames || Hashtbl.length t.firsts = 0 || fresh t proof ||
  t.written.all.frames - Hashtbl.length t.firsts < limit.max_frames - limit.max_frames / 4

let rec expire t ~now window = match Queue.peek_opt t.recent with
  | Some (at, sent, first) when now -. at >= window ->
    ignore (Queue.take t.recent);
    Option.iter (Hashtbl.remove t.firsts) first;
    change t.used sent (-1); change t.written sent (-1);
    expire t ~now window
  | _ -> ()

let reserve t ~now (limit : B.limit) item =
  expire t ~now limit.window_s;
  let ok = fits t.used item ~frames:limit.max_frames ~bytes:limit.max_bytes in
  if ok then change t.used item 1;
  ok

let may_write t ~now (limit : B.limit) item =
  expire t ~now limit.window_s;
  fits t.written item ~frames:limit.max_frames ~bytes:limit.max_bytes

let burst_s = 0.05

let write_delay t ~now (limit : B.limit) (item : charge) =
  let remaining = t.burst_start +. burst_s -. now in
  if remaining <= 0. || (t.burst.frames < limit.max_frames / 32
    && item.bytes <= limit.max_bytes / 16 - t.burst.bytes)
  then 0. else min burst_s remaining

let sent ?proof t ~now (item : charge) =
  if now -. t.burst_start >= burst_s then begin
    t.burst_start <- now; t.burst.frames <- 0; t.burst.bytes <- 0
  end;
  t.burst.frames <- t.burst.frames + 1;
  t.burst.bytes <- t.burst.bytes + item.bytes;
  change t.written item 1;
  let first = if item.final && fresh t proof then proof else None in
  Option.iter (fun id -> Hashtbl.replace t.firsts id ()) first;
  Queue.add (now, item, first) t.recent
let cancel t item = change t.used item (-1)

let report t ~now =
  if now < t.next_log then false else begin t.next_log <- now +. 10.; true end

let note_skip t (item : charge) =
  let incr n = if n = max_int then n else n + 1 in
  if item.route = Copy then t.relay_skips <- incr t.relay_skips;
  if item.final then t.finalize_skips <- incr t.finalize_skips