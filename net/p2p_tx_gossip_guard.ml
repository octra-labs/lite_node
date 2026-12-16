(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

type cfg = {
  window_s : float;
  max_msgs : int;
  max_bytes : int;
  max_payload_bytes : int;
  max_inv_request : int;
  max_get_reply : int;
}

type bucket = {
  mutable start : float;
  mutable msgs : int;
  mutable bytes : int;
  mutable last_seen : float;
}

type t = {
  peers : (string, bucket) Hashtbl.t;
  mutable seen : P2p_tx_seen.t;
}

type verdict =
  | Accept
  | Drop of string

let default = {
  window_s = 60.0;
  max_msgs = 4096;
  max_bytes = 64 * 1024 * 1024;
  max_payload_bytes = P2p_tx_gossip.max_tx_json + 4096;
  max_inv_request = 256;
  max_get_reply = 64;
}

let bucket_ttl_s = 300.0

let max_buckets = 4096

let create () =
  { peers = Hashtbl.create 64; seen = P2p_tx_seen.empty }

let remember t ~now key =
  let seen, fresh = P2p_tx_seen.step t.seen ~now key in
  t.seen <- seen;
  fresh

let recent t ~now key = P2p_tx_seen.recent t.seen ~now key

let reset b now =
  b.start <- now;
  b.msgs <- 0;
  b.bytes <- 0;
  b.last_seen <- now

let rec take n xs =
  if n <= 0 then []
  else
    match xs with
    | [] -> []
    | x :: rest -> x :: take (n - 1) rest

let prune ?(ttl = bucket_ttl_s) ?(max_entries = max_buckets) t ~now =
  let t = t.peers in
  Hashtbl.fold
    (fun peer b acc ->
      if now -. b.last_seen > ttl then peer :: acc else acc)
    t
    []
  |> List.iter (Hashtbl.remove t);
  let overflow = Hashtbl.length t - max_entries in
  if overflow > 0 then
    Hashtbl.fold
      (fun peer b acc -> (b.last_seen, peer) :: acc)
      t
      []
    |> List.sort (fun (ta, pa) (tb, pb) ->
      let by_time = compare ta tb in
      if by_time <> 0 then by_time else String.compare pa pb)
    |> take overflow
    |> List.iter (fun (_, peer) -> Hashtbl.remove t peer)

let size t =
  Hashtbl.length t.peers

let retry_at ~cfg t ~peer ~now =
  match Hashtbl.find_opt t.peers peer with
  | Some b when now < b.start +. cfg.window_s -> b.start +. cfg.window_s
  | _ -> now +. cfg.window_s

let get_bucket t peer now =
  prune t ~now;
  let t = t.peers in
  match Hashtbl.find_opt t peer with
  | Some b ->
    b.last_seen <- now;
    b
  | None ->
    let b = { start = now; msgs = 0; bytes = 0; last_seen = now } in
    Hashtbl.replace t peer b;
    b

let admit ?(cfg=default) t ~now ~peer ~bytes =
  if bytes > cfg.max_payload_bytes then
    Drop "payload_too_large"
  else
    let b = get_bucket t peer now in
    if now -. b.start >= cfg.window_s then
      reset b now;
    let next_msgs = b.msgs + 1 in
    let next_bytes = b.bytes + bytes in
    if next_msgs > cfg.max_msgs then
      Drop "message_budget"
    else if next_bytes > cfg.max_bytes then
      Drop "byte_budget"
    else begin
      b.msgs <- next_msgs;
      b.bytes <- next_bytes;
      Accept
    end

let uniq xs =
  let seen = Hashtbl.create (List.length xs) in
  let rec collect kept = function
    | [] -> List.rev kept
    | hash :: rest when Hashtbl.mem seen hash -> collect kept rest
    | hash :: rest ->
      Hashtbl.add seen hash ();
      collect (hash :: kept) rest in
  collect [] xs

let inventory ?(cfg = default) ~has hashes =
  let held, missing = List.partition has (uniq hashes) in
  take cfg.max_inv_request missing, held

let plan_inv ?cfg ~has hashes = fst (inventory ?cfg ~has hashes)

let plan_get ?(cfg=default) ~has hashes =
  hashes
  |> uniq
  |> List.filter has
  |> take cfg.max_get_reply