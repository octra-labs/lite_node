(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

let max_ou = Z.of_int 10_000_000_000
let max_staging_txs = 100_000
let staging_ttl = 600.
let byte_config = Staging_bytes.of_env Sys.getenv_opt

let check_config () = Result.map (fun _ -> ()) byte_config

type preview_hold = {head : int64; count : int; after : int64}
type hold_mode = Grow | Renew

let hold_after ?(mode = Grow) head previous =
  match previous with
  | Some previous when previous.head = head -> previous
  | _ ->
    let count = match mode, previous with
      | Grow, _ -> min 6 (1 + Option.fold ~none:0 ~some:(fun value -> value.count) previous)
      | Renew, Some value -> value.count
      | Renew, None -> invalid_arg "preview hold missing" in
    let delay = Int64.of_int (1 lsl (count - 1)) in
    let after = if head > Int64.sub Int64.max_int delay then Int64.max_int
      else Int64.add head delay in
    {head; count; after}

type price = Fixed of Z.t | Reserved of {limits : Transaction.limits; held : Z.t; parent : string}

let fixed (tx : Transaction.t) = {tx with ou = Fixed tx.ou}

let member (tx : price Transaction.body) = match tx.ou with
  | Fixed fee -> Transaction.Exact {tx with ou = fee}
  | Reserved offer -> Transaction.Budgeted {tx with ou = offer.limits}

let ordinary (tx : price Transaction.body) = match tx.ou with
  | Fixed fee -> Some {tx with ou = fee}
  | Reserved _ -> None

let bid (tx : price Transaction.body) = match tx.ou with Fixed fee -> fee | Reserved offer -> offer.held

let price_parent head = Digestif.SHA256.(to_raw_string (digest_string (Head_record.to_json head)))

let quoted_at pin tx = match tx.Transaction.ou with
  | Fixed _ -> true
  | Reserved offer -> Lazy.force pin = Some offer.parent

type entry = {
  tx : price Transaction.body;
  ou : Z.t;
  key : string;
  added_at : float;
  hash : string;
  bytes : int;
  wire_size : int Lazy.t;
  usage : Staging_bytes.usage;
  turn : int;
  duty : bool;
  mutable preview : preview_hold option;
}

type market = Unread | Read of (Transaction.t -> bool)

let future_limit = 16

let staging : (string, entry) Hashtbl.t = Hashtbl.create 200
let arrivals = ref 0
let generation = ref 0
let hash_index : (string, entry) Hashtbl.t = Hashtbl.create 200

module Notices : sig
  type state
  type message = Offer of string * int | Ahead of string | Sent of string * float | Wait of string * float | Wanted of string
    | Stop of string | Forget of string | Clear
  val empty : state
  val step : state -> message -> state
  val select : state -> now:float -> limit:int -> string list
  val fits : state -> count:int -> bytes:int -> bool
  val offer : string -> unit
  val submit : confirmed:(string -> int) -> string -> unit
  val stop : string -> unit
  val forget : string -> unit
  val withheld : until:float -> string -> unit
  val wanted : string -> unit
  val record : now:float -> string -> unit
  val room : count:int -> bytes:int -> bool
  val due : now:float -> limit:int -> string list
  val current : now:float -> drift:float -> duty:(Transaction.t -> bool) -> confirmed:(string -> int) -> string -> bool
  val clear : unit -> unit
end = struct
  module Hashes = Map.Make (String)
  module First = Map.Make (Int)
  module Times = Set.Make (struct type t = float * string let compare = compare end)
  type phase = Fresh of int | Later of float * int | Quiet
  type state = {rows : (phase * int) Hashes.t; first : string First.t; times : Times.t;
    sequence : int; count : int; bytes : int}
  type message = Offer of string * int | Ahead of string | Sent of string * float | Wait of string * float | Wanted of string
    | Stop of string | Forget of string | Clear
  let empty = {rows = Hashes.empty; first = First.empty; times = Times.empty; sequence = 0; count = 0; bytes = 0}
  let unlink s h = function
    | Fresh i -> {s with first = First.remove i s.first}
    | Later (at, _) -> {s with times = Times.remove (at, h) s.times}
    | Quiet -> s
  let charged bytes = if bytes > 0 then 1 else 0
  let rec step s = function
    | Clear -> empty
    | (Offer (h, _) | Ahead h) as msg ->
      let bytes = match msg with Offer (_, n) -> n | _ -> 0 in
      (match Hashes.find_opt h s.rows with
      | Some (Quiet, _) -> s
      | Some (p, old) when old <> bytes ->
        {s with rows = Hashes.add h (p, bytes) s.rows;
          count = s.count + charged bytes - charged old; bytes = s.bytes + bytes - old}
      | Some _ -> s
      | None -> {s with rows = Hashes.add h (Fresh s.sequence, bytes) s.rows;
        first = First.add s.sequence h s.first; sequence = s.sequence + 1;
        count = s.count + charged bytes; bytes = s.bytes + bytes})
    | (Stop h | Forget h) as msg ->
      let s = match Hashes.find_opt h s.rows with
        | Some ((Fresh _ | Later _) as p, bytes) ->
          let s = unlink s h p in {s with count = s.count - charged bytes; bytes = s.bytes - bytes}
        | _ -> s in
      {s with rows = (match msg with Stop _ -> Hashes.add h (Quiet, 0) s.rows | _ -> Hashes.remove h s.rows)}
    | Wanted h ->
      (match Hashes.find_opt h s.rows with
      | Some (Later (at, n), bytes) when n > 0 -> {s with rows = Hashes.add h (Later (at, 0), bytes) s.rows}
      | _ -> s)
    | (Sent (h, now) | Wait (h, now)) as msg ->
      match Hashes.find_opt h s.rows with
      | None | Some (Quiet, _) -> s
      | Some (Later (at, _), _) when (match msg with Sent _ -> at > now | _ -> false) -> s
      | Some (Later (_, n), _) when n >= 4 && (match msg with Sent _ -> true | _ -> false) -> step s (Stop h)
      | Some (p, bytes) ->
        let s = unlink s h p in
        let n = match p with Later (_, n) -> n | _ -> 0 in
        let time, n = match msg with
          | Wait _ -> now, 0
          | _ -> now +. float_of_int (1 lsl (2 * min 3 n)), n + 1 in
        {s with times = Times.add (time, h) s.times; rows = Hashes.add h (Later (time, n), bytes) s.rows}

  let owner = ref empty
  let send msg = owner := step !owner msg
  let offer h = Option.iter (fun (e : entry) -> send (Offer (h, e.bytes))) (Hashtbl.find_opt hash_index h)
  let submit ~confirmed h = Option.iter (fun (e : entry) ->
    send (if e.tx.nonce > 0 && e.tx.nonce - 1 = confirmed e.tx.from then Offer (h, e.bytes) else Ahead h))
    (Hashtbl.find_opt hash_index h)
  let stop h = if Hashtbl.mem hash_index h then send (Stop h)
  let forget h = send (Forget h)
  let withheld ~until h = send (Wait (h, until))
  let wanted h = send (Wanted h)
  let record ~now h = send (Sent (h, now))
  let fits s ~count ~bytes = s.count < count && s.bytes < bytes
  let room ~count ~bytes = fits !owner ~count ~bytes
  let select s ~now ~limit =
    let repeats = Times.to_seq s.times |> Seq.take_while (fun (t, _) -> t <= now)
      |> Seq.take limit |> Seq.map snd |> List.of_seq in
    let fresh = First.to_seq s.first |> Seq.take (limit - List.length repeats) |> Seq.map snd |> List.of_seq in
    repeats @ fresh
  let due ~now ~limit = select !owner ~now ~limit

  let current ~now ~drift ~duty ~confirmed h = match Hashtbl.find_opt hash_index h with
    | None -> false
    | Some e ->
      e.tx.nonce > confirmed e.tx.from &&
      (Float.abs (now -. e.tx.timestamp) <= drift ||
       e.tx.op_type = Transaction.ValidatorReady && Option.fold ~none:false ~some:duty (ordinary e.tx))

  let clear () = send Clear
end

module Preview : sig
  type state
  type message =
    | Check of int64 option * string
    | Ready of int64 option * string
    | Refuse of { head : int64; epoch : int64; hash : string }
    | Hold of { head : int64; epoch : int64; hash : string }
    | Renew of { head : int64; epoch : int64; hash : string }
    | Sweep
  val empty : state
  val step : limit:int -> state -> message -> state * (unit, string) result
  val send : message -> (unit, string) result
end = struct
  module Hashes = Set.Make (String)
  type state = { head : int64; hashes : Hashes.t; size : int; full : bool }
  type message =
    | Check of int64 option * string
    | Ready of int64 option * string
    | Refuse of { head : int64; epoch : int64; hash : string }
    | Hold of { head : int64; epoch : int64; hash : string }
    | Renew of { head : int64; epoch : int64; hash : string }
    | Sweep

  let empty = { head = -1L; hashes = Hashes.empty; size = 0; full = false }

  let advance state = function
    | Some head when head > state.head -> { empty with head }
    | _ -> state

  let step ~limit state = function
    | Sweep -> {state with full = false}, Ok ()
    | Check (head, hash) ->
      let state = advance state head in
      let result =
        if Hashes.mem hash state.hashes then Error "preview refused in this epoch"
        else if state.full then Error "staging full until epoch commit"
        else Ok () in
      state, result
    | Ready (head, hash) ->
      let state = advance state head in
      state, (if Hashes.mem hash state.hashes then Error "preview refused in this epoch"
        else Ok ())
    | Refuse { head; epoch; hash } ->
      if head < 0L || head = Int64.max_int || head < state.head
         || epoch <> Int64.succ head then
        state, Error "preview epoch changed"
      else
        let state = advance state (Some head) in
        if Hashes.mem hash state.hashes then state, Ok ()
        else if state.size >= limit then
          { state with full = true }, Ok ()
        else { state with hashes = Hashes.add hash state.hashes; size = state.size + 1 }, Ok ()
    | Hold { head; epoch; hash = _ }
    | Renew { head; epoch; hash = _ } ->
      if head < 0L || head = Int64.max_int || head < state.head
         || epoch <> Int64.succ head then
        state, Error "preview epoch changed"
      else advance state (Some head), Ok ()

  let send =
    let state = ref empty in
    let lock = Mutex.create () in
    fun message ->
      Mutex.lock lock;
      Fun.protect ~finally:(fun () -> Mutex.unlock lock) (fun () ->
        let next, result = step ~limit:max_staging_txs !state message in
        let next, result = match message, result with
          | Hold {head; hash; _}, Ok () ->
            begin match Hashtbl.find_opt hash_index hash with
            | None -> next, Ok ()
            | Some entry -> entry.preview <- Some (hold_after head entry.preview); next, Ok ()
            end
          | Renew {head; hash; _}, Ok () ->
            begin match Hashtbl.find_opt hash_index hash with
            | Some ({preview = Some _; _} as entry) ->
              entry.preview <- Some (hold_after ~mode:Renew head entry.preview);
              next, Ok ()
            | _ -> next, Error "preview hold missing"
            end
          | (Check (_, hash) | Ready (_, hash)), _ ->
            let held = match Hashtbl.find_opt hash_index hash with
              | Some entry -> Option.fold ~none:false
                  ~some:(fun held -> next.head < held.after) entry.preview
              | None -> false in
            next, (if held then Error "preview refused in this epoch" else result)
          | _ -> next, result in
        state := next;
        result)
end

let balance_cost fee (tx : _ Transaction.body) =
  match tx.op_type with
  | DecryptOp | ClaimOp | StealthOp | PrivateOp -> fee
  | _ -> Z.add tx.amount fee

let public_balance_cost (tx : Transaction.t) = balance_cost tx.ou tx
let retained tx = balance_cost (bid tx) tx

type queue_state =
  | Ready of { expires_at : float }
  | Wait_price of { expires_at : float }
  | Wait_preview of { after : int64; attempts : int; expires_at : float }
  | Wait_nonce of { expected : int; expires_at : float }
  | Nonce_used of { confirmed : int; expires_at : float }

let compare_entry_rate a b =
  Z.compare
    (Z.mul (bid b.tx) a.ou)
    (Z.mul (bid a.tx) b.ou)

module Index_key = struct
  type t = string * int * string

  let compare (af, an, ah) (bf, bn, bh) =
    let sender = String.compare af bf in
    if sender <> 0 then sender
    else
      let nonce = Int.compare an bn in
      if nonce <> 0 then nonce else String.compare ah bh
end

module Index = Map.Make(Index_key)
module Sender_queue = Map.Make(String)

module Selection_head = Set.Make(struct
  type t = string * entry

  let compare (sender_a, a) (sender_b, b) =
    let turn = Int.compare a.turn b.turn in
    if turn <> 0 then turn else
    let rate = compare_entry_rate a b in
    if rate <> 0 then rate
    else
      let hash = String.compare a.hash b.hash in
      if hash <> 0 then hash else String.compare sender_a sender_b
end)

module Evict_index = Set.Make(struct
  type t = entry

  let compare a b =
    let rate = compare_entry_rate b a in
    if rate <> 0 then rate
    else
      let hash = String.compare a.hash b.hash in
      if hash <> 0 then hash else String.compare a.key b.key
end)

module Byte_order = struct
  type t = entry

  let compare a b =
    let rate = Z.compare
      (Z.mul (bid a.tx) (Z.of_int b.bytes))
      (Z.mul (bid b.tx) (Z.of_int a.bytes)) in
    if rate <> 0 then rate else String.compare a.key b.key
end

module Byte_index = Set.Make(Byte_order)

module Prices = Psq.Make(Byte_order)(struct
  type t = Z.t * Z.t * bool

  let compare (a, cost, stored) (b, other, item) =
    let rate = Z.compare (Z.mul a other) (Z.mul b cost) in
    if rate <> 0 then rate else Bool.compare stored item
end)

module Recent_index = Set.Make(struct
  type t = entry

  let compare a b =
    let timestamp =
      Float.compare b.tx.Transaction.timestamp a.tx.Transaction.timestamp
    in
    if timestamp <> 0 then timestamp
    else
      let received = Float.compare b.added_at a.added_at in
      if received <> 0 then received else String.compare a.hash b.hash
end)

let view_index = ref Index.empty
let price_index = ref Index.empty
let evict_index = ref Evict_index.empty
let byte_index = ref Prices.empty
let recent_index = ref Recent_index.empty
let total_ou = ref Z.zero
let byte_usage = ref Staging_bytes.zero
let sender_byte_usage : (string, Staging_bytes.usage) Hashtbl.t = Hashtbl.create 100

let sender_bytes sender =
  Option.value (Hashtbl.find_opt sender_byte_usage sender) ~default:Staging_bytes.zero

let staging_bytes () = !byte_usage

let virtual_balances : (string, Z.t) Hashtbl.t = Hashtbl.create 100
let virtual_nonces : (string, int) Hashtbl.t = Hashtbl.create 100

type drop_reason = Evicted | Expired

type drop_record = {
  d_hash : string;
  d_from : string;
  d_to : string;
  d_nonce : int;
  d_ou : Z.t;
  d_op_type : Transaction.op_type;
  d_reason : drop_reason;
  d_detail : string;
  d_ts : float;
}

let dropped_cache : (string, drop_record) Hashtbl.t = Hashtbl.create 200
let dropped_max = 10_000
let dropped_ttl = 600.

let drop_row record =
  Tx_drop.{
    hash = record.d_hash;
    from_addr = record.d_from;
    to_addr = record.d_to;
    nonce = record.d_nonce;
    ou = record.d_ou;
    op_type = record.d_op_type;
    reason =
      (match record.d_reason with
       | Evicted -> "evicted"
       | Expired -> "expired");
    detail = record.d_detail;
    dropped_at = record.d_ts;
  }

let record_drop hash tx reason detail =
  if Hashtbl.length dropped_cache >= dropped_max then begin
    let oldest = Hashtbl.fold (fun k v acc ->
      match acc with
      | None -> Some (k, v.d_ts)
      | Some (_, t) -> if v.d_ts < t then Some (k, v.d_ts) else acc
    ) dropped_cache None in
    match oldest with Some (k, _) -> Hashtbl.remove dropped_cache k | None -> ()
  end;
  let record =
    { d_hash = hash; d_from = tx.Transaction.from; d_to = tx.to_;
      d_nonce = tx.nonce; d_ou = bid tx; d_op_type = tx.op_type;
      d_reason = reason; d_detail = detail; d_ts = Unix.gettimeofday () }
  in
  Hashtbl.replace dropped_cache hash record;
  record

let cleanup_dropped () =
  let now = Unix.gettimeofday () in
  let old = Hashtbl.fold (fun k v acc ->
    if now -. v.d_ts > dropped_ttl then k :: acc else acc
  ) dropped_cache [] in
  List.iter (Hashtbl.remove dropped_cache) old

let lookup_dropped hash =
  match Hashtbl.find_opt dropped_cache hash with
  | Some d ->
    let reason_str =
      match d.d_reason with
      | Evicted -> "evicted"
      | Expired -> "expired"
    in
    Some (reason_str, d.d_detail, d.d_ts, d.d_from, d.d_to, d.d_nonce, d.d_ou, d.d_op_type)
  | None -> None

let all () =
  Hashtbl.fold (fun _ e acc -> match ordinary e.tx with None -> acc | Some tx -> tx :: acc) staging []
  |> Transaction.consensus_order

let rec first limit seq acc =
  if limit <= 0 then List.rev acc
  else
    match seq () with
    | Seq.Nil -> List.rev acc
    | Seq.Cons (value, rest) -> first (limit - 1) rest (value :: acc)

let index_key entry =
  entry.tx.Transaction.from, entry.tx.Transaction.nonce, entry.hash

let relay_page ~after ~now ~drift ~duty ~limit =
  let sequence = match after with
    | None -> Index.to_seq !view_index
    | Some key -> Index.to_seq_from key !view_index |> Seq.drop_while (fun (k, _) -> k = key) in
  let rec read left cursor hashes sequence =
    if left = 0 then cursor, List.rev hashes else
    match sequence () with
    | Seq.Nil -> None, List.rev hashes
    | Seq.Cons ((key, e), rest) ->
      let fresh = Float.abs (now -. e.tx.timestamp) <= drift ||
        e.tx.op_type = Transaction.ValidatorReady && Option.fold ~none:false ~some:duty (ordinary e.tx) in
      let hashes = if fresh then e.hash :: hashes else hashes in
      read (left - 1) (Some key) hashes rest in
  read (max 0 limit) after [] sequence

let final_regular index sender =
  match Index.find_last_opt (fun (address, _, _) -> String.compare address sender <= 0) index with
  | Some (_, e) when e.tx.from = sender && e.usage.regular > 0 -> Some e
  | _ -> None

let add_price e = Prices.add e (bid e.tx, e.ou, true)

let set_sender_index sender next =
  let before = final_regular !view_index sender and after = final_regular next sender in
  (match before, after with
  | None, None -> ()
  | Some a, Some b when a == b -> ()
  | _ ->
    let kept = Option.fold ~none:!byte_index ~some:(fun e -> Prices.remove e !byte_index) before in
    byte_index := Option.fold ~none:kept ~some:(fun e -> add_price e kept) after);
  view_index := next

let sender_entries sender =
  let rec collect sequence entries =
    match sequence () with
    | Seq.Nil -> List.rev entries
    | Seq.Cons (((entry_sender, _, _), entry), rest) ->
      if String.equal entry_sender sender then collect rest (entry :: entries)
      else List.rev entries
  in
  Index.to_seq_from (sender, min_int, "") !view_index
  |> fun sequence -> collect sequence []

let sender_has_pending sender =
  match Index.to_seq_from (sender, min_int, "") !view_index () with
  | Seq.Cons (((entry_sender, _, _), _), _) ->
    String.equal entry_sender sender
  | Seq.Nil -> false

let missing_after confirmed entries =
  let rec loop expected = function
    | [] -> expected
    | entry :: rest ->
      let nonce = entry.tx.Transaction.nonce in
      if nonce < expected then loop expected rest
      else if nonce = expected then loop (expected + 1) rest
      else expected
  in
  loop (confirmed + 1) entries

let first_missing_nonce sender confirmed = missing_after confirmed (sender_entries sender)

let duty_nonce sender confirmed =
  if confirmed < 0 || confirmed = max_int then None
  else
    let nonce = confirmed + 1 in
    if List.exists (fun entry -> entry.tx.Transaction.nonce = nonce)
         (sender_entries sender)
    then None
    else Some nonce

let duty_expired ?timed ?(marks = false) ?(mode = Rule_graph.Prior) ?(cfg = Set_fold.participating) ~head (tx : Transaction.t) =
  match timed with
  | Some check when tx.op_type = Transaction.ValidatorReady -> not (check tx)
  | _ ->
  match head, tx.op_type with
  | Some head, ValidatorReady ->
    begin
      match Validator_registry.ready_payload_of_message tx.message with
      | Ok ready ->
        begin match mode with
        | Rule_graph.Prior -> Int64.compare ready.head_epoch head < 0
        | Rule_graph.Active ->
          ready.head_proposal_id = None
          || Validator_ready_policy.expired ~head ~reference:ready.head_epoch
          || (match Set_fold.evidence_of_message ~marks cfg tx.message with
            | Error _ -> true
            | Ok Set_fold.Pulse -> false
            | Ok (Set_fold.Commit proof) ->
              let epoch = proof.vote.epoch_id in
              epoch < 0L || epoch <= head
                && Int64.sub head epoch >= cfg.Set_fold.challenge
            | Ok (Set_fold.Marks claims) ->
              List.exists (fun (claim : Set_fold.mark_claim) ->
                claim.epoch < 0L || claim.epoch <= head
                  && Int64.sub head claim.epoch >= cfg.Set_fold.challenge) claims)
        end
      | Error _ -> mode = Rule_graph.Active
    end
  | _ -> false

let preview_limit hash base =
  match Hashtbl.find_opt hash_index hash with
  | Some {preview = Some held; _} -> min 90. (base *. float_of_int (1 lsl held.count))
  | _ -> base

let queue_state ?head ?fee_parent ?(fits = fun _ -> true) ~confirmed hash =
  match Hashtbl.find_opt hash_index hash with
  | None -> None
  | Some entry ->
    let expires_at = entry.added_at +. staging_ttl in
    if entry.tx.Transaction.nonce <= confirmed then
      Some (Nonce_used { confirmed; expires_at })
    else
      let pin = lazy (Option.map price_parent fee_parent) in
      let rec first_blocker expected rows = match rows () with
        | Seq.Cons (((sender, nonce, _), row), rest) when sender = entry.tx.from && nonce = expected ->
          if not (quoted_at pin row.tx && Option.fold ~none:true ~some:fits (ordinary row.tx)) then Wait_price {expires_at}
          else (match row.preview with
            | Some held when Option.fold ~none:true ~some:(fun h -> h < held.after) head ->
              Wait_preview {after = held.after; attempts = held.count; expires_at}
            | _ when nonce = entry.tx.nonce -> Ready {expires_at}
            | _ -> first_blocker (expected + 1) rest)
        | _ -> Wait_nonce {expected; expires_at} in
      let expected = confirmed + 1 in
      Some (first_blocker expected (Index.to_seq_from (entry.tx.from, expected, "") !view_index))

let sample limit =
  first (max 0 limit) (Index.to_seq !view_index) []
  |> List.map (fun (_, entry) -> entry.hash, entry.tx)

let recent limit =
  first (max 0 limit) (Recent_index.to_seq !recent_index) []
  |> List.map (fun entry -> entry.hash, entry.tx)

let clear () =
  Notices.clear ();
  List.iter Hashtbl.clear [staging; hash_index];
  view_index := Index.empty;
  price_index := Index.empty;
  evict_index := Evict_index.empty;
  byte_index := Prices.empty;
  recent_index := Recent_index.empty;
  Hashtbl.clear virtual_balances;
  Hashtbl.clear virtual_nonces;
  total_ou := Z.zero;
  byte_usage := Staging_bytes.zero;
  Hashtbl.clear sender_byte_usage;
  arrivals := 0;
  incr generation

let turn_of h = Option.map (fun e -> e.turn) (Hashtbl.find_opt hash_index h)

let find_by_hash h =
  Option.bind (Hashtbl.find_opt hash_index h) (fun e -> ordinary e.tx)

let find_member h = Option.map (fun e -> member e.tx) (Hashtbl.find_opt hash_index h)
let relay_body h = Option.map (fun e -> e.tx.op_type, Lazy.force e.wire_size) (Hashtbl.find_opt hash_index h)

let insert ?previous ?(turn = 0) ?(duty = false) ~hash ~bytes ~usage tx ou =
  let key = tx.Transaction.from ^ string_of_int tx.nonce in
  let added = usage in
  let total = Staging_bytes.add !byte_usage added in
  let sender = Staging_bytes.add (sender_bytes tx.from) added in
  let added_at, preview = match previous with
    | Some entry -> entry.added_at, entry.preview
    | None -> Unix.gettimeofday (), None in
  let wire_size = lazy (String.length (Transaction.request_bytes (member tx))) in
  let entry = {tx; ou; key; added_at; hash; bytes; wire_size; usage; turn; duty; preview} in
  arrivals := max !arrivals turn;
  incr generation;
  (match tx.ou with Fixed _ -> () | Reserved _ ->
    price_index := Index.add (index_key entry) entry !price_index);
  Hashtbl.add staging key entry;
  Hashtbl.add hash_index hash entry;
  set_sender_index tx.from (Index.add (index_key entry) entry !view_index);
  evict_index := Evict_index.add entry !evict_index;
  recent_index := Recent_index.add entry !recent_index;
  total_ou := Z.add !total_ou ou;
  byte_usage := total;
  Hashtbl.replace sender_byte_usage tx.from sender;
  Hashtbl.replace virtual_balances tx.from
    (Z.sub (Hashtbl.find virtual_balances tx.from) (retained tx));
  Hashtbl.replace virtual_nonces tx.from
    (max (Hashtbl.find virtual_nonces tx.from) tx.nonce)

let evict ?(keep_notice = false) entry =
  incr generation;
  let removed = entry.usage in
  let total = Staging_bytes.remove !byte_usage removed in
  let sender = Staging_bytes.remove (sender_bytes entry.tx.from) removed in
  (match entry.tx.ou with Fixed _ -> () | Reserved _ ->
    price_index := Index.remove (index_key entry) !price_index);
  Hashtbl.remove staging entry.key;
  if not keep_notice then Notices.forget entry.hash;
  Hashtbl.remove hash_index entry.hash;
  set_sender_index entry.tx.from (Index.remove (index_key entry) !view_index);
  evict_index := Evict_index.remove entry !evict_index;
  recent_index := Recent_index.remove entry !recent_index;
  total_ou := Z.sub !total_ou entry.ou;
  byte_usage := total;
  if sender = Staging_bytes.zero then Hashtbl.remove sender_byte_usage entry.tx.from
  else Hashtbl.replace sender_byte_usage entry.tx.from sender;
  Hashtbl.replace virtual_balances entry.tx.from
    (Z.add (Hashtbl.find virtual_balances entry.tx.from)
       (retained entry.tx))

let evict_nonce_dependents sender nonce =
  sender_entries sender
  |> List.filter (fun entry -> entry.tx.Transaction.nonce > nonce)
  |> List.map (fun e ->
    evict e;
    record_drop e.hash e.tx Evicted "nonce gap from eviction"
  )

let init_virtual_state ~lookup addr =
  if not (sender_has_pending addr) then begin
    let balance, nonce = match lookup addr with
      | Some (b, n) -> (b, n)
      | None -> (Z.zero, 0)
    in
    Hashtbl.replace virtual_balances addr balance;
    Hashtbl.replace virtual_nonces addr nonce;
    Ok ()
  end else if Hashtbl.mem virtual_balances addr
              && Hashtbl.mem virtual_nonces addr then
    Ok ()
  else
    Error "staging sender state is inconsistent"

let check_virtual_balance addr amount =
  match Hashtbl.find_opt virtual_balances addr with
  | Some b -> Z.geq b amount
  | None -> false

let get_expected_nonce addr =
  match Hashtbl.find_opt virtual_nonces addr with
  | Some n -> n + 1 | None -> 1

let pending_nonce addr confirmed =
  sender_entries addr
  |> List.fold_left
    (fun nonce entry -> max nonce entry.tx.Transaction.nonce)
    confirmed

let better_rate fee cost entry =
  Z.gt
    (Z.mul fee entry.ou)
    (Z.mul (bid entry.tx) cost)

let rbf_bump_ok fee new_ou old =
  Z.geq
    (Z.mul (Z.mul fee old.ou) (Z.of_int 100))
    (Z.mul (Z.mul (bid old.tx) new_ou) (Z.of_int 110))

let nonce_check ~ou_limit ~base (tx : _ Transaction.body) ou =
  if tx.nonce <= base then Error "nonce too low (already used)"
  else if tx.nonce > base + 1000 then Error "nonce too far ahead"
  else if Z.gt ou ou_limit then Error "transaction too large for staging capacity"
  else Ok ()

let pending_balance_check ~balance ~confirmed tx =
  let existing = Hashtbl.find_opt staging (tx.Transaction.from ^ string_of_int tx.nonce) in
  if Option.fold ~none:false ~some:(fun old ->
      not (rbf_bump_ok tx.ou (Transaction.ou_cost tx) old)) existing then
    Error "duplicate nonce (fee rate bump < 10%)"
  else
    let reserved = sender_entries tx.from |> List.fold_left (fun total entry ->
      if entry.tx.nonce > confirmed && entry.tx.nonce <> tx.nonce then
        Z.add total (retained entry.tx) else total) Z.zero in
    if Z.gt (Z.add reserved (public_balance_cost tx)) balance then
      Error "insufficient balance (including pending)"
    else Ok ()

let duty (tx : _ Transaction.body) = tx.op_type = Transaction.ValidatorReady

let turn_for ~priced ~duty ~next = if not priced || duty then 0 else next

let next_turn () = !arrivals + 1

let kept_turn ~priced ~previous ~duty =
  if previous.duty = duty then previous.turn else turn_for ~priced ~duty ~next:(next_turn ())

let latest () =
  Hashtbl.fold (fun _ entry found -> match found with
    | _ when entry.duty -> found
    | Some best when compare (best.turn, best.hash) (entry.turn, entry.hash) >= 0 -> found
    | _ -> Some entry) staging None

let plan_bytes ?(priced = false) limits ~ou_limit ~tx_limit ~added tx ou bytes =
  let sender = sender_bytes tx.Transaction.from in
  let check total = Staging_bytes.plan limits ~total ~sender
    ~removed:Staging_bytes.zero ~added in
  match check sender with
  | Error _ as error -> error
  | Ok () ->
    match check !byte_usage with
    | Ok () -> Ok []
    | Error reason when added.duty > 0 || priced -> Error reason
    | Error reason ->
      let compute_full = Z.gt (Z.add !total_ou ou) ou_limit
        || Hashtbl.length staging >= tx_limit in
      let offers = if compute_full then Prices.to_seq_at_most (bid tx, ou, false) else Prices.to_seq in
      let pending = match final_regular !view_index tx.from with
        | None -> !byte_index | Some own -> Prices.remove own !byte_index in
      let rec choose pending index selected total cost count =
        if check total = Ok () && Z.leq (Z.add cost ou) ou_limit
           && count < tx_limit then Ok (Byte_index.elements selected)
        else match offers pending () with
        | Seq.Nil -> Error reason
        | Seq.Cons ((entry, _), _) when Z.leq (Z.mul (bid tx) (Z.of_int entry.bytes))
            (Z.mul (bid entry.tx) (Z.of_int bytes)) -> Error reason
        | Seq.Cons ((entry, _), _) ->
          let pending = Prices.remove entry pending in
          let index = Index.remove (index_key entry) index in
          let pending = Option.fold ~none:pending ~some:(fun e -> add_price e pending) (final_regular index entry.tx.from) in
          choose pending index (Byte_index.add entry selected) (Staging_bytes.remove total entry.usage)
            (Z.sub cost entry.ou) (count - 1) in
      choose pending !view_index Byte_index.empty
        !byte_usage !total_ou (Hashtbl.length staging)

let byte_plan limits ~ou_limit ~tx_limit ~added tx =
  plan_bytes limits ~ou_limit ~tx_limit ~added (fixed tx)

let covers block (tx : Transaction.t) = Result.fold ~error:(fun _ -> false) ~ok:(Z.geq tx.ou) (Fee_state.required block tx)

let stray (entry : entry) = duty entry.tx && not entry.duty

let stuck ~confirmed market index =
  let fits (entry : entry) = match market with
    | Unread -> true
    | Read fits -> Option.fold ~none:true ~some:fits (ordinary entry.tx) in
  let visit (sender, next, found) ((from, nonce, _), entry) =
    let next = if sender = Some from then next else Some (confirmed from + 1) in
    match next with
    | Some expected when nonce < expected -> Some from, next, found
    | Some expected when nonce = expected && not (stray entry) && fits entry -> Some from, Some (expected + 1), found
    | _ -> Some from, None, if entry.duty then found else entry :: found in
  let _, _, found = Seq.fold_left visit (None, None, []) (Index.to_seq index) in
  List.sort (fun a b -> compare (stray b, b.turn, b.hash) (stray a, a.turn, a.hash)) found

let stuck_memo = ref None

let stuck_at ?head ~confirmed market index =
  let read = match market with Unread -> false | Read _ -> true in
  match head, !stuck_memo with
  | Some head, Some (seen, at, priced, found) when seen = !generation && at = head && priced = read -> found
  | _ ->
    let found = stuck ~confirmed market index in
    stuck_memo := Option.map (fun head -> !generation, head, read, found) head;
    found

type pool = { index : entry Index.t; size : int; cost : Z.t; space : Staging_bytes.usage }

let pool () = {index = !view_index; size = Hashtbl.length staging; cost = !total_ou; space = !byte_usage}

let owned index sender =
  Index.to_seq_from (sender, min_int, "") index
  |> Seq.take_while (fun ((from, _, _), _) -> String.equal from sender)
  |> Seq.map snd |> List.of_seq

let spent entries = List.fold_left (fun total (entry : entry) -> Staging_bytes.add total entry.usage) Staging_bytes.zero entries

type freed = { taken : int; cost : Z.t; space : Staging_bytes.usage }

let unfreed = {taken = 0; cost = Z.zero; space = Staging_bytes.zero}

let release ~room blocked =
  let free (freed : freed) (entry : entry) = {taken = freed.taken + 1; cost = Z.add freed.cost entry.ou;
    space = Staging_bytes.add freed.space entry.usage} in
  let rec take chosen freed = function
    | _ when room freed -> Some (List.rev chosen)
    | [] -> None
    | entry :: rest -> take (entry :: chosen) (free freed entry) rest in
  take [] unfreed blocked

let roomy limits ~tx_limit ~ou_limit (pool : pool) ~own ~ou ~usage (freed : freed) =
  pool.size - freed.taken < tx_limit
  && Z.leq (Z.add (Z.sub pool.cost freed.cost) ou) ou_limit
  && Result.is_ok (Staging_bytes.plan limits ~total:(Staging_bytes.remove pool.space freed.space) ~sender:own
    ~removed:Staging_bytes.zero ~added:usage)

let plan limits ~tx_limit ~ou_limit ~confirmed ~blocked (pool : pool) (tx : price Transaction.body) ~ou ~usage =
  let ( let* ) = Result.bind in
  let mine = owned pool.index tx.from in
  let missing = missing_after (confirmed tx.from) mine in
  let own = spent mine in
  let check total = Staging_bytes.plan limits ~total ~sender:own ~removed:Staging_bytes.zero ~added:usage in
  let room = roomy limits ~tx_limit ~ou_limit pool ~own ~ou ~usage in
  let ahead = List.filter (fun (entry : entry) -> entry.tx.Transaction.nonce > missing) mine in
  if tx.nonce > missing && List.length ahead >= future_limit then Error "too many future nonces from the sender" else
  let* () = check own in
  if room unfreed then Ok [] else
  let full = Result.fold ~ok:(fun () -> "staging full (insufficient evictable capacity)") ~error:Fun.id (check pool.space) in
  let others = List.filter (fun (entry : entry) -> entry.tx.Transaction.from <> tx.from) (Lazy.force blocked) in
  Option.to_result ~none:full (release ~room others)

let spare (tx : Transaction.t) = match Staging_bytes.measure tx, byte_config with
  | Ok bytes, Ok limits ->
    let current = pool () in
    roomy limits ~tx_limit:max_staging_txs ~ou_limit:max_ou current ~own:(spent (owned current.index tx.from))
      ~ou:(Transaction.ou_cost tx) ~usage:Staging_bytes.{regular = bytes; duty = 0} unfreed
  | _ -> false

let add_planned ?head ?available ?(priced = false) ?seated ?market ?(ou_limit = max_ou) ?(tx_limit = max_staging_txs) ?byte_limits
    ~hash ~bytes ~ou ~accept ~lookup tx =
  let ( let* ) = Result.bind in
  let* byte_limits = match byte_limits with
    | Some limits -> Ok limits
    | None -> byte_config in
  let* () = Preview.send (Check (head, hash)) in
  let key = tx.Transaction.from ^ string_of_int tx.nonce in
  let total_cost = retained tx in
  let funded cost = match available with
    | Some balance -> Z.geq balance cost
    | None -> check_virtual_balance tx.from cost in
  let accept () = let* () = accept () in
    Option.iter (Hashtbl.replace virtual_balances tx.from) available; Ok () in
  let existing = Hashtbl.find_opt staging key in
  let confirmed sender = Option.fold ~none:0 ~some:snd (lookup sender) in
  let base_nonce = confirmed tx.from in
  let duty = duty tx && Option.value seated ~default:true in
  let usage =
    let measured = Staging_bytes.of_tx tx bytes in
    if duty && Int64.of_int tx.nonce = Int64.succ (Int64.of_int base_nonce) then measured
    else Staging_bytes.{regular = measured.regular + measured.duty; duty = 0} in
  let check_bytes removed = Staging_bytes.plan byte_limits
    ~total:!byte_usage ~sender:(sender_bytes tx.from) ~removed
    ~added:usage in
  match init_virtual_state ~lookup tx.from with
  | Error _ as error -> error
  | Ok () ->
  if Z.sign ou_limit <= 0 || tx_limit <= 0 then
    Error "staging limits must be positive"
  else match nonce_check ~ou_limit ~base:base_nonce tx ou with
  | Error reason -> Error reason
  | Ok () ->
    match existing with
    | Some existing ->
      let renew = existing.hash = hash && match existing.tx.ou, tx.ou with
        | Reserved old, Reserved next -> old.parent <> next.parent
        | _ -> false in
      if not (renew || rbf_bump_ok (bid tx) ou existing) then
        Error "duplicate nonce (fee rate bump < 10%)"
      else
        let next_ou = Z.add (Z.sub !total_ou existing.ou) ou in
        let delta = Z.sub total_cost (retained existing.tx) in
        if Z.gt next_ou ou_limit || Hashtbl.length staging > tx_limit then
          Error "staging full (insufficient evictable capacity)"
        else if (Option.is_some available || Z.gt delta Z.zero) && not (funded delta) then
          Error "insufficient balance for replacement"
        else
          let* () = check_bytes existing.usage in
          let* () = accept () in
          begin
          evict ~keep_notice:renew existing;
          let dropped =
            if renew then [] else [record_drop
              existing.hash
              existing.tx
              Evicted
              "replaced by higher fee-rate"]
          in
          insert ?previous:(if renew then Some existing else None) ~turn:(kept_turn ~priced ~previous:existing ~duty) ~duty ~hash ~bytes ~usage tx ou;
          Ok dropped
        end
    | None ->
      if not (funded total_cost) then
        Error "insufficient balance (including pending)"
      else
      let place victims =
        let* () = accept () in
        let dropped = List.map (fun entry ->
          evict entry;
          record_drop entry.hash entry.tx Evicted "cannot enter the next block") victims in
        insert ~turn:(turn_for ~priced ~duty ~next:(next_turn ())) ~duty ~hash ~bytes ~usage tx ou;
        Ok dropped in
      let planned = match market with
        | Some market when priced ->
          let blocked = lazy (stuck_at ?head ~confirmed market !view_index) in
          Some (plan byte_limits ~tx_limit ~ou_limit ~confirmed ~blocked (pool ()) tx ~ou ~usage)
        | _ -> None in
      match planned with
      | Some (Ok victims) -> place victims
      | Some (Error reason) when not duty -> Error reason
      | _ ->
      let* removals = plan_bytes ~priced byte_limits ~ou_limit ~tx_limit ~added:usage tx ou bytes in
      if removals <> [] then begin
        let* () = accept () in
        let dropped = List.map (fun entry ->
          evict entry;
          record_drop entry.hash entry.tx Evicted "outbid by higher byte fee") removals in
        insert ~turn:(turn_for ~priced ~duty ~next:(next_turn ())) ~duty ~hash ~bytes ~usage tx ou;
        Ok dropped
      end
      else
        let needs_eviction =
          Z.gt (Z.add !total_ou ou) ou_limit || Hashtbl.length staging >= tx_limit in
        if needs_eviction then begin
          let ou_deficit = Z.max Z.zero (Z.sub (Z.add !total_ou ou) ou_limit) in
          let count_deficit = max 0 (Hashtbl.length staging + 1 - tx_limit) in
          let victim = if not priced then Evict_index.min_elt_opt !evict_index
            else if duty then latest () else None in
          match victim with
          | Some entry
            when count_deficit <= 1
                 && Z.geq entry.ou ou_deficit
                 && (priced || better_rate (bid tx) ou entry) ->
            let* () = accept () in
            evict entry;
            let dropped =
              record_drop
                entry.hash
                entry.tx
                Evicted
                (if priced then "evicted by duty transaction" else "outbid by higher fee-rate")
            in
            let deps =
              evict_nonce_dependents
                entry.tx.Transaction.from
                entry.tx.Transaction.nonce
            in
            insert ~turn:(turn_for ~priced ~duty ~next:(next_turn ())) ~duty ~hash ~bytes ~usage tx ou;
            Ok (dropped :: deps)
          | _ ->
            Error "staging full (insufficient evictable capacity)"
        end
        else let* () = accept () in insert ~turn:(turn_for ~priced ~duty ~next:(next_turn ())) ~duty ~hash ~bytes ~usage tx ou; Ok []

let stage ?head ?available ?priced ?seated ?market ?ou_limit ?tx_limit ?byte_limits ~hash ~bytes ~ou ~accept ~lookup tx =
  let clean sender =
    if not (sender_has_pending sender) then begin
      Hashtbl.remove virtual_balances sender;
      Hashtbl.remove virtual_nonces sender
    end in
  Fun.protect ~finally:(fun () -> clean tx.Transaction.from) (fun () ->
    let result = add_planned ?head ?available ?priced ?seated ?market ?ou_limit ?tx_limit ?byte_limits ~hash ~bytes ~ou ~accept ~lookup tx in
    begin match result with
    | Ok drops -> List.iter (fun drop -> clean drop.d_from) drops
    | Error _ -> ()
    end;
    result)

let add_smart ?head ?priced ?seated ?market ?ou_limit ?tx_limit ?byte_limits ?(accept = fun () -> Ok ()) ~lookup tx =
  Result.bind (Staging_bytes.measure tx) (fun bytes ->
    stage ?head ?priced ?seated ?market ?ou_limit ?tx_limit ?byte_limits ~hash:(Transaction.hash tx) ~bytes ~ou:(Transaction.ou_cost tx)
      ~accept ~lookup (fixed tx))

let staged_funds ~lookup sender =
  if not (sender_has_pending sender) then Ok (Option.fold ~none:Z.zero ~some:fst (lookup sender))
  else match Hashtbl.find_opt virtual_balances sender with
    | Some funds when Hashtbl.mem virtual_nonces sender -> Ok funds
    | _ -> Error "staging sender state is inconsistent"

let replacement_check ~funds ~ou (tx : Transaction.t) existing =
  let delta = Z.sub (public_balance_cost tx) (retained existing.tx) in
  if not (rbf_bump_ok tx.ou ou existing) then Error "duplicate nonce (fee rate bump < 10%)"
  else if Z.sign delta > 0 && Z.lt funds delta then Error "insufficient balance for replacement"
  else Ok ()

let preflight ~lookup (tx : Transaction.t) =
  let ( let* ) = Result.bind in
  let ou = Transaction.ou_cost tx in
  let* () = nonce_check ~ou_limit:max_ou ~base:(Option.fold ~none:0 ~some:snd (lookup tx.from)) tx ou in
  if List.exists (fun entry -> duty entry.tx) (sender_entries tx.from) then Ok () else
  let* funds = staged_funds ~lookup tx.from in
  match Hashtbl.find_opt staging (tx.from ^ string_of_int tx.nonce) with
  | Some existing -> replacement_check ~funds ~ou tx existing
  | None when Z.lt funds (public_balance_cost tx) -> Error "insufficient balance (including pending)"
  | None -> Ok ()

let stage_program ?accounts ?ou_limit ?tx_limit ?byte_limits ?window ?(inspect = fun ~held:_ _ -> Lwt.return_ok ()) ?(accept = fun () -> Ok ())
    ~store ~rules ~block ~head wire =
  let open Lwt_result.Syntax in
  let parent = Fee_state.parent block in
  let* order, reserve = Fee_state.pool_order store block ~rules ~head wire in
  let* account = Lwt_result.ok (Store_irmin.get_account store order.from) in
  let* a = Lwt.return (Option.to_result ~none:"Program sender account missing" account) in
  let* () = Lwt.return (
    if head () <> Some parent || Store_irmin.batch_open store then Error "Program check parent differs"
    else if Option.fold ~none:false ~some:(fun key -> order.public_key <> Some key) a.public_key then Error "Program sender key differs"
    else if order.nonce <= a.nonce then Error "nonce too low (already used)"
    else if Option.fold ~none:false ~some:(fun n -> Int64.sub (Int64.of_int order.nonce) (Int64.of_int a.nonce) > Int64.of_int n) window then Error "nonce too far ahead"
    else if Z.lt a.balance (Z.add order.amount reserve.held) then Error "insufficient balance (including pending)"
    else Ok ()) in
  let* () = inspect ~held:reserve.held order in
  let* current = Lwt_result.ok (Fee_state.at_tip store block) in
  Lwt.return begin
  let ( let* ) = Result.bind in
  let pending = sender_entries order.from in
  if not current || head () <> Some parent || Store_irmin.batch_open store then Error "Program check parent differs"
  else if List.exists (fun e -> e.tx.nonce <= a.nonce) pending then Error "Program sender queue awaiting retirement" else
  let available = List.fold_left (fun cash e -> Z.sub cash (retained e.tx)) a.balance pending in
  let lookup sender = if sender = order.from then Some (a.balance, a.nonce) else Option.bind accounts (fun read -> read sender) in
  let* bytes = Staging_bytes.measure_order ~held:reserve.held order in
  let hash = Transaction.request_id (Budgeted order) in
  let allowed () = if head () = Some parent && not (Store_irmin.batch_open store) then accept ()
    else Error "Program check parent differs" in
  let tx = {order with Transaction.ou = Reserved {limits = order.ou; held = reserve.held; parent = price_parent parent}} in
  let market = match accounts with Some _ when Fee_state.full block -> Some (Read (covers block)) | _ -> None in
  let* dropped = stage ~head:(Int64.of_int parent.epoch_id) ~available ~priced:(Fee_state.full block) ?market ?ou_limit ?tx_limit ?byte_limits
    ~hash ~bytes ~ou:reserve.work ~accept:allowed ~lookup tx in
  Ok (hash, dropped)
  end

let refresh_orders ~store ~rules ~block ~head ~current =
  let open Lwt.Syntax in
  let parent = Fee_state.parent block in
  let pin = lazy (Some (price_parent parent)) in
  let rec visit count rows =
    if not (current ()) then Lwt.return count else
    match rows () with
    | Seq.Nil -> Lwt.return count
    | Seq.Cons ((_, entry), rest) ->
      let present () = current () && Option.fold ~none:false ~some:((==) entry) (Hashtbl.find_opt hash_index entry.hash)
        && Unix.gettimeofday () < entry.added_at +. staging_ttl in
      let* () = Lwt.pause () in
      if not (present ()) || quoted_at pin entry.tx then visit count rest else
      let accept () = if present () then Ok () else Error "queued Program changed" in
      let* result = stage_program ~store ~rules ~block ~head ~accept (Transaction.request_wire (member entry.tx)) in
      visit (if Result.is_ok result then count + 1 else count) rest in
  visit 0 (Index.to_seq !price_index)

let has_orders () = not (Index.is_empty !price_index)

let max_ou_per_epoch = Z.of_int 10_000_000_000

let compare_sender_entry a b =
  let nonce = Int.compare a.tx.Transaction.nonce b.tx.Transaction.nonce in
  if nonce <> 0 then nonce else String.compare a.hash b.hash

let sender_queues () =
  Hashtbl.fold
    (fun _ entry queues ->
      Sender_queue.update
        entry.tx.Transaction.from
        (function
          | None -> Some [entry]
          | Some queue -> Some (entry :: queue))
        queues)
    staging
    Sender_queue.empty
  |> Sender_queue.map (List.sort compare_sender_entry)

let get_ordered_txs () =
  let rec prefix acc = function
    | [] -> List.rev acc
    | e :: rest -> match ordinary e.tx with
      | None -> List.rev acc
      | Some tx -> prefix (tx :: acc) rest in
  Sender_queue.bindings (sender_queues ()) |> List.concat_map (fun (_, entries) -> prefix [] entries)

let add_selection_head sender queue heads =
  match queue with
  | entry :: _ -> Selection_head.add (sender, entry) heads
  | [] -> heads

let selection_heads queues =
  Sender_queue.fold add_selection_head queues Selection_head.empty

let rec select_epoch_txs pick private_work capacity queues heads used batch =
  match Selection_head.min_elt_opt heads with
  | None -> List.rev batch
  | Some (sender, entry) ->
    let heads = Selection_head.remove (sender, entry) heads in
    match Sender_queue.find_opt sender queues with
    | Some (current :: rest) when String.equal current.hash entry.hash ->
      let ou = Option.value (Resource_lanes.assigned_ou private_work entry.tx.op_type) ~default:entry.ou in
      let next = Z.add used ou in
      begin match (if Z.gt next capacity then None else pick entry.tx) with
      | None ->
        select_epoch_txs pick private_work
          capacity
          (Sender_queue.remove sender queues)
          heads
          used
          batch
      | Some tx ->
        let queues =
          match rest with
          | [] -> Sender_queue.remove sender queues
          | _ -> Sender_queue.add sender rest queues
        in
        select_epoch_txs pick private_work
          capacity
          queues
          (add_selection_head sender rest heads)
          next
          (tx :: batch)
      end
    | _ -> invalid_arg "staging selection state"

let get_epoch_txs ~capacity =
  let queues = sender_queues () in
  select_epoch_txs ordinary None
    capacity
    queues
    (selection_heads queues)
    Z.zero
    []

let ready_queue ~confirmed queue =
  let rec take expected kept = function
    | [] -> List.rev kept
    | entry :: rest ->
      let nonce = entry.tx.Transaction.nonce in
      if nonce < expected then take expected kept rest
      else if nonce > expected then List.rev kept
      else if nonce = max_int then List.rev (entry :: kept)
      else take (expected + 1) (entry :: kept) rest
  in
  if confirmed < 0 || confirmed = max_int then []
  else take (confirmed + 1) [] queue

let select_ready pick private_work ~capacity ~confirmed_nonce =
  let queues =
    sender_queues ()
    |> Sender_queue.mapi (fun sender queue ->
      match confirmed_nonce sender with
      | None -> []
      | Some confirmed ->
        ready_queue ~confirmed queue)
  in
  select_epoch_txs pick private_work
    capacity
    queues
    (selection_heads queues)
    Z.zero
    []

let ready_epoch_txs_with private_work ~accept =
  select_ready (fun tx -> match ordinary tx with Some item when accept item -> Some item | _ -> None) private_work

let pick_members ~parent ~pick =
  let pin = lazy (Option.map price_parent parent) in
  select_ready (fun tx -> if quoted_at pin tx then pick (member tx) else None)

let ready_members ~parent ~accept =
  pick_members ~parent:(Some parent) ~pick:(fun item -> if accept item then Some item else None)

let ready_epoch_txs = ready_epoch_txs_with None

let remove_by_hash h =
  match Hashtbl.find_opt hash_index h with
  | Some entry -> evict entry; true
  | None -> false

let clear_virtual_state touched =
  Hashtbl.iter (fun addr () ->
    if not (sender_has_pending addr) then begin
      Hashtbl.remove virtual_balances addr;
      Hashtbl.remove virtual_nonces addr
    end
  ) touched

let remove_processed hashes =
  let touched = Hashtbl.create 16 in
  List.iter (fun h ->
    (match Hashtbl.find_opt hash_index h with
     | Some entry -> Hashtbl.replace touched entry.tx.Transaction.from ()
     | None -> ());
    ignore (remove_by_hash h)
  ) hashes;
  clear_virtual_state touched

let drop_preview tx =
  let hash = Transaction.hash tx in
  match Hashtbl.find_opt hash_index hash with
  | None -> None
  | Some entry ->
    remove_processed [hash];
    Some (record_drop hash entry.tx Evicted "preview rejected")

let expire_duty ?sender ?timed ?(marks = false) ?(mode = Rule_graph.Prior) ?cfg ~head () =
  match head with
  | None -> []
  | Some _ ->
    let entries =
      match sender with
      | Some sender -> sender_entries sender
      | None -> Index.bindings !view_index |> List.map snd
    in
    let removed =
      List.filter (fun entry ->
        entry.tx.Transaction.op_type = Transaction.ValidatorReady
        && Option.fold ~none:false ~some:(fun tx -> not (Tx_payload.size_ok ~limits:Tx_payload.standard tx)
            || duty_expired ?timed ~marks ~mode ?cfg ~head tx) (ordinary entry.tx)) entries
    in
    let records =
      List.map (fun entry ->
        if Tx_payload.size_ok ~limits:Tx_payload.standard (Option.get (ordinary entry.tx)) then
          record_drop entry.hash entry.tx Expired "validator ready head has expired"
        else
          record_drop entry.hash entry.tx Evicted
            "encrypted_data or message exceeds size limit") removed
    in
    remove_processed (List.map (fun entry -> entry.hash) removed);
    records

let expiry_reason ~confirmed ~received =
  let gap = Int64.sub (Int64.of_int received) (Int64.of_int confirmed) in
  if Int64.compare gap 1L > 0 then
    Printf.sprintf
      "TTL exceeded: waiting for nonce %d before nonce %d"
      (confirmed + 1)
      received
  else if Int64.compare gap 0L <= 0 then
    Printf.sprintf
      "TTL exceeded: nonce %d was already consumed at %d"
      received
      confirmed
  else
    "TTL exceeded: transaction was not included"

let expire_old ?(confirmed_nonce = fun _ -> None) ?now () =
  let now = match now with Some now -> now | None -> Unix.gettimeofday () in
  let expired = Hashtbl.fold (fun _ (e : entry) acc ->
    if now -. e.added_at > staging_ttl then e :: acc else acc
  ) staging [] in
  let touched = Hashtbl.create 16 in
  let confirmed = Hashtbl.create 16 in
  let find_confirmed sender =
    match Hashtbl.find_opt confirmed sender with
    | Some value -> value
    | None ->
      let value = confirmed_nonce sender in
      Hashtbl.add confirmed sender value;
      value
  in
  let records =
    List.map (fun (e : entry) ->
      Hashtbl.replace touched e.tx.Transaction.from ();
      evict e;
      let detail =
        match find_confirmed e.tx.from with
        | Some confirmed ->
          expiry_reason ~confirmed ~received:e.tx.Transaction.nonce
        | None ->
          "TTL exceeded: transaction was not included"
      in
      record_drop e.hash e.tx Expired detail
    ) expired
  in
  clear_virtual_state touched;
  if records <> [] then ignore (Preview.send Sweep);
  records

let staging_total_ou () = !total_ou

let staging_size () = Hashtbl.length staging

let staging_usage_pct () =
  if Z.equal max_ou Z.zero then 0
  else Z.to_int (Z.div (Z.mul !total_ou (Z.of_int 100)) max_ou)

let relay_floor ~usage base =
  if usage < 80 then base
  else if usage < 95 then Z.mul base (Z.of_int 2)
  else Z.mul base (Z.of_int 5)

let min_relay_fee tx = relay_floor ~usage:(staging_usage_pct ()) (Transaction.ou_cost tx)

let sender_totals ~sender ~cost txs =
  let by_sender = Hashtbl.create 50 in
  List.iter (fun tx ->
    let cost = cost tx in
    let address = sender tx in
    let count, total = match Hashtbl.find_opt by_sender address with
      | Some (c, t) -> (c + 1, Z.add t cost)
      | None -> (1, cost)
    in
    Hashtbl.replace by_sender address (count, total)
  ) txs;
  by_sender

let stats_of ?(sender = fun (tx : Transaction.t) -> tx.from) txs =
  sender_totals ~sender ~cost:public_balance_cost txs

let get_stats () =
  let txs = all () in
  txs, stats_of txs