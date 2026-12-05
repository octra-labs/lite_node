(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module Names = Set.Make (String)
module Windows = Map.Make (Int)
module Slots = Set.Make (Int)
module Signers = Map.Make (String)
type marks = Slots.t

type schedule = {
  chain_id : string;
  origin_ms : Z.t;
  window_ms : Z.t;
  grace_ms : Z.t;
  skew_ms : Z.t;
  windows : int;
  identity : string;
  parent_clock : bool;
}

type row = { digest : string; names : Names.t }

type t = {
  schedule : schedule;
  period : int64;
  first : int;
  closed : int;
  opening : string;
  validators : C.validator_set;
  set_hash : string;
  pending : row Windows.t;
  marks : int;
}

type head = { height : int64; root : string }
type signature = { signer : string; bytes : string }
type authority = { since : int64; voters : C.validator_set; voter_hash : string }
type clock_vote = { through : int; signature : signature }
type slot = { clock : string; index : Z.t }
type boundary = { clock_id : string; period_id : int64; skipped : int }
type work = Earned | Missing | Disqualified
type participation = { address : string; weight : Z.t; count : int; signed : marks; until : int }
type part = { first : int; stop : int; stake : Z.t; members : participation list }
type progress = {
  period : int64;
  first_slot : Z.t;
  horizon : int;
  before : int;
  through : int;
  eligible : int;
  reward_hash : string;
  time_policy : string;
  opening : string;
  set_hash : string;
  parts : part list;
}

let ( let* ) = Result.bind
let hash raw = Digestif.SHA256.(to_hex (digest_string raw))
let json words = Yojson.Safe.to_string (`List (List.map (fun word -> `String word) words))

let hex raw = String.length raw = 64
  && String.for_all (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false) raw

let schedule ~chain_id ~origin_ms ~window_ms ~grace_ms ~skew_ms ~windows =
  if chain_id = "" || String.length chain_id > 128
    || List.exists (fun number -> Z.sign number < 0 || Z.numbits number > 128)
      [origin_ms; window_ms; grace_ms; skew_ms]
    || Z.leq window_ms Z.(mul (of_int 4) skew_ms)
    || windows <= 0 || windows > 4096
    || not (Z.equal Z.(rem (mul window_ms (of_int windows)) (of_int 1000)) Z.zero) then
    Error "invalid reward time schedule"
  else
    let identity = hash (json (["reward_time"; chain_id; string_of_int windows]
      @ List.map Z.to_string [origin_ms; window_ms; grace_ms; skew_ms])) in
    Ok {chain_id; origin_ms; window_ms; grace_ms; skew_ms; windows; identity; parent_clock = false}

let finalized_clock clock =
  if clock.parent_clock then clock else
  {clock with parent_clock = true; identity = hash (json ["reward_finalized_clock"; clock.identity])}

let uses_finalized_clock clock = clock.parent_clock

let identity schedule = schedule.identity
let chain_id schedule = schedule.chain_id
let period_id (state : t) = state.period
let matches_period (state : t) ~id ~closed ~opening =
  state.period = id && state.closed = closed && state.opening = opening
let slot_index (state : t) window =
  Z.(add (mul (of_int64 state.period) (of_int state.schedule.windows)) (of_int window))
let first_open state = slot_index state state.closed
let member_key state address = C.pubkey_of_addr state.validators address
let period_seconds schedule = Z.(div (mul schedule.window_ms (of_int schedule.windows)) (of_int 1000))
let windows schedule = schedule.windows
let signing_room schedule ~error_ms ~delay_ms =
  if Z.sign error_ms < 0 || Z.sign delay_ms < 0 then Error "negative clock measurement"
  else if Z.gt error_ms schedule.skew_ms then Error "clock error exceeds schedule"
  else Ok Z.(schedule.window_ms - schedule.grace_ms - of_int 4 * schedule.skew_ms - delay_ms)

let fold_marks f member seed = Slots.fold f member.signed seed

let slot_at schedule index =
  if Z.sign index < 0 then Error "negative reward slot" else Ok {clock = schedule.identity; index}

let opening_ms schedule index =
  if Z.sign index < 0 then invalid_arg "negative reward slot";
  Z.add schedule.origin_ms (Z.mul index schedule.window_ms)

let first_edge_ms schedule stamp =
  Z.max Z.zero (Z.cdiv (Z.sub stamp schedule.origin_ms) schedule.window_ms)

let first_edge schedule stamp = first_edge_ms schedule (Z.of_int64 stamp)

let funding_edge schedule ~at_ms =
  if Z.lt at_ms schedule.origin_ms then Error "backing precedes reward clock" else
  let edge = first_edge_ms schedule at_ms in
  let period, skipped = Z.ediv_rem edge (Z.of_int schedule.windows) in
  if not (Z.fits_int64 period) then Error "reward funding period exceeds clock" else
  Ok {clock_id = schedule.identity; period_id = Z.to_int64 period; skipped = Z.to_int skipped}

let fee_slot schedule ~epoch_ts =
  let* stamp = Octra_consensus.Epoch_time.of_seconds epoch_ts in
  let elapsed = Z.sub (Z.of_int64 stamp) schedule.origin_ms in
  if Z.sign elapsed < 0 then Error "fee time precedes reward opening"
  else Ok {clock = schedule.identity; index = Z.ediv elapsed schedule.window_ms}

let work_at progress slot =
  let index = Z.sub slot.index progress.first_slot in
  if slot.clock <> progress.time_policy || Z.lt index (Z.of_int progress.before)
    || Z.geq index (Z.of_int progress.through) then Error "fee window outside signed close"
  else
    let window = Z.to_int index in
    match List.find_opt (fun part -> part.first <= window && window < part.stop) progress.parts with
    | None -> Error "fee window has no work roster"
    | Some part ->
      Ok (List.map (fun member ->
        let work = if not (Slots.mem window member.signed) then Missing
          else if window >= member.until then Disqualified else Earned in
        member.address, member.weight, work) part.members)

let encode_schedule schedule =
  json ([schedule.chain_id; string_of_int schedule.windows]
    @ List.map Z.to_string [schedule.origin_ms; schedule.window_ms; schedule.grace_ms; schedule.skew_ms]
    @ if schedule.parent_clock then ["finalized"] else [])

let decode_schedule raw =
  try
    if String.length raw > 1024 then Error "reward schedule exceeds limit" else
    match Yojson.Safe.from_string raw with
    | `List (`String chain_id :: `String count :: `String origin :: `String window
        :: `String grace :: `String skew :: mode) when mode = [] || mode = [`String "finalized"] ->
      let* value = schedule ~chain_id ~windows:(int_of_string count)
        ~origin_ms:(Z.of_string origin) ~window_ms:(Z.of_string window)
        ~grace_ms:(Z.of_string grace) ~skew_ms:(Z.of_string skew) in
      let value = if mode = [] then value else finalized_clock value in
      if encode_schedule value = raw then Ok value else Error "reward schedule encoding differs"
    | _ -> Error "invalid reward schedule"
  with _ -> Error "invalid reward schedule"

let set_digest validators =
  Digestif.SHA256.(to_hex (of_raw_string (Octra_consensus.C_config.validator_set_hash validators)))

let member_limit = 4096
let address_limit = 128

let checked_set (validators : C.validator_set) =
  if validators.n > member_limit || validators.authors <> None
    || List.compare_length_with validators.validators validators.n <> 0
    || List.compare_length_with validators.weights validators.n <> 0
    || List.exists (fun item -> String.length item.C.address > address_limit) validators.validators then
    Error "invalid reward time opening"
  else
    let* validators = C.validate_validator_set_shape validators |> Result.map_error C.set_error_message in
    if validators.n = 0 then Error "empty reward time set" else Ok validators

let authority ~since members =
  if since < 0L then Error "invalid reward closing height" else
  let* members = checked_set members in
  Ok {since; voters = members; voter_hash = set_digest members}

let create schedule ~period ~first ~opening ~validators =
  if period < 0L || first <> 0 || not (hex opening) then Error "invalid reward time opening"
  else
    let* validators = checked_set validators in
    Ok {schedule; period; first; closed = first; opening; validators;
      set_hash = set_digest validators; pending = Windows.empty; marks = 0}

let at state window = opening_ms state.schedule (slot_index state window)

let funded_time schedule boundary ~opening ~validators =
  if boundary.clock_id <> schedule.identity then Error "reward funding clock differs" else
  let* state = create schedule ~period:boundary.period_id ~first:0 ~opening ~validators in
  Ok {state with closed = boundary.skipped}

let open_window state window = window >= state.closed && window < state.schedule.windows

let work_slot state window =
  if open_window state window then Ok (slot_index state window) else Error "invalid reward work scope"

let work_guard state ~window ~now_ms =
  open_window state window
  && Z.geq now_ms Z.(add (at state window) state.schedule.skew_ms)
  && Z.lt now_ms Z.(sub (at state (Stdlib.succ window)) state.schedule.skew_ms)

let current_window state ~now_ms =
  let index = Z.ediv (Z.sub now_ms (at state 0)) state.schedule.window_ms in
  if not (Z.fits_int index) then None else
  let window = Z.to_int index in
  if work_guard state ~window ~now_ms then Some window else None

let work_set state = function
  | None -> Ok (state.validators, state.set_hash)
  | Some validators ->
    let* validators = checked_set validators in
    Ok (validators, set_digest validators)

let work_row state window digest =
  match Windows.find_opt window state.pending with
  | None -> Ok {digest; names = Names.empty}
  | Some row when row.digest = digest -> Ok row
  | Some _ -> Error "reward window validator set differs"

let due ?validators state ~signer ~now_ms =
  let* validators, digest = work_set state validators in
  if not (C.is_validator validators signer) then Error "reward signer is not in set"
  else match current_window state ~now_ms with
  | None -> Ok None
  | Some window ->
    let* row = work_row state window digest in
    Ok (if Names.mem signer row.names then None else Some window)

let clock_limit = 1_073_741_823

let next_period (state : t) ~through =
  let size = state.schedule.windows in
  let span = Int64.of_int (through / size) in
  if through < size || through > clock_limit || through mod size <> 0
    || state.period > Int64.sub Int64.max_int span then Error "invalid reward period end"
  else Ok (Int64.add state.period span)

let resumes (state : t) ~through = through > state.schedule.windows

let clock_scope state through =
  state.closed < state.schedule.windows && through > state.closed
  && (through < state.schedule.windows || Result.is_ok (next_period state ~through))

let clock_elapsed state through ms =
  Z.geq ms Z.(add (at state through) state.schedule.grace_ms)

let check_epoch state ~through ~epoch_ts =
  let module E = Octra_consensus.Epoch_time in
  if not (clock_scope state through) then Error "reward clock cursor differs" else
  let* ms = E.of_seconds epoch_ts in
  if clock_elapsed state through (E.to_z ms) then Ok () else Error "reward close time differs"

let work_payload ?validators state ~window ~head =
  if not (open_window state window) || head.height < 0L || not (hex head.root) then
    Error "invalid reward work scope"
  else
    let* validators, digest = work_set state validators in
    let* row = work_row state window digest in
    let message = json ["reward_work"; state.schedule.identity; digest; state.opening;
      Int64.to_string state.period; string_of_int window;
      Int64.to_string head.height; head.root] in
    Ok (validators, row, message)

let work_message ?validators state ~window ~head =
  let* _, _, message = work_payload ?validators state ~window ~head in Ok message

let encode (state : t) =
  let pending = Windows.bindings state.pending |> List.map (fun (window, row) ->
    let names = `List (Names.elements row.names |> List.map (fun name -> `String name)) in
    if row.digest = state.set_hash then `List [`Int window; names]
    else `List [`Int window; `String row.digest; names]) in
  Yojson.Safe.to_string (`List [
    `String state.schedule.identity; `String state.set_hash; `String state.opening;
    `String (Int64.to_string state.period); `Int state.first; `Int state.closed; `List pending])

let due_clock state ~now_ms =
  let elapsed = Z.(sub (sub (sub now_ms (at state 0)) state.schedule.grace_ms) state.schedule.skew_ms) in
  let size = state.schedule.windows in
  let left = Z.mul (Z.of_int size) Z.(sub (of_int64 Int64.max_int) (of_int64 state.period)) in
  let limit = Z.min (Z.of_int clock_limit) (Z.max left (Z.of_int (size - 1))) in
  let slots = Z.min limit (Z.ediv elapsed state.schedule.window_ms) in
  if state.closed = size || Z.leq slots (Z.of_int state.closed) then None else
  let slots = Z.to_int slots in
  Some (if slots < size then slots else slots - slots mod size)

let closing_term active = active.since, active.voter_hash
let closing_members active = active.voters

let clock_bytes state ~through term =
  if state.schedule.parent_clock <> Option.is_some term then Error "reward closing authority differs" else
  if not (clock_scope state through) then Error "reward clock cursor differs" else
  let scope = match term with
    | None -> []
    | Some (since, digest) -> ["finalized"; Int64.to_string since; digest] in
  Ok (json ([(if resumes state ~through then "reward_resume" else "reward_clock");
    state.schedule.identity; state.set_hash; state.opening;
    Int64.to_string state.period; string_of_int through] @ scope))

let clock_message ?authority state ~through = clock_bytes state ~through (Option.map closing_term authority)

let clock_set state = function None -> state.validators | Some active -> active.voters

let retired_clock active state ~through ~term:(since, digest) ~pub ~signature =
  if since < 0L || since >= active.since || not (hex digest) then Error "saved closing term differs" else
  let* message = clock_bytes state ~through (Some (since, digest)) in
  if Octra_ed25519.verify ~pub ~msg:message signature then Ok () else Error "invalid reward time signature"

let sign (validators : C.validator_set) key message =
  let pubkey = Mirage_crypto_ec.Ed25519.pub_of_priv key |> Mirage_crypto_ec.Ed25519.pub_to_octets in
  match List.find_opt (fun item -> item.C.pubkey = pubkey) validators.validators with
  | None -> Error "reward time signing key is not in set"
  | Some item -> Ok {signer = item.address; bytes = Mirage_crypto_ec.Ed25519.sign ~key message}

let sign_work ?validators state ~key ~now_ms ~window ~head =
  if not (work_guard state ~window ~now_ms) then Error "reward work clock outside window"
  else
    let* validators, _, message = work_payload ?validators state ~window ~head in
    sign validators key message

let sign_clock ?authority state ~key ~now_ms ~through =
  let* message = clock_message ?authority state ~through in
  if clock_elapsed state through (Z.sub now_ms state.schedule.skew_ms) then sign (clock_set state authority) key message
  else Error "reward close clock is early"

let verify validators message signature =
  match C.pubkey_of_addr validators signature.signer with
  | Some pub when String.length signature.bytes = 64
    && Octra_ed25519.verify ~pub ~msg:message signature.bytes -> Ok ()
  | _ -> Error "invalid reward time signature"

let check_clock ?authority state ~through signature =
  let* message = clock_message ?authority state ~through in
  verify (clock_set state authority) message signature

let mark_limit = 65536

let note ?validators state ~window ~head signature =
  let* validators, row, message = work_payload ?validators state ~window ~head in
  let* () = verify validators message signature in
  if Names.mem signature.signer row.names then Ok state
  else if state.marks >= mark_limit then Error "reward pending marks full"
  else
    let row = {row with names = Names.add signature.signer row.names} in
    Ok {state with pending = Windows.add window row state.pending; marks = state.marks + 1}

let note_at ?validators state ~epoch_ts ~window ~head signature =
  let* stamp = Octra_consensus.Epoch_time.of_seconds epoch_ts in
  let* slot = work_slot state window in
  if Z.lt (Z.of_int64 stamp) (opening_ms state.schedule slot) then Error "reward work window has not opened"
  else note ?validators state ~window ~head signature

let quorum weights threshold names =
  let* weight = Names.fold (fun name result ->
    let* sum = result in
    match C.String_map.find_opt name weights with
    | None -> Error "reward signer is not in set"
    | Some weight -> Ok (Z.add sum weight)) names (Ok Z.zero) in
  Ok (Z.geq weight threshold)

let work_ranges state through work =
  let invalid = Error "invalid reward work intervals" in
  let rec collect first previous ranges = function
    | [] -> if first = through then Ok (List.rev ranges) else invalid
    | (stop, _) :: _ when stop <= first || stop > through -> invalid
    | (stop, source) :: rest ->
      let* validators, digest = match previous with
        | Some (prior, validators, digest) when prior == source -> Ok (validators, digest)
        | _ -> work_set state (Some source) in
      let ranges = match ranges with
        | (_, _, last) :: earlier when last = digest -> earlier
        | _ -> ranges in
      collect stop (Some (source, validators, digest)) ((stop, validators, digest) :: ranges) rest in
  match work with
  | None -> Ok [through, state.validators, state.set_hash]
  | Some ranges -> collect state.closed None [] ranges

let part_marks (validators : C.validator_set) digest mismatch rows =
  let weights = C.weight_index validators in
  Windows.fold (fun window row result ->
    let* eligible, signed = result in
    if row.digest <> digest then Error mismatch else
    let* enough = quorum weights validators.quorum_weight row.names in
    if not enough then Ok (eligible, signed) else
    let signed = Names.fold (fun address all ->
      Signers.update address (fun slots ->
        Some (Slots.add window (Option.value ~default:Slots.empty slots))) all) row.names signed in
    Ok (eligible + 1, signed)) rows (Ok (0, Signers.empty))

let participation state ~cut ~stop signed (address, weight) =
  let until = match cut address with
    | None -> stop
    | Some stamp ->
      let elapsed = Z.sub (Z.of_int64 stamp) (at state 0) in
      Z.(to_int (max zero (min (of_int stop) (ediv elapsed state.schedule.window_ms)))) in
  let signed = Option.value ~default:Slots.empty (Signers.find_opt address signed) in
  let count = Slots.fold (fun window sum -> if window < until then sum + 1 else sum) signed 0 in
  {address; weight; count; signed; until}

let close_parts state ~cut ~mismatch ranges =
  let rec collect first pending eligible parts = function
    | [] -> Ok (pending, eligible, List.rev parts)
    | (stop, validators, digest) :: rest ->
      let rows, next, later = Windows.split stop pending in
      let remaining = match next with None -> later | Some row -> Windows.add stop row later in
      let* count, signed = part_marks validators digest mismatch rows in
      let members = List.map (participation state ~cut ~stop signed) validators.weights in
      let part = {first; stop; stake = validators.total_weight; members} in
      collect stop remaining (eligible + count) (part :: parts) rest in
  collect state.closed state.pending 0 [] ranges

let advance state ~horizon ~reward_hash ~cut ~work =
  let through = min horizon state.schedule.windows in
  let* ranges = work_ranges state through work in
  let mismatch = match work with
    | None -> "reward close does not support changed work sets"
    | Some _ -> "reward window validator set differs" in
  let* pending, eligible, parts = close_parts state ~cut ~mismatch ranges in
  let marks = Windows.fold (fun _ row sum -> sum + Names.cardinal row.names) pending 0 in
  Ok ({state with closed = through; pending; marks},
    {period = state.period; first_slot = slot_index state 0; before = state.closed;
      through; horizon; eligible; reward_hash; time_policy = state.schedule.identity;
      opening = state.opening; set_hash = state.set_hash; parts})

let close_clocks ?authority ?(cut = fun _ -> None) ?work state ~through ~reward_hash (votes : clock_vote list) =
  let* _ = clock_message ?authority state ~through in
  let members = clock_set state authority in
  if not (hex reward_hash) then Error "invalid reward money hash"
  else if List.compare_length_with votes members.n > 0 then Error "too many reward close signatures"
  else
    let* _, names = List.fold_left (fun result vote ->
      let* seen, names = result in
      let signer = vote.signature.signer in
      if Names.mem signer seen then Error "duplicate reward close signer"
      else
        let* () = check_clock ?authority state ~through:vote.through vote.signature in
        Ok (Names.add signer seen,
          if vote.through >= through then Names.add signer names else names))
      (Ok (Names.empty, Names.empty)) votes in
    let* enough = quorum (C.weight_index members) members.quorum_weight names in
    if not enough then Error "reward close has insufficient weight"
    else advance state ~horizon:through ~reward_hash ~cut ~work

let member_names (validators : C.validator_set) =
  List.fold_left (fun names item -> Names.add item.C.address names) Names.empty validators.validators

let check_names members row =
  if Names.subset row.names members then Ok () else Error "invalid saved reward signer"

let saved_row (state : t) = function
  | `List [`Int window; `List names] -> Ok (window, state.set_hash, names)
  | `List [`Int window; `String digest; `List names] when hex digest && digest <> state.set_hash ->
    Ok (window, digest, names)
  | _ -> Error "invalid saved reward window"

let saved_names signers =
  List.fold_left (fun result signer ->
    let* names = result in
    match signer with
    | `String name when String.length name <= address_limit && not (Names.mem name names) ->
      Ok (Names.add name names)
    | _ -> Error "invalid saved reward signer") (Ok Names.empty) signers

let read_rows state rows =
  let members = member_names state.validators in
  let rec read pending marks = function
    | [] -> Ok {state with pending; marks}
    | value :: rest ->
      let* window, digest, signers = saved_row state value in
      let limit = if digest = state.set_hash then state.validators.n else member_limit in
      if not (open_window state window) || Windows.mem window pending || signers = []
        || List.compare_length_with signers limit > 0 then Error "invalid saved reward window"
      else
        let marks = marks + List.length signers in
        if marks > mark_limit then Error "reward pending marks full" else
        let* names = saved_names signers in
        let row = {digest; names} in
        let* () = if digest = state.set_hash then check_names members row else Ok () in
        read (Windows.add window row pending) marks rest in
  read Windows.empty 0 rows

let parse schedule ~validators raw =
  if String.length raw > 16_777_216 then Error "reward time state too large"
  else try
    match Yojson.Safe.from_string raw with
    | `List [`String identity; `String set_hash; `String opening;
        `String period; `Int first; `Int closed; `List rows] ->
      let id = Int64.of_string period in
      let* state = create schedule ~period:id ~first ~opening ~validators in
      if identity <> schedule.identity || set_hash <> state.set_hash
        || Int64.to_string id <> period || closed < first || closed > schedule.windows
        || List.compare_length_with rows (schedule.windows - closed) > 0 then Error "reward time state differs"
      else
        let* state = read_rows {state with closed} rows in
        if encode state = raw then Ok state else Error "reward time encoding differs"
    | _ -> Error "invalid reward time encoding"
  with Yojson.Json_error _ | Failure _ -> Error "invalid reward time encoding"

let decode schedule ~validators raw =
  let* state = parse schedule ~validators raw in
  if Windows.exists (fun _ row -> row.digest <> state.set_hash) state.pending then
    Error "reward window validator history required"
  else Ok state

let history_members previous validators =
  match previous with
  | Some ((prior, _, _) as entry) when prior == validators -> Ok entry
  | _ ->
    let* checked = checked_set validators in
    Ok (validators, set_digest checked, member_names checked)

let check_pending state lookup =
  let rec check previous rows =
    match rows () with
    | Seq.Nil -> Lwt.return_ok state
    | Seq.Cons ((window, row), rest) ->
      Lwt.bind (lookup (slot_index state window)) (fun found ->
        let checked =
          let* validators = found in
          let* ((_, digest, members) as entry) = history_members previous validators in
          if digest <> row.digest then Error "saved reward window validator set differs"
          else let* () = check_names members row in Ok entry in
        match checked with
        | Error reason -> Lwt.return_error reason
        | Ok entry -> check (Some entry) rest) in
  check None (Windows.to_seq state.pending)

let decode_using schedule ~validators ~lookup raw =
  let open Lwt_result.Syntax in
  let* state = Lwt.return (parse schedule ~validators raw) in
  check_pending state lookup

type lookup = Z.t -> (C.validator_set, string) result

let decode_range schedule ~validators ~range raw =
  let open Lwt_result.Syntax in
  let* state = Lwt.return (parse schedule ~validators raw) in
  let* find = range ~start:(first_open state) ~stop:(slot_index state schedule.windows) in
  let+ checked = check_pending state (fun slot -> Lwt.return (find slot)) in
  checked, find