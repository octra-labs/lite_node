(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_consensus.C_types
module Codec = Octra_consensus.C_codec
module S = Store_irmin
module T = Reward_time
module V = Validator_registry
module Names = Map.Make (String)
open Lwt.Syntax

type row = { edge : Z.t; height : int; stamp : int64; digest : string }
type tip = { epoch : int; time : int64; index : int; row : row; since : int option; funding : string option }
type election = { voters : C.validator_set; child : int; ledger : string; packet : string;
  table : string; clock : string; proposal : string; parent_ms : int64; parent_term : int64 * string }

let election_members election = election.voters
let funding_key = "reward_funding"

let key = "reward_assignments"
let row_key index = "reward_assignment:" ^ string_of_int index
let set_key index = "reward_members:" ^ string_of_int index
let check reason ok = if not ok then failwith reason
let get = function Ok value -> value | Error reason -> failwith reason
let words xs = Yojson.Safe.to_string (`List (List.map (fun x -> `String x) xs))

let decode reason parse =
  try parse () with
  | Yojson.Json_error _ | Yojson.Safe.Util.Type_error _ | Invalid_argument _ | Failure _ -> failwith reason

let fields raw =
  decode "invalid reward assignment" (fun () ->
    Yojson.Safe.Util.(to_list (Yojson.Safe.from_string raw) |> List.map to_string))

let read find name =
  let+ data = find name in
  match data with Some raw -> raw | None -> failwith "reward assignment record is missing"

let put_row r = [Z.to_string r.edge; string_of_int r.height; Int64.to_string r.stamp; r.digest]
let hex size raw = String.length raw = size &&
  String.for_all (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false) raw
let row_of clock = function
  | [edge; height; stamp; digest] ->
    let row = decode "invalid reward assignment row" (fun () ->
      {edge = Z.of_string edge; height = int_of_string height; stamp = Int64.of_string stamp; digest}) in
    check "invalid reward assignment row" (row.height >= 0 && row.stamp >= 0L
      && row.edge = T.first_edge clock row.stamp && hex 64 digest);
    row
  | _ -> failwith "invalid reward assignment row"

let encode clock t = words ([T.identity clock; string_of_int t.epoch; Int64.to_string t.time;
  string_of_int t.index] @ Option.to_list (Option.map string_of_int t.since)
  @ Option.fold ~none:[] ~some:(fun pin -> ["funded"; pin]) t.funding @ put_row t.row)

let term clock epoch = if T.uses_finalized_clock clock then Some epoch else None

let load find clock =
  let+ raw = read find key in
  match fields raw with
  | scope :: epoch :: time :: index :: xs when scope = T.identity clock ->
    let since, xs = if not (T.uses_finalized_clock clock) then None, xs else
      match xs with
      | start :: rest -> Some (decode "invalid reward closing height" (fun () -> int_of_string start)), rest
      | [] -> failwith "reward closing height is missing" in
    let funding, xs = match xs with
      | "funded" :: pin :: rest when Option.is_some since && hex 64 pin -> Some pin, rest
      | _ -> None, xs in
    let row = row_of clock xs in
    let t = decode "invalid reward assignment cursor" (fun () ->
      {epoch = int_of_string epoch; time = Int64.of_string time; index = int_of_string index; row; since; funding}) in
    check "invalid reward assignment cursor" (t.index >= 0 && t.index <= t.row.height
      && Option.fold ~none:true ~some:(fun start -> row.height <= start && start <= t.epoch) since
      && t.epoch >= t.row.height && t.time >= t.row.stamp && raw = encode clock t);
    t
  | _ -> failwith "reward assignment clock differs"

let load_row find clock i =
  let+ raw = read find (row_key i) in
  let row = row_of clock (fields raw) in
  check "reward assignment row encoding differs" (raw = words (put_row row));
  row

let vacant find i =
  let* row = find (row_key i) in
  let+ members = find (set_key i) in
  row = None && members = None

let tip find clock =
  let* t = load find clock in
  let* row = load_row find clock t.index in
  check "reward assignment tip differs" (row = t.row && t.index < max_int);
  let+ free = vacant find (t.index + 1) in
  check "reward assignment tip has a successor" free;
  t

let packed (set : C.validator_set) =
  check "reward set size differs" (set.n > 0 && set.n <= Codec.max_validators);
  let set = C.validate_validator_set_shape set |> Result.map_error C.set_error_message |> get in
  Codec.encode_validator_set {set with authors = None}

let hash bytes = Digestif.SHA256.(to_hex (digest_string bytes))

let backing ?(after_cut = false) store ledger ~epoch ~time bytes =
  let set = Codec.decode_validator_set bytes in
  let* raw = read (S.get_meta store) V.meta_key in
  let registry = V.of_string raw |> get in
  let rows, total = List.fold_left (fun (rows, sum) (row : Validator_entry.entry) ->
    Names.add row.address row rows, Z.add sum row.bond)
    (Names.empty, Z.zero) (V.entries registry) in
  let held = Option.fold ~none:Z.zero ~some:(fun a -> a.Ledger_types.balance)
    (Ledger.find_opt ledger V.escrow_address) in
  check "reward assignment escrow differs" (Z.geq held total);
  let cuts = List.fold_left (fun names row ->
    Names.update row.V.offender (fun prior -> Some (row :: Option.value ~default:[] prior)) names)
    Names.empty (V.slashes registry) in
  Lwt_list.iter_s (fun (member, weight) ->
    let address = member.C.address in
    match Names.find_opt address rows with
    | Some r when r.bonded_epoch > Int64.of_int epoch -> Lwt.fail_with "reward assignment bond follows epoch"
    | Some r when r.pubkey = member.pubkey && Z.geq r.bond weight -> Lwt.return_unit
    | _ when not after_cut -> Lwt.fail_with "initial reward bond differs"
    | _ ->
      let records = Option.value ~default:[] (Names.find_opt address cuts) in
      let+ cut = Reward_cut.history ~read:(S.get_meta store) ~address ~records in
      let cut = get cut in
      check "reward assignment bond differs" (Option.fold ~none:false ~some:(fun cut ->
        cut.Reward_cut.stamp <= time && (cut.epoch < Int64.of_int epoch
          || cut.epoch = Int64.of_int epoch && cut.stamp = time)) cut)) (C.weights_of_set set)

let save write clock t bytes =
  let* () = write (set_key t.index) (Base64.encode_exn bytes) in
  let* () = write (row_key t.index) (words (put_row t.row)) in
  write key (encode clock t)

let unseeded find =
  let* existing = find key in
  let+ free = vacant find 0 in existing = None && free

let seed store ~ledger ~write ~clock ~epoch ~epoch_ts set =
  let* empty = unseeded (S.get_meta store) in
  check "reward assignment already opened" (empty && epoch >= 0);
  let time = Octra_consensus.Epoch_time.of_seconds epoch_ts |> get in
  let edge = T.first_edge clock time in
  check "reward opening predates assignment" (Z.equal edge Z.zero);
  let bytes = packed set in
  let* () = backing store ledger ~epoch ~time bytes in
  let row = {edge; height = epoch; stamp = time; digest = hash bytes} in
  save write clock {epoch; time; index = 0; row; since = term clock epoch; funding = None} bytes

let next_stamp prior epoch epoch_ts =
  let time = Octra_consensus.Epoch_time.of_seconds epoch_ts |> get in
  check "reward assignment height or time differs"
    (epoch > prior.epoch && epoch - 1 = prior.epoch && time >= prior.time);
  time

let note store ~ledger ~write ~clock ~epoch ~epoch_ts set =
  let find = S.get_meta store in
  let* prior = tip find clock in
  let time = next_stamp prior epoch epoch_ts in
  let bytes = packed set in
  let digest = hash bytes in
  if digest = prior.row.digest then write key (encode clock {prior with epoch; time}) else
  let* () = backing ~after_cut:true store ledger ~epoch ~time bytes in
  let edge = T.first_edge clock time in
  let index = if Z.equal edge prior.row.edge then prior.index else prior.index + 1 in
  let* previous = if index = prior.index && index > 0 then
    let+ row = load_row find clock (index - 1) in
    check "reward assignment interval differs" (Z.lt row.edge edge && row.height < prior.row.height
      && row.stamp < prior.row.stamp);
    Some row
    else Lwt.return_none in
  match previous with
  | Some row when row.digest = digest ->
    let* held = read find (set_key (index - 1)) in
    check "reward member bytes differ" (held = Base64.encode_exn bytes);
    let* () = S.remove_path store ["meta"; row_key index] in
    let* () = S.remove_path store ["meta"; set_key index] in
    write key (encode clock {prior with epoch; time; index = index - 1; row; since = term clock epoch})
  | _ ->
    let row = {edge; height = epoch; stamp = time; digest} in
    save write clock {prior with epoch; time; index; row; since = term clock epoch} bytes

let check_opening clock slot stamp =
  check "reward opening is not sealed" (Z.lt (T.opening_ms clock slot) (Z.of_int64 stamp))

let check_epoch t epoch = check "reward assignment height differs" (epoch = t.epoch)

let epoch_tip find clock epoch =
  let+ t = tip find clock in
  check_epoch t epoch;
  t

let sealed_tip find clock epoch slot =
  let+ t = epoch_tip find clock epoch in
  check_opening clock slot t.time;
  t

let find_row find clock t slot =
  let rec search lo hi =
    if lo = hi then Lwt.return lo else
    let mid = lo + (hi - lo) / 2 + (hi - lo) mod 2 in
    let* row = load_row find clock mid in
    if Z.leq row.edge slot then search mid hi else search lo (mid - 1) in
  let* i = search 0 t.index in
  let+ row = if i = t.index then Lwt.return t.row else load_row find clock i in
  check "reward assignment predates history" (Z.leq row.edge slot);
  i, row

let successor find clock t i row slot =
  if i = t.index then Lwt.return_none else
  let+ next = if i + 1 = t.index then Lwt.return t.row else load_row find clock (i + 1) in
  check "reward assignment interval differs"
    (row.height < next.height && row.stamp < next.stamp && Z.lt slot next.edge
      && next.height <= t.row.height && next.stamp <= t.row.stamp);
  Some next

let decode_members encoded row =
  let bytes = decode "reward member encoding differs" (fun () -> Base64.decode_exn encoded) in
  check "reward member hash differs" (hash bytes = row.digest && Base64.encode_exn bytes = encoded);
  let set = decode "reward member encoding differs" (fun () -> Codec.decode_validator_set bytes) in
  check "reward member encoding differs" (packed set = bytes);
  set

let members find i row =
  let+ encoded = read find (set_key i) in decode_members encoded row

let origin_members find ~clock ~epoch =
  let* t = epoch_tip find clock epoch in
  check "unopened reward history differs" (t.index = 0 && Z.equal t.row.edge Z.zero
    && Z.equal (Z.of_int64 t.time) (T.opening_ms clock Z.zero) && t.row.stamp = t.time);
  members find 0 t.row

let changes read ~clock ~epoch ~authority next =
  match T.uses_finalized_clock clock, authority with
  | false, None -> Lwt.return_false
  | false, Some _ -> Lwt.fail_with "historical reward clock has parent"
  | true, None ->
    let+ _ = origin_members read ~clock ~epoch in
    false
  | true, Some active ->
    let* t = epoch_tip read clock epoch in
    let since, _ = T.closing_term active in
    let set = T.closing_members active in
    check "reward parent tenure differs" (Option.map Int64.of_int t.since = Some since && hash (packed set) = t.row.digest);
    Lwt.return (not (C.same_voting_set set next))

let point_interval find clock t slot =
  let* i, row = find_row find clock t slot in
  let* next = successor find clock t i row slot in
  let+ set = members find i row in
  row.edge, next, (i, set)

let committed find ~clock ~epoch ~stamp =
  let+ t = epoch_tip find clock epoch in
  check "reward assignment time differs" (stamp = t.time);
  fun slot ->
    check_opening clock slot stamp;
    let+ _, _, (_, set) = point_interval find clock t slot in set

let snapshot_meta snapshot key = S.read_snapshot snapshot ["meta"; key]

let parent_members rules find clock policy epoch =
  let* ready = find Reward_wait.time_key in
  if ready <> Some Reward_wait.marker then
    let* t = epoch_tip find clock epoch in
    let+ set = members find t.index t.row in Int64.of_int (Option.get t.since), set
  else
    let stop = Reward_wait.pinned rules ~chain_id:(T.chain_id clock) ~epoch in
    let graph, stop = match rules, stop with
      | Some graph, Some stop when epoch > stop.head.epoch_id && Rule_graph.table_quorum graph = Some policy -> graph, stop
      | _ -> failwith "unbonded certificate has no opening" in
    let* raw = find Reward_wait.profile_key in
    let* cursor = find "reward_epoch" in
    let* empty = unseeded find in
    check "unbonded certificate state differs" (Option.is_some raw && raw = Rule_graph.opening_profile graph
      && cursor = Some (string_of_int epoch) && empty);
    let+ current = Reward_wait.term graph stop find ~epoch in
    let current = get current in current.since, current.members

let certified_read ?rules read ~clock ~policy ~epoch ~state_root ~proposal ~set_hash (parent : C.parent_commit) =
  let module P = Octra_consensus.C_parent_commit in
  if not (T.uses_finalized_clock clock) then Lwt.return_error "reward clock does not use parent" else
  let epoch_id = Int64.of_int epoch in
  let* snapshot = read ~epoch_id ~state_root in
  match snapshot with
  | Error _ as error -> Lwt.return error
  | Ok snapshot ->
    let find = snapshot_meta snapshot in
    Lwt.catch (fun () ->
      let+ since, set = parent_members rules find clock policy epoch in
      let root = if String.length state_root < 64 then None else
        Digestif.SHA256.consistent_of_hex_opt (String.sub state_root 0 64) in
      let effective = C.structural_validator_set_for_epoch ~policy ~chain_id:(T.chain_id clock) ~epoch_id parent.validator_set in
      match root, effective with
      | None, _ -> Error "reward parent root differs"
      | _, Error reason -> Error (C.set_error_message reason)
      | Some _, Ok current when not (C.same_voting_set set current) -> Error "reward parent members differ"
      | Some root, Ok _ ->
        let expected = P.{chain_id = T.chain_id clock; epoch_id; proposal_id = proposal;
          state_root = Digestif.SHA256.to_raw_string root;
          validator_set_hash = set_hash} in
        match P.validate ~policy expected parent with
        | P.Invalid reason -> Error ("reward parent differs: " ^ reason)
        | P.Valid -> T.authority ~since set)
      (function Failure reason | Invalid_argument reason -> Lwt.return_error reason | exn -> Lwt.fail exn)

let certified ?rules ?index_root store = certified_read ?rules (S.capture_read_snapshot_at ?index_root store)

let certified_snapshot ?rules ?index_root (snapshot : S.read_snapshot) =
  let read ~epoch_id ~state_root =
    if snapshot.epoch_id <> epoch_id then Lwt.return_error "reward snapshot epoch differs"
    else Lwt.return (Result.map (fun () -> snapshot) (S.snapshot_matches ?index_root ~state_root snapshot.state_root)) in
  certified_read ?rules read

let select_elected ~founders ~rules (snapshot : S.read_snapshot) ~clock ~epoch ~proposal (parent : C.parent_commit) authority ~next =
  let module U = Validator_set_update in
  let chain_id = T.chain_id clock in
  match Reward_wait.pinned (Some rules) ~chain_id ~epoch, Rule_graph.table_quorum rules with
  | Some stop, Some policy when epoch > stop.head.epoch_id && epoch < max_int ->
      let find = snapshot_meta snapshot and at = Int64.of_int (epoch + 1) in
      let active = T.closing_members authority in
      let* height = find "last_epoch" in
      if height <> Some (string_of_int epoch) ||
        Irmin.Type.to_string S.Store.Hash.t (S.Store.Tree.hash snapshot.tree) <> snapshot.state_root
      then Lwt.return_error "reward election tree differs" else
      let* marker = find Reward_wait.time_key in
      if marker <> Some Reward_wait.marker then Lwt.return_error "reward election is not awaiting bonds" else
      let* raw = find U.pending_meta_key in
      let keep () = if C.same_voting_set next active then Lwt.return_ok None
        else Lwt.return_error "reward election has no matching promotion" in
      Lwt.catch (fun () -> match raw with
        | None -> keep ()
        | Some raw ->
          let update = U.of_string raw |> get in
          if update.activate_epoch <> at || not update.weighted then keep () else
          if Option.is_some update.eviction then begin
            U.check_set_at ~policy ~chain_id ~epoch_id:at update |> get;
            let* set = if Reward_wait.follows_evictions rules then
              let+ raw = read find V.meta_key in
              let registry = get (V.of_string raw) in
              fst (get (U.check_eviction_state ~rules ~chain_id ~epoch ~registry ~current:active update))
            else Lwt.return (get (U.validator_set update)) in
            if C.same_voting_set set next then Lwt.return_ok None
            else Lwt.return_error "reward election members differ"
          end else
          let source = Option.get update.source_epoch in
          check "reward election source differs" (raw = U.to_string update &&
            source > Int64.of_int stop.head.epoch_id && source <= snapshot.epoch_id);
          let set = U.validator_set update |> get in
          let choice = C.pending_set_for_epoch ~policy ~chain_id ~epoch_id:at ~active:(Some active) set
            |> Result.map_error C.set_error_message |> get in
          match choice with
          | C.Active_set _ -> keep ()
          | C.Pending_set set ->
            check "reward election members differ" (C.same_voting_set set next);
            let* raw = read find V.meta_key in
            let balance = S.balance_from (S.read_snapshot snapshot) in
            let+ book = Reward_wait.book ~stopped:stop.head.epoch_id ~epoch ~balance raw in
            let registry = get book in
            let backing = if founders || Rule_graph.founder_entry rules then
              Result.map ignore (Reward_wait.first_funded ~opening:stop.voters ~source ~registry set)
            else
              let rows = List.fold_left (fun names (r : Validator_entry.entry) -> Names.add r.address r names)
                Names.empty (V.entries registry) in
              let backed (v, weight) = Option.fold ~none:false ~some:(Reward_wait.backed ~source v weight)
                (Names.find_opt v.C.address rows) in
              if List.for_all backed (C.weights_of_set set) then Ok () else Error "reward election lacks ready backing" in
            Result.map (fun () ->
              let parent_ms = Octra_consensus.Epoch_time.of_seconds parent.certificate.header.ts |> get in
              let hex raw = Digestif.SHA256.(to_hex (of_raw_string raw)) in
              Some {voters = set; child = epoch + 1; ledger = snapshot.state_root; packet = hex stop.previous;
                table = Option.get (Rule_graph.table_hash_at rules ~epoch); clock = T.identity clock; proposal = hex proposal; parent_ms;
                parent_term = T.closing_term authority}) backing)
        (function Failure why | Invalid_argument why -> Lwt.return_error why | e -> Lwt.fail e)
  | _ -> Lwt.return_error "reward election has no stopped parent"

let voting_snapshot ?rules ?index_root snapshot ~clock ~policy ~epoch ~state_root ~proposal ~set_hash parent =
  let open Lwt_result.Syntax in
  let+ active = certified_snapshot ?rules ?index_root snapshot ~clock ~policy ~epoch ~state_root ~proposal ~set_hash parent in
  active, Option.map (fun rules next -> select_elected ~founders:false ~rules snapshot ~clock ~epoch ~proposal parent active ~next) rules

let elected_snapshot ?index_root ~rules snapshot ~clock ~epoch ~state_root ~proposal ~set_hash parent ~next =
  let open Lwt_result.Syntax in
  match Rule_graph.table_quorum rules with
  | None -> Lwt.return_error "reward election has no stopped parent"
  | Some policy ->
    let* _, elect = voting_snapshot ~rules ?index_root snapshot ~clock ~policy ~epoch ~state_root ~proposal ~set_hash parent in
    match elect with Some read -> read next | None -> Lwt.return_error "reward election has no stopped parent"

let founder_stake ?index_root ~rules snapshot ~clock ~epoch ~state_root ~proposal ~set_hash parent ~next =
  let open Lwt_result.Syntax in
  match Rule_graph.table_quorum rules with
  | None -> Lwt.return_error "first election has no opening quorum"
  | Some policy ->
    let* active = certified_snapshot ~rules ?index_root snapshot ~clock ~policy ~epoch ~state_root ~proposal ~set_hash parent in
    let+ elected = select_elected ~founders:true ~rules snapshot ~clock ~epoch ~proposal parent active ~next in
    Option.map (fun entry -> entry.voters.total_weight) elected

let elected_record rules clock epoch stamp election =
  let packet = Option.map (fun (stop : Rule_graph.stopped) ->
    Digestif.SHA256.(to_hex (of_raw_string stop.previous))) (Rule_graph.stopped_parent rules) in
  check "reward funding scope differs" (epoch = election.child && stamp >= election.parent_ms
    && T.identity clock = election.clock && Rule_graph.table_hash_at rules ~epoch:(epoch - 1) = Some election.table
    && packet = Some election.packet);
  let bytes = packed election.voters in
  let row = {height = epoch; edge = T.first_edge clock stamp; stamp; digest = hash bytes} in
  let record = words ([election.clock; election.packet; election.table; election.proposal; election.ledger]
    @ put_row row @ [Base64.encode_exn bytes]) in
  bytes, row, record

let seed_elected store ~write ~rules ~clock ~epoch ~stamp election =
  let find = S.get_meta store in
  let bytes, row, record = elected_record rules clock epoch stamp election in
  let* root = S.get_batch_tree_hash store in
  check "reward funding parent differs" (root = Some election.ledger);
  let* free = unseeded find in
  let* prior = find funding_key in
  check "reward funding already assigned" (free && prior = None);
  let* () = write funding_key record in
  save write clock {epoch; time = stamp; index = 0; row; since = term clock epoch; funding = Some (hash record)} bytes

let confirm_elected find ~rules ~clock ~epoch ~stamp ~authority ~voters election =
  let bytes, row, record = elected_record rules clock epoch stamp election in
  let* t = epoch_tip find clock epoch in
  let* saved = read find funding_key in
  let+ encoded = read find (set_key 0) in
  check "reward funding footer differs" (t.index = 0 && t.row = row && t.time = stamp && t.since = Some epoch
    && t.funding = Some (hash record) && saved = record && encoded = Base64.encode_exn bytes
    && C.same_voting_set voters election.voters && Option.map T.closing_term authority = Some election.parent_term)

let funding_at find ~rules ~clock t =
  let* saved = find funding_key in
  match t.funding, saved with
  | None, None when not (Rule_graph.founder_entry rules) -> Lwt.return_none
  | Some pin, Some raw when pin = hash raw ->
    (match fields raw, Rule_graph.stopped_parent rules with
    | [identity; packet; table; proposal; ledger; edge; height; stamp; digest; encoded], Some stop ->
      let row = row_of clock [edge; height; stamp; digest] in
      let* initial = load_row find clock 0 in
      let* _ = members find 0 initial in
      check "reward funding origin differs" (identity = T.identity clock && T.uses_finalized_clock clock
        && packet = Digestif.SHA256.(to_hex (of_raw_string stop.previous)) && Some table = Rule_graph.table_hash_at rules ~epoch:(row.height - 1)
        && hex 64 proposal && hex 128 ledger && row.height > stop.head.epoch_id && row.height <= initial.height
        && initial.height <= t.row.height && row.stamp <= initial.stamp && initial.stamp <= t.row.stamp
        && row.edge = initial.edge && (row.height <> initial.height || row = initial)
        && raw = words ([identity; packet; table; proposal; ledger] @ put_row row @ [encoded]));
      let set = decode_members encoded row in
      if Rule_graph.founder_entry rules then
        ignore (get (Reward_wait.first_roster ~opening:stop.voters set));
      Lwt.return_some (row.edge, row.height, set)
    | _ -> Lwt.fail_with "reward funding origin differs")
  | _ -> Lwt.fail_with "reward funding record differs"

let first_funding find ~rules ~clock ~epoch =
  let* t = epoch_tip find clock epoch in
  let+ saved = funding_at find ~rules ~clock t in
  Option.map (fun (edge, _, set) -> edge, set) saved

let founder_height find ~rules ~clock ~epoch =
  let* t = tip find clock in
  check "founder funding height differs" (t.epoch = epoch || t.epoch = epoch - 1);
  let+ funding = funding_at find ~rules ~clock t in
  match funding with Some (_, height, _) -> height | None -> failwith "founder funding record missing"

type funded_period = { first : Z.t; skipped : int; initial : C.validator_set }

let funded_period find ~rules ~clock ~epoch (period : Reward_cycle.period) =
  let+ saved = first_funding find ~rules ~clock ~epoch in
  let width = Z.of_int (T.windows clock) in
  let start = Z.mul (Z.of_int64 period.id) width in
  match saved with
  | Some (first, initial) when Z.geq first start ->
    let offset = Z.sub first start in
    check "reward funding period differs" (Z.lt offset width && Z.leq offset (Z.of_int period.closed)
      && period.active <= period.closed - Z.to_int offset && Z.equal initial.total_weight period.stake);
    Some {first; skipped = Z.to_int offset; initial}
  | _ -> None

let at_snapshot snapshot ~clock ~epoch ~slot =
  let find = snapshot_meta snapshot in
  let* t = sealed_tip find clock epoch slot in
  let+ _, _, value = point_interval find clock t slot in
  value

let point_cursor store clock stamp =
  let view = lazy (
    let* meta = S.read_tree store ["meta"] in
    let tree = match meta with Some tree -> tree | None -> failwith "reward assignment record is missing" in
    let find key = S.read_value tree [key] in
    let+ t = tip find clock in
    find, t, stamp t) in
  let last = ref None and lock = Lwt_mutex.create () in
  fun ~slot ->
    let* find, t, time = Lwt.protected (Lazy.force view) in
    check_opening clock slot time;
    Lwt_mutex.with_lock lock (fun () ->
      match !last with
      | Some (first, stop, value) when Z.leq first slot && Z.lt slot stop -> Lwt.return value
      | _ ->
        let+ first, next, value = point_interval find clock t slot in
        let sealed = T.first_edge clock time in
        let stop = match next with None -> sealed | Some row -> Z.min sealed row.edge in
        last := Some (first, stop, value);
        value)

let in_block store ~clock ~epoch ~epoch_ts =
  point_cursor store clock (fun parent -> next_stamp parent epoch epoch_ts)

let in_epoch store ~clock ~epoch =
  point_cursor store clock (fun t -> check_epoch t epoch; t.time)

let at store ~clock ~epoch ~slot = in_epoch store ~clock ~epoch ~slot

let for_block store ~clock ~epoch ~epoch_ts ~slot =
  in_block store ~clock ~epoch ~epoch_ts ~slot

let read_spans find clock t ~start ~stop project =
  let* i, row = find_row find clock t start in
  let rec walk i row slot acc =
    let* next = successor find clock t i row slot in
    let* set = members find i row in
    match next with
    | Some next when Z.lt next.edge stop ->
      walk (i + 1) next next.edge ((next.edge, project set) :: acc)
    | _ -> Lwt.return (List.rev ((stop, project set) :: acc)) in
  walk i row start []

let spans store ~clock ~epoch ~start ~stop =
  check "invalid reward assignment range" (Z.sign start >= 0 && Z.lt start stop);
  let find = S.get_meta store in
  let* t = sealed_tip find clock epoch (Z.pred stop) in
  read_spans find clock t ~start ~stop (fun set -> set.total_weight)

let finalized_range find ~clock ~epoch ~start ~stop =
  check "invalid reward assignment range" (Z.sign start >= 0 && Z.leq start stop);
  let* t = epoch_tip find clock epoch in
  let stop = Z.min stop (T.first_edge clock t.time) in
  if Z.leq stop start then Lwt.return [] else
  read_spans find clock t ~start ~stop Fun.id

let finalized store = finalized_range (S.get_meta store)

let finalized_snapshot snapshot = finalized_range (snapshot_meta snapshot)