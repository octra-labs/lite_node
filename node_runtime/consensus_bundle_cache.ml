(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Transaction = Octra_core.Transaction
module C_types = Octra_consensus.C_types
module C_engine = Octra_consensus.C_engine
module C_hash = Octra_consensus.C_hash

module Text : Weak.S with type data = string = Weak.Make (struct
  type t = string
  let equal = String.equal
  let hash = Hashtbl.hash
end)

type encoded = string list * string list * string list

type decoded = {
  tx_hashes : string list;
  txs : Transaction.t list;
  receipts_json : string list;
  rejections : Octra_core.Tx_outcome.rejection list;
}

type 'a frozen_block = {
  header : C_types.epoch_header;
  tx_hashes : string list;
  txs : 'a list;
  receipts_json : string list;
}

type frozen = Transaction.t frozen_block

type stats = {
  stores : int;
  hits : int;
  misses : int;
  evictions : int;
  cache_size : int;
  cache_bytes : int;
  fifo_size : int;
  preverify_size : int;
  preverify_queue : int;
  preverify_bytes : int;
}

type cached =
  | Missing
  | Decode_error of string
  | Cached of decoded

type check_job = {
  ticket : unit ref;
  result : Octra_core.Preverify_worker.checked Lwt.t;
  mutable bytes : int;
  mutable users : int;
}

type 'a memo = {
  key : Octra_core.Rule_graph.t option * C_types.epoch_header;
  value : 'a;
}

type entry = {
  raw : encoded;
  size : int;
  body : Consensus_bundle_validation.accepted memo option;
  members : Transaction.request list memo option;
}

type 'a check = {
  rules : Octra_core.Rule_graph.t option;
  validate : header:C_types.epoch_header -> encoded -> ('a, string) result;
  read : entry -> 'a memo option;
  write : entry -> 'a memo -> entry;
}

type t = {
  cache : (string, entry) Hashtbl.t;
  changed : unit Lwt_condition.t;
  texts : Text.t;
  fifo : string Queue.t;
  cap : int;
  remembered : string Queue.t;
  mutable cache_bytes : int;
  check_limit : int;
  mutable check_bytes : int;
  mutable check_root : string option;
  shared : (string, Transaction.t * int) Hashtbl.t;
  shared_fifo : string Queue.t;
  shared_cap : int;
  shared_limit : int;
  mutable shared_bytes : int;
  frozen : (string, Transaction.request frozen_block) Hashtbl.t;
  preverify : (string, check_job) Hashtbl.t;
  preverify_fifo : (string * unit ref) Queue.t;
  mutable stores : int;
  mutable hits : int;
  mutable misses : int;
  mutable evictions : int;
}

type node_runtime = {
  saved_members : C_types.epoch_header -> (string list * Transaction.request list * string list) option;
  checked_members : rules:Octra_core.Rule_graph.t option -> C_types.epoch_header -> (string list * Transaction.request list * string list) option;
  wait_members : C_types.epoch_header -> unit Lwt.t;
  restore_members : proposal_id:string -> tx_hashes:string list -> txs:Transaction.request list -> receipts_json:string list -> unit;
  cached_bundle : C_types.epoch_header -> (string list * Transaction.t list * string list) option;
  wait_bundle : C_types.epoch_header -> unit Lwt.t;
  store_bundle :
    proposal_id:string ->
    tx_hashes:string list ->
    txs:Transaction.t list ->
    receipts_json:string list ->
    unit;
  receipt_root_matches : C_types.epoch_header -> string list -> bool;
  header_has_empty_bundle : C_types.epoch_header -> bool;
  store_empty_bundle : C_types.epoch_header -> unit;
  store_empty_proposal : proposal_id:string -> unit;
  lookup_raw : string -> encoded option;
}

let create_with_limits ~cap ~check_limit ~shared_cap ~shared_limit =
  {
    cache = Hashtbl.create 8;
    changed = Lwt_condition.create ();
    texts = Text.create 16;
    fifo = Queue.create ();
    cap = max 0 cap;
    remembered = Queue.create ();
    cache_bytes = 0;
    check_limit = max 0 check_limit;
    check_bytes = 0;
    check_root = None;
    shared = Hashtbl.create 16;
    shared_fifo = Queue.create ();
    shared_cap = max 1 shared_cap;
    shared_limit = max 1 shared_limit;
    shared_bytes = 0;
    frozen = Hashtbl.create 16;
    preverify = Hashtbl.create 8;
    preverify_fifo = Queue.create ();
    stores = 0;
    hits = 0;
    misses = 0;
    evictions = 0;
  }

let create ~cap =
  create_with_limits
    ~cap
    ~check_limit:(32 * 1024 * 1024)
    ~shared_cap:1024
    ~shared_limit:(32 * 1024 * 1024)

let stats t =
  {
    stores = t.stores;
    hits = t.hits;
    misses = t.misses;
    evictions = t.evictions;
    cache_size = Hashtbl.length t.cache;
    cache_bytes = t.cache_bytes;
    fifo_size = Queue.length t.fifo;
    preverify_size = Hashtbl.length t.preverify;
    preverify_queue = Queue.length t.preverify_fifo;
    preverify_bytes = t.check_bytes;
  }

let encode_txs txs =
  List.map
    (fun tx -> Yojson.Safe.to_string (Transaction.to_yojson tx))
    txs

let tx_bytes tx =
  Yojson.Safe.to_string (Transaction.to_yojson tx)
  |> String.length

let string_bytes value =
  let word = Sys.word_size / 8 in
  ((String.length value / word) + 2) * word

let list_bytes values =
  List.fold_left
    (fun total value -> total + (3 * (Sys.word_size / 8)) + string_bytes value)
    0 values

let encoded_bytes pid (hashes, txs, receipts) =
  string_bytes pid + list_bytes hashes + list_bytes txs + list_bytes receipts

let evict_shared t =
  let rec loop () =
    if Hashtbl.length t.shared > t.shared_cap
       || t.shared_bytes > t.shared_limit then
      match Queue.take_opt t.shared_fifo with
      | Some hash ->
        begin
          match Hashtbl.find_opt t.shared hash with
          | Some (_, bytes) ->
            Hashtbl.remove t.shared hash;
            t.shared_bytes <- t.shared_bytes - bytes
          | None -> ()
        end;
        loop ()
      | None -> ()
  in
  loop ()

let share t txs =
  List.iter
    (fun tx ->
       let hash = Transaction.hash tx in
       if not (Hashtbl.mem t.shared hash) then begin
         let bytes = tx_bytes tx in
         if bytes <= t.shared_limit then begin
           Hashtbl.add t.shared hash (tx, bytes);
           Queue.push hash t.shared_fifo;
           t.shared_bytes <- t.shared_bytes + bytes;
           evict_shared t
         end
       end)
    txs;
  List.filter_map
    (fun tx ->
       let hash = Transaction.hash tx in
       if Hashtbl.mem t.shared hash then Some hash else None)
    txs

let find_shared t hash =
  Hashtbl.find_opt t.shared hash
  |> Option.map fst

let evict_excess t =
  let rec loop () =
    if Hashtbl.length t.cache > t.cap then
      match Queue.take_opt t.fifo with
      | Some old_pid ->
        begin match Hashtbl.find_opt t.cache old_pid with
        | None -> ()
        | Some entry ->
          Hashtbl.remove t.cache old_pid;
          t.cache_bytes <- t.cache_bytes - entry.size;
          t.evictions <- t.evictions + 1
        end;
        loop ()
      | None -> ()
  in
  loop ()

let same_raw (hashes, wires, receipts) (hashes', wires', receipts') =
  List.equal String.equal hashes hashes'
  && List.equal String.equal wires wires'
  && List.equal String.equal receipts receipts'

let renew old raw size =
  match old with
  | Some entry when same_raw entry.raw raw -> entry
  | Some _ | None -> {raw; size; body = None; members = None}

let store_bytes t ~pid (hashes, wires, receipts) =
  let share = List.map (Text.merge t.texts) in
  let raw = share hashes, share wires, share receipts in
  let size = encoded_bytes pid raw in
  let old = Hashtbl.find_opt t.cache pid in
  let is_new = Option.is_none old in
  if is_new then Queue.push pid t.fifo;
  t.cache_bytes <- t.cache_bytes + size - Option.fold ~none:0 ~some:(fun entry -> entry.size) old;
  Hashtbl.replace t.cache pid (renew old raw size);
  t.stores <- t.stores + 1;
  evict_excess t;
  Lwt_condition.broadcast t.changed ();
  if t.stores mod 50 = 0 then Some (stats t) else None

let store t ~pid ~tx_hashes ~txs ~receipts_json =
  store_bytes t ~pid (tx_hashes, encode_txs txs, receipts_json)

let block_matches id (block : _ frozen_block) =
  let rec same hashes items = match hashes, items with
    | [], [] -> true
    | h :: hs, tx :: rest -> h = id tx && same hs rest
    | _ -> false in
  block.header.receipt_root = C_hash.receipt_root block.receipts_json &&
  block.header.tx_list_hash = Octra_net.Hash_domain.hash "octra:tx_list" (String.concat "" block.tx_hashes) &&
  same block.tx_hashes block.txs

let peek_raw t pid =
  Option.map (fun entry -> entry.raw) (Hashtbl.find_opt t.cache pid)

let find_entry t pid =
  match Hashtbl.find_opt t.cache pid with
  | Some entry ->
    t.hits <- t.hits + 1;
    Some entry
  | None ->
    t.misses <- t.misses + 1;
    None

let lookup_raw t pid =
  Option.map (fun entry -> entry.raw) (find_entry t pid)

let parse_txs (hashes, wires, _) = Consensus_bundle_validation.exact_members ~hashes wires

let decode ?hosts (tx_hashes, _, receipts_json as raw) =
  let ( let* ) = Result.bind in
  let* parsed = parse_txs raw in
  let* artifacts = Octra_core.Tx_outcome.split_admit receipts_json
    |> Result.map_error (fun why -> "bundle outcome: " ^ why) in
  let* () = Octra_core.Preverify_commit.check_strings ?hosts artifacts.preverify
    (Octra_core.Tx_outcome.executed ~confirmed:parsed artifacts.rejections)
    |> Result.map_error (fun why -> "bundle preverify: " ^ why) in
  let* _ = Octra_core.Tx_outcome.merge ~confirmed:parsed ~rejections:artifacts.rejections
    |> Result.map_error (fun why -> "bundle outcome: " ^ why) in
  Ok {tx_hashes; txs = parsed; receipts_json; rejections = artifacts.rejections}

let cached t pid =
  match lookup_raw t pid with
  | None -> Missing
  | Some raw ->
    match decode raw with
    | Ok bundle -> Cached bundle
    | Error e -> Decode_error e

let fresh rules header memo =
  let seen_rules, seen_header = memo.key in
  Option.equal ( == ) seen_rules rules && seen_header = header

let remembered_cap = 64

let forget t pid =
  match Hashtbl.find_opt t.cache pid with
  | Some entry -> Hashtbl.replace t.cache pid {entry with body = None; members = None}
  | None -> ()

let rec trim_remembered t =
  if Queue.length t.remembered > remembered_cap then begin
    let oldest = Queue.pop t.remembered in
    if not (Queue.fold (fun seen pid -> seen || String.equal pid oldest) false t.remembered) then forget t oldest;
    trim_remembered t
  end

let remember t ~pid raw write memo =
  match Hashtbl.find_opt t.cache pid with
  | Some entry when entry.raw == raw ->
    Hashtbl.replace t.cache pid (write entry memo);
    Queue.push pid t.remembered;
    trim_remembered t
  | Some _ | None -> ()

let accept t check ~pid header entry =
  match check.read entry with
  | Some memo when fresh check.rules header memo -> Ok memo.value
  | Some _ | None ->
    match check.validate ~header entry.raw with
    | Error _ as error -> error
    | Ok value ->
      remember t ~pid entry.raw check.write {key = (check.rules, header); value};
      Ok value

let body_check rules = {
  rules;
  validate = Consensus_bundle_validation.body ?rules;
  read = (fun entry -> entry.body);
  write = (fun entry memo -> {entry with body = Some memo});
}

let stored_body t rules ~header raw =
  let pid = C_hash.proposal_id header in
  match Hashtbl.find_opt t.cache pid with
  | Some entry when entry.raw == raw -> accept t (body_check rules) ~pid header entry
  | Some _ | None -> Consensus_bundle_validation.body ?rules ~header raw

let members_check t rules = {
  rules;
  validate = Consensus_bundle_validation.certified_with ~body:(stored_body t rules) ?rules;
  read = (fun entry -> entry.members);
  write = (fun entry memo -> {entry with members = Some memo});
}

let checked t check header =
  let pid = C_hash.proposal_id header in
  Option.bind (find_entry t pid) (fun entry ->
    Result.to_option (accept t check ~pid header entry)
    |> Option.map (fun value -> entry.raw, value))

let cached_header ?rules t header =
  Option.map snd (checked t (body_check rules) header)

let wait_header check t header =
  let pid = C_hash.proposal_id header in
  let rec read () =
    match Hashtbl.find_opt t.cache pid with
    | Some entry when Result.is_ok (accept t check ~pid header entry) -> Lwt.return_unit
    | Some _ | None ->
      let open Lwt.Syntax in
      let* () = Lwt_condition.wait t.changed in
      read () in
  read ()

let pid_label pid =
  Digestif.SHA256.(to_hex (of_raw_string pid))
  |> fun hex -> String.sub hex 0 16

let log_summary (stats : stats) =
  Octra_log.info "bundle_cache"
    "summary stores = %d hits = %d misses = %d evictions = %d cache_size = %d fifo_size = %d preverify_size = %d preverify_queue = %d cache_bytes = %d preverify_bytes = %d"
    stats.stores stats.hits stats.misses stats.evictions
    stats.cache_size stats.fifo_size stats.preverify_size stats.preverify_queue
    stats.cache_bytes stats.preverify_bytes

let publish_block t ~member block =
  let items = List.map member block.txs in
  let block = {block with txs = items} in
  if not (block_matches Transaction.request_id block) then Error "proposal body differs from header"
  else begin
    store_bytes t ~pid:(C_hash.proposal_id block.header)
      (block.tx_hashes, List.map Transaction.request_bytes items, block.receipts_json)
    |> Option.iter log_summary;
    Ok ()
  end

let store_with_log t ~pid ~tx_hashes ~txs ~receipts_json =
  match store t ~pid ~tx_hashes ~txs ~receipts_json with
  | None -> ()
  | Some stats -> log_summary stats

let cached_with_log t pid =
  match cached t pid with
  | Missing -> None
  | Cached bundle -> Some bundle
  | Decode_error e ->
    Octra_log.error "bundle_cache"
      "cached bundle decode failed pid = %s error = %s"
      (pid_label pid)
      e;
    None

let receipt_root_matches header receipts_json =
  C_hash.receipt_root receipts_json = header.C_types.receipt_root

let header_has_empty_bundle header =
  header.C_types.tx_list_hash = C_engine.tx_list_hash_for_header []
  && header.C_types.receipt_root = C_hash.receipt_root []

let store_empty_header_with_log t header =
  let pid = C_hash.proposal_id header in
  store_with_log t ~pid ~tx_hashes:[] ~txs:[] ~receipts_json:[]

let checked_members t rules header =
  match Hashtbl.find_opt t.cache (C_hash.proposal_id header) with
  | Some {raw = (hashes, _, receipts); members = Some memo; _} when fresh rules header memo ->
    Some (hashes, memo.value, receipts)
  | Some _ | None -> None

let node_runtime ?rules t =
  let body = body_check rules and members = members_check t rules in
  {
    saved_members = (fun header ->
      checked t members header
      |> Option.map (fun ((hashes, _, receipts), txs) -> hashes, txs, receipts));
    checked_members = (fun ~rules header -> checked_members t rules header);
    wait_members = wait_header members t;
    restore_members = (fun ~proposal_id ~tx_hashes ~txs ~receipts_json ->
      store_bytes t ~pid:proposal_id (tx_hashes, List.map Transaction.request_bytes txs, receipts_json)
      |> Option.iter log_summary);
    wait_bundle = wait_header body t;
    cached_bundle = (fun header ->
      checked t body header
      |> Option.map (fun (_, (bundle : Consensus_bundle_validation.accepted)) ->
        bundle.tx_hashes,
        bundle.txs,
        bundle.receipts_json));
    store_bundle = (fun ~proposal_id ~tx_hashes ~txs ~receipts_json ->
      store_with_log t ~pid:proposal_id ~tx_hashes ~txs ~receipts_json);
    receipt_root_matches;
    header_has_empty_bundle;
    store_empty_bundle = store_empty_header_with_log t;
    store_empty_proposal = (fun ~proposal_id ->
      store_with_log t ~pid:proposal_id ~tx_hashes:[] ~txs:[] ~receipts_json:[]);
    lookup_raw = lookup_raw t;
  }

let freeze_key ~epoch_id ~round =
  Printf.sprintf "%Ld:%d" epoch_id round

let freeze t key frozen =
  Hashtbl.replace t.frozen key frozen

let find_frozen t key =
  Hashtbl.find_opt t.frozen key

let prune_frozen t ~finalized_epoch =
  let doomed =
    Hashtbl.fold
      (fun key frozen acc ->
         if frozen.header.C_types.epoch_id <= finalized_epoch then key :: acc
         else acc)
      t.frozen
      []
  in
  List.iter (Hashtbl.remove t.frozen) doomed

let add_key_part buffer value =
  Buffer.add_string buffer (string_of_int (String.length value));
  Buffer.add_char buffer ':';
  Buffer.add_string buffer value

type preverify_purpose =
  | Build_proposal
  | Validate_proposal

let preverify_purpose_tag = function
  | Build_proposal -> "build"
  | Validate_proposal -> "validate"

let preverify_item_key ~epoch ~purpose ~state_root ~tx_hash =
  let buffer = Buffer.create 256 in
  add_key_part buffer (preverify_purpose_tag purpose);
  add_key_part buffer state_root;
  add_key_part buffer tx_hash;
  if epoch <> 0 then add_key_part buffer (string_of_int epoch);
  Octra_net.Hash_domain.hash
    "octra:consensus_preverify_item_cache"
    (Buffer.contents buffer)

let forget_preverify t key ticket =
  match Hashtbl.find_opt t.preverify key with
  | Some current when current.ticket == ticket ->
    t.check_bytes <- t.check_bytes - current.bytes;
    Hashtbl.remove t.preverify key
  | Some _ | None -> ()

let evict_preverify t =
  let rec loop remaining =
    let over_count = Queue.length t.preverify_fifo > t.cap in
    if remaining > 0 && (over_count || t.check_bytes > t.check_limit) then
      match Queue.take_opt t.preverify_fifo with
      | Some (key, ticket) ->
        begin match Hashtbl.find_opt t.preverify key with
        | Some job when job.ticket == ticket && not over_count
                        && Lwt.is_sleeping job.result ->
          Queue.push (key, ticket) t.preverify_fifo
        | Some _ | None -> forget_preverify t key ticket
        end;
        loop (remaining - 1)
      | None -> ()
  in
  loop (Queue.length t.preverify_fifo)

let checked_bytes = function
  | Octra_core.Preverify_worker.Checked_ready item ->
    tx_bytes item.tx
    + Option.fold ~none:0
        ~some:(fun receipt ->
          Octra_core.Preverify_receipt.receipt_text receipt |> String.length)
        item.receipt
  | Octra_core.Preverify_worker.Checked_skip item ->
    tx_bytes item.tx + String.length item.reason

let use_root t state_root =
  if t.check_root <> Some state_root then begin
    Hashtbl.reset t.preverify;
    Queue.clear t.preverify_fifo;
    t.check_bytes <- 0;
    t.check_root <- Some state_root
  end

let run_preverify_item_once t ~epoch ~purpose ~state_root ~tx_hash verify =
  if t.check_root <> Some state_root then
    (try verify () with exn -> Lwt.fail exn)
  else
  let key = preverify_item_key ~epoch ~purpose ~state_root ~tx_hash in
  let borrow job =
    job.users <- job.users + 1;
    let observed, notify = Lwt.task () in
    Lwt.on_any job.result
      (fun value -> if Lwt.is_sleeping observed then Lwt.wakeup_later notify value)
      (fun error -> if Lwt.is_sleeping observed then Lwt.wakeup_later_exn notify error);
    Lwt.finalize (fun () -> observed) (fun () ->
      job.users <- job.users - 1;
      if job.users = 0 && Lwt.is_sleeping job.result then begin
        forget_preverify t key job.ticket;
        Lwt.cancel job.result
      end;
      Lwt.return_unit) in
  match Hashtbl.find_opt t.preverify key with
  | Some job ->
    borrow job
  | None ->
    let ticket = ref () in
    let job =
      try verify () with exn -> Lwt.fail exn
    in
    let entry = { ticket; result = job; bytes = 0; users = 0 } in
    Hashtbl.add t.preverify key entry;
    Queue.push (key, ticket) t.preverify_fifo;
    Lwt.on_success job (fun checked ->
      match Hashtbl.find_opt t.preverify key with
      | Some current when current.ticket == ticket ->
        if not (Octra_core.Preverify_worker.checked_cacheable checked) then
          forget_preverify t key ticket
        else begin
          let bytes = checked_bytes checked in
          t.check_bytes <- t.check_bytes + bytes - current.bytes;
          current.bytes <- bytes;
          evict_preverify t
        end
      | Some _ | None -> ());
    Lwt.on_failure job (fun _ -> forget_preverify t key ticket);
    evict_preverify t;
    borrow entry

let run_preverify_once ?(epoch=0) t ~purpose ~state_root ~tx_hashes ~txs verify =
  let recomputed = List.map Transaction.hash txs in
  if recomputed <> tx_hashes then
    Lwt.fail_with "consensus preverify hash mismatch"
  else begin
    use_root t state_root;
    let verify_item tx =
      let tx_hash = Transaction.hash tx in
      run_preverify_item_once
        ~epoch
        t
        ~purpose
        ~state_root
        ~tx_hash
        (fun () ->
          let open Lwt.Syntax in
          let* batch = verify state_root [tx] in
          match Octra_core.Preverify_worker.checked_of_single_batch tx batch with
          | Ok checked -> Lwt.return checked
          | Error reason -> Lwt.fail_with reason)
    in
    Octra_core.Preverify_worker.run_checked verify_item txs
  end