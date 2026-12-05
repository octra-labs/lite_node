(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax

module S = Store_irmin
module T = S.Store.Tree
module L = Ledger_types

let require reason test = if not test then invalid_arg reason
let get reason = function Some value -> value | None -> invalid_arg reason
let result = function Ok value -> value | Error reason -> invalid_arg reason

let kind path =
  match Unix.lstat path with
  | info -> Some info.Unix.st_kind
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> None

let files dir =
  let wal = Wal.wal_dir dir in
  (match kind wal with
  | None -> ()
  | Some Unix.S_DIR -> require "WAL directory is not empty" (Sys.readdir wal = [||])
  | _ -> invalid_arg "WAL is not a directory");
  require "recovery marker is present" (not (Epoch_commit_marker.recovery_required dir))

let raw tree path =
  let* value = T.find tree path in
  match value with
  | Some bytes -> Lwt.return bytes
  | None -> invalid_arg ("store record is missing: " ^ String.concat "/" path)

let roundtrip encode decode value =
  let copy = encode value |> Yojson.Safe.to_string |> Yojson.Safe.from_string |> decode in
  require "store record JSON differs" (copy = Ok value)

let stealth tree count epoch id =
  let* bytes = raw tree ["stealth"; id] in
  let json = Yojson.Safe.from_string bytes in
  let item = result (L.stealth_output_of_yojson json) in
  let fields = Yojson.Safe.Util.to_assoc json in
  let decoded = Yojson.Safe.Util.to_assoc (L.stealth_output_to_yojson item) in
  let decoded, spent = match item.claimed, List.assoc_opt "claim_tx_hash" fields with
    | 0, None -> decoded, None
    | 0, Some (`String "") -> ("claim_tx_hash", `String "") :: decoded, None
    | 1, Some (`String text) ->
      let digest = get "stealth claim reference differs" (Digestif.SHA256.consistent_of_hex_opt text) in
      let hash = Digestif.SHA256.to_hex digest in
      require "stealth claim reference differs" (text = hash);
      ("claim_tx_hash", `String hash) :: decoded, Some hash
    | _ -> invalid_arg "stealth claim reference differs" in
  let names = List.map fst fields in
  require "stealth fields differ after decoding"
    (List.length names = List.length (List.sort_uniq String.compare names)
    && List.for_all (fun (key, value) -> List.assoc_opt key decoded = Some value) fields);
  require "stealth output differs from index"
    (item.id >= 0 && string_of_int item.id = id && Int64.of_int item.id < count);
  require "stealth output state is invalid" (item.epoch_id >= 0 && item.epoch_id <= epoch);
  roundtrip L.stealth_output_to_yojson L.stealth_output_of_yojson item;
  Lwt.return (item, spent)

type output_book = {pending : int; first : int64}

let output_book tree ~epoch =
  let counter = ["index"; "stealth_counter"] in
  let* shape = T.kind tree counter in
  let* count = match shape with
    | None -> Lwt.return 0L
    | Some `Node -> invalid_arg "stealth counter is not a value"
    | Some `Contents ->
      let* value = raw tree counter in
      let count = Int64.of_string value in
      require "stealth counter is invalid" (count >= 0L && Int64.to_string count = value);
      Lwt.return count in
  let next = ref 0L and pending = ref 0 in
  let seen = Hashtbl.create 16 in
  let insert hash =
    require "stealth transaction reference repeated" (not (Hashtbl.mem seen hash));
    Hashtbl.add seen hash () in
  let+ () = Store_inventory.visit tree "stealth" (fun id ->
    let+ item, spent = stealth tree count epoch id in
    let digest = get "stealth send reference differs" (Digestif.SHA256.consistent_of_hex_opt item.tx_hash) in
    require "stealth send reference differs" (Digestif.SHA256.to_hex digest = item.tx_hash);
    insert item.tx_hash;
    next := Int64.max !next (Int64.succ (Int64.of_int item.id));
    match spent with None -> incr pending | Some hash -> insert hash) in
  require "stealth counter differs from outputs" (!next = count);
  {pending = !pending; first = count}

let unclaimed tree ~epoch =
  let+ book = output_book tree ~epoch in book.pending

let code hash encoded =
  let bytes = match Base64.decode encoded with
    | Ok bytes -> bytes
    | Error _ -> invalid_arg "program encoding is invalid" in
  require "program digest differs"
    (bytes <> "" && Digestif.SHA256.(to_hex (digest_string bytes)) = hash)

let public_accounts rules tree =
  let cap = Denomination.max_supply in
  let amount key reason =
    let+ bytes = raw tree ["meta"; key] in
    let value = Z.of_string bytes in
    require reason (Z.sign value >= 0 && Z.leq value cap && Z.to_string value = bytes);
    value in
  let* limit, reason = match Opening_funds.assigned rules with
    | None ->
      let+ supply = amount "total_supply" "total supply is invalid" in
      supply, "public balances exceed total supply"
    | Some id ->
      let* origin = raw tree ["meta"; Opening_funds.origin] in
      require "observed account origin differs" (origin = id);
      let* total = T.kind tree ["meta"; "total_supply"] in
      require "observed accounts have numerical supply" (Option.is_none total);
      let+ room = amount "emission_remaining" "observed issuance room is invalid" in
      Z.sub cap room, "public balances exceed observed ceiling" in
  let public = ref Z.zero in
  let+ () = Store_inventory.accounts tree (fun _ item ->
    roundtrip L.account_to_yojson L.account_of_yojson item;
    public := Z.add !public item.balance) in
  require reason (Z.leq !public limit)

let state rules money chain store head =
  let* tag = S.capture_read_snapshot_epoch store ~epoch_id:(Int64.of_int head.Head_manifest.epoch_id) in
  let snapshot = result tag in
  require "stored HEAD has no matching commit"
    (Some snapshot.commit_hash = head.irmin_commit);
  require "stored HEAD has no matching tree"
    (snapshot.state_root = Head_manifest.ledger_state_root head);
  (match kind store.S.state_root_file with
  | None -> ()
  | Some Unix.S_REG ->
    let file = open_in_bin store.state_root_file in
    Fun.protect ~finally:(fun () -> close_in_noerr file) (fun () ->
      let length = String.length snapshot.state_root in
      require "saved state root differs"
        (in_channel_length file = length && really_input_string file length = snapshot.state_root))
  | _ -> invalid_arg "saved state root is not a file");
  let tree = snapshot.tree in
  let read key =
    let path = ["meta"; key] in
    let* shape = T.kind tree path in
    match shape with
    | None -> Lwt.return_none
    | Some `Node -> invalid_arg ("store metadata is not a value: " ^ key)
    | Some `Contents -> T.find tree path in
  let* () = money chain head read ~balance:(S.get_balance ~snapshot store)
    ~metadata:(Store_inventory.visit tree "meta") in
  let* () = public_accounts rules tree in
  let* _ = output_book tree ~epoch:head.epoch_id in
  let* () = Store_inventory.visit tree "contracts" (fun id ->
    let* meta = S.get_program_meta ~snapshot store id in
    let meta = get ("program metadata unavailable: contracts/" ^ id ^ "/meta") meta in
    require "program address differs" (id = meta.address);
    let* bytes = raw tree ["contracts"; id; "bytecode"] in
    code meta.code_hash bytes;
    Lwt.return_unit) in
  let* () = Store_inventory.visit tree "circles" (fun id ->
    let* info = S.get_circle_info ~snapshot store id in
    let info = get ("circle metadata unavailable: circles/" ^ id) info in
    roundtrip Circles.yojson_of_circle_info Circles.circle_info_of_yojson info;
    let path = ["circles"; id; "program"; "code_b64"] in
    let* shape = T.kind tree path in
    require ("circle code is not a value: " ^ String.concat "/" path) (shape <> Some `Node);
    let* bytes = T.find tree path in
    if info.runtime = Circles.Octb && info.code_hash = Circles.zero_hash_hex then
      require "empty circle has code" (bytes = None || bytes = Some "")
    else code info.code_hash (get ("circle code is missing: " ^ String.concat "/" path) bytes);
    Lwt.return_unit) in
  Lwt_list.iter_s (fun name ->
    let* subtree = T.find_tree tree [name] in
    match subtree with
    | None -> Lwt.return_unit
    | Some subtree ->
      let* node = T.kind subtree [] in
      require "store namespace is not a directory" (node = Some `Node);
      T.fold ~force:`True ~cache:false ~uniq:`False
        ~contents:(fun _ _ () -> Lwt.return_unit) subtree ())
    ["programs"; "key_images"; "contracts"; "circles"]

let check_copy rules money chain store (input, plan, pending, disk_head) =
  let head = match plan with
    | Recovery_phase.Stay (head, []) when Some head = disk_head -> head
    | _ -> invalid_arg "copy requires recovery" in
  require "epoch commit is pending"
    (input.Recovery_phase.marker = None && input.wal = [] && pending = []);
  (match Store_chaindata.get_meta chain Aux_index.pending_key with
  | None -> ()
  | Some raw ->
    let anchor = Some (Store_chaindata.head_anchor head) in
    let journal = result (Aux_delta.decode raw) in
    require "auxiliary index requires recovery"
      (result (Aux_delta.decide ~head:anchor journal) = Aux_delta.Retire));
  require "next transaction id differs from HEAD"
    (head.txid_hi >= -1L && head.txid_hi < Int64.max_int
    && Store_chaindata.get_meta chain "next_txid" = Some (Int64.to_string (Int64.succ head.txid_hi)));
  state rules money chain store head

let store_dir ~strict data_dir name =
  let path = Filename.concat data_dir name in
  let stat = if strict then Unix.lstat else Unix.stat in
  match (stat path).Unix.st_kind with
  | Unix.S_DIR -> path
  | Unix.S_LNK -> invalid_arg ("offline store directory is a link: " ^ name)
  | _ -> invalid_arg ("store directory is missing: " ^ path)

let check ~rules ~money ~strict data_dir =
  if strict then files data_dir;
  let irmin_path = store_dir ~strict data_dir "irmin_store" in
  let chain_path = store_dir ~strict data_dir "chaindata" in
  let* store = Store_irmin.open_store ~readonly:true irmin_path in
  Lwt.finalize (fun () ->
    let chain = Store_chaindata.open_chaindata ~readonly:true chain_path in
    Lwt.finalize
      (fun () ->
        if strict then require "copy does not contain full history"
          (Store_chaindata.get_meta chain "history_floor" = None);
        let* ((_, plan, _, _) as result) = Startup_recovery.inspect_store ~strict ~data_dir ~chaindata:chain ~store in
        let* () = if strict then check_copy rules money chain store result else Lwt.return_unit in
        Lwt.return plan)
      (fun () -> Store_chaindata.close chain; Lwt.return_unit))
    (fun () -> Store_irmin.close store)