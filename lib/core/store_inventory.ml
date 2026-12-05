(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax

module S = Store_irmin
module T = S.Store.Tree

let fault note name = function
  | (Out_of_memory | Stack_overflow | Sys.Break | Lwt.Canceled) as error -> raise error
  | _ -> note name

let visit tree name scan =
  let* shape = T.kind tree [name] in
  match shape with
  | None -> Lwt.return_unit
  | Some `Contents -> invalid_arg "store namespace is not a directory"
  | Some `Node ->
    let* rows = T.seq tree [name] in
    let rec loop rows = match rows () with
      | Seq.Nil -> Lwt.return_unit
      | Seq.Cons ((id, _), rest) ->
        let* () = scan id in
        loop rest in
    loop rows

let key_directory ~epoch tree =
  let* height = T.find tree ["meta"; "last_epoch"] in
  if height <> Some (string_of_int epoch) then invalid_arg "wallet directory height differs";
  let* kind = T.kind tree ["pvac_hashes"] in
  match kind with
  | None -> Lwt.return (tree, None)
  | Some `Contents -> invalid_arg "wallet key directory expected"
  | Some `Node ->
    let keyed = ref 0 and removed = ref 0 in
    let wallet address =
      if not (Crypto.Address.is_valid_address address) then invalid_arg "invalid wallet key address";
      let+ value = T.find tree (S.pvac_hash_path address) in
      match value with
      | Some "none" -> incr removed
      | Some digest when S.key_digest digest -> incr keyed
      | _ -> invalid_arg "invalid wallet key reference" in
    let+ () = visit tree "pvac_hashes" (function
      | "opening" ->
        let* dir = T.find_tree tree ["pvac_hashes"; "opening"] in
        S.public_refs dir (fun _ _ -> ())
      | address -> wallet address) in
    tree, Some (!keyed, !removed)

let check_key_directory ~head raw =
  let root = match Head_record.checked_ledger_root head with
    | Ok root -> root | Error why -> invalid_arg why in
  let proof = match S.proof_of_bin raw with Ok proof -> proof | Error _ -> invalid_arg "invalid wallet directory proof" in
  if S.proof_bin proof <> raw then invalid_arg "wallet directory proof encoding differs";
  if S.proof_root (T.Proof.before proof) <> Some root || S.proof_root (T.Proof.after proof) <> Some root then
    invalid_arg "wallet directory root differs";
  let+ checked = T.verify_proof proof (key_directory ~epoch:head.epoch_id) in
  match checked with Ok (_, value) -> value | Error _ -> invalid_arg "wallet directory proof incomplete"

let read_account tree id =
  let path = S.account_data_path id in
  let* bytes = T.find tree path in
  match bytes with
  | None -> Lwt.return_error ("store record is missing: " ^ String.concat "/" path)
  | Some bytes ->
    match Account_pack.data bytes with
    | Error reason -> Lwt.return_error reason
    | Ok data -> S.account_from (T.find tree) (T.find_tree tree) id data

let nonnegative (item : Ledger_types.account) =
  Z.sign item.balance >= 0 && item.nonce >= 0 && Z.sign item.decrypt_allowance >= 0

let accounts tree each =
  visit tree "accounts" (fun id ->
    let+ decoded = read_account tree id in
    let item = match decoded with Ok item -> item | Error reason -> invalid_arg reason in
    if not (nonnegative item) then invalid_arg "account values are negative";
    if not (Ledger.can_load_cipher item.encrypted_balance) then invalid_arg "account cipher format unsupported";
    each id item)

let account tree note public id =
  let+ decoded = read_account tree id in
  match decoded with
  | Error _ -> note "account_unread"
  | Ok item ->
    if nonnegative item then public := Z.add !public item.balance else note "account_values";
    Option.iter (fun cipher ->
      match Pvac_migration.format_name (Pvac_migration.classify_cipher cipher) with
      | "empty" | "proven" -> ()
      | "foreign" -> note "account_cipher"
      | format -> note ("account_cipher_" ^ format)) item.encrypted_balance

let supply tree note public =
  let* raw = T.find tree ["meta"; "total_supply"] in
  (match raw with
  | None -> note "supply_missing"
  | Some value ->
    let amount = Z.of_string value in
    if Z.sign amount < 0 || Z.gt amount Denomination.max_supply || Z.to_string amount <> value then
      note "supply_invalid"
    else if Z.lt amount public then note "supply_below_public");
  Lwt.return_unit

let output tree head count highest check note id =
  let* bytes = T.find tree ["stealth"; id] in
  let json = Yojson.Safe.from_string (Option.get bytes) in
  let item = Result.get_ok (Ledger_types.stealth_output_of_yojson json) in
  if item.id >= 0 then highest := Int64.max !highest (Int64.succ (Int64.of_int item.id));
  if item.id < 0 || string_of_int item.id <> id || item.epoch_id < 0
     || item.epoch_id > head.Head_manifest.epoch_id
     || Option.fold ~none:false ~some:(fun n -> Int64.of_int item.id >= n) count then
    note "stealth_index";
  check "stealth_send" item.tx_hash (Store_journals.Send item.epoch_id);
  (match item.claimed, List.assoc_opt "claim_tx_hash" (Yojson.Safe.Util.to_assoc json) with
  | 0, (None | Some (`String "")) -> ()
  | 1, Some (`String hash) ->
    check "stealth_claim" hash (Store_journals.Claim (item.id, item.epoch_id, head.epoch_id))
  | _ -> note "stealth_claim");
  Lwt.return_unit

let snapshot dir repo head index note =
  let module I = S.Store in
  let key = Option.get head.Head_manifest.irmin_commit in
  let hash = Result.get_ok (Irmin.Type.of_string I.Hash.t key) in
  let* commit = I.Commit.of_hash repo hash in
  let commit = Option.get commit in
  let tree = I.Commit.tree commit in
  let* epoch = T.find tree ["meta"; "last_epoch"] in
  if Irmin.Type.to_string I.Hash.t (I.Commit.hash commit) <> key
     || Irmin.Type.to_string I.Hash.t (T.hash tree) <> Head_manifest.ledger_state_root head
     || head.epoch_id < 0 || epoch <> Some (string_of_int head.epoch_id) then
    invalid_arg "copy snapshot differs from HEAD";
  let inspect name action =
    Lwt.catch action (fun error -> fault note name error; Lwt.return_unit) in
  let* () = inspect "epoch_tag" (fun () ->
    let* tag = I.Branch.find repo (Printf.sprintf "epoch_%d" head.epoch_id) in
    if Option.map (fun c -> Irmin.Type.to_string I.Hash.t (I.Commit.hash c)) tag <> Some key then
      note "epoch_tag";
    Lwt.return_unit) in
  let public = ref Z.zero in
  let* () = inspect "accounts_unread" (fun () ->
    visit tree "accounts" (fun id -> inspect "account_unread" (fun () -> account tree note public id))) in
  let* () = inspect "supply_invalid" (fun () -> supply tree note !public) in
  let* count = Lwt.catch (fun () ->
    let* raw = T.find tree ["index"; "stealth_counter"] in
    match raw with
    | None ->
      let* shape = T.kind tree ["index"; "stealth_counter"] in
      if Option.is_some shape then invalid_arg "invalid stealth counter";
      Lwt.return_some 0L
    | Some raw ->
      let count = Int64.of_string raw in
      if count < 0L || Int64.to_string count <> raw then invalid_arg "invalid stealth counter";
      Lwt.return_some count)
    (fun error -> fault note "stealth_counter" error; Lwt.return_none) in
  let check name hash event = Option.iter (fun db ->
    try if not (Store_journals.reference dir db hash event) then note name
    with error -> fault note name error) index in
  let highest = ref 0L in
  let* () = inspect "stealth_unread" (fun () -> visit tree "stealth" (fun id ->
    inspect "stealth_row" (fun () -> output tree head count highest check note id))) in
  if Option.fold ~none:false ~some:(( <> ) !highest) count then note "stealth_counter";
  Lwt.return_unit

let scan data_dir =
  let module I = Chaindata_index in
  let counts = Hashtbl.create 16 in
  let note name =
    let old = Option.value ~default:0 (Hashtbl.find_opt counts name) in
    Hashtbl.replace counts name (old + 1) in
  let epochs = ref Z.zero and txs = ref Z.zero in
  let protect ?span name work = try work () with
    | Store_journals.Unframed bytes ->
      Option.iter (fun sum -> sum := Z.add !sum (Z.of_int bytes)) span;
      note name
    | error -> fault note name error in
  let dir = Filename.concat data_dir "chaindata" in
  let head = match Head_manifest.load_result data_dir with
    | Present head -> Some head
    | Missing | Corrupt _ -> note "head_unread"; None in
  let index = try Some (I.open_env ~readonly:true ~reader_lock:false (Filename.concat dir "index"))
    with error -> fault note "index_unread" error; None in
  let open_map name open_one = Option.bind index (fun (resources, env) ->
    try Some (open_one resources true env) with error -> fault note name error; None) in
  let* () = Lwt.finalize (fun () ->
    let hashes = open_map "tx_loc_unread" I.open_hashes in
    let ids = open_map "txids_unread" I.open_ids in
    let origin = Option.bind (open_map "history_floor_unread" I.open_meta) (fun map ->
      try match I.read_meta map Store_chaindata.history_floor_key with
        | None -> Some (-1)
        | Some _ -> note "history_floor"; None
      with error -> fault note "history_floor_unread" error; None) in
    protect ~span:epochs "epochs_unread" (fun () -> Store_journals.epochs dir head origin note);
    protect "transactions_unread" (fun () ->
      Store_journals.transactions dir hashes note (protect ~span:txs));
    Option.iter (fun map -> protect "txids_unread" (fun () -> Store_journals.txids map head note)) ids;
    match head with
    | None -> note "state_unread"; Lwt.return_unit
    | Some head ->
      Lwt.catch (fun () ->
        let path = Filename.concat data_dir "irmin_store" in
        if (Unix.lstat path).st_kind <> Unix.S_DIR then invalid_arg "store directory missing";
        let config = Irmin_pack.Conf.init ~readonly:true ~lru_max_memory:(Some 67_108_864)
          ~indexing_strategy:Irmin_pack.Indexing_strategy.minimal path in
        let* repo = S.Store.Repo.v config in
        Lwt.finalize (fun () -> snapshot dir repo head hashes note) (fun () -> S.Store.Repo.close repo))
        (fun error -> fault note "state_unread" error; Lwt.return_unit))
    (fun () -> Option.iter (fun (resources, _) -> Store_scope.close resources) index; Lwt.return_unit) in
  let counts = Hashtbl.to_seq counts |> List.of_seq |> List.sort compare in
  Lwt.return (counts, ["epochlog", !epochs; "txlog", !txs])