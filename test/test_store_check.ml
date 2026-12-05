(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Recovery_case

let put path bytes =
  let file = open_out_bin path in
  Fun.protect ~finally:(fun () -> close_out_noerr file) (fun () -> output_string file bytes)

let index_edit dir edit =
  with_stores dir (fun chain _ ->
    let index = chain.SC.index in
    expect "index edit failed" (Lmdb.Txn.go Lmdb.Rw index.env (edit index) = Some ()))

let directory_cases program root =
  let module T = SI.Store.Tree in
  let key c = "oct" ^ String.make 44 c in
  let sum bytes = Digestif.SHA256.(to_hex (digest_string bytes)) in
  let call head_file pin proof =
    let log = Filename.temp_file ~temp_dir:root "directory" ".log" in
    let fd = Unix.openfile log [Unix.O_WRONLY; Unix.O_TRUNC] 0o600 in
    let pid = Fun.protect ~finally:(fun () -> Unix.close fd) (fun () ->
      Unix.create_process program [|program; "--key-directory"; head_file; pin; proof|] Unix.stdin fd fd) in
    let status = wait pid in status, String.trim (read log) in
  let make_store name rows =
    let dir = Filename.concat root name in
    Unix.mkdir dir 0o700;
    let head, _ = prepare ~populate:(fun store -> List.iter (fun (addr, value) ->
      Lwt_main.run (SI.write store (SI.pvac_hash_path addr) value)) rows) dir in
    let file = HM.path dir in
    let proof full =
      let bytes = with_stores dir (fun _ store ->
        let open Lwt.Syntax in
        Lwt_main.run (let* tip = SI.head_tree_key store in
          let _, node = Option.get tip in
          let+ proof, () = T.produce_proof store.repo node (fun tree ->
            let* _ = T.find tree ["meta"; "last_epoch"] in
            let* () = if not full then Lwt.return_unit else
              Lwt_list.iter_s (fun (addr, _) -> let+ _ = T.find tree (SI.pvac_hash_path addr) in ()) rows in
            Lwt.return (tree, ())) in SI.proof_bin proof)) in
      let name = Filename.concat dir (if full then "keys.bin" else "head.bin") in
      put name bytes; name in
    head, file, sum (read file), proof in
  let keyed = hash 'a' in
  let _, empty, empty_pin, empty_proof = make_store "no_keys" [] in
  let head, file, pin, proof = make_store "some_keys" [key '1', keyed; key '2', keyed; key '3', "none"] in
  let full = proof true in
  let check name input expected =
    let code, output = input in
    expect (name ^ ": " ^ output) (code = Unix.WEXITED 0 && output =
      "event = wallet_directory epoch = 0 directory = " ^ expected) in
  let refuses name (code, output) =
    expect (name ^ ": " ^ output) (code = Unix.WEXITED 2 &&
      String.starts_with ~prefix:"event = wallet_directory status = refused" output) in
  check "absent key directory" (call empty empty_pin (empty_proof true)) "absent references = 0 removed = 0";
  check "present key directory" (call file pin full) "present references = 2 removed = 1";
  refuses "missing key proof" (call file pin (proof false));
  refuses "other directory root" (call empty empty_pin full);
  refuses "different HEAD pin" (call file empty_pin full);
  let other = Filename.concat root "other-head" in
  put other (HM.to_json {head with epoch_id = head.epoch_id + 1});
  refuses "other key height" (call other (sum (read other)) full);
  let _, file, pin, proof = make_store "unknown_key" [key '3', "unknown"] in
  refuses "unknown key reference" (call file pin (proof true))

let strict_cases program root historical =
  let run ?(populate = fun _ -> ()) ?(tag = true) ?findings ?(spans = []) ?tx_json ?link name alter reason =
    let dir = Filename.concat root name in
    Unix.mkdir dir 0o700;
    let head, wal = prepare ~populate ?tx_json dir in
    if tag then with_stores dir (fun _ store -> Lwt_main.run (SI.tag_epoch store head.epoch_id));
    alter dir head wal;
    let before = inventory dir in
    let log = Filename.concat root (name ^ ".log") in
    let mode = if Option.is_some findings then "--inventory" else "--strict" in
    let inspect path args =
      let fd = Unix.openfile path [Unix.O_WRONLY; Unix.O_EXCL; Unix.O_CREAT] 0o600 in
      Fun.protect ~finally:(fun () -> Unix.close fd) (fun () ->
        wait (Unix.create_process program args Unix.stdin fd fd)) in
    let args = [|program; mode; dir|] in
    let expected = match findings with
      | Some [] -> 0
      | Some _ -> 2
      | None -> if reason = "" then 0 else 2 in
    let status = match link with
      | None -> inspect log args
      | Some name ->
        let local = Filename.concat dir name and outside = Filename.concat root (name ^ "-moved") in
        Unix.rename local outside;
        Fun.protect ~finally:(fun () -> Unix.rename outside local) (fun () ->
          Unix.symlink outside local;
          Fun.protect ~finally:(fun () -> Unix.unlink local) (fun () ->
            let plain = log ^ ".diagnosis" in
            expect "prior store diagnosis refused" (inspect plain [|program; dir|] = Unix.WEXITED 0);
            expect "prior store diagnosis changed" (read plain =
              "event = store_check status = verified action = stay epoch = 0 readonly = true\n");
            inspect log args)) in
    let output = read log in
    expect (name ^ ": " ^ output) (status = Unix.WEXITED expected);
    (match findings with
    | None ->
      let message = if reason = "" then "action = stay" else reason in
      expect (name ^ ": " ^ output)
        (try ignore (Str.search_forward (Str.regexp_string message) output 0); true
        with Not_found -> false)
    | Some rows ->
      let lines = String.split_on_char '\n' output
        |> List.filter (String.starts_with ~prefix:"event = store_inventory ") in
      let reports = List.map (fun (field, count) ->
        Printf.sprintf "event = store_inventory finding = %s count = %d" field count) rows in
      let extents = List.map (fun (journal, bytes) ->
        Printf.sprintf "event = store_inventory journal = %s unframed_bytes = %d" journal bytes) spans in
      let summary = Printf.sprintf "event = store_inventory status = surveyed classes = %d readonly = true"
        (List.length rows) in
      expect (name ^ ": " ^ output) (lines = reports @ extents @ [summary]));
    expect (name ^ ": copy changed") (inventory dir = before);
    Printf.printf "event = test name = store_copy case = %s status = passed\n%!" name in
  let keep _ _ _ = () in
  let write path value store = Lwt_main.run (SI.write store path value) in
  let add_output store =
    ignore (Result.get_ok (Lwt_main.run (SI.insert_stealth_output store ~stealth_tag:"tag"
      ~eph_pub:"public" ~enc_amount:"amount" ~amount:"0" ~epoch_id:0 ~tx_hash:(hash 'a')
      ~sender_addr:"addr" ~claim_pub:"claim" ~delta_cipher_stored:""
      ~amount_hash:"" ~amount_commitment:""))) in
  let funds store =
    write ["meta"; "total_supply"] "8" store;
    write ["key_images"; "entry"] "\000\255" store;
    write ["programs"; "value"] "\255" store;
    add_output store;
    Lwt_main.run (SI.deploy_circle store Octra_core.Circles.{circle_id = "circle";
      runtime = Octb; version = 0L; owner = "owner"; code_hash = zero_hash_hex;
      stable_root = zero_hash_hex; assets_root = zero_hash_hex; privacy_class = Public;
      browser_mode = Gateway_allowed; resource_mode = Public_resources; policy_hash = None;
      members_root = None; export_policy = None; limits = default_limits});
    let bytes = "store check" in
    Lwt_main.run (SI.deploy_contract store ~address:"contract" ~version:"1" ~owner:"owner"
      ~ctype:"CUSTOM" ~check:"binary" ~bytecode_b64:(Base64.encode_string bytes)
      ~code_hash:Digestif.SHA256.(to_hex (digest_string bytes))) in
  run ~populate:funds "clean_copy" keep "";
  run ~populate:(fun store ->
    write ["meta"; "emission_remaining"] "7" store;
    write ["meta"; "reward_credit_note"] "1" store)
    "prior_metadata" keep "";
  let owner = Octra_core.Reward_payout.escrow in
  List.iter (fun key ->
    run ~populate:(write ["meta"; key] "1") ("no_rules_" ^ key) keep "offline reward rules required")
    ["reward_profile"; "reward_cycle"; "reward_epoch"; "reward_time"; "reward_close"; "reward_shares";
      "reward_absent_credit"; "reward_burn_credit"; "reward_fee_accounts"; "reward_fee_pool";
      "reward_escrow_deposits"; "reward_settled_funds"; "reward_assignments"; "reward_output_origin";
      "reward_fee_span"; "reward_assignment:17"; "reward_members:17"; "reward_fee_slot:39";
      "reward_credit:" ^ owner; "reward_earned:" ^ owner; "reward_fee_credit:" ^ owner; "reward_cut:" ^ owner];
  run ~populate:(write ["meta"; "reward_credit:" ^ owner; "part"] "1") "credit_directory" keep
    "offline reward rules required";
  List.iter (fun name ->
    run ~populate:funds ~link:name ("link_" ^ name) keep ("offline store directory is a link: " ^ name))
    ["irmin_store"; "chaindata"];
  let journal ids dir _ _ = with_stores dir (fun chain _ ->
    let log = chain.SC.epochlog in
    let row = Option.get (EL.last log) in
    Unix.ftruncate log.fd EL.header_size;
    List.iter (fun id -> EL.append log {row with id}) ids) in
  run ~findings:[] "epochs_full" keep "";
  run ~findings:["epoch_short", 1] "epochs_short" (journal []) "";
  run ~findings:["epoch_after_head", 1] "epochs_extra" (journal [0; 1]) "";
  run ~findings:["epoch_after_head", 1; "epoch_gap", 1] "epochs_skip" (journal [0; 2]) "";
  run ~findings:["epoch_gap", 1; "state_unread", 1] "epochs_inside" (fun dir head wal ->
    journal [0; 2] dir head wal;
    HM.atomic_write dir {head with HM.epoch_id = 2}) "";
  run ~findings:["epoch_after_head", 2; "epoch_gap", 1; "epoch_order", 1]
    "epochs_order" (journal [0; 2; 1]) "";
  run ~findings:["epoch_after_head", 1] "epochs_one" (journal [1]) "";
  run ~findings:["epoch_record", 1; "epoch_short", 1] "epochs_negative" (journal [-1]) "";
  run ~findings:["history_floor", 1] "epochs_floor" (fun dir head wal ->
    journal [] dir head wal;
    with_stores dir (fun chain _ ->
      Octra_core.Chaindata_index.set_meta_direct chain.SC.index SC.history_floor_key "unknown")) "";
  run ~findings:["txid_gap", 1] "txids_inside" (fun dir head _ ->
    index_edit dir (fun index txn ->
      Lmdb.Map.set index.txid_loc ~txn 2L (Lmdb.Map.get index.txid_loc ~txn 0L));
    HM.atomic_write dir {head with HM.txid_hi = 2L}) "";
  let maps edit dir _ _ = with_stores dir (fun chain _ -> edit chain.SC.index) in
  let without_hash (index : Octra_core.Chaindata_index.t) =
    Lmdb.Map.remove index.tx_loc (hash 'a') in
  let without_id (index : Octra_core.Chaindata_index.t) = Lmdb.Map.remove index.txid_loc 0L in
  run ~findings:["tx_hash_index", 1; "txid_gap", 1] "maps_address" (maps (fun index ->
    without_hash index;
    without_id index;
    Lmdb.Map.drop ~delete:true index.addr_tx;
    let changed = Lmdb.Map.create Lmdb.Map.Nodup ~key:Lmdb.Conv.string
      ~value:Lmdb.Conv.string ~name:"addr_tx" index.env in
    Octra_core.Lmdb_handle.close changed)) "";
  run ~findings:["tx_loc_unread", 1; "txid_gap", 1] "maps_hash" (maps (fun index ->
    without_id index;
    Lmdb.Map.drop ~delete:true index.tx_loc)) "";
  run ~findings:["tx_hash_index", 1; "txids_unread", 1] "maps_ids" (maps (fun index ->
    without_hash index;
    Lmdb.Map.drop ~delete:true index.txid_loc)) "";
  run ~findings:["history_floor_unread", 1; "tx_hash_index", 1; "txid_gap", 1]
    "maps_meta" (maps (fun index ->
      without_hash index;
      without_id index;
      Lmdb.Map.drop ~delete:true index.meta)) "";
  let claim store =
    add_output store;
    Lwt_main.run (SI.mark_stealth_claimed store 0 (hash 'b')) |> Result.get_ok in
  let output store change =
    let path = ["stealth"; "0"] in
    let bytes = Option.get (Lwt_main.run (SI.read store path)) in
    let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string bytes) in
    write path (Yojson.Safe.to_string (`Assoc (change fields))) store in
  let with_claim spent value store =
    add_output store;
    output store (fun fields -> ("claimed", `Int spent) :: ("claim_tx_hash", value) :: List.remove_assoc "claimed" fields) in
  let send = {|{"from":"octFROM","to_":"octTO","op_type":"stealth"}|} in
  run ~populate:funds ~tx_json:send ~findings:[] "survey_clean" keep "";
  let balances total store =
    let set id raw = Lwt_main.run (SI.set_account store id
      {Octra_core.Ledger_types.empty_account with balance = Z.of_int raw}) in
    set "octFROM" 3;
    set "octTO" 5;
    match total with
    | None -> Lwt_main.run (SI.remove_path store ["meta"; "total_supply"])
    | Some raw -> write ["meta"; "total_supply"] raw store in
  List.iter (fun (name, total, findings) ->
    run ~populate:(balances total) ~findings name keep "") [
    "survey_short_supply", Some "7", ["supply_below_public", 1];
    "survey_exact_supply", Some "8", [];
    "survey_supply_room", Some "9", [];
    "survey_unknown_supply", None, ["supply_missing", 1]];
  let empty = Octra_core.Ledger_types.empty_account in
  List.iter (fun (name, item) ->
    run ~populate:(fun store ->
      balances (Some "7") store;
      Lwt_main.run (SI.set_account store "other" item))
      ~findings:["account_values", 1; "supply_below_public", 1] name keep "") [
    "survey_negative_balance", {empty with balance = Z.minus_one};
    "survey_negative_nonce", {empty with nonce = -1};
    "survey_negative_allowance", {empty with decrypt_allowance = Z.minus_one}];
  run ~populate:(write (SI.account_data_path "octFROM") "?") ~findings:["account_unread", 1]
    "account_bytes" keep "";
  run ~populate:(write ["accounts"] "?") ~findings:["accounts_unread", 1] "account_tree" keep "";
  run ~populate:(write ["meta"; "total_supply"] "01") ~findings:["supply_invalid", 1]
    "supply_text" keep "";
  run ~populate:(write ["stealth"] "?") ~findings:["stealth_unread", 1] "output_tree" keep "";
  run ~populate:(write ["stealth"; "0"] "?") ~findings:["stealth_row", 1] "output_bytes" keep "";
  run ~populate:(fun store -> add_output store; write ["index"; "stealth_counter"] "0" store)
    ~tx_json:send ~findings:["stealth_counter", 1; "stealth_index", 1] "output_index" keep "";
  run ~findings:["head_unread", 1; "state_unread", 1] "head_bytes"
    (fun dir _ _ -> put (HM.path dir) "?") "";
  let segments dir = Filename.concat dir "chaindata/txlog" in
  run ~findings:["transactions_unread", 1] "no_tx_dir" (fun dir _ _ ->
    Sys.rename (segments dir) (Filename.concat dir "saved_tx")) "";
  run ~findings:["tx_segments_unread", 1] "no_segments" (fun dir _ _ ->
    Sys.rename (Octra_core.Txlog.seg_path (segments dir) 0) (Filename.concat dir "saved_seg")) "";
  run ~findings:["tx_segment_name", 1] "segment_name" (fun dir _ _ ->
    put (Filename.concat (segments dir) "seg1.dat") "") "";
  run ~findings:["tx_segment_gap", 1; "tx_segment_unread", 1] "segment_gap" (fun dir _ _ ->
    put (Octra_core.Txlog.seg_path (segments dir) 2) "") "";
  run ~findings:["epochs_unread", 1; "tx_segment_unread", 2]
    ~spans:["epochlog", 2; "txlog", 12] "segment_extent" (fun dir _ _ ->
      let module T = Octra_core.Txlog in
      let append path suffix = put path (read path ^ suffix) in
      append (Filename.concat dir "chaindata/epochlog/epochs.dat") "ab";
      append (T.seg_path (segments dir) 0) "\000\000\000\000later";
      let path = T.seg_path (segments dir) 1 in
      let fd = Unix.openfile path [Unix.O_WRONLY; Unix.O_CREAT; Unix.O_EXCL] 0o600 in
      Fun.protect ~finally:(fun () -> Unix.close fd) (fun () -> T.write_header fd 1);
      append path "xyz") "";
  run ~findings:["txid_invalid", 1] "id_range" (maps (fun index ->
    Lmdb.Map.set index.txid_loc Int64.max_int (Lmdb.Map.get index.txid_loc 0L))) "";
  run ~findings:["txid_limit", 1] "id_limit" (fun dir head _ ->
    HM.atomic_write dir {head with HM.txid_hi = Int64.max_int}) "";
  run ~findings:["txid_after_head", 1] "id_extra" (maps (fun index ->
    Lmdb.Map.set index.txid_loc 1L (Lmdb.Map.get index.txid_loc 0L))) "";
  run ~findings:["txid_location", 1] "id_location" (maps (fun index ->
    Lmdb.Map.set index.txid_loc 0L "?")) "";
  run ~populate:funds ~tx_json:{|{"op_type":"claim"}|} ~findings:["stealth_send", 1]
    "survey_send_kind" keep "";
  let missing_supply store =
    Lwt_main.run (SI.remove_path store ["meta"; "total_supply"]) in
  let stored_cipher store id cipher =
    Lwt_main.run (SI.set_account store id
      {Octra_core.Ledger_types.empty_account with encrypted_balance = Some cipher}) in
  let cipher_formats store =
    let module F = Octra_core.Crypto.FheBalance in
    let pk, sk = F.derive_pvac_keys (Base64.encode_exn (String.make 32 's')) in
    let value = F.enc_amount pk sk (Z.of_int 7) ~tx_hash:(hash 'e') ~epoch_id:0 ~purpose:"inventory" in
    stored_cipher store "present" (F.encode_cipher value);
    stored_cipher store "broken" (F.prefix ^ "!!!");
    stored_cipher store "foreign" "other";
    stored_cipher store "empty" "0" in
  run ~populate:cipher_formats ~findings:["account_cipher", 1; "account_cipher_malformed", 1]
    "survey_cipher_formats" keep "";
  let with_bytes bytes store =
    stored_cipher store "sample" (Octra_core.Crypto.FheBalance.prefix ^ Base64.encode_exn bytes) in
  run ~populate:(with_bytes historical) ~findings:["account_cipher_historical", 1]
    "historical_account" keep "";
  let short = String.sub historical 0 (String.length historical - 1) in
  run ~populate:(with_bytes short) ~findings:["account_cipher_malformed", 1]
    "historical_short" keep "";
  let mixed store =
    missing_supply store;
    stored_cipher store "sample1" "old";
    stored_cipher store "sample2" "old";
    add_output store;
    output store (fun fields -> ("tx_hash", `String (hash 'c')) :: List.remove_assoc "tx_hash" fields) in
  run ~populate:mixed ~findings:["account_cipher", 2; "epoch_duplicate", 1; "stealth_send", 1;
    "supply_missing", 1; "txid_gap", 1] "survey_mixed" (fun dir _ _ ->
    with_stores dir (fun chain _ ->
      let log = chain.SC.epochlog in
      EL.append log (Option.get (EL.last log)));
    index_edit dir (fun index txn -> Lmdb.Map.remove index.txid_loc ~txn 0L)) "";
  run ~populate:claim ~tx_json:send ~findings:["stealth_claim", 1] "survey_claim" keep "";
  let claimed store = with_claim 1 (`String (hash 'a')) store in
  let claim_body id = Yojson.Safe.to_string (`Assoc ["op_type", `String "claim";
    "encrypted_data", `String (Yojson.Safe.to_string (`Assoc ["output_id", `Int id]))]) in
  run ~populate:claimed ~tx_json:(claim_body 0) ~findings:["stealth_send", 1]
    "survey_claim_id" keep "";
  run ~populate:claimed ~tx_json:(claim_body 1) ~findings:["stealth_claim", 1; "stealth_send", 1]
    "survey_other_id" keep "";
  run ~populate:mixed ~findings:["account_cipher", 2; "epochs_unread", 1; "stealth_send", 1;
    "supply_missing", 1; "tx_frame", 1] "survey_damage" (fun dir _ _ ->
    Unix.truncate (Filename.concat dir "chaindata/epochlog/epochs.dat") 5;
    let path = Filename.concat dir "chaindata/txlog/seg000000.dat" in
    let bytes = Bytes.of_string (read path) in
    let last = Bytes.length bytes - 1 in
    Bytes.set_uint8 bytes last (Bytes.get_uint8 bytes last lxor 1);
    put path (Bytes.to_string bytes)) "";
  run ~populate:missing_supply ~tag:false ~findings:["epoch_tag", 1; "supply_missing", 1]
    "survey_no_tag" keep "";
  run ~populate:(fun store -> missing_supply store; write ["index"; "stealth_counter"] "x" store)
    ~tag:false ~findings:["epoch_tag", 1; "stealth_counter", 1; "supply_missing", 1]
    "survey_bad_counter" keep "";
  run ~populate:missing_supply ~findings:["index_unread", 1; "supply_missing", 1]
    "survey_no_index" (fun dir _ _ -> Sys.rename (Filename.concat dir "chaindata/index")
      (Filename.concat dir "saved_index")) "";
  run ~populate:missing_supply ~findings:["state_unread", 1] "survey_wrong_root"
    (fun dir head _ -> HM.atomic_write dir {head with HM.ledger_state_root = Some (hash 'd')}) "";
  run ~populate:claim "claimed_copy" keep "";
  run ~populate:(with_claim 0 (`String "")) "imported_unspent" keep "";
  run ~populate:(fun store -> write ["index"; "stealth_counter"] "3" store; add_output store)
    "sparse_outputs" keep "";
  run ~populate:(with_claim 0 (`String (hash 'b'))) "unspent_hash" keep "stealth claim reference differs";
  run ~populate:(with_claim 1 (`String "")) "empty_claim" keep "stealth claim reference differs";
  run ~populate:(with_claim 1 (`String "aa")) "short_claim" keep "stealth claim reference differs";
  run ~populate:(with_claim 1 (`String (hash 'B'))) "upper_claim" keep "stealth claim reference differs";
  run ~populate:(with_claim 0 `Null) "null_claim" keep "stealth claim reference differs";
  run ~populate:(fun store -> claim store; output store (List.remove_assoc "claim_tx_hash"))
    "missing_claim" keep "stealth claim reference differs";
  run ~populate:(fun store -> claim store; output store (fun fields -> ("claim_tx_hash", `String (hash 'b')) :: fields))
    "duplicate_claim" keep "stealth fields differ after decoding";
  run ~populate:(fun store -> claim store; output store (fun fields -> ("unexpected", `Int 1) :: fields))
    "unknown_output_field" keep "stealth fields differ after decoding";
  run ~populate:(fun store -> add_output store; write ["index"; "stealth_counter"] "2" store)
    "counter_ahead" keep "stealth counter differs from outputs";
  run ~populate:(write ["index"; "stealth_counter"] "1")
    "empty_outputs" keep "stealth counter differs from outputs";
  run ~tag:false "missing_tag" keep "snapshot branch missing";
  run "recovery_mark" (fun dir _ _ -> Marker.require_recovery dir) "recovery marker is present";
  run "wal_record" (fun dir _ wal -> Wal.write dir wal) "WAL directory is not empty";
  run "extra_frame" (fun dir _ _ -> with_stores dir (fun chain _ ->
    ignore (Octra_core.Txlog.append chain.SC.txlog ~epoch_id:1 ~payload:(hash 'b' ^ "{}"))))
    "copy requires recovery";
  run "id_cursor" (fun dir _ _ -> with_stores dir (fun chain _ -> SC.set_meta chain "next_txid" "0"))
    "next transaction id differs";
  run "missing_hash" (fun dir _ _ -> index_edit dir (fun index txn ->
    Lmdb.Map.remove index.tx_loc ~txn (hash 'a'))) "transaction hash is missing from index";
  run "epoch_row" (fun dir _ _ -> index_edit dir (fun index txn ->
    Lmdb.Map.set index.epoch_meta ~txn 0l "{}")) "epoch index differs from history";
  run "future_hash" (fun dir _ _ -> index_edit dir (fun index txn ->
    let bytes = Octra_core.Chaindata_index.encode_tx_loc ~seg_id:0
      ~offset:Octra_core.Txlog.header_size ~len:80 ~epoch_id:1 in
    Lmdb.Map.set index.tx_loc ~txn (hash 'b') bytes)) "transaction hash exceeds HEAD";
  run "future_txid" (fun dir _ _ -> index_edit dir (fun index txn ->
    Lmdb.Map.set index.txid_loc ~txn 1L (Lmdb.Map.get index.txid_loc ~txn 0L)))
    "transaction reference exceeds HEAD";
  run "short_history" (fun dir _ _ -> with_stores dir (fun chain _ ->
    SC.set_meta chain "history_floor" "present")) "copy does not contain full history";
  run "root_file" (fun dir _ _ -> put (Filename.concat dir "state_root") "wrong")
    "saved state root differs";
  run "unindexed_frame" (fun dir head _ -> with_stores dir (fun chain _ ->
    ignore (Octra_core.Txlog.append chain.SC.txlog ~epoch_id:0 ~payload:(hash 'b' ^ "{}"));
    let segment, offset = SC.txlog_position chain in
    HM.atomic_write dir {head with HM.txlog_seg = Some segment; txlog_off = Some offset}))
    "transaction frame has no index entry";
  run "aux_copy" (fun dir head _ -> with_stores dir (fun chain _ ->
    let previous = SC.head_anchor head in
    let next = {previous with epoch = 1; commit_id = "one"} in
    let delta = Result.get_ok (Octra_core.Aux_delta.seal ~previous:(Some previous)
      ~target:next ~before:[] ~after:[]) in
    SC.set_meta chain Octra_core.Aux_index.pending_key (Octra_core.Aux_delta.encode delta)))
    "auxiliary index requires recovery";
  run ~populate:(fun store -> Lwt_main.run (SI.remove_path store ["meta"; "total_supply"]))
    "no_supply" keep "store record is missing: meta/total_supply";
  run ~populate:(write ["accounts"; "sample"; "other"] "1")
    "account_data" keep "store record is missing: accounts/sample/data";
  run ~populate:(write ["meta"; "total_supply"] "-1") "negative_total" keep "total supply is invalid";
  run ~populate:(fun store -> Lwt_main.run (SI.set_account store "octFROM"
    {Octra_core.Ledger_types.empty_account with balance = Z.one})) "short_total" keep
    "public balances exceed total supply";
  run ~populate:(fun store -> Lwt_main.run (SI.set_account store "octFROM"
    {Octra_core.Ledger_types.empty_account with encrypted_balance = Some "other"}))
    "old_cipher" keep "account cipher format unsupported";
  run ~populate:(write ["index"; "stealth_counter"] "-1") "negative_counter" keep
    "stealth counter is invalid";
  run ~populate:(write ["index"; "stealth_counter"; "value"] "0") "counter_tree" keep
    "stealth counter is not a value";
  run ~populate:(fun store -> add_output store; write ["index"; "stealth_counter"] "0" store)
    "stealth_id" keep "stealth output differs from index";
  run ~populate:(fun store -> funds store; write ["contracts"; "contract"; "bytecode"] "eA==" store)
    "code_digest" keep "program digest differs";
  run ~populate:(fun store ->
    add_output store;
    let raw = Option.get (Lwt_main.run (SI.read store ["stealth"; "0"])) in
    let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string raw) in
    let fields = ("claim_pub", `Int 1) :: List.remove_assoc "claim_pub" fields in
    write ["stealth"; "0"] (Yojson.Safe.to_string (`Assoc fields)) store)
    "stealth_fields" keep "stealth fields differ after decoding";
  run ~populate:(write ["contracts"; "id"; "storage"] "extra") "program_record" keep
    "program metadata unavailable: contracts/id/meta";
  run ~populate:(write ["circles"; "id"; "version"] "0") "circle_record" keep
    "circle metadata unavailable: circles/id";
  run ~populate:(fun store -> funds store; write ["circles"; "circle"; "program"; "code_b64"; "value"] "" store)
    "circle_code_tree" keep "circle code is not a value: circles/circle/program/code_b64";
  run ~populate:(fun store -> funds store; write ["circles"; "circle"; "code_hash"] (hash 'a') store)
    "circle_code_absent" keep "circle code is missing: circles/circle/program/code_b64";
  run ~populate:(write ["key_images"] "value") "key_image_tree" keep
    "store namespace is not a directory"

let () =
  if Array.length Sys.argv <> 3 then failwith "check_store and historical sample required";
  let program = Sys.argv.(1) in
  let historical = read Sys.argv.(2) in
  expect "historical sample digest differs"
    (Digestif.SHA256.(to_hex (digest_string historical)) =
      "b48553371a9fe9879980d834ec68cfb3dda0cdd761fb9c163f378baeb5c78630");
  Test_workspace.with_dir "store_check" (fun root ->
    directory_cases program root;
    strict_cases program root historical;
    List.iter (fun (name, alter, expected) ->
      let dir = Filename.concat root name in
      Unix.mkdir dir 0o700;
      let head, _ = prepare dir in
      alter dir head;
      let before = files dir in
      let child = Unix.create_process program [|program; dir|] Unix.stdin Unix.stdout Unix.stderr in
      let status = wait child in
      expect (name ^ ": exit differs") (status = Unix.WEXITED expected);
      expect (name ^ ": files changed") (files dir = before);
      Printf.printf "event = test name = store_check case = %s status = passed\n%!" name)
      ["clean", (fun _ _ -> ()), 0;
       "suffix", (fun dir _ -> with_stores dir (fun chain _ ->
         ignore (Octra_core.Txlog.append chain.SC.txlog ~epoch_id:1 ~payload:(hash 'b' ^ "{}")))), 0;
       "corrupt", (fun dir head -> HM.atomic_write dir {head with HM.state_root = hash 'f'}), 2;
       "short_committed", (fun dir _ ->
         Unix.truncate (Filename.concat dir "chaindata/txlog/seg000000.dat") 3), 2;
       "short_suffix", (fun dir _ ->
         let channel = open_out_bin (Filename.concat dir "chaindata/txlog/seg000001.dat") in
         Fun.protect ~finally:(fun () -> close_out_noerr channel)
           (fun () -> output_string channel "OTX")), 0;
       "missing", (fun dir _ -> Unix.unlink (HM.path dir)), 2])