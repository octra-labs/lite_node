(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module S = Octra_core.Store_irmin
module N = Octra_node_runtime
module A = N.Rpc_read_adapters
module J = Yojson.Safe.Util

let run = Lwt_main.run
let need msg x = if not x then failwith msg
let sha raw = Digestif.SHA256.(digest_string raw |> to_hex)
let address c = Octra_core.Crypto.Address.address_from_pubkey (Base64.encode_exn (String.make 32 c))
let key c encode = Pvac_ffi.keygen_from_seed (Pvac_ffi.default_params ()) (Bytes.make 32 c)
  |> fst |> encode |> Bytes.to_string
let wallet = address 'w'
let opening = address 'o'
let other = address 'x'
let method_name = "octra_archivedPvacPubkey"
let params addr height root = `List [`String addr; `Int height; `String root]

let post ?stopped store =
  let unused _ _ = failwith "unexpected read route" in
  let routes = N.Account_read_rpc.pvac_dispatch {
    ledger_params_read = (fun _ -> unused); ledger_params_no_ctx_read = (fun _ -> unused);
    ledger_address_lwt_read = (fun _ -> unused); account_lwt_read = (fun _ -> unused);
    store_ledger_address_lwt_read = (fun _ -> unused);
    store_address_lwt_read = (fun f -> A.store_address_lwt_read ~store:Fun.id
      ~with_address:A.with_address (f ~registered:true));
    store_params_lwt_read = (fun f -> A.store_params_lwt_read ~store:Fun.id f);
    archived_pvac_pubkey = (fun params store -> N.Archival_key.read ?stopped store ~params);
    pvac_migration_status = unused; pvac_status = unused; account = unused;
    supply = unused; total_transactions = unused} in
  let process meta body = N.Rpc_dispatch.process_body meta body store routes in
  let route = N.Rpc_http.route_rpc_or_default ~rpc_handler:(N.Rpc_http.handle_rpc_post ~process)
    ~default_handler:(fun _ _ -> failwith "request missed POST /rpc") () in
  fun name args ->
    let query = `Assoc ["jsonrpc", `String "2.0"; "id", `Int 4; "method", `String name; "params", args] in
    let req = Cohttp.Request.make ~meth:`POST (Uri.of_string "/rpc") in
    let resp, body = run (route req
      (Cohttp_lwt.Body.of_string (Yojson.Safe.to_string query))) in
    let json = Yojson.Safe.from_string (run (Cohttp_lwt.Body.to_string body)) in
    need "RPC envelope differs" (Cohttp.Response.status resp = `OK && J.member "id" json = `Int 4);
    json

let write path raw = Out_channel.with_open_bin path (fun ch -> output_string ch raw)

let with_store ~readonly path f =
  let store = run (S.open_store ~readonly path) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store)

let prepare path old latest current =
  with_store ~readonly:false path (fun store ->
    let epoch ?(tag = true) h update =
      run (S.begin_epoch_batch store);
      update ();
      run (S.set_meta store "last_epoch" (string_of_int h));
      run (S.commit_epoch_batch store "key history");
      if tag then run (S.tag_epoch store h);
      Option.get (run (S.get_head_hash store)), Option.get (run (S.get_commit_hash store)) in
    let prior = epoch 10 (fun () -> run (S.set_pvac_pubkey store wallet old)) in
    let active = epoch 11 (fun () ->
      run (S.set_pvac_pubkey store wallet latest);
      run (S.store_opening_key store ~address:opening ~digest:(sha old) old)) in
    let overlap = epoch 12 (fun () -> run (S.set_pvac_pubkey store opening latest)) in
    let removed = epoch 13 (fun () ->
      run (S.delete_pvac_pubkey store opening);
      run (S.write store (S.pvac_hash_path other) "../wrong");
      run (S.write store (S.pvac_hash_path (address 't') @ ["child"]) (sha old))) in
    run (S.tag_epoch store 14);
    let untagged = epoch ~tag:false 15 (fun () -> ()) in
    let head = epoch ~tag:false 16 (fun () -> run (S.set_pvac_pubkey store wallet current)) in
    write (S.pvac_legacy_path store opening) latest;
    prior, active, overlap, removed, head, untagged)

let check ?(snapshot = "epoch_tag") post addr h (root, commit) source raw =
  let reply = post method_name (params addr h root) in
  let error = J.member "error" reply in
  if error <> `Null then failwith (Yojson.Safe.to_string error);
  let field k = J.member k (J.member "result" reply) in
  need "historical identity differs" (field "address" = `String addr && field "height" = `Int h
    && field "ledger_root" = `String root && field "commit" = `String commit && field "source" = `String source
    && field "snapshot_source" = `String snapshot);
  need "historical bytes differ" (field "sha256" = `String (sha raw) && field "bytes" = `Int (String.length raw)
    && Base64.decode_exn (J.to_string (field "pvac_pubkey")) = raw);
  Printf.printf "height = %d address = %s source = %s bytes = %d sha256 = %s ledger_root = %s commit = %s\n%!"
    h addr source (String.length raw) (sha raw) root commit

let refuse post args code reason =
  let reply = post method_name args in
  let err = J.member "error" reply in
  need ("unexpected decision: " ^ reason) (J.member "result" reply = `Null && err <> `Null
    && J.member "code" err = `Int code &&
    (if code = -32602 then J.member "message" err = `String "invalid params" && J.member "data" err = `String reason
     else J.member "message" err = `String reason));
  Printf.printf "refused = %s code = %d\n%!" reason code

let check_store ?(conflict = false) path old latest current (prior, active, overlap, removed, tip, untagged) =
  with_store ~readonly:true path (fun store ->
    let before = run (S.get_commit_hash store), run (S.list_epoch_tags store) in
    let head h (root, commit) = Octra_core.Head_record.{schema_version; generation = 0; epoch_id = h;
      state_root = root; ledger_state_root = Some root; irmin_commit = Some commit; txid_hi = 0L;
      txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = ""; ts = 0.;
      quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None} in
    let stop = head 15 untagged in
    let pinned stopped = post ~stopped store in
    if conflict then refuse (pinned stop) (params wallet 15 (fst untagged)) (-32012) "stopped parent tag differs" else begin
    check ~snapshot:"stopped_commit" (pinned stop) wallet 15 untagged "wallet_leaf" latest;
    let reject stopped h root reason = refuse (pinned stopped) (params wallet h root) (-32012) reason in
    reject stop 15 (fst active) "store snapshot root differs";
    reject {stop with irmin_commit = None} 15 (fst untagged) "stopped parent pin unavailable";
    reject {stop with irmin_commit = Some (String.make (String.length (snd untagged)) '0')}
      15 (fst untagged) "stopped parent commit unavailable";
    reject (head 14 untagged) 14 (fst untagged) "stopped parent tree differs";
    reject stop 16 (fst tip) "store snapshot branch missing";
    reject stop 8 (fst prior) "store snapshot branch missing";
    refuse (pinned stop) (params opening 10 (fst prior)) (-32012) "no archived key reference";
    let post = post store in
    let head = post "octra_pvacPubkey" (params wallet 10 (fst prior)) |> J.member "result" in
    need "wallet route treated extra height as history" (J.member "pvac_pubkey" head = `String (Base64.encode_exn current)
      && old <> latest && current <> latest && current <> old && J.member "height" head = `Null);
    print_endline "wallet_with_extra_height = current_key";
    check post wallet 10 prior "wallet_leaf" old;
    check post wallet 11 active "wallet_leaf" latest;
    check post wallet 12 overlap "wallet_leaf" latest;
    check post opening 11 active "opening_leaf" old;
    check post opening 12 overlap "wallet_leaf" latest;
    let no addr h root msg = refuse post (params addr h root) (-32012) msg in
    no opening 10 (fst prior) "no archived key reference";
    no other 11 (fst active) "no archived key reference";
    no opening 13 (fst removed) "archived wallet key removed";
    no wallet 10 (fst active) "store snapshot root differs";
    no wallet 14 (fst removed) "store snapshot epoch differs";
    no wallet 15 (fst removed) "store snapshot branch missing";
    no wallet 16 (fst tip) "store snapshot branch missing";
    no other 13 (fst removed) "invalid archived key reference";
    no (address 't') 13 (fst removed) "archived key tree unavailable";
    List.iter (fun args -> refuse post args (-32602) "expected address, height and ledger root")
      [`List [`String wallet; `Int 10]; params wallet (-1) (fst prior); params wallet 10 "not a root";
       params "../keys" 10 (fst prior)];
    let blob = S.pvac_blob_path store (sha old) in
    let saved = blob ^ ".saved" in
    Unix.rename blob saved;
    Fun.protect ~finally:(fun () -> Unix.rename saved blob) (fun () ->
      no wallet 10 (fst prior) "archived key file unavailable";
      Unix.symlink (Filename.basename saved) blob;
      no wallet 10 (fst prior) "archived key file unavailable";
      Unix.unlink blob;
      write blob (String.make (String.length old) 'x');
      no wallet 10 (fst prior) "archived key digest differs";
      Unix.truncate blob (Octra_core.Pvac_registry.max_pubkey_bytes + 1);
      no wallet 10 (fst prior) "archived key file size refused");
    need "archive read changed store" (before = (run (S.get_commit_hash store), run (S.list_epoch_tags store))) end)

let () =
  S.ensure_dir "runtime_data";
  let dir = Printf.sprintf "runtime_data/archival-key-%d" (Unix.getpid ()) in
  Unix.mkdir dir 0o700;
  Fun.protect ~finally:(fun () -> Bos.OS.Dir.delete ~recurse:true (Fpath.v dir) |> Result.get_ok) (fun () ->
    let path = Filename.concat dir "irmin_store" in
    let old, latest, current = match Array.to_list Sys.argv with
      | [_; "--raw-only"] -> "older raw sample", "published raw sample", "current raw sample"
      | [_] -> key 'k' Pvac_ffi.serialize_pubkey_historical, key 'n' Pvac_ffi.serialize_pubkey,
        key 'k' Pvac_ffi.serialize_pubkey
      | _ -> invalid_arg "unexpected arguments" in
    let tags = prepare path old latest current in
    check_store path old latest current tags;
    with_store ~readonly:false path (fun store -> run (S.tag_epoch store 15));
    check_store ~conflict:true path old latest current tags;
    print_endline "archive_read = passed")