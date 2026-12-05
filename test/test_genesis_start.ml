(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module N = Octra_node_runtime
module Store = Octra_core.Store_irmin
module Data = Octra_core.Store_chaindata
module Origin = Octra_core.Store_origin
module Genesis = N.Genesis_start

let expect reason value = if not value then failwith reason

let wait pid =
  let deadline = Unix.gettimeofday () +. 120. in
  let rec poll () =
    if Unix.gettimeofday () >= deadline then begin
      Unix.kill pid Sys.sigkill;
      failwith "child did not finish"
    end;
    match Unix.waitpid [Unix.WNOHANG] pid with
    | 0, _ -> Unix.sleepf 0.01; poll ()
    | _, status -> status
    | exception Unix.Unix_error (Unix.EINTR, _, _) -> poll ()
  in
  poll ()

let member =
  let key = Mirage_crypto_ec.Ed25519.priv_of_octets (String.make 32 'g')
    |> function Ok key -> key | Error _ -> failwith "key refused" in
  let pub = Mirage_crypto_ec.Ed25519.pub_of_priv key
    |> Mirage_crypto_ec.Ed25519.pub_to_octets |> Base64.encode_exn in
  Octra_core.Crypto.Address.address_from_pubkey pub, pub

let write path text =
  let output = open_out_bin path in
  Fun.protect ~finally:(fun () -> close_out output) (fun () -> output_string output text)

let with_stores ?restart dir run =
  let data, store = N.Startup_store_shell.open_stores ?restart dir in
  Fun.protect ~finally:(fun () ->
    Fun.protect ~finally:(fun () -> Data.close data)
      (fun () -> Lwt_main.run (Store.close store)))
    (fun () -> run data store)

let boot ?(env = Recovery_case.devnet_env) dir data store =
  let address, pub = member in
  N.Startup_node_boot_shell.run_node {
    data_dir = dir; store; chaindata = data;
    total_tx_count = ref 0; observer_mode = false; wallet = {address; pub};
    consensus_mode = true; voting_consensus_mode = true;
    consensus_port_configured = (fun () -> true);
    validators = (fun () -> [member]); int_value = (fun _ value -> value);
    env;
    exit_fatal = (fun () -> failwith "boot refused");
  }

let consume ?(chain = "octra-devnet-9871-cluster") ?(epoch = 0) ?(head = -1) dir value =
  Genesis.consume value ~data_dir:dir ~chain ~epoch ~head

let saved_account nonce balance =
  {Octra_core.Ledger_types.empty_account with nonce; balance = Z.of_int balance}

let saved_epoch raw dir =
  let env = function "OCTRA_CHAIN_ID" -> Some "octra-mainnet" | _ -> None in
  let head, _ = Recovery_case.prepare dir ~populate:(fun store ->
    Lwt_main.run (Store.set_meta store "current_epoch" raw)) in
  with_stores dir (fun data store ->
    let result = try let _, epoch, _ = boot ~env dir data store in Ok epoch with Failure why -> Error why in
    let expected = if raw = "1" then Ok 1 else Error "execution profile current epoch differs" in
    expect "mainnet boot repaired the saved epoch" (result = expected);
    expect "mainnet boot rewrote the historical ledger" (Lwt_main.run (Store.get_commit_hash store) = head.irmin_commit
      && Lwt_main.run (Store.get_meta store "current_epoch") = Some raw))

let load_cost root count =
  let module Tree = Store.Store.Tree in
  let dir = Filename.concat root (string_of_int count) in
  Unix.mkdir dir 0o700;
  ignore (Recovery_case.prepare dir ~populate:(fun store ->
    for i = 1 to count do
      Lwt_main.run (Store.set_account store (Printf.sprintf "octREAD%d" i) (saved_account i 1))
    done;
    Lwt_main.run (Store.set_meta store "total_supply" (string_of_int count))));
  with_stores dir (fun data store ->
    Tree.reset_counters ();
    let ledger, _, _ = boot dir data store in
    let reads = (Tree.counters ()).contents_find in
    expect "restart lost accounts" (Octra_core.Ledger.length ledger = count + 1);
    expect "restart supply differs" (Z.equal (Octra_core.Ledger.get_total_supply ledger) (Z.of_int count));
    Printf.printf "event = ledger_load accounts = %d reads = %d\n%!" count reads;
    reads)

let one_pass root =
  let few = load_cost root 16 in
  let more = load_cost root 144 in
  expect "restart account read count differs" (more - few = 128)

let restored_accounts dir =
  let module L = Octra_core.Ledger in
  let addr = "octRESTORE" in
  let head, _ = Recovery_case.prepare dir ~populate:(fun store ->
    Lwt_main.run (Store.set_account store addr (saved_account 3 5));
    Lwt_main.run (Store.set_meta store "total_supply" "5")) in
  Recovery_case.advance dir head ~populate:(fun store ->
    Lwt_main.run (Store.set_account store addr (saved_account 4 2));
    Lwt_main.run (Store.set_meta store "total_supply" "2"));
  with_stores dir (fun data store ->
    expect "successor WAL missing" (List.length (Recovery_case.Wal.read_pending dir) = 1);
    let ledger, epoch, _ = boot dir data store in
    expect "successor not recovered" (epoch = 2 && Recovery_case.Wal.read_pending dir = []);
    expect "ledger missed restored account" (L.find_opt ledger addr = Some (saved_account 4 2));
    expect "ledger missed restored supply" (Z.equal (L.get_total_supply ledger) (Z.of_int 2)))

let refused_accounts dir =
  ignore (Recovery_case.prepare dir ~populate:(fun store ->
    Lwt_main.run (Store.write store ["accounts"; "octBAD"; "data"] "invalid")));
  with_stores dir (fun data store ->
    match boot dir data store with
    | _ -> failwith "restart accepted unreadable account"
    | exception Failure reason -> expect "restart refused for another reason"
        (String.starts_with ~prefix:"account octBAD: json decode failed:" reason))

let changed_read dir =
  let module L = Octra_core.Ledger in
  let addr = "octCHANGE" in
  ignore (Recovery_case.prepare dir ~populate:(fun store ->
    Lwt_main.run (Store.set_account store addr (saved_account 1 3))));
  with_stores dir (fun _ store ->
    let first, verify = Lwt_main.run (Store.startup_accounts store (L.of_accounts store)) in
    Lwt_main.run (Store.set_account store addr (saved_account 2 5));
    let report, next = Lwt_main.run (verify ()) in
    expect "changed account read rejected" report.ok;
    expect "account read reused another commit"
      (Z.equal (L.get_total_supply first) (Z.of_int 3) && Z.equal (L.get_total_supply next) (Z.of_int 5));
    Lwt_main.run (Store.write store (Store.account_data_path addr) "invalid");
    match Lwt_main.run (verify ()) with
    | _ -> failwith "changed unreadable commit accepted"
    | exception Failure reason -> expect "changed account refusal differs"
        (String.starts_with ~prefix:"account octCHANGE: json decode failed:" reason))

let retained_wal dir =
  let head, _ = Recovery_case.prepare dir in
  Recovery_case.advance dir head ~populate:(fun store ->
    let account = {(saved_account 1 0) with encrypted_balance = Some "unknown"} in
    Lwt_main.run (Store.set_account store "octREAD" account));
  let wal = Recovery_case.Wal.read_pending dir in
  let history = Recovery_case.evidence dir in
  expect "cipher test missing WAL" (List.length wal = 1);
  with_stores dir (fun data store ->
    match boot dir data store with
    | _ -> failwith "unknown cipher accepted"
    | exception Failure reason -> expect "unexpected cipher failure"
        (reason = "ledger cipher format unsupported; run fhe_audit on a data copy"));
  expect "cipher refusal published pending epoch" (Recovery_case.evidence dir = history);
  expect "cipher refusal cleared pending WAL" (Recovery_case.Wal.read_pending dir = wal)

let packed_account missing dir =
  let module P = Octra_core.Account_pack in
  let module L = Octra_core.Ledger in
  let addr = "octPARTS" in
  let cipher = Octra_core.Crypto.FheBalance.prefix ^ Base64.encode_exn (String.make 72_000 's') in
  let account = {(saved_account 7 3) with encrypted_balance = Some cipher; decrypt_allowance = Z.one} in
  ignore (Recovery_case.prepare dir ~populate:(fun store ->
    let header, id = Option.get (P.head account) in
    Lwt_main.run (Store.set_parts store addr account header id);
    Lwt_main.run (Store.set_meta store "total_supply" "3");
    if missing then begin
      let part = List.hd (P.image account).parts in
      Lwt_main.run (Store.remove_path store (Store.account_part_path addr part.id))
    end));
  with_stores dir (fun data store ->
    if missing then begin
      match boot dir data store with
      | _ -> failwith "restart accepted missing cipher part"
      | exception Failure reason -> expect "cipher refused for another reason"
          (reason = "account octPARTS: storage decode failed: account cipher part is missing")
    end else begin
      write store.Store.state_root_file "wrong\n";
      let ledger, _, _ = boot dir data store in
      expect "restart lost cipher bytes" (L.find_opt ledger addr = Some account);
      expect "root repair counted account twice" (Z.equal (L.get_total_supply ledger) (Z.of_int 3))
    end)

let fresh dir run =
  with_stores dir (fun data store ->
    expect "fresh origin missing" (Option.is_some data.Data.origin);
    let _, epoch, value = boot dir data store in
    expect "genesis epoch differs" (epoch = 0);
    expect "genesis wrote HEAD" (Octra_core.Head_manifest.load_result dir = Missing);
    let value = Option.get value in
    run data store value)

let rejected_origin dir make =
  make dir;
  let data = Data.open_chaindata (Filename.concat dir "chaindata") in
  Fun.protect ~finally:(fun () -> Data.close data)
    (fun () -> expect "old state received origin" (data.Data.origin = None))

let account_fault fault =
  let writes = ref 0 in
  let action name = if name = fault then failwith name in
  let validators = match fault with
    | "empty" -> [] | "duplicate" -> [member; member] | _ -> [member] in
  let deps = N.Startup_account_shell.{
    ledger_empty = (fun () -> true); observer_mode = false;
    wallet_addr = fst member; wallet_pub = snd member;
    wallet_present = (fun () -> false); consensus_port_configured = (fun () -> true);
    validators = (fun () -> validators);
    add_account = (fun ~addr:_ ~pub:_ ~amount:_ ->
      incr writes; if fault = "account" then Error "write refused" else Ok ());
    set_meta = (fun ~key ~value:_ -> action key);
    flush_dirty = (fun () -> action "flush");
  } in
  let refused = try ignore (N.Startup_account_shell.run ~chain_id:"octra-devnet-9871-cluster" deps); false
    with Failure _ | Invalid_argument _ -> true in
  expect "genesis write failure accepted" refused;
  if fault = "empty" || fault = "duplicate" then
    expect "invalid validators wrote accounts" (!writes = 0)

let mainnet_accounts () =
  let cases = [true, false, false; true, true, false; false, false, false;
    false, true, false; false, false, true] in
  List.iter (fun (empty, observer, present) ->
    let writes = ref [] in
    let write kind = writes := kind :: !writes in
    let deps = N.Startup_account_shell.{
      ledger_empty = (fun () -> empty); observer_mode = observer;
      wallet_addr = fst member; wallet_pub = snd member;
      wallet_present = (fun () -> present); consensus_port_configured = (fun () -> false);
      validators = (fun () -> [member]);
      add_account = (fun ~addr:_ ~pub:_ ~amount:_ -> write "account"; Ok ());
      set_meta = (fun ~key ~value:_ -> write key); flush_dirty = (fun () -> write "flush");
    } in
    let result = try Some (N.Startup_account_shell.run ~chain_id:"octra-mainnet" deps)
      with Invalid_argument _ -> None in
    expect "mainnet startup changed ledger" (!writes = []);
    expect "mainnet account start differs" (result = if empty then None else Some false))
    cases

let restart dir =
  let module C = Octra_core in
  let module R = Recovery_case in
  let module Lock = C.Store_lock in
  let module Shell = N.Startup_store_shell in
  let anchor, _ = R.prepare dir in
  let plan = C.Rule_graph.{anchor_epoch = 0; activation_epoch = 1; anchor_state_root = anchor.state_root} in
  let digest = String.make 32 'p' in
  let profile ~epoch = if epoch = 1 then Some digest else None in
  let check ?(plan = plan) ?(profile = profile) () =
    Shell.reserve_mainnet ~lock_wait:0. ~plan ~profile dir in
  let chain = Filename.concat dir "chaindata" in
  let free () = Lock.release (Lock.acquire chain) in
  let busy () = match Lock.acquire chain with
    | owner -> Lock.release owner; false
    | exception Unix.Unix_error ((Unix.EAGAIN | Unix.EWOULDBLOCK), "flock", _) -> true in
  let denied name reason call =
    let before = R.inventory dir in
    let message = match call () with
      | restart -> Shell.release_restart restart; failwith (name ^ ": restart accepted")
      | exception C.Startup_recovery.Refused reason -> reason in
    expect (name ^ ": " ^ message)
      (try ignore (Str.search_forward (Str.regexp_string reason) message 0); true with Not_found -> false);
    expect (name ^ ": files changed") (R.inventory dir = before);
    free () in
  denied "at anchor" "HEAD after" (check ~plan);
  denied "before anchor" "HEAD after" (check ~plan:{plan with anchor_epoch = 1; activation_epoch = 2});
  let marker = Result.get_ok (C.Epoch_exec.execution_marker_to_string {epoch = 1; profile = digest}) in
  R.advance ~populate:(fun store ->
    Lwt_main.run (Store.set_meta store C.Epoch_exec.execution_meta_key marker)) dir anchor;
  expect "forward recovery failed" (R.recover dir = Unix.WEXITED 0);
  let head = Option.get (R.HM.load dir) in
  expect "forward HEAD missing" (head.epoch_id = 1);
  denied "other anchor" "anchor root differs" (check ~plan:{plan with anchor_state_root = R.hash 'a'});
  denied "other profile" "profile hash differs" (check ~profile:(fun ~epoch:_ -> Some (String.make 32 'x')));
  denied "unknown profile" "profile missing" (check ~profile:(fun ~epoch:_ -> None));
  let head_case name reason value =
    R.HM.atomic_write dir value;
    Fun.protect ~finally:(fun () -> R.HM.atomic_write dir head) (fun () -> denied name reason (check ~plan)) in
  head_case "missing commit" "commit missing" {head with irmin_commit = None};
  head_case "bad commit" "commit is invalid" {head with irmin_commit = Some "x"};
  let absent = String.make (String.length (Option.get head.irmin_commit)) 'a' in
  head_case "missing tree" "commit unavailable" {head with irmin_commit = Some absent};
  head_case "other ledger" "ledger root differs" {head with ledger_state_root = Some (R.hash 'e')};
  head_case "other index" "snapshot root differs" {head with epoch_index_root = Some (R.hash 'f')};
  head_case "range" "transaction range differs" {head with txid_hi = Int64.succ head.txid_hi};
  head_case "journal end" "end differs" {head with epochlog_off = Option.map succ head.epochlog_off};
  let index_edit change = R.with_stores dir (fun data _ ->
    let index = data.Data.index in
    expect "index edit failed" (Lmdb.Txn.go Lmdb.Rw index.env (change index) = Some ())) in
  let raw = ref "" in
  index_edit (fun index txn ->
    raw := Lmdb.Map.get index.epoch_meta ~txn 1l;
    let altered = Str.replace_first (Str.regexp_string "fees_total") "fees_other" !raw in
    expect "altered index length differs" (altered <> !raw && String.length altered = String.length !raw);
    expect "test changed decoded row" (R.EL.epoch_of_json altered = R.EL.epoch_of_json !raw);
    Lmdb.Map.set index.epoch_meta ~txn 1l altered);
  denied "index bytes" "bytes differ from journal" (check ~plan);
  index_edit (fun index txn -> Lmdb.Map.remove index.epoch_meta ~txn 1l);
  denied "missing index" "epoch index missing" (check ~plan);
  index_edit (fun index txn -> Lmdb.Map.set index.epoch_meta ~txn 1l !raw);
  let row = Option.get (R.EL.epoch_of_json !raw) in
  let replace value =
    let path = Filename.concat chain "epochlog/epochs.dat" in
    let bytes = R.EL.epoch_to_json value in
    expect "test epoch length differs" (String.length bytes = String.length !raw);
    let file = open_out_gen [Open_wronly; Open_binary] 0 path in
    Fun.protect ~finally:(fun () -> close_out file) (fun () ->
      seek_out file (Option.get anchor.epochlog_off + 4);
      output_string file bytes;
      output_string file (R.EL.checksum bytes));
    index_edit (fun index txn -> Lmdb.Map.set index.epoch_meta ~txn 1l bytes) in
  replace {row with prev_state_root = R.hash 'b'};
  denied "other predecessor" "anchor root differs" (check ~plan);
  denied "other history" "epoch root differs" (check ~plan:{plan with anchor_state_root = R.hash 'b'});
  replace row;
  let journal = Filename.concat chain "epochlog/epochs.dat" in
  let bytes = R.read journal in
  write journal ("X" ^ String.sub bytes 1 (String.length bytes - 1));
  denied "journal header" "bad magic" (check ~plan);
  write journal bytes;
  let floor = C.Store_chaindata.history_floor_key in
  let bad_floor = "invalid floor" in
  let reason = match C.History_floor.of_string bad_floor with
    | Error reason -> reason | Ok _ -> failwith "invalid floor decoded" in
  index_edit (fun index txn -> Lmdb.Map.set index.meta ~txn floor bad_floor);
  denied "floor" reason (check ~plan);
  index_edit (fun index txn -> Lmdb.Map.remove index.meta ~txn floor);
  R.with_stores dir (fun data store ->
    Lwt_main.run (Store.set_meta store C.Epoch_exec.execution_meta_key "pending");
    R.EL.append data.epochlog {R.EL.empty_epoch_header with id = 2});
  let before = R.inventory dir in
  let restart = check () in
  expect "restart changed files" (before = R.inventory dir);
  expect "restart did not hold writer" (busy ());
  let inspect path = try with_stores ~restart path (fun _ _ -> ()); Ok ()
    with C.Startup_recovery.Refused reason -> Error reason in
  flush_all ();
  (match Unix.fork () with
   | 0 -> Unix._exit (if inspect dir = Error "restart process differs" then 0 else 1)
   | pid -> expect "child consumed restart ownership" (wait pid = Unix.WEXITED 0 && busy ()));
  let ledger = Shell.irmin_path dir in
  let saved = ledger ^ ".saved" in
  Unix.rename ledger saved;
  Fun.protect ~finally:(fun () -> Unix.rename saved ledger) (fun () ->
    expect "missing ledger created" (inspect dir = Error "restart directory missing" && not (Sys.file_exists ledger));
    write ledger "closed";
    Fun.protect ~finally:(fun () -> Unix.unlink ledger) (fun () ->
      expect "regular ledger opened" (inspect dir = Error "restart path is not a directory" && R.read ledger = "closed"));
    let alternate = Lwt_main.run (Store.open_store ledger) in
    Fun.protect ~finally:(fun () -> Lwt_main.run (Store.close alternate)) (fun () ->
      Lwt_main.run (Store.set_meta alternate "last_epoch" "33"));
    Fun.protect ~finally:(fun () -> Test_workspace.remove ledger) (fun () ->
      let image = R.inventory ledger in
      expect "replacement ledger opened" (inspect dir = Error "restart ledger directory differs");
      expect "replacement ledger changed" (R.inventory ledger = image && busy ())));
  Test_workspace.with_dir "other-restart" (fun other ->
    Unix.symlink chain (Filename.concat other "chaindata");
    Unix.symlink ledger (Shell.irmin_path other);
    let listed () = Array.to_list (Sys.readdir other) |> List.sort String.compare in
    let entries = listed () in
    expect "other store took ownership" (inspect other = Error "restart directory differs" && busy ());
    expect "other store changed" (listed () = entries));
  let data, store = Shell.open_stores ~restart dir in
  Fun.protect ~finally:(fun () ->
    Fun.protect ~finally:(fun () -> Data.close data) (fun () -> Lwt_main.run (Store.close store)))
    (fun () ->
      Shell.release_restart restart;
      expect "writer lost ownership" (busy ());
      let reused = try with_stores ~restart dir (fun _ _ -> ()); true with Invalid_argument _ -> false in
      expect "old owner was reusable" (not reused));
  free ()

let wallet dir =
  let load = Octra_core.Crypto.Wallet.for_chain ~chain_id:"octra-mainnet" in
  let path = Filename.concat dir "wallet.json" in
  let put fields =
    write path (Yojson.Safe.to_string (`Assoc fields));
    Unix.chmod path 0o600 in
  let addr, pub = member in
  let fields = ["priv", `String (Base64.encode_exn (String.make 32 'g')); "pub", `String pub; "address", `String addr] in
  let denied name call =
    let before = Recovery_case.inventory dir in
    let refused = try ignore (call ()); false with Invalid_argument _ | Unix.Unix_error _ -> true in
    expect (name ^ ": wallet accepted") refused;
    expect (name ^ ": files changed") (before = Recovery_case.inventory dir) in
  denied "absent" (fun () -> load path);
  put fields;
  let before = Recovery_case.inventory dir in
  expect "wallet rejected" ((load path).address = addr && Recovery_case.inventory dir = before);
  put (("pub", `String pub) :: fields);
  denied "duplicate" (fun () -> load path);
  List.iter (fun (key, value) ->
    put ((key, `String value) :: List.remove_assoc key fields);
    denied key (fun () -> load path))
    ["address", "other"; "priv", Base64.encode_exn (String.make 32 'h'); "pub", "other"];
  put fields;
  Unix.chmod path 0o644;
  denied "public" (fun () -> load path)

let () =
  let module P = N.Startup_process_shell in
  let rpc chain url =
    let env = function
      | "OCTRA_CHAIN_ID" -> Some chain | "OCTRA_API_PORT" -> Some "19731"
      | "OCTRA_OPERATOR_RPC_URL" -> url | _ -> None in
    P.operator_rpc ~env (P.network_config ~env) in
  let local = Uri.make ~scheme:"http" ~host:"127.0.0.1" ~port:19731 ~path:"/rpc" () |> Uri.to_string in
  expect "mainnet operator port differs" (rpc "octra-mainnet" None = Ok (Some local));
  expect "devnet operator route differs" (rpc "octra-devnet-9871-cluster" (Some "configured") = Ok (Some "configured"));
  expect "devnet absent route changed" (rpc "octra-devnet-9871-cluster" None = Ok None);
  mainnet_accounts ();
  Test_workspace.with_dir "genesis_start" (fun root ->
    let cases = [
      ".keys", wallet;
      "restart", restart;
      "saved_epoch", saved_epoch "1";
      "different_epoch", saved_epoch "2";
      "account_reads", one_pass;
      "restored_accounts", restored_accounts;
      "refused_accounts", refused_accounts;
      "packed_account", packed_account false;
      "missing_part", packed_account true;
      "changed_read", changed_read;
      "retained_wal", retained_wal;
      "fresh", (fun dir -> fresh dir (fun _ _ value ->
        expect "genesis refused" (consume dir value);
        expect "genesis reused" (not (consume dir value))));
      "changed", (fun dir -> fresh dir (fun _ store value ->
        Lwt_main.run (Store.set_meta store "different" "1");
        expect "changed state accepted" (not (consume dir value))));
      "path_slash", (fun dir -> fresh (dir ^ "/") (fun _ _ value ->
        expect "directory spelling rejected" (consume dir value)));
      "epoch", (fun dir -> fresh dir (fun _ _ value ->
        expect "different epoch accepted" (not (consume ~epoch:1 ~head:0 dir value))));
      "chain", (fun dir -> fresh dir (fun _ _ value ->
        expect "different chain accepted" (not (consume ~chain:"different" dir value))));
      "journal", (fun dir -> fresh dir (fun _ _ value ->
        write (Filename.concat dir "commit_journal.log") "malformed";
        expect "new journal accepted" (not (consume dir value))));
      "fork", (fun dir -> fresh dir (fun _ _ value ->
        flush_all ();
        match Unix.fork () with
        | 0 -> Unix._exit (if consume dir value then 1 else 0)
        | pid ->
          expect "child reused origin" (wait pid = Unix.WEXITED 0);
          expect "parent lost origin" (consume dir value)));
      "closed", (fun dir -> fresh dir (fun data _ value ->
        Data.close data;
        expect "closed origin accepted" (not (consume dir value))));
      "replaced", (fun dir -> fresh dir (fun _ _ value ->
        let moved = dir ^ ".moved" in
        Unix.rename dir moved;
        Unix.mkdir dir 0o700;
        Fun.protect ~finally:(fun () -> Unix.rmdir dir; Unix.rename moved dir)
          (fun () -> expect "replaced directory accepted" (not (consume dir value)))));
      "head_link", (fun dir -> rejected_origin dir (fun dir ->
        Unix.symlink "missing" (Filename.concat dir "HEAD.json")));
      "finality", (fun dir -> rejected_origin dir (fun dir ->
        Unix.mkdir (Filename.concat dir "finality") 0o700));
      "vote", (fun dir -> rejected_origin dir (fun dir ->
        Unix.mkdir (Filename.concat dir "vote_log") 0o700));
      "empty_irmin", (fun dir -> rejected_origin dir (fun dir ->
        Unix.mkdir (Filename.concat dir "irmin_store") 0o700));
      "old_journal", (fun dir -> rejected_origin dir (fun dir ->
        write (Filename.concat dir "commit_journal.log") ""));
      "unknown", (fun dir -> rejected_origin dir (fun dir ->
        write (Filename.concat dir "unknown") ""));
      "reopen", (fun dir ->
        fresh dir (fun _ _ _ -> ());
        with_stores dir (fun data store ->
          expect "reopen received origin" (data.Data.origin = None);
          let refused = try ignore (boot dir data store); false with Failure _ -> true in
          expect "missing HEAD reopened" refused));
    ] in
    List.iter (fun (name, run) ->
      let dir = Filename.concat root name in
      Unix.mkdir dir 0o700;
      run dir;
      Printf.printf "event = passed case = %s\n%!" name) cases;
    List.iter account_fault
      ["empty"; "duplicate"; "account"; "emission_remaining"; "total_supply"; "flush"]);
  Printf.printf "status = pass test = genesis_start\n%!"