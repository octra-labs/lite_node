(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module A = Octra_node_runtime.Ready_actor
module Tx = Octra_core.Transaction
let require name value = if not value then failwith name
let run = Lwt_main.run
let tx =
  let module E = Mirage_crypto_ec.Ed25519 in
  let secret = String.make 32 'b' in
  let pub = E.priv_of_octets secret |> Result.get_ok |> E.pub_of_priv |> E.pub_to_octets |> Base64.encode_exn in
  let owner = Octra_core.Crypto.Address.address_from_pubkey pub in
  let item = Tx.{from = owner; to_ = owner; amount = Z.zero; nonce = 1;
    ou = Z.one; timestamp = 30.; signature = ""; public_key = Some pub;
    message = Some "clock"; op_type = ValidatorReady; encrypted_data = None} in
  Octra_core.Tx_signature.sign (Network "actor-test") item (Base64.encode_exn secret)

let rec pump count =
  if count = 0 then Lwt.return_unit else Lwt.bind (Lwt.pause ()) (fun () -> pump (count - 1))

let test_delivery () = Test_workspace.with_dir "ready-actor" (fun directory ->
  let save, restore = Octra_node_runtime.Ready_sender.outbox ~directory ~chain_id:"actor-test" ~address:tx.from in
  let status = ref A.Current and loads = ref 0 and sends = ref 0 in
  let blocked, _ = Lwt.task () in
  let send item =
    incr sends;
    let open Lwt.Syntax in
    let* saved = restore () in
    require "actor sent before durable save" (saved = Ok (Some item));
    let* () = Lwt.pause () in
    Lwt.return_ok () in
  let deps = A.{load = (fun () -> incr loads; Lwt.return_ok (Some tx));
    restore; save; status = (fun _ -> Lwt.return !status); send;
    wait = (fun _ -> Lwt.protected blocked); warn = (fun reason -> failwith reason)} in
  let actor = A.create deps in
  run (pump 10);
  require "actor did not send" (!sends = 1 && !loads = 1);
  for _ = 1 to 100 do ignore (A.wake actor) done;
  run (pump 10);
  require "actor wake queue is not finite" (!sends <= 3 && !loads = 1);
  run (A.shutdown actor);
  require "actor wake survived stop" (not (A.wake actor));
  let sent = !sends in
  let actor = A.create deps in
  run (pump 10);
  require "actor restart replaced pending nonce" (!sends = sent + 1 && !loads = 1);
  status := A.Consumed;
  ignore (A.wake actor);
  run (pump 10);
  require "actor kept committed transaction" (run (restore ()) = Ok None);
  run (A.shutdown actor);
  let _, foreign = Octra_node_runtime.Ready_sender.outbox ~directory ~chain_id:"other" ~address:tx.from in
  require "outbox crossed network" (Result.is_error (run (foreign ()))))

let test_cancel () =
  List.iter (fun stage ->
    let pending, release = Lwt.task () in
    let canceled = ref false and sends = ref 0 and saved = ref None in
    Lwt.on_cancel pending (fun () -> canceled := true);
    let block name work = if stage = name then Lwt.bind pending (fun () -> work ()) else work () in
    let never, _ = Lwt.task () in
    let actor = A.create {
      load = (fun () -> block "load" (fun () -> Lwt.return_ok (Some tx)));
      restore = (fun () -> block "restore" (fun () -> Lwt.return_ok !saved));
      save = (fun item -> block "save" (fun () -> saved := item; Lwt.return_unit));
      status = (fun _ -> block "status" (fun () -> Lwt.return A.Current));
      send = (fun _ -> block "send" (fun () -> incr sends; Lwt.return_ok ()));
      wait = (fun _ -> Lwt.protected never); warn = ignore;
    } in
    run (pump 5);
    let finished = A.shutdown actor in
    run (pump 5);
    require "actor stop waited for data path" (not (Lwt.is_sleeping finished));
    require "actor did not cancel pending effect" !canceled;
    if Lwt.is_sleeping pending then Lwt.wakeup_later release ();
    run (pump 5);
    require "actor sent after stop" (!sends = 0)) ["restore"; "load"; "save"; "status"; "send"]

let test_retry () =
  let saved = ref None and sends = ref 0 and loads = ref 0 in
  let suspended, _ = Lwt.task () in
  let deadlines = ref [] and pauses = ref [] in
  let wait seconds =
    let promise, release = Lwt.task () in
    let timers = if seconds = 5. then deadlines else pauses in
    timers := (promise, release) :: !timers;
    promise in
  let actor = A.create {
    load = (fun () -> incr loads; Lwt.return_ok (Some tx));
    restore = (fun () -> Lwt.return_ok !saved);
    save = (fun item -> saved := item; Lwt.return_unit);
    status = (fun _ -> Lwt.return A.Current);
    send = (fun _ -> incr sends; if !sends = 1 then
      Lwt.bind (Lwt.protected suspended) (fun () -> Lwt.return_ok ()) else Lwt.return_ok ());
    wait; warn = ignore;
  } in
  run (pump 5);
  List.iter (fun (promise, release) -> if Lwt.is_sleeping promise then Lwt.wakeup_later release ()) !deadlines;
  run (pump 5);
  ignore (A.wake actor);
  run (pump 5);
  require "delivery timeout skipped pause" (!sends = 1 && A.running actor);
  List.iter (fun (job, release) -> if Lwt.is_sleeping job then Lwt.wakeup_later release ()) !pauses;
  run (pump 5);
  require "actor retry lost pending transaction" (!sends = 2 && !loads = 1 && !saved = Some tx);
  run (A.shutdown actor)

let test_delayed_stop () = Test_workspace.with_dir "delayed-duty" (fun directory ->
  let save, restore = Octra_node_runtime.Ready_sender.outbox ~directory ~chain_id:"actor-test" ~address:tx.from in
  run (save (Some tx));
  let sends = ref 0 and status = ref A.Current in
  let start () =
    let timer, finish = Lwt.task () and never, _ = Lwt.task () in
    let actor = A.create {
      load = (fun () -> Lwt.return_ok None); save; restore;
      status = (fun _ -> Lwt.return !status);
      send = (fun item -> require "restored bytes differ" (item = tx); incr sends; Lwt.return_error "busy");
      wait = (fun seconds -> if seconds = 3. && Lwt.is_sleeping timer then timer else Lwt.protected never);
      warn = ignore} in
    run (pump 5);
    actor, timer, finish in
  let actor, timer, _ = start () in
  run (A.shutdown actor);
  require "stop retained delivery timer" (not (Lwt.is_sleeping timer) && not (A.running actor));
  require "stop cleared undelivered duty" (!sends = 1 && run (restore ()) = Ok (Some tx));
  let actor, _, finish = start () in
  Fun.protect ~finally:(fun () -> run (A.shutdown actor)) (fun () ->
    require "restart did not try saved bytes" (!sends = 2);
    status := A.Expired;
    Lwt.wakeup_later finish (); run (pump 5);
    require "expired duty sent after pause" (!sends = 2 && run (restore ()) = Ok None)))

let timers () =
  let held = ref [] in
  let wait seconds =
    let job, finish = Lwt.task () in
    held := (seconds, job, finish) :: List.filter (fun (_, job, _) -> Lwt.is_sleeping job) !held;
    job in
  let tick () = match List.filter (fun (_, job, _) -> Lwt.is_sleeping job) !held with
    | [seconds, _, finish] -> Lwt.wakeup_later finish (); run (pump 8); seconds
    | _ -> failwith "unexpected duty timers" in
  wait, tick

let retry_seconds i = if i = 1 then 3. else if i = 2 then 6. else if i = 3 then 12. else 24.

let test_write_retry after = Test_workspace.with_dir "pending-write" (fun directory ->
  let module E = Mirage_crypto_ec.Ed25519 in
  let module Sig = Octra_core.Tx_signature in
  let secret = String.make 32 'a' in
  let pub = E.priv_of_octets secret |> Result.get_ok |> E.pub_of_priv |> E.pub_to_octets |> Base64.encode_exn in
  let address = Octra_core.Crypto.Address.address_from_pubkey pub in
  let chain_id = "wallet-test" in
  let save, restore = Octra_node_runtime.Ready_sender.outbox ~directory ~chain_id ~address in
  let issue n = Sig.sign (Sig.Network chain_id) {tx with from = address; to_ = address;
    public_key = Some pub; timestamp = float_of_int n} (Base64.encode_exn secret) in
  let loads = ref 0 and attempts = ref [] and delivered = ref [] in
  let block = ref true and occupied = ref true in
  let wait, tick = timers () in
  let actor = A.create {
    restore;
    load = (fun () -> incr loads; Lwt.return_ok (Some (issue !loads)));
    save = (fun item ->
      attempts := item :: !attempts;
      if not !block then save item else
        let open Lwt.Syntax in
        let* () = if after then save item else Lwt.return_unit in
        Lwt.fail_with "write interrupted");
    status = (fun _ -> Lwt.return (if !occupied then A.Current else A.Consumed));
    send = (fun item ->
      require "delivery signature differs" (Sig.check (Sig.Network chain_id) item = Ok ());
      let open Lwt.Syntax in
      let+ stored = restore () in
      require "delivery precedes write" (stored = Ok (Some item));
      delivered := item :: !delivered; Ok ());
    wait; warn = ignore} in
  Fun.protect ~finally:(fun () -> run (A.shutdown actor)) (fun () ->
    run (pump 8);
    let expected = Some (issue 1) in
    let recover item prior =
      for i = 1 to 20 do
        require "storage retry replaced signed duty" (A.running actor && !loads = 1
          && !attempts = List.init i (fun _ -> item) @ prior);
        for _ = 1 to 4 do ignore (A.wake actor) done;
        run (pump 5);
        require "wake bypassed storage delay" (List.length !attempts = i + List.length prior);
        if i = 20 then block := false;
        require "storage retry delay differs" (tick () = retry_seconds i)
      done in
    recover expected [];
    require "write completion differs" (!loads = 1 && !delivered = [Option.get expected]);
    let prior = !attempts in
    occupied := false; block := true; ignore (tick ());
    recover None prior;
    require "clear completion differs" (run (restore ()) = Ok None && !loads = 1 && List.length !delivered = 1)))

let test_read_retry stage = Test_workspace.with_dir "wallet-reads" (fun directory ->
  let box = Filename.concat directory "wallet" and moved = Filename.concat directory "held" in
  Unix.mkdir box 0o700;
  let save, read = Octra_node_runtime.Ready_sender.outbox ~directory:box ~chain_id:"actor-test" ~address:tx.from in
  let loads = ref 0 and reads = ref 0 and checks = ref 0 and signs = ref 0 and sent = ref [] in
  let warnings = ref [] and wait, tick = timers () in
  if stage <> A.Load then run (save (Some tx));
  if stage = A.Restore then Unix.rename box moved;
  let actor = A.create {
    restore = (fun () -> incr reads; read ());
    load = (fun () -> incr loads;
      if stage = A.Load && !loads <= 20 then Lwt.return_error "reward sender account format differs"
      else begin incr signs; Lwt.return_ok (Some tx) end);
    save; status = (fun _ -> incr checks;
      if stage = A.Check tx && !checks <= 20 then Lwt.fail_with "state unavailable" else Lwt.return A.Current);
    send = (fun item -> sent := item :: !sent; Lwt.return_ok ());
    wait; warn = (fun reason -> warnings := reason :: !warnings)} in
  Fun.protect ~finally:(fun () -> run (A.shutdown actor)) (fun () ->
    for i = 1 to 20 do
      run (pump 6);
      require "read error did not retain ownership" (A.running actor && !signs = 0 && !sent = []
        && List.length !warnings = i);
      if i = 20 && stage = A.Restore then Unix.rename moved box;
      require "read retry delay differs" (tick () = retry_seconds i)
    done;
    require "read recovery changed nonce" (!signs = (if stage = A.Load then 1 else 0)
      && !loads = (if stage = A.Load then 21 else 0) && !reads = (if stage = A.Restore then 21 else 1)
      && !checks = (if stage = A.Check tx then 21 else 1) && !sent = [tx] && run (read ()) = Ok (Some tx))))

let read_saved directory =
  let _, restore = Octra_node_runtime.Ready_sender.outbox ~directory ~chain_id:"actor-test" ~address:tx.from in
  let sent = ref [] and loads = ref 0 and writes = ref 0 in
  let actor = A.create {restore; load = (fun () -> incr loads; Lwt.return_ok None);
    save = (fun _ -> incr writes; Lwt.return_unit); status = (fun _ -> Lwt.return A.Current);
    send = (fun item -> sent := item :: !sent; Lwt.return_ok ());
    wait = (fun _ -> fst (Lwt.task ())); warn = failwith} in
  Fun.protect ~finally:(fun () -> run (A.shutdown actor)) (fun () ->
    run (pump 6);
    require "restart did not recover saved bytes" (!sent = [tx] && !loads = 0 && !writes = 0))

let read_later directory =
  let _, restore = Octra_node_runtime.Ready_sender.outbox ~directory ~chain_id:"actor-test" ~address:tx.from in
  let wait, tick = timers () in
  let warnings = ref [] and sent = ref [] and used = ref [] in
  let rec reserve remaining =
    if remaining = 0 then failwith "wallet test descriptor limit not set" else
    match Unix.openfile "/dev/null" [Unix.O_RDONLY; Unix.O_CLOEXEC] 0 with
    | fd -> used := fd :: !used; reserve (remaining - 1)
    | exception Unix.Unix_error (Unix.EMFILE, _, _) -> () in
  let release () = List.iter Unix.close !used; used := [] in
  Fun.protect ~finally:release (fun () ->
    reserve 64;
    let unused _ = failwith "unreadable outbox replaced" in
    let actor = A.create {load = unused; save = unused; restore; status = (fun _ -> Lwt.return A.Current);
      send = (fun item -> sent := item :: !sent; Lwt.return_ok ());
      wait; warn = (fun why -> warnings := why :: !warnings)} in
    release ();
    Fun.protect ~finally:(fun () -> run (A.shutdown actor)) (fun () ->
      run (pump 6);
      require "unreadable outbox stopped wallet" (A.running actor && !sent = [] && List.length !warnings = 1);
      require "unreadable outbox skipped retry" (tick () = 3. && !sent = [tx])))

let test_write_restart () = Test_workspace.with_dir "write-restart" (fun directory ->
  let save, restore = Octra_node_runtime.Ready_sender.outbox ~directory ~chain_id:"actor-test" ~address:tx.from in
  let path = Filename.concat directory "reward_outbox.json" in
  let reads () = In_channel.with_open_bin path In_channel.input_all in
  let signs = ref 0 and sends = ref 0 and blocked, _ = Lwt.task () in
  let actor = A.create {restore; load = (fun () -> incr signs; Lwt.return_ok (Some tx));
    save = (fun item -> Lwt.bind (save item) (fun () -> Lwt.fail_with "write interrupted"));
    status = (fun _ -> Lwt.return A.Current); send = (fun _ -> incr sends; Lwt.return_ok ());
    wait = (fun seconds -> if seconds = 3. then blocked else fst (Lwt.task ())); warn = ignore} in
  run (pump 6);
  require "wallet did not wait after interrupted write" (!signs = 1 && !sends = 0 && A.running actor);
  let bytes = reads () in
  run (A.shutdown actor);
  require "stop retained storage delay" (Lwt.state blocked = Lwt.Fail Lwt.Canceled && not (A.wake actor));
  let exe = Unix.realpath Sys.executable_name in
  require "reopened wallet refused saved duty" (run (Lwt_process.exec (exe, [|exe; "--read-saved"; directory|])) = Unix.WEXITED 0);
  let args = [|"/bin/sh"; "-c"; "ulimit -n 64 && exec \"$1\" --read-later \"$2\""; "wallet"; exe; directory|] in
  require "wallet did not recover file access" (run (Lwt_process.exec (args.(0), args)) = Unix.WEXITED 0);
  require "reopened wallet replaced durable bytes" (reads () = bytes))

let test_saved_error () = Test_workspace.with_dir "saved-error" (fun directory ->
  let chain = "actor-test" and path = Filename.concat directory "reward_outbox.json" in
  let _, restore = Octra_node_runtime.Ready_sender.outbox ~directory ~chain_id:chain ~address:tx.from in
  let raw owner tx = Yojson.Safe.to_string (`List [`String chain; `String owner; Tx.to_yojson tx]) in
  List.iter (fun content ->
    Octra_core.Epoch_commit_marker.write_file directory path content;
    let unused _ = failwith "invalid outbox produced work" in
    let actor = A.create {load = unused; save = unused; restore; status = unused; send = unused;
      wait = (fun _ -> fst (Lwt.task ())); warn = ignore} in
    run (pump 5);
    require "invalid outbox continued recovery" (not (A.running actor) && not (A.wake actor));
    require "invalid outbox bytes changed" (In_channel.with_open_bin path In_channel.input_all = content);
    run (A.shutdown actor)) ["{"; raw "other" tx; raw tx.from {tx with timestamp = 31.}])

let test_wallet_view () = Test_workspace.with_dir "wallet-view" (fun root ->
  let module N = Octra_node_runtime in
  let module O = N.Ready_sender in
  let directory = Filename.concat root "private-wallet" in
  let save, read = O.outbox ~directory ~chain_id:"actor-test" ~address:tx.from in
  let tree_ref = ref (Octra_core.Tree.create ~epoch_id:17 ~parent_commit:"parent") in
  let routes = N.Status_read_rpc.core_dispatch {
    status_read = (fun _ _ _ -> failwith "node status opened a storage view");
    node_read = (fun f _ observe -> f ~tree_ref ~validator:tx.from ~wallet_duty:(observe ()))} in
  let request = {|{"jsonrpc":"2.0","id":41,"method":"node_status","params":[]}|} in
  let meta = N.Rpc_http.{rpc_peer = "local"; rpc_user_agent = "wallet"; rpc_body_bytes = String.length request} in
  let reads = ref 0 and checks = ref 0 and warnings = ref [] in
  let check owner expected =
    let counts = !reads, !checks, !warnings in
    let observe = O.activity owner in
    for _ = 1 to 8 do
      let response = run (N.Rpc_dispatch.process_body meta request observe routes) in
      let open Yojson.Safe.Util in
      require "wallet status reply differs" (member "id" response = `Int 41);
      let row = member "result" response in
      let keys = List.sort String.compare (List.map fst (to_assoc row)) in
      require "wallet status fields differ" (keys = ["current_epoch"; "epoch"; "head_epoch"; "irmin_commit";
        "network_version"; "roots"; "state_root"; "timestamp"; "txid_hi"; "validator"; "wallet_duty"]);
      require "wallet status changed node fields" (member "validator" row = `String tx.from
        && member "epoch" row = `Int 17 && member "current_epoch" row = `Int 17 && member "roots" row = `Int 0);
      require "wallet activity differs" (member "wallet_duty" row = `String expected)
    done;
    run (pump 5);
    require "wallet status resumed work" (counts = (!reads, !checks, !warnings)) in
  check None "absent";
  let gate, start = Lwt.wait () and wait, tick = timers () in
  let launch () =
    let unused _ = failwith "status changed the wallet" in
    let actor = A.create {restore = (fun () -> incr reads; Lwt.bind (Lwt.protected gate) read);
      status = (fun _ -> incr checks; Lwt.return A.Occupied);
      load = unused; save = unused; send = unused; wait; warn = (fun why -> warnings := why :: !warnings)} in
    O.{actor; inbox = {open_ = true; next = None}; owner = Octra_core.Store_lock.acquire root; stopping = None} in
  let owner = launch () in
  Fun.protect ~finally:(fun () -> run (O.shutdown owner)) (fun () ->
    check (Some owner) "working";
    Lwt.wakeup_later start (); run (pump 8);
    require "missing directory did not suspend reading" (!reads = 1 && !checks = 0 && List.length !warnings = 1);
    check (Some owner) "retrying";
    Unix.mkdir directory 0o700; run (save (Some tx));
    require "storage retry did not restore saved duty" (tick () = 3. && !reads = 2 && !checks = 1);
    check (Some owner) "waiting";
    require "wallet status replaced saved duty" (run (read ()) = Ok (Some tx)));
  check (Some owner) "stopped";
  let path = Filename.concat directory "reward_outbox.json" in
  Octra_core.Epoch_commit_marker.write_file directory path "{private-wallet-record";
  let stopped = launch () in
  Fun.protect ~finally:(fun () -> run (O.shutdown stopped)) (fun () ->
    run (pump 8);
    require "invalid file did not stop wallet" (not (A.running stopped.actor) && List.length !warnings = 2);
    check (Some stopped) "stopped";
    require "status changed invalid file" (In_channel.with_open_bin path In_channel.input_all = "{private-wallet-record")))

let test_machine () =
  let state, effects = A.delta A.initial (A.Reply (0, A.Restored (Ok None))) in
  require "actor restore did not load" (effects = [A.Run (state.generation, A.Load)]);
  let ignored, effects = A.delta state (A.Reply (0, A.Loaded (Ok (Some tx)))) in
  require "actor applied old generation" (ignored = state && effects = []);
  let state, effects = A.delta state (A.Reply (state.generation, A.Loaded (Ok (Some tx)))) in
  require "actor skipped durable outbox" (effects = [A.Run (state.generation, A.Save (Some tx))]);
  let stopped, effects = A.delta state A.Stop in
  require "actor stop produced work" (stopped.phase = A.Stopped && effects = []);
  let stopped, effects = A.delta stopped (A.Reply (stopped.generation, A.Saved)) in
  require "actor applied canceled save" (stopped.phase = A.Stopped && effects = []);
  let held, effects = A.delta state (A.Reply (state.generation, A.Failed "file unavailable")) in
  require "write delay lost pending bytes" (held.phase = A.Sleeping (A.Save (Some tx))
    && effects = [A.Warn "file unavailable"; A.Run (held.generation, A.Delay 3)]);
  let stopped, _ = A.delta held A.Stop in
  let late, effects = A.delta stopped (A.Reply (held.generation, A.Tick)) in
  require "stopped write resumed" (late.phase = A.Stopped && effects = [])

let test_wallet_owner reward_first = Test_workspace.with_dir "wallet-owner" (fun directory ->
  let module W = Octra_node_runtime.Ready_sender in
  let module E = Mirage_crypto_ec.Ed25519 in
  let key = E.priv_of_octets (String.make 32 'q') |> Result.get_ok in
  let public = E.pub_of_priv key |> E.pub_to_octets |> Base64.encode_exn in
  let address = Octra_core.Crypto.Address.address_from_pubkey public and chain_id = "owner-test" in
  let enrollment = Yojson.Safe.to_string (`Assoc [
    "consensus_pubkey", `String public; "head_epoch", `String "10"; "catchup_head_epoch", `String "10";
    "state_root", `String (String.make 64 'a'); "config_hash", `String (String.make 64 'b');
    "chain_id", `String chain_id]) in
  let module T = Octra_core.Reward_time in
  let module B = Octra_consensus.C_types in
  let validators = B.make_weighted_validator_set [B.{address; pubkey = Base64.decode_exn public}, Z.one] |> Result.get_ok in
  let clock = T.schedule ~chain_id ~origin_ms:Z.zero ~window_ms:(Z.of_int 60000)
    ~grace_ms:(Z.of_int 120000) ~skew_ms:(Z.of_int 2000) ~windows:4 |> Result.get_ok in
  let state = T.create clock ~period:0L ~first:0 ~opening:(String.make 64 'a') ~validators |> Result.get_ok in
  let closing = Octra_core.Reward_close.prepare ~state ~votes:[] ~key ~address ~now_ms:(Z.of_int 182000)
    |> Result.get_ok |> Option.get in
  let sign nonce message =
    let draft = {tx with from = address; to_ = address; nonce; message = Some message; public_key = Some public} in
    Octra_core.Tx_signature.sign (Network chain_id) {draft with ou = Tx.ou_cost draft} (Base64.encode_exn (E.priv_to_octets key)) in
  let reward nonce = sign nonce closing and pulse nonce = sign nonce enrollment in
  let old = if reward_first then W.Reward (reward 1) else W.Enrollment (7L, pulse 1) in
  let save, restore = W.journal ~directory ~chain_id ~address in
  run (save (Some old));
  let confirmed = ref 0 and held = ref (Some "other transaction") and sent = ref [] and issued = ref [] in
  let warnings = ref [] and inbox = W.{open_ = true; next = None} in
  let available ~nonce ~hash = nonce = !confirmed + 1 && (!held = None || !held = hash) in
  let publish item =
    let open Lwt.Syntax in
    let+ saved = restore () in
    require "delivery preceded durable ownership" (saved = Ok (Some item));
    sent := item :: !sent; Ok () in
  let control : W.control = {available; rewards = true;
    sign = (fun request ~nonce -> issued := "pulse" :: !issued; Ok (Some (sign nonce request.message)));
    check = (fun bond _ ->
      require "restored bond generation differs" (bond = 7L); Eligible);
    post = (fun ~current bond tx -> require "post after stop" (current ()); publish (W.Enrollment (bond, tx)))} in
  let pool = Octra_node_runtime.Reward_pool.{authority = None; context = {clock; validators}; time = state;
    epoch = 11L; work = (fun _ -> Ok validators); root = None} in
  if reward_first then begin
    let control = {control with available = (fun ~nonce:_ ~hash:_ -> true)} in
    let status ?(pool = pool) ?(confirmed = Some 0) ?(gate = control) item =
      W.classify gate (Open pool) confirmed item in
    let item = W.Reward (reward 1) and enrollment = W.Enrollment (7L, pulse 1) in
    let signing = fun ~chain_id ~epoch -> Octra_core.Tx_signature.assigned None ~chain_id ~epoch |> Result.get_ok in
    let later = T.create clock ~period:1L ~first:0 ~opening:(String.make 64 'a') ~validators |> Result.get_ok in
    let after nonce item = W.classify ~signing control (Open {pool with time = later}) (Some nonce) item in
    require "old closing duty remained current" (after 0 item = Ok A.Expired && after 1 item = Ok A.Consumed);
    let raw_key = Base64.encode_exn (E.priv_to_octets key) in
    let low = Octra_core.Tx_signature.sign (Network chain_id) {(reward 1) with ou = Z.zero} raw_key in
    require "invalid saved fee released duty" (Result.is_error (after 1 (W.Reward low)));
    let other = Octra_core.Tx_signature.sign (Network "other-test") (reward 1) raw_key in
    require "other network released duty" (Result.is_error (after 1 (W.Reward other)));
    require "missing account released journal" (status ~confirmed:None item = Ok A.Occupied);
    require "future nonce released journal" (status (W.Reward (reward 3)) = Ok A.Occupied);
    require "consumed nonce retained journal" (status ~confirmed:(Some 2) item = Ok A.Consumed);
    let gate = {control with check = (fun _ _ -> Expired)} in
    require "local policy cleared fresh enrollment" (status ~gate enrollment = Ok A.Occupied);
    require "future reference cleared enrollment" (status ~pool:{pool with epoch = 10L} enrollment = Ok A.Occupied);
    require "last delivery height lost" (status ~pool:{pool with epoch = 13L} enrollment = Ok A.Current);
    require "past delivery height kept enrollment" (status ~gate ~pool:{pool with epoch = 14L} enrollment = Ok A.Expired);
    let signature = T.sign_clock state ~key ~now_ms:(Z.of_int 182000) ~through:1 |> Result.get_ok in
    let closed, _ = T.close_clocks state ~through:1 ~reward_hash:(String.make 64 'a')
      [T.{through = 1; signature}] |> Result.get_ok in
    require "closed clock remained eligible" (status ~pool:{pool with time = closed} item = Ok A.Expired);
    let next = T.create clock ~period:1L ~first:0 ~opening:(String.make 64 'a') ~validators |> Result.get_ok in
    require "past period remained eligible" (status ~pool:{pool with time = next} item = Ok A.Expired);
    let future = Octra_core.Reward_close.prepare ~state:next ~votes:[] ~key ~address
      ~now_ms:(Z.of_int 422000) |> Result.get_ok |> Option.get in
    require "future clock was discarded" (status (W.Reward (sign 1 future)) = Ok A.Occupied);
    require "invalid reward treated as expiry" (Result.is_error (status (W.Reward (sign 1 "{}"))));
    require "untagged enrollment treated as reward" (Result.is_error (status (W.Reward (pulse 1))));
    require "invalid close signature treated as expiry"
      (Result.is_error (status (W.Reward (sign 1 (Octra_core.Reward_close.encode
        {period = 0L; through = 1; signature = String.make 64 'x'})))));
    let mark = Octra_core.Reward_ready.prepare ~state ~key ~address ~now_ms:(Z.of_int 30000)
      ~head:{height = 10L; root = String.make 64 'b'} |> Result.get_ok |> Option.get |> sign 1 in
    require "corrupt assignment treated as wait" (status ~pool:{pool with work = (fun _ -> Error "bad assignment")}
      (W.Reward mark) = Error "bad assignment")
  end;
  let deliver = W.deliver ~signing:(fun () -> Some (Network chain_id)) inbox control (fun tx -> publish (W.Reward tx)) in
  let wrong = match old with
    | W.Reward tx -> W.Reward {tx with signature = ""}
    | W.Enrollment (bond, tx) -> W.Enrollment (bond, {tx with signature = ""}) in
  run (save (Some wrong));
  require "invalid signature restored" (Result.is_error (run (restore ())));
  held := None;
  require "invalid historical signature reached delivery" (Result.is_error (run (deliver wrong)) && !sent = []);
  held := Some "other transaction"; run (save (Some old));
  let restoring, finish = Lwt.task () and never, _ = Lwt.task () in
  let load () = Lwt.return (W.select inbox control ~height:11L ~nonce:(!confirmed + 1) (fun () ->
    issued := "reward" :: !issued; Ok (Some (reward (!confirmed + 1))))) in
  let occupy_after_check = ref false in
  let status item =
    let result = W.classify control (Open pool) (Some !confirmed) item |> Result.get_ok in
    if !occupy_after_check && result = A.Current then begin
      occupy_after_check := false; held := Some "other transaction"
    end;
    Lwt.return result in
  let actor = A.create {load; restore = (fun () -> Lwt.bind (Lwt.protected restoring) restore); save; status;
    send = deliver; wait = (fun _ -> Lwt.protected never);
    warn = (fun s -> warnings := s :: !warnings)} in
  let owner : W.t = {actor; inbox; owner = Octra_core.Store_lock.acquire directory; stopping = None} in
  let request = W.{height = 11L; bond = 7L; root = String.make 64 'a'; proposal = None; message = enrollment} in
  let tick () = ignore (W.wake owner); run (pump 6) in
  if reward_first then for _ = 1 to 12 do require "owner refused intent" (W.offer owner request) done;
  tick (); require "signed while restore unresolved" (!issued = [] && !sent = []);
  Lwt.wakeup_later finish (); run (pump 6);
  for _ = 1 to 16 do tick () done;
  require "busy nonce spent recovery or caused a second signature"
    (!issued = [] && !sent = [] && !warnings = [] && A.running actor && run (restore ()) = Ok (Some old));
  held := None; occupy_after_check := true; tick ();
  require "nonce occupied between check and send" (!issued = [] && !sent = [] && !warnings = []);
  held := None; tick ();
  require "owner skipped restored bytes" (!sent = [old] && !issued = []);
  confirmed := 1; tick ();
  require "spent nonce retained" (run (restore ()) = Ok None);
  held := Some "other transaction";
  for _ = 1 to 12 do tick () done;
  require "signed behind occupied next nonce" (!issued = [] && !warnings = []);
  held := None; tick ();
  let next, name = if reward_first then W.Enrollment (7L, pulse 2), "pulse" else W.Reward (reward 2), "reward" in
  require "wallet signed both intents or changed nonce" (!issued = [name] && !sent = [next; old]);
  let hash = match next with W.Reward tx | W.Enrollment (_, tx) -> Tx.hash tx in
  held := Some hash; tick ();
  require "own staged hash was treated as a competitor" (!issued = [name] && !sent = [next; next; old]);
  let count = !sent in
  run (W.shutdown owner); run (W.shutdown owner);
  require "stopped owner accepted intent" (not (W.offer owner request) && not (W.wake owner));
  ignore (run (deliver next));
  require "stop lost outbox or delivered late" (!sent = count && run (restore ()) = Ok (Some next)))

let mode_pulse signing nonce height =
  let public = Option.get tx.public_key in
  let height = `String (Int64.to_string height) in
  let message = Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String public;
    "head_epoch", height; "catchup_head_epoch", height; "state_root", `String (String.make 64 'a');
    "config_hash", `String (String.make 64 'b'); "chain_id", `String "wallet-test"]) in
  let draft = {tx with nonce; message = Some message} in
  Octra_core.Tx_signature.sign signing {draft with ou = Tx.ou_cost draft} (Base64.encode_exn (String.make 32 'b'))

let read_mode directory epoch confirmed expected =
  let module O = Octra_node_runtime.Ready_sender in
  let module T = Octra_core.Reward_time in
  let module C = Octra_consensus.C_types in
  let chain_id = "wallet-test" and head = Int64.pred epoch in
  let public = Option.get tx.public_key in
  let validators = C.make_weighted_validator_set [C.{address = tx.from; pubkey = Base64.decode_exn public}, Z.one]
    |> Result.get_ok in
  let clock = T.schedule ~chain_id ~origin_ms:Z.zero ~window_ms:(Z.of_int 60000)
    ~grace_ms:(Z.of_int 120000) ~skew_ms:(Z.of_int 2000) ~windows:4 |> Result.get_ok in
  let signing = fun ~chain_id ~epoch -> Octra_core.Tx_signature.assigned None ~chain_id ~epoch |> Result.get_ok in
  let active = signing ~chain_id ~epoch in
  let checked = ref [] and posts = ref [] and signs = ref 0 and warnings = ref [] in
  let slot = ref true and inbox = O.{open_ = true; next = None} in
  let save, restore = O.journal ~directory ~chain_id ~address:tx.from in
  let bytes () = In_channel.with_open_bin (Filename.concat directory "reward_outbox.json") In_channel.input_all in
  let before = bytes () in
  let lookups = ref 0 in
  let lookup ~automatic:_ ~address:_ ~pubkey:_ = incr lookups; Ok (Some 7L) in
  let parent = Octra_node_runtime.Reward_pool.Unopened ({clock; validators}, epoch, lookup) in
  let control : O.control = {rewards = false; available = (fun ~nonce:_ ~hash:_ -> !slot);
    sign = (fun _ ~nonce -> incr signs; Ok (Some (mode_pulse active nonce head)));
    check = (fun _ _ -> Eligible); post = (fun ~current bond item ->
      let open Lwt.Syntax in
      let+ saved = restore () in
      require "wallet posted without ownership" (current () && saved = Ok (Some (O.Enrollment (bond, item))));
      posts := item :: !posts; Ok ())} in
  let status item =
    let found = O.classify ~signing control parent (Some confirmed) item |> Result.get_ok in
    checked := found :: !checked; Lwt.return found in
  let actor = A.create {restore; save; status;
    load = (fun () -> Lwt.return (O.select inbox control ~height:epoch ~nonce:(confirmed + 1) (fun () -> Ok None)));
    send = O.deliver ~signing:(fun () -> Some active) inbox control (fun _ -> failwith "wrong duty route");
    wait = (fun _ -> fst (Lwt.task ())); warn = (fun why -> warnings := why :: !warnings)} in
  let tick () = ignore (A.wake actor); run (pump 8) in
  Fun.protect ~finally:(fun () -> run (A.shutdown actor)) (fun () ->
    run (pump 8);
    let require_held () = require "wallet changed held bytes" (bytes () = before && !signs = 0) in
    match expected with
    | "refused" -> require_held (); require "invalid saved domain not isolated"
        (not (A.running actor) && !checked = [] && !posts = [] && !warnings <> [])
    | "current" | "waiting" ->
      require_held ();
      let status = if expected = "current" then A.Current else A.Occupied in
      require "wallet did not retain requested mode" (A.running actor && !checked = [status] && !warnings = []);
      let pulse = match run (restore ()) with Ok (Some (O.Enrollment (_, pulse))) -> pulse | _ -> failwith "missing pulse" in
      require "wallet posted a different mode" (!posts = (if expected = "current" then [pulse] else []))
    | "spent" | "expired" ->
      let status = if expected = "spent" then A.Consumed else A.Expired in
      require "wallet did not release saved domain" (A.running actor && !checked = [status] && !warnings = []
        && !signs = 0 && !posts = [] && !lookups = 0 && run (restore ()) = Ok None);
      let pulse = mode_pulse active (confirmed + 1) head in
      inbox.next <- Some {height = epoch; bond = 7L; root = String.make 64 'a'; proposal = None; message = Option.get pulse.message};
      slot := false; tick (); require "wallet signed behind occupied slot" (!signs = 0 && !posts = []);
      slot := true; tick ();
      require "wallet failed next signed duty" (!signs = 1 && !posts = [pulse]
        && run (restore ()) = Ok (Some (O.Enrollment (7L, pulse))))
    | _ -> invalid_arg "unknown wallet result")

let test_mode_restart () = Test_workspace.with_dir "mode-restart" (fun directory ->
  let module O = Octra_node_runtime.Ready_sender in
  let chain_id = "wallet-test" and exe = Unix.realpath Sys.executable_name in
  let save, _ = O.journal ~directory ~chain_id ~address:tx.from in
  let active = mode_pulse (Network chain_id) 1 10L in
  let prior = Tx.sign_with_privkey active (Base64.encode_exn (String.make 32 'b')) in
  let foreign = mode_pulse (Network "other-test") 1 10L in
  let future = mode_pulse (Network chain_id) 1 11L and aged = mode_pulse (Network chain_id) 1 8L in
  List.iter (fun (item, epoch, nonce, expected) ->
    run (save (Some (O.Enrollment (7L, item))));
    let args = [|exe; "--read-mode"; directory; string_of_int epoch; string_of_int nonce; expected|] in
    require "wallet mode restart failed" (run (Lwt_process.exec (exe, args)) = Unix.WEXITED 0))
    [prior, 11, 0, "refused"; prior, 12, 0, "refused"; prior, 13, 0, "refused"; prior, 12, 1, "refused";
     active, 11, 0, "current"; aged, 12, 0, "expired"; aged, 13, 0, "expired"; active, 12, 1, "spent";
     future, 11, 0, "waiting"; active, 12, 0, "current"; active, 13, 1, "spent"; active, 14, 0, "expired";
     foreign, 12, 1, "refused"; {prior with timestamp = 31.}, 12, 0, "refused"])

let test_cold_status () = Test_workspace.with_dir "cold-status" (fun dir ->
  let module S = Octra_core.Store_irmin in
  let store = run (S.open_store (Filename.concat dir "store")) in
  Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
    let status = Octra_node_runtime.Ready_sender.status_using ~store
      ~profile:(fun ~epoch:_ -> None) ~head:(fun () -> None) in
    for _ = 1 to 12 do require "cold head spent retry budget" (run (status tx) = A.Occupied) done))

let () = match Array.to_list Sys.argv with
  | [_; "--read-mode"; directory; epoch; nonce; expected] ->
    read_mode directory (Int64.of_string epoch) (int_of_string nonce) expected
  | [_; "--read-saved"; directory] -> read_saved directory
  | [_; "--read-later"; directory] -> read_later directory
  | [_] ->
    test_cold_status (); test_machine (); test_delivery (); test_cancel (); test_retry (); test_saved_error ();
    test_wallet_view (); test_wallet_owner true; test_wallet_owner false; test_write_restart (); test_mode_restart ();
    List.iter test_write_retry [false; true];
    List.iter test_read_retry [A.Restore; A.Load; A.Check tx]; test_delayed_stop ();
    print_endline "event = test name = ready_actor status = passed"
  | _ -> invalid_arg "unexpected wallet test arguments"