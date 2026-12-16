(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module W = Octra_core.Reward_ready
module S = Octra_core.Store_irmin
module L = Octra_core.Ledger
module Tx = Octra_core.Transaction
module E = Mirage_crypto_ec.Ed25519

let run = Lwt_main.run
let ok = function Ok item -> item | Error reason -> failwith reason
let require reason passed = if not passed then failwith reason

let check ~context ~key ~config ~signed ~other ~apply ~pool_runtime dir base previous bond =
  let module N = Octra_node_runtime in
  let module O = N.Ready_sender in
  let module Q = Octra_core.Tx_staging in
  let module C = Octra_consensus.C_types in
  let module H = Octra_core.Head_manifest in
  let module P = N.Set_post in
  let chain = Octra_core.Reward_time.chain_id context.W.clock in
  let pubkey = E.pub_of_priv key |> E.pub_to_octets |> Base64.encode_exn in
  let wallet = Octra_core.Crypto.Address.address_from_pubkey pubkey in
  let path = Filename.concat dir "pulse-parent-store" in
  let expected_commit = Option.get (run (S.get_commit_hash base)) in
  run (S.create_compact_store base ~expected_commit ~target:path) |> ok |> ignore;
  let store = run (S.open_store path) in
  Fun.protect ~finally:(fun () -> Q.clear (); run (S.close store)) (fun () ->
    let tip () = Option.get (run (S.Store.Head.find store.S.store)) in
    let fork = tip () in
    let block (previous : C.parent_commit) txs =
      let height = Int64.to_int (Int64.succ previous.certificate.epoch_id) in
      let parent : C.parent_commit = apply store previous (Tx.consensus_order txs) in
      let root = run (S.state_hash store) in
      let proposal = N.Text.raw_to_hex parent.certificate.proposal_id in
      run (S.tag_epoch store height);
      let head = H.{schema_version = 3; generation = height; epoch_id = height; state_root = root;
        ledger_state_root = Some root; irmin_commit = run (S.get_commit_hash store); txid_hi = parent.certificate.header.txid_hi;
        txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = proposal; ts = 0.;
        quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None} in
      let snapshot = run (N.Status_read_rpc.load_validator_enrollment ~store ~head:(Some head) ~validator_address:wallet
        ~chain_id:chain ~config_hash:config ~automatic:true) |> ok in
      require "parent case lost the funded wallet" ((Option.get snapshot.entry).bonded_epoch = 12L
        && (L.find (L.create store) wallet).nonce = 1 && run (S.get_meta store W.meta_key) = Some W.unopened);
      parent, (tip (), head, {snapshot with head_proposal_id = Some proposal}) in
    let ca, a = block previous [bond] in
    let ca13, a13 = block ca [] in
    let ca14, a14 = block ca13 [] in
    let _, a15 = block ca14 [] in
    run (S.Store.Head.set store.store fork);
    let cb, b = block previous [bond; other] in
    let _, b13 = block cb [] in
    let _, ha, sa = a and _, hb, sb = b in
    require "competing parents did not change root and proposal" (ha.epoch_id = hb.epoch_id && ha.state_root <> hb.state_root
      && sa.head_proposal_id <> sb.head_proposal_id);
    let without_certificate (commit, head, (s : N.Status_read_rpc.enrollment_snapshot)) =
      commit, head, {s with head_proposal_id = None} in
    let without_history (commit, head, (s : N.Status_read_rpc.enrollment_snapshot)) =
      commit, head, {s with recent = []} in
    let current = ref a in
    let install ((commit, head, _) as point) =
      L.run_s (S.Store.Head.set store.store commit); L.run_s (S.tag_epoch store head.H.epoch_id);
      require "selected parent root differs" (L.run_s (S.state_hash store) = head.state_root);
      current := point in
    let head () = let _, h, _ = !current in Some h in
    let request (s : N.Status_read_rpc.enrollment_snapshot) =
      let message = Yojson.Safe.to_string (`Assoc ["consensus_pubkey", `String pubkey; "head_epoch", `String "12";
        "catchup_head_epoch", `String "12"; "chain_id", `String chain; "config_hash", `String config;
        "state_root", `String s.state_root; "head_proposal_id", `String (Option.get s.head_proposal_id)]) in
      O.{height = 13L; bond = 12L; root = s.state_root; proposal = s.head_proposal_id; message} in
    let ra = request sa and rb = request sb in
    let pulse = signed ra.message in
    let raw_key = Base64.encode_exn (E.priv_to_octets key) in
    let eligible (_, h, (s : N.Status_read_rpc.enrollment_snapshot)) bond tx =
      N.Set_control.eligible ~pulse:true ~marks:false ~mode:Octra_core.Rule_graph.Active
        ~head:(Int64.of_int h.H.epoch_id) ~bonded_epoch:bond ~snapshot:(Ok s) tx in
    let old = Option.get sa.head_proposal_id in
    let _, _, last = a14 in
    require "last delivery height lacks committed parent evidence" (List.assoc_opt 12L last.recent = Some old);
    List.iter (fun (point, expected, why) -> require why (eligible point 12L pulse = expected))
      [a, P.Eligible, "current pulse refused"; b, P.Replaced, "replacement parent accepted";
       without_certificate a, P.Paused, "missing certificate did not pause";
       without_certificate b, P.Paused, "uncertified replacement treated as known";
       a13, P.Eligible, "committed older pulse refused"; a14, P.Eligible, "last delivery height refused";
       without_history a14, P.Paused, "missing history did not pause"; b13, P.Replaced, "replaced historical pulse accepted";
       a15, P.Expired, "past-window pulse accepted"];
    List.iter (fun s -> require "partially replaced parent accepted"
      (eligible b 12L (signed (request s).message) = P.Replaced))
      [{sb with state_root = sa.state_root}; {sb with head_proposal_id = sa.head_proposal_id}];
    let profile = O.fixed context in
    let wait why f =
      let rec tick () = if f () then Lwt.return_unit else Lwt.bind (Lwt_unix.sleep 0.001) tick in
      try run (Lwt_unix.with_timeout 2. tick) with Lwt_unix.Timeout -> failwith why in
    let trial ?disposition ?sleep ?(writes = 0) name ~start ~restore ~action =
      install start; Q.clear ();
      let directory = Filename.concat dir name in Unix.mkdir directory 0o700;
      let box = Filename.concat directory "reward_sender" in Unix.mkdir box 0o700;
      let save, read = O.journal ~directory:box ~chain_id:chain ~address:wallet in
      let item = O.Enrollment (12L, pulse) in
      if restore then run (save (Some item));
      let bytes () = In_channel.with_open_bin (Filename.concat box "reward_outbox.json") In_channel.input_all in
      let original = if restore then Some (bytes ()) else None in
      let signatures = ref [] and sent = ref [] and attempts = ref 0 and checked = ref 0 and slots = ref 0 in
      let available = ref restore and change = ref None and warnings = ref [] in
      let seen = ref 0 and broadcasts = ref 0 in
      let relay = N.Set_delivery.Relay.create ~broadcast:(fun _ -> incr broadcasts; Lwt.return_unit)
        ~post:(fun tx -> sent := tx :: !sent; Lwt.return_ok ()) ~warn:(fun why -> warnings := why :: !warnings) () in
      let control : O.control = {rewards = false;
        available = (fun ~nonce ~hash:_ -> incr slots; nonce = 2 && !available);
        sign = (fun r ~nonce ->
          let draft = {pulse with nonce; message = Some r.message; signature = ""} in
          if eligible !current r.bond draft <> P.Eligible then Ok None else
          let tx = N.Set_delivery.sign ~timed:true ~at:None ~signing:(Network chain) ~key:raw_key draft |> ok in
          signatures := tx :: !signatures; Ok (Some tx));
        check = (fun bond tx -> incr checked; eligible !current bond tx);
        post = (fun ~current:slot bond tx ->
          incr attempts;
          if not (slot ()) || eligible !current bond tx <> P.Eligible then Lwt.return_ok () else
          let _, h, _ = !current in
          let pinned () =
            Option.iter (fun f -> if f tx then change := None) !change;
            slot () && head () = Some h && eligible !current bond tx = P.Eligible in
          let pool () = L.run_s (N.Reward_pool.read_state ~store ~head ~chain_id:chain h) in
          let runtime : N.Node_rest_facade.runtime = {(pool_runtime pool) with
            duty = (fun () -> Ok {cfg = Octra_core.Set_fold.participating; point = Some (Int64.of_int h.epoch_id, Octra_core.Rule_graph.Active); marks = false})} in
          Lwt.map (function Ok () | Error (P.Wait _) -> Ok () | Error _ -> Error "parent pulse relay failed")
            (N.Set_delivery.Relay.retry ~current:pinned ~bft_mode:true runtime (L.create store) relay tx))} in
      let owner = O.launch_with ?wait:sleep N.Reward_pool.missing_parent ~control ~profile ~chain_id:chain
        ~store ~head:(fun () -> incr seen; head ())
        ~address:wallet ~key ~directory ~now_ms:(fun () -> failwith "unopened clock read")
        ~send:(fun _ -> failwith "enrollment used paid sender") ~warn:(fun why -> warnings := why :: !warnings) in
      Fun.protect ~finally:(fun () -> run (O.shutdown owner); run (N.Set_delivery.Relay.shutdown relay)) (fun () ->
        action owner available change slots seen checked attempts signatures sent;
        Option.iter (fun expected ->
          let status = run (O.status_item ~profile ~store ~head control item) in
          require (name ^ " actor disposition differs") (status = expected);
          if expected = N.Ready_actor.Expired then
            wait "expired enrollment not cleared" (fun () -> L.run_s (read ()) = Ok None)) disposition;
        let warned = List.length !warnings = writes
          && List.for_all (String.starts_with ~prefix:"Sys_error(") !warnings in
        require "parent case actor or transport differs" (warned && !broadcasts = List.length !sent);
        match run (read ()), original with
        | Ok (Some held), Some expected -> require "retained outbox bytes changed" (held = item && bytes () = expected)
        | Ok _, _ -> () | Error why, _ -> failwith why);
      run (read ()) in
    let fresh name changed replacement =
      let result = trial name ~start:a ~restore:false ~action:(fun owner available _ slots seen _ _ signs sends ->
        require "fresh offer failed" (O.offer owner ra);
        wait "fresh request did not reach occupied nonce" (fun () -> !slots > 0);
        install changed; available := true;
        let before = !seen in ignore (O.wake owner);
        wait "fresh request not read against replacement" (fun () -> !seen >= before + 3);
        require "fresh replaced request was signed or sent" (!signs = [] && !sends = []);
        let point, request = replacement in install point;
        require "committed fresh offer failed" (O.offer owner request);
        wait "committed fresh pulse not delivered" (fun () -> !sends <> []);
        require "wallet signed more than the committed request" (match !signs, !sends with
          | [tx], [sent] -> tx = sent && tx.message = Some request.message && Q.find_by_hash (Tx.hash tx) = Some tx
          | _ -> false)) in
      require "fresh outbox not saved" (match result with Ok (Some (O.Enrollment (12L, _))) -> true | _ -> false) in
    let pause = ref None in
    let sleep seconds = if seconds = 5. then Lwt_unix.sleep seconds else
      let job, finish = Lwt.task () in pause := Some (seconds, job, finish); job in
    let saved = trial ~sleep ~writes:20 "write-retry" ~start:a ~restore:false
      ~action:(fun owner available _ _ _ _ attempts signs sends ->
        let path = Filename.concat dir "write-retry/reward_sender/reward_outbox.json" in
        let staged = path ^ ".staged" in
        Unix.mkdir staged 0o700;
        available := true;
        require "wallet refused initial offer" (O.offer owner ra);
        wait "wallet did not sign offer" (fun () -> !signs <> []);
        let tx = List.hd !signs in
        for i = 1 to 20 do
          wait "wallet stopped retrying storage" (fun () -> Option.fold ~none:false
            ~some:(fun (_, job, _) -> Lwt.is_sleeping job) !pause);
          let seconds, _, finish = Option.get !pause in
          require "wallet storage delay differs" (seconds = (match i with 1 -> 3. | 2 -> 6. | 3 -> 12. | _ -> 24.));
          require "wallet posted before saving" (!attempts = 0 && !sends = [] && !signs = [tx]
            && not (Sys.file_exists path) && Q.find_by_hash (Tx.hash tx) = None);
          if i = 20 then Unix.rmdir staged;
          pause := None; Lwt.wakeup_later finish ()
        done;
        wait "saved pulse was not delivered" (fun () -> !sends <> []);
        require "storage retry changed signed transaction" (!signs = [tx] && !sends = [tx]
          && !attempts = 1 && Q.find_by_hash (Tx.hash tx) = Some tx)) in
    require "storage retry lost enrollment" (saved = Ok (Some (O.Enrollment (12L, pulse))));
    fresh "fresh-replaced" b (b, rb);
    fresh "fresh-unavailable" (without_certificate a) (a, ra);
    let restored name point expected =
      let disposition = match expected with P.Eligible -> N.Ready_actor.Current | Paused -> Occupied
        | Expired | Replaced -> Expired in
      let result = trial ~disposition name ~start:point ~restore:true ~action:(fun _ _ _ _ _ checked attempts signs sends ->
        wait "restored transaction not classified" (fun () -> !checked > 0);
        if expected = P.Eligible then wait "committed outbox not delivered" (fun () -> !sends <> []);
        require "unexpected restored side effect" (!signs = [] && !attempts = (if expected = P.Eligible then 1 else 0)
          && !sends = (if expected = P.Eligible then [pulse] else [])
          && Q.find_by_hash (Tx.hash pulse) = (if expected = P.Eligible then Some pulse else None))) in
      require (name ^ " outbox disposition differs")
        (result = Ok (if expected = P.Replaced then None else Some (O.Enrollment (12L, pulse)))) in
    restored "saved-no-certificate" (without_certificate a) P.Paused;
    restored "saved-no-history" (without_history a14) P.Paused;
    restored "saved-window-edge" a14 P.Eligible;
    let resumed = trial "saved-resume" ~start:(without_certificate a) ~restore:true
      ~action:(fun owner _ _ _ _ checked attempts signs sends ->
        wait "missing certificate not inspected" (fun () -> !checked > 0);
        require "missing certificate reached relay" (!attempts = 0 && !sends = []);
        install a; ignore (O.wake owner);
        wait "restored certificate did not release saved pulse" (fun () -> !sends <> []);
        require "recovery replaced the saved signature" (!signs = [] && !sends = [pulse])) in
    require "resumed outbox not retained" (resumed = Ok (Some (O.Enrollment (12L, pulse))));
    let race name after_stage changed =
      let result = trial name ~start:a ~restore:false ~action:(fun owner available change _ _ _ attempts signs sends ->
        available := true; change := Some (fun tx ->
          if after_stage && Q.find_by_hash (Tx.hash tx) = None then false else (install changed; true));
        require "late replacement offer failed" (O.offer owner ra);
        wait "late replacement never reached delivery" (fun () -> !attempts > 0 && !change = None);
        require "late replacement escaped to transport" (List.length !signs = 1 && !sends = []
          && Option.is_some (Q.find_by_hash (Tx.hash (List.hd !signs))) = after_stage)) in
      let _, _, s = changed in
      if s.head_proposal_id = None then require "late missing certificate discarded signed pulse"
        (result = Ok (Some (O.Enrollment (12L, pulse)))) in
    race "replaced-before-stage" false b;
    race "replaced-before-relay" true b;
    race "certificate-lost-before-relay" true (without_certificate a);
    restored "saved-earlier-replaced" b13 P.Replaced;
    restored "saved-replaced" b P.Replaced)