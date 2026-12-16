(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Duty_station
module A = N.Set_actor
module Frame = Octra_net.P2p_frame
module D = N.Set_delivery

let check_prior () =
  let module G = Core.Rule_graph in
  let chain_id = "octra-devnet-9871-cluster" in
  let initial = G.create ~chain_id ~root_at:(fun _ -> G.Missing) in
  let plans = List.filter_map Fun.id
    [G.ready_ref_activation initial; G.ready_exec_activation_for_chain chain_id] in
  let graph known = G.create ~chain_id ~root_at:(fun h ->
    match List.find_opt (fun (p : G.activation) -> p.anchor_epoch = h) plans with
    | Some plan when known -> G.Root plan.anchor_state_root | _ -> G.Missing) in
  let check rules h lifecycle mode marks =
    let expected = Option.map (fun mode -> Int64.of_int h, mode) mode in
    expect "historical duty rules differ" (Result.map (fun (read : N.Duty_rules.t) -> read.point, read.marks)
      (N.Duty_rules.read rules ~lifecycle (Some h)) = Ok (expected, marks)) in
  let prior = graph true in
  check prior 1_449_998 true None false;
  check prior 1_449_999 true (Some G.Prior) false;
  check prior 1_571_999 true (Some G.Active) false;
  check prior 1_737_332 true (Some G.Active) true;
  check prior 1_737_332 false None true;
  check (graph false) 1_737_332 true None true

let check_actor rules ~start ~moved ~lost ~grouped =
  let epoch = ref start and head = ref (Some (start - 1)) and bonded = ref false in
  let read = ref None and sent = ref [] in
  let actor = A.create ~batch:(N.Duty_rules.for_epoch rules ~head:(fun () -> !head)) A.{
    sample = (fun () -> {epoch = Int64.of_int !epoch; active = true; bonded = Ok !bonded});
    read = (fun ~epoch:_ -> match !read with Some pending -> pending
      | None -> Lwt.return_ok F.{marked = []; pulse = None});
    peers = (fun () -> 1); warn = (fun _ _ -> ());
    send = (fun ~epoch:_ action -> sent := action :: !sent; Lwt.return_ok ())} in
  Fun.protect ~finally:(fun () -> run (A.shutdown actor)) (fun () ->
    let count () = (run (A.stats actor)).appeals in
    List.iter (fun at -> let p = proof at in
      ignore (A.notify actor ~epoch:(Int64.of_int start) (Some (p.vote, p.commit)))) [38L; 39L];
    expect "votes unavailable before opening" (count () = 2);
    bonded := true;
    let wake () = ignore (A.wake actor ~head:(!epoch - 1)) in
    if moved || lost then begin
      let pending, finish = Lwt.wait () in
      read := Some pending;
      wake ();
      run (Lwt.pause ());
      if moved then incr epoch;
      head := (if lost then None else Some (!epoch - 1));
      Lwt.wakeup finish (Ok F.{marked = [38L; 39L]; pulse = None});
      expect "obsolete receipt consumed pending votes" (count () = 2 && !sent = []);
      read := None;
      head := Some (!epoch - 1)
    end;
    wake ();
    ignore (count ());
    expect "vote format differs from assigned height" (match !sent, grouped with
      | [A.Appeal p], false -> p.vote.epoch_id = 38L
      | [A.Appeals ps], true -> List.map (fun (p : F.proof) -> p.vote.epoch_id) ps = [38L; 39L]
      | _ -> false))

let sender site fd =
  let open Lwt.Syntax in
  let sent = ref [] in
  site.tip := None;
  let height () = Option.map (fun h -> h.Core.Head_manifest.epoch_id) !(site.tip) in
  let actor = A.create ~batch:(N.Duty_rules.for_epoch site.rules ~head:height) A.{
    sample = (fun () -> {epoch = 49L; active = true; bonded = Ok true});
    read = D.receipt_at ~store:site.store ~head:(fun () -> !(site.tip)) ~address:member.address;
    peers = (fun () -> 1); warn = (fun _ _ -> ());
    send = (fun ~epoch action -> match action with
      | A.Pulse | A.Appeal _ -> Lwt.return_error (A.Send, "grouped marks required")
      | A.Appeals proofs ->
        let* fields = D.mark_fields_at ~store:site.store ~head:(fun () -> !(site.tip)) ~epoch
          ~state_root:site.original.state_root ~chain_id ~address:member.address proofs in
        let tx = sign site (ok fields) in
        let* result = D.retry ~bft_mode:true site.runtime site.ledger tx ~deliver:(fun frame _ ->
          let+ () = Frame.write_frame fd frame in Ok ()) in
        match result with
        | Error _ -> Lwt.return_error (A.Send, "mark send failed")
        | Ok () -> sent := tx :: !sent; Lwt.return_ok ())} in
  Fun.protect ~finally:(fun () -> run (A.shutdown actor)) (fun () ->
    let pending () = (run (A.stats actor)).appeals in
    let reads = ref 0 in
    let changing () = incr reads; Some (if !reads = 1 then site.original
      else {site.original with generation = site.original.generation + 1}) in
    expect "replaced head certified marks" (run (D.receipt_at ~store:site.store ~head:changing
      ~address:member.address ~epoch:49L) = Error "committed validator duty head changed");
    List.iter (fun (p : F.proof) -> if p.vote.epoch_id >= 43L then
      expect "actor refused vote" (A.notify actor ~epoch:49L (Some (p.vote, p.commit)) = A.Accepted)) proofs;
    expect "unavailable parent consumed votes" (pending () = 2 && !sent = [] && Pool.staging_size () = 0);
    site.tip := Some site.original;
    expect "wake refused" (A.wake actor ~head:48 = A.Accepted);
    expect "actor did not deliver both saved votes" (pending () = 2 && List.length !sent = 1);
    let tx = List.hd !sent in
    expect "sender did not retain identical bytes" (Pool.find_by_hash (T.hash tx) = Some tx))

let receive site fd build limits =
  let frame = run (Frame.read_frame ~timeout_s:8. fd) in
  expect "wrong relay message" (frame.Frame.msg_type = Frame.msg_tx_gossip);
  let count = ref 0 in
  let io = N.P2p_tx_handler.{payload = frame.payload; peer_id = "duty-link"; timed = (fun () -> false);
    signing = site.runtime.signing; guard = Octra_net.P2p_tx_gossip_guard.create ();
    has_tx = (fun hash -> Option.is_some (Pool.find_by_hash hash)); find_tx = Pool.find_by_hash;
    sender_pk = (fun tx -> Option.bind (L.find_opt site.ledger tx.T.from) (fun a -> a.public_key));
    find_account = L.find_opt site.ledger; send_payload = ignore; send_batch = ignore;
    add_tx = R.stage_tx ~relay:false ~bft_mode:true site.runtime site.ledger;
    broadcast_payload = (fun _ -> incr count); report_bad_peer = (fun _ -> failwith "duty peer refused");
    close_peer = (fun () -> failwith "duty peer closed"); now = (fun () -> 1000.); max_drift = 300.} in
  run (N.P2p_tx_handler.handle ~duty:(ok (site.runtime.duty ())).point
    ~ingress:site.runtime.check_ingress ~bft_mode:true io);
  let tx = match Pool.all () with
    | [tx] when !count = 1 && tx.from = member.address
        && Core.Tx_signature.verify (Network chain_id) tx (Base64.encode_exn member.public) -> tx
    | _ -> failwith "receiver did not stage signed marks" in
  let claims = match ok (F.evidence_of_message ~marks:true F.participating tx.message) with
    | F.Marks claims -> claims | _ -> failwith "receiver lost grouped evidence" in
  expect "received epochs differ" (List.map (fun (c : F.mark_claim) -> c.epoch) claims = [43L; 44L]);
  let sets = List.map (fun (p : F.proof) -> p.vote.epoch_id, chain_id, p.commit.validator_set) proofs in
  let marked = ok (F.apply_mark_claims F.participating ~chain_id ~epoch:49L ~active:true
    ~address:member.address ~sets claims history) in
  expect "received votes not credited" ((F.receipt ~address:member.address marked).marked = [43L; 44L]);
  let offered = Option.get (propose site build limits) in
  expect "receiver omitted marks" (offered.tx_hashes = [T.hash tx] &&
    offered.header.tx_list_hash = N.Consensus_proposal.tx_list_hash offered.tx_hashes);
  Pool.clear ();
  let vote = (List.hd proofs).vote in
  let early = sign site ["duty_marks", `String (F.encode_marks [F.{epoch = vote.epoch_id; signature = vote.signature}])] in
  let admit runtime = R.add_tx_to_staging ~relay:false ~bft_mode:true runtime site.ledger early in
  let other = signed_parent ~state_root:(String.make 32 'e') 48L in
  let foreign = N.Text.raw_to_hex other.certificate.proposal_id in
  let local = N.Text.raw_to_hex site.parent.certificate.proposal_id in
  expect "test parents coincide" (foreign <> local);
  let calls = ref 0 and id = ref foreign and change = ref false in
  let current _ =
    incr calls;
    if !change then site.tip := Some {site.original with generation = site.original.generation + 2};
    Ok !id in
  let alternate = {site.runtime with pin_duty = N.Duty_rules.reference ~head:(fun () -> !(site.tip))
    ~current ~history:(fun _ -> failwith "tip read duty history")} in
  let unchanged () = Pool.staging_size () = 0 && !(site.drops) = [] in
  expect "different committed proposal admitted" (admit alternate = Error "head_proposal_id mismatch" && unchanged ());
  expect "stable parent loaded twice" (admit alternate = Error "head_proposal_id mismatch" && !calls = 1 && unchanged ());
  site.tip := Some {site.original with generation = site.original.generation + 1};
  id := local;
  change := true;
  expect "moved generation admitted a mark" (admit alternate = Error "validator duty head changed" && !calls = 2 && unchanged ());
  change := false;
  expect "new generation retained previous result" (admit alternate = Ok (T.hash early) && !calls = 3);
  expect "stable duplicate refused" (admit alternate = Ok (T.hash early) && !calls = 3);
  let reads = ref 0 in
  let changing = {alternate with reward_state = (fun () ->
    incr reads;
    if !reads = 2 then begin
      site.tip := Some {site.original with generation = site.original.generation + 3};
      id := foreign
    end;
    Ok None)} in
  expect "changed parent acknowledged a duplicate" (admit changing = Error "validator duty head changed"
    && !reads = 2 && Pool.staging_size () = 1 && Option.is_some (Pool.find_by_hash (T.hash early)) && !(site.drops) = []);
  Pool.clear ();
  site.tip := Some {site.original with generation = site.original.generation + 2};
  id := local;
  reads := 0;
  expect "changed parent inserted a mark" (admit changing = Error "validator duty head changed" && !reads = 2 && unchanged ());
  site.tip := Some site.original;
  let recent epoch =
    let pulse = sign ~reference:(proof epoch).commit site [] in
    R.add_tx_to_staging ~relay:false ~bft_mode:true site.runtime site.ledger pulse in
  expect "missing historical reference admitted" (recent 46L = Error "head_proposal_id reference unavailable" && unchanged ());
  expect "certified historical reference refused" (Result.is_ok (recent 47L) && Pool.staging_size () = 1);
  Pool.clear ();
  let submit () = admit site.runtime in
  expect "recent signed mark refused" (submit () = Ok (T.hash early));
  site.tip := None;
  R.expire_duty site.runtime ();
  expect "unavailable head changed staged marks" (Pool.all () = [early] && !(site.drops) = [] && Result.is_error (submit ()));
  site.tip := Some {site.original with epoch_id = 49};
  R.expire_duty site.runtime ();
  expect "expired mark retained" (Pool.staging_size () = 0 && List.map (fun d -> d.Pool.d_hash) !(site.drops) = [T.hash early]);
  expect "expired mark accepted again" (submit () = Error "validator ready head has expired");
  let account = L.find site.ledger member.address in
  expect "staging changed validator funds" (account.nonce = 0 && Z.equal account.balance funds)

let with_socket use =
  let fd = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Fun.protect ~finally:(fun () -> run (Lwt_unix.close fd)) (fun () -> use fd)

let run_link site port build limits = with_socket (fun fd ->
  let addr = Unix.inet_addr_loopback in
  match port with
  | Some port ->
    run (Lwt_unix.connect fd (Unix.ADDR_INET (addr, port)));
    receive site fd build limits
  | None ->
    run (Lwt_unix.bind fd (Unix.ADDR_INET (addr, 0)));
    Lwt_unix.listen fd 1;
    let port = match Lwt_unix.getsockname fd with
      | Unix.ADDR_INET (_, port) -> string_of_int port | _ -> failwith "missing duty port" in
    let exe = Sys.executable_name in
    let child = Lwt_process.open_process_none ~timeout:15. (exe, [|exe; "--duty-link"; port|]) in
    Fun.protect ~finally:(fun () ->
      if child#state = Lwt_process.Running then child#terminate;
      ignore (run child#close)) (fun () ->
      let conn, _ = run (Lwt_unix.with_timeout 8. (fun () -> Lwt_unix.accept fd)) in
      Fun.protect ~finally:(fun () -> run (Lwt_unix.close conn)) (fun () -> sender site conn);
      expect "duty receiver failed" (run child#status = Unix.WEXITED 0)))