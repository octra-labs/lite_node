(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Octra_consensus

let () = Mirage_crypto_rng_unix.use_default ()

let keys = Hashtbl.create 8

let keypair address =
  match Hashtbl.find_opt keys address with
  | Some pair -> pair
  | None ->
    let private_key, public_key = Mirage_crypto_ec.Ed25519.generate () in
    let pair = private_key, Mirage_crypto_ec.Ed25519.pub_to_octets public_key in
    Hashtbl.add keys address pair;
    pair

let public_key address =
  snd (keypair address)

let sign address message =
  Mirage_crypto_ec.Ed25519.sign ~key:(fst (keypair address)) message

let verify address message signature =
  match Mirage_crypto_ec.Ed25519.pub_of_octets (public_key address) with
  | Ok key -> Mirage_crypto_ec.Ed25519.verify ~key ~msg:message signature
  | Error _ -> false

let validators =
  ["val0"; "val1"; "val2"; "val3"]

let validator_set =
  C_engine.make_validator_set
    (List.map
       (fun address ->
         C_types.{ address; pubkey = public_key address })
       validators)

let proposal ?(members = validator_set) chain_id ~epoch_id ~round =
  let proposer =
    (C_engine.leader_of members ~epoch_id ~round).address
  in
  let header =
    C_types.{
      proto_version = C_protocol.version_for_epoch epoch_id;
      chain_id;
      epoch_id;
      prev_state_root = String.make 32 '\x00';
      tx_list_hash = C_engine.tx_list_hash_for_header [];
      receipt_root = C_hash.receipt_root [];
      proposed_state_root =
        Octra_net.Hash_domain.hash
          "test:ready:root"
          (Int64.to_string epoch_id);
      parent_commit_hash = Octra_net.Hash_domain.nil_hash;
      creator_addr = proposer;
      txid_hi = 0L;
      ts = 1.0;
    }
  in
  let unsigned =
    C_types.{
      chain_id;
      epoch_id;
      round;
      valid_round = None;
      header;
      tx_hashes = [];
      parent_commit = None;
      proposer;
      signature = String.make 64 '\x00';
    }
  in
  {
    unsigned with
    signature = sign proposer (C_hash.propose_sign_bytes unsigned);
  }

let swarm ?(address = "val0") chain_id =
  let public_key = public_key address in
  let listen_port, local = if chain_id <> "octra-mainnet" then 0, None else
    let env = function "OCTRA_ADVERTISE_HOST" -> Some "127.0.0.1"
      | "OCTRA_PEERS" -> Some "127.0.0.1:2" | _ -> None in
    1, Some (Lwt_main.run (Octra_net.P2p_advertise.read ~env ~listen_port:1) |> Result.get_ok) in
  Octra_net.P2p_swarm.create ?local
    Octra_net.P2p_swarm.{
      listen_port;
      chain_id;
      node_id = Octra_net.P2p_handshake.node_id_of_pubkey public_key;
      node_addr = address;
      pubkey_raw = public_key;
      consensus_config_hash = String.make 32 '\x00';
      binary_hash = String.make 32 '\x00';
      require_binary_hash = false;
      upgrade_plan = None;
      profile_plan = [];
      allowed_pubkeys = [];
      bootstrap_peers = [];
      max_peers = 0;
      sign_fn = sign address;
      best_epoch_fn = (fun () -> 0L);
      best_root_fn = (fun () -> String.make 32 '\x00');
    }

let driver
    ?(start_height = 1L)
    ?(vote_log = C_vote_log.memory ())
    ?opening_signer ?opening_height
    ?policy
    ?time_for
    ?(members = validator_set)
    ?(address = "val0")
    ?scheduled_validator_set_config
    ?(load_scheduled_validator_set_config = fun () -> Lwt.return_none)
    ?(verify_proposal = fun _ -> Lwt.return C_driver.Proposal_accept)
    ?(make_proposal = fun _ -> Lwt.return_none)
    ?(persist = fun () -> Lwt.return_true)
    chain_id =
  let config =
    C_driver.{
      chain_id;
      my_addr = address;
      sign_fn = sign address;
      verify_fn = verify;
      role_can_vote = (fun () -> true);
      can_vote = (fun () -> true);
      execute_fn = (fun _ -> true);
      verify_proposal;
      verify_parent_commit = (fun ~epoch_id:_ _ -> Ok ());
      on_finalized = (fun ~validator_set:_ _ -> Lwt.return_unit);
      make_proposal;
      before_precommit_broadcast =
        (fun
          ~epoch_id:_
          ~round:_
          ~proposal_id:_
          ~proposed_state_root:_
          ~txid_hi:_
          ~proposal_wire:_
          ~vote_wire:_ ->
          persist ());
      lookup_epoch_root = (fun _ -> None);
      local_head_epoch = (fun () -> 0L);
      lookup_bundle = (fun _ -> None);
      lookup_catchup_range =
        (fun ~from_epoch:_ ~max_epochs:_ -> `NotFound);
      on_resource_attestation = (fun _ -> Lwt.return_unit);
      scheduled_validator_set_config;
      load_scheduled_validator_set_config;
      resource_committee_config = None;
    }
  in
  let value = C_driver.create_for_policy ?time_for ?opening_signer ?opening_height
    (Option.value policy ~default:(C_quorum_policy.for_chain chain_id))
    ~config
    ~validator_set:members
    ~swarm:(swarm ~address chain_id)
    ~start_height
    ~sync_log:(C_sync_log.memory ())
    ~relief_log:(C_relief_log.memory ())
    ~vote_log
  in
  value.running <- true;
  value

let future_vote chain_id validator =
  C_types.{
    chain_id;
    epoch_id = 1L;
    round = 1;
    vote_type = Prevote;
    proposal_id = String.make 32 '\x01';
    validator;
    signature = String.make 64 '\x00';
  }

let signed_vote chain_id ~epoch_id ~round ~vote_type ~proposal_id validator =
  let unsigned =
    C_types.{
      chain_id;
      epoch_id;
      round;
      vote_type;
      proposal_id;
      validator;
      signature = String.make 64 '\x00';
    }
  in
  {
    unsigned with
    signature = sign validator (C_hash.vote_sign_bytes unsigned);
  }

let settle () =
  Lwt_main.run (Lwt_list.iter_s (fun () -> Lwt.pause ()) (List.init 8 (fun _ -> ())))

let receive_proposal driver value =
  let local, peer = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let conn = Octra_net.P2p_conn.create
    ~peer_class:Octra_net.P2p_frame_budget.Validator local
    ~peer_id:(Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val1"))
    ~addr:"proposal-test" ~direction:Octra_net.P2p_conn.Inbound
  in
  Lwt_main.run (Lwt.finalize
    (fun () -> C_driver.on_p2p_message driver conn Octra_net.P2p_frame.{
      msg_type = msg_cons_propose;
      payload = C_codec.encode_propose value;
    })
    (fun () ->
      let open Lwt.Syntax in
      let* () = Octra_net.P2p_conn.close conn in
      Lwt_unix.close peer));
  settle ()

let certificate (value : C_types.propose) =
  let proposal_id = C_hash.proposal_id value.header in
  C_types.{
    chain_id = value.chain_id;
    epoch_id = value.epoch_id;
    commit_round = value.round;
    header = value.header;
    proposal_id;
    precommits = List.map
      (signed_vote value.chain_id ~epoch_id:value.epoch_id ~round:value.round
        ~vote_type:Precommit ~proposal_id) ["val1"; "val2"; "val3"];
    parent_commit = None;
  }

let deliver_frame driver frame =
  let local, peer = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let conn = Octra_net.P2p_conn.create
    ~peer_class:Octra_net.P2p_frame_budget.Validator local
    ~peer_id:(Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val1"))
    ~addr:"finality-test" ~direction:Octra_net.P2p_conn.Inbound
  in
  Lwt.finalize
    (fun () -> C_driver.on_p2p_message driver conn frame)
    (fun () ->
      let open Lwt.Syntax in
      let* () = Octra_net.P2p_conn.close conn in
      Lwt_unix.close peer)

let deliver_certificate driver final = deliver_frame driver Octra_net.P2p_frame.{
  msg_type = msg_cons_finalize; payload = C_codec.encode_finalize final}

let receive_certificate driver final = Lwt_main.run (deliver_certificate driver final)

let test_parent_vote_frame () =
  let chain = "octra-test-parent-votes" in
  let final = certificate (proposal chain ~epoch_id:1L ~round:0) in
  let signed = signed_vote chain ~epoch_id:1L ~round:0 ~vote_type:Precommit ~proposal_id:final.proposal_id "val0" in
  let base = C_types.{validator_set; certificate = certificate_of_finalize final} in
  let run (enabled, pending) =
    let node = driver ~address:"val1" chain in
    C_driver.set_fold_handler ~collect:(fun _ -> enabled) node (fun ~next_epoch:_ _ -> ());
    if pending then begin
      if not (C_engine.accept_finalize_batch node.engine final) then failwith "quorum not retained"
    end else receive_certificate node final;
    Lwt_main.run (deliver_frame node Octra_net.P2p_frame.{
      msg_type = msg_cons_vote; payload = C_codec.encode_vote signed});
    Lwt_main.run (C_driver.process_outputs node);
    if node.engine.state.height <> 2L then failwith "first quorum did not advance";
    let next = Result.get_ok (C_driver.proposal_parent node ~epoch_id:2L base) in
    let names = Octra_consensus.C_parent_commit.participants next in
    if List.mem "val0" names <> enabled then failwith "late peer vote differs in proposed parent";
    if List.length final.precommits <> 3 then failwith "committed certificate changed";
    Lwt_main.run (C_driver.stop node) in
  List.iter run [false, false; true, false; true, true]

let receive_finalize driver value = receive_certificate driver (certificate value)

let test_parent_request () =
  let module F = Octra_net.P2p_frame in
  let module N = Octra_net.P2p_conn in
  let chain = "octra-test-parent-request" in
  let prior = certificate (proposal chain ~epoch_id:296L ~round:0) in
  let evidence = Some C_types.{certificate = certificate_of_finalize prior; validator_set} in
  let p = proposal chain ~epoch_id:297L ~round:0 in
  let header = {p.header with prev_state_root = prior.header.proposed_state_root;
    parent_commit_hash = C_hash.parent_commit_hash_opt evidence} in
  let first = {(certificate {p with header}) with parent_commit = evidence} in
  let parent = C_types.{certificate = certificate_of_finalize first; validator_set} in
  let child evidence root =
    let p = proposal chain ~epoch_id:298L ~round:0 in
    let header = {p.header with parent_commit_hash = C_hash.parent_commit_hash_opt evidence;
      prev_state_root = root} in
    let p = {p with header; parent_commit = evidence} in
    {p with signature = sign p.proposer (C_hash.propose_sign_bytes p)} in
  let root = first.header.proposed_state_root in
  let good = child (Some parent) root in
  let final = {(certificate good) with parent_commit = Some parent} in
  let run ?reply ?edge ?initial_plan ~ready ~writing offer expect =
    let allowed = ref ready and scheduled = ref initial_plan and on_lookup = ref None in
    let load () =
      let open Lwt.Syntax in
      let* () = match !on_lookup with
        | None -> Lwt.return_unit
        | Some wake -> on_lookup := None; let* () = Lwt.pause () in wake () in
      Lwt.return !scheduled in
    let base = driver ~address:"reader" ~start_height:297L ~load_scheduled_validator_set_config:load chain in
    let applied = ref [] and head = ref 296L in
    let config = {base.config with local_head_epoch = (fun () -> !head);
      verify_parent_commit = (fun ~epoch_id evidence ->
        if epoch_id = 297L && !head = 296L && evidence = first.parent_commit
           || epoch_id = 298L && !head = 297L && evidence = Some parent then Ok ()
        else Error "parent differs");
      on_finalized = (fun ~validator_set:_ f ->
        head := f.epoch_id; applied := f.epoch_id :: !applied; Lwt.return_unit)} in
    let node = {base with config; parent_pull_ready = (fun () -> !allowed);
      parent_pending = (fun () -> writing)} in
    let attach address =
      let peer_id = Octra_net.P2p_handshake.node_id_of_pubkey (public_key address) in
      let fd = Lwt_main.run (Lwt_unix.openfile "/dev/null" [Unix.O_RDONLY] 0) in
      let conn = N.create ~peer_class:Octra_net.P2p_frame_budget.Validator fd ~peer_id
        ~addr:address ~direction:N.Inbound in
      Hashtbl.add node.swarm.peers peer_id conn; conn in
    let signer = attach "val1" and other = attach "val0" in
    let queries peer = match Lwt_mvar.take_available peer.N.write_queue with
      | Some frame when frame.F.msg_type = F.msg_query_catchup_range_full ->
        let q = C_codec.decode_catchup_query_range frame.payload in
        if q.from_epoch <> 297L || q.max_epochs <> 1 || not (C_hash.catchup_request_is_complete q.request_id)
           || Hashtbl.find_opt node.finality_query_requests q.request_id <> Some 297L then
          failwith "parent request scope differs";
        1
      | _ -> 0 in
    let count = ref 0 in
    let drain () =
      count := !count + queries signer;
      if queries other <> 0 then failwith "non-signer queried" in
    let health_wake = C_driver.health_wake node in
    let release () = allowed := true; health_wake () in
    (match edge with Some `Loading -> on_lookup := Some release | _ -> ());
    List.iter (fun send -> send node; drain ()) offer;
    (match edge with
     | Some (`Stored plan) ->
       if !count <> 0 then failwith "request before release";
       scheduled := plan;
       allowed := true;
       Lwt_main.run (C_driver.wake_ready node);
       drain ();
       if !count <> 0 then failwith "ordinary wake retried stored evidence";
       Lwt_main.run (release ()); drain ()
     | Some `Loading when not !allowed -> failwith "wake did not precede storage"
     | _ -> ());
    if Option.is_some edge then begin Lwt_main.run (C_driver.wake_ready node); drain () end;
    if !count <> expect || Hashtbl.length node.catchup_query_windows <> expect
       || !applied <> [] || node.engine.state.height <> 297L then failwith "parent request or application differs";
    Hashtbl.clear node.swarm.peers;
    Option.iter (fun (returned, expected) ->
      let request_id = Hashtbl.to_seq_keys node.finality_query_requests |> List.of_seq |> List.hd in
      let record = C_codec.{epoch_id = 297L; prev_state_root = first.header.prev_state_root;
        state_root = root; tx_list_hash = first.header.tx_list_hash; tx_hashes = []; txs_json = [];
        receipt_root = first.header.receipt_root; receipts_json = []; epoch_ts = first.header.ts;
        creator_addr = first.header.creator_addr; commit_round = 0;
        reward_source = Some C_types.{reward_proposer_addr = "val001"; reward_proposer_public_key = Some (public_key "val1");
          reward_members = [{reward_address = "val001"; reward_public_key = Some (public_key "val1"); reward_weight = Z.one}]};
        finality = Some {finalize = returned; validator_set}} in
      let unsigned = C_codec.{chain_id = chain; request_id; status = "ok"; error_code = None;
        records = [record]; next_epoch = None; responder_addr = "val1"; signature = ""} in
      let signature = sign "val1" (C_hash.catchup_range_response_complete_sign_bytes ~from_epoch:297L unsigned) in
      Lwt_main.run (deliver_frame node F.{msg_type = msg_catchup_range_response_full;
        payload = C_codec.encode_catchup_range_response_full {unsigned with signature}});
      settle ();
      if List.rev !applied <> expected then failwith "returned parent bypassed or missed normal finality"
    ) reply;
    Lwt_main.run (Lwt_list.iter_s N.close [signer; other]);
    Lwt_main.run (C_driver.stop node) in
  let prop p n = receive_proposal n p and qc f n = receive_certificate n f in
  let check = run ~ready:true ~writing:false in
  run ~ready:true ~writing:false ~reply:(first, [297L]) [prop good] 1;
  check [qc final] 1;
  run ~ready:true ~writing:false ~reply:(first, [297L; 298L]) [prop good; qc final; prop good] 1;
  run ~ready:true ~writing:false ~reply:({first with precommits = List.tl first.precommits}, [])
    [prop good; qc final] 1;
  check [qc final; prop good; qc final] 1;
  let bad_votes = List.tl first.precommits in
  let bad = {parent with certificate = {parent.certificate with precommits = bad_votes}} in
  let other_set = C_engine.make_validator_set
    (List.map (fun address -> C_types.{address; pubkey = public_key ("other-" ^ address)}) validators) in
  let other_votes = List.map (fun (v : C_types.vote) ->
    {v with signature = sign ("other-" ^ v.validator) (C_hash.vote_sign_bytes v)}) first.precommits in
  let switched = C_types.{validator_set = other_set;
    certificate = {parent.certificate with precommits = other_votes}} in
  let rotation = C_driver.{activate_epoch = 298L; validator_set = other_set;
    fingerprint = "wake-keys"; eviction = None} in
  let rotated evidence prev =
    let p = child (Some evidence) prev in
    let f = certificate p in
    {f with parent_commit = p.parent_commit; precommits = List.map (fun (v : C_types.vote) ->
      {v with signature = sign ("other-" ^ v.validator) (C_hash.vote_sign_bytes v)}) f.precommits} in
  let across edge ready f count = run ?edge ~initial_plan:rotation ~ready ~writing:false [qc f] count in
  across None true (rotated parent root) 1;
  across (Some (`Stored (Some rotation))) false (rotated parent root) 1;
  across None true (rotated switched root) 0;
  across None true (rotated {parent with certificate = switched.certificate} root) 0;
  across None true (rotated parent (String.make 32 'x')) 0;
  across None true final 0;
  let at_edge edge evidence = run ~edge ~ready:false ~writing:false [evidence] in
  List.iter (fun evidence ->
    at_edge (`Stored None) evidence 1;
    at_edge `Loading evidence 1;
    at_edge (`Stored (Some C_driver.{activate_epoch = 298L; validator_set = other_set;
      fingerprint = "wake-keys"; eviction = None})) evidence 0) [prop good; qc final];
  at_edge (`Stored None) (prop (child (Some bad) root)) 0;
  let wrong_parent = {parent with certificate = {parent.certificate with
    precommits = List.map (fun (v : C_types.vote) -> {v with signature = String.make 64 '\000'}) first.precommits}} in
  check [prop (child None root)] 0;
  check [prop (child (Some bad) root)] 0;
  check [prop (child (Some wrong_parent) root)] 0;
  check [prop (child (Some parent) (String.make 32 'z'))] 0;
  check [prop {good with signature = String.make 64 '\000'}] 0;
  check [prop (child (Some switched) root)] 0;
  check [qc {final with precommits = List.tl final.precommits}] 0;
  run ~ready:false ~writing:false [prop good; qc final] 0;
  run ~ready:true ~writing:true [qc final; prop good] 0

let test_adjacent_relay () =
  let module F = Octra_net.P2p_frame in
  let module N = Octra_net.P2p_conn in
  let chain = "octra-test-adjacent" in
  let before = certificate (proposal chain ~epoch_id:296L ~round:0) in
  let child (prev : C_types.finalize) =
    let parent = Some C_types.{certificate = certificate_of_finalize prev; validator_set} in
    let p = proposal chain ~epoch_id:(Int64.succ prev.epoch_id) ~round:0 in
    let header = {p.header with prev_state_root = prev.header.proposed_state_root;
      parent_commit_hash = C_hash.parent_commit_hash_opt parent} in
    {(certificate {p with header}) with parent_commit = parent} in
  let current = child before in
  let adjacent = child current in
  let run reverse accept_parent =
    let head = ref 295L and writing = ref true and applied = ref [] in
    let base = driver ~address:"reader" ~start_height:297L chain in
    let config = {base.config with local_head_epoch = (fun () -> !head);
      verify_parent_commit = (fun ~epoch_id evidence ->
        if !head = Int64.pred epoch_id &&
           (epoch_id = 297L && evidence = current.parent_commit ||
            epoch_id = 298L && accept_parent && evidence = adjacent.parent_commit) then Ok ()
        else Error "wrong parent");
      on_finalized = (fun ~validator_set:_ f ->
        applied := f.epoch_id :: !applied; head := f.epoch_id; Lwt.return_unit)} in
    let node = {base with config; parent_pending = (fun () -> !writing)} in
    let attach name =
      let peer_id = Octra_net.P2p_handshake.node_id_of_pubkey (public_key name) in
      let reader, fd = Lwt_unix.pipe () in
      let conn = N.create ~peer_class:Octra_net.P2p_frame_budget.Validator fd ~peer_id
        ~addr:name ~direction:N.Inbound in
      Hashtbl.add node.swarm.peers peer_id conn;
      conn, reader, N.write_loop conn in
    let a, ra, wa = attach "val1" and b, rb, wb = attach "val2" in
    let full, rf, wf = attach "val3" in
    let read fd = Lwt_main.run (F.read_frame ~timeout_s:2. fd) in
    let frozen = F.{msg_type = msg_cons_finalize; payload = C_codec.encode_finalize before} in
    let filled = (N.send_limit full).max_frames / 2 in
    for _ = 1 to filled do
      if not (Lwt_main.run (N.publish ~proof:before.proposal_id ~caller:"fill" ~height:before.epoch_id
          ~route:Copy full frozen)) || read rf <> frozen then failwith "copy window did not fill"
    done;
    let send (conn, f) = Lwt_main.run (C_driver.on_p2p_message node conn F.{
      msg_type = msg_cons_finalize; payload = C_codec.encode_finalize f}) in
    let frames = [a, current; b, adjacent] in
    List.iter send (if reverse then List.rev frames else frames);
    if List.sort Int64.compare (List.map fst node.held_certificates) <> [297L; 298L]
       || !applied <> [] || a.msg_count_out <> 0 || b.msg_count_out <> 0 then failwith "adjacent slot collision or early relay";
    head := 296L; writing := false;
    Lwt_main.run (C_driver.process_outputs node); settle ();
    let later = if accept_parent then [298L] else [] in
    if List.rev !applied <> 297L :: later || node.held_certificates <> [] then failwith "adjacent replay order";
    let received fd = let frame = read fd in
      if frame.msg_type <> F.msg_cons_finalize then failwith "adjacent relay frame type";
      (C_codec.decode_finalize frame.payload).epoch_id in
    if List.map (fun _ -> received ra) later <> later || received rb <> 297L then failwith "adjacent relay source";
    settle ();
    if a.msg_count_out <> List.length later || b.msg_count_out <> 1 then failwith "adjacent relay duplicated";
    if full.msg_count_out <> filled || full.outbox.finalize_skips <> 0 || not full.connected
       || full.pending_writes + List.length full.publications <> 1 + List.length later
    then failwith "adjacent relay ignored copy budget";
    Hashtbl.clear node.swarm.peers;
    Lwt_main.run (Lwt_list.iter_s N.close [a; b; full]);
    Lwt_main.run (Lwt.join [wa; wb; wf]);
    Lwt_main.run (Lwt_list.iter_s Lwt_unix.close [ra; rb; rf]);
    Lwt_main.run (C_driver.stop node) in
  run false true; run true true; run true false

let test_parent_turns () =
  let module N = Octra_net.P2p_conn in
  let chain = "octra-test-parent-turns" in
  let base = driver ~address:"reader" ~start_height:2L chain in
  let node = {base with config = {base.config with local_head_epoch = (fun () -> 1L)};
    parent_pull_ready = (fun () -> true)} in
  let qc = certificate (proposal chain ~epoch_id:3L ~round:0) in
  let extra = signed_vote chain ~epoch_id:3L ~round:0 ~vote_type:Precommit ~proposal_id:qc.proposal_id "val0" in
  let peers = List.map (fun name ->
    let fd = Lwt_main.run (Lwt_unix.openfile "/dev/null" [Unix.O_RDONLY] 0) in
    let peer_id = Octra_net.P2p_handshake.node_id_of_pubkey (public_key name) in
    let conn = N.create ~peer_class:Octra_net.P2p_frame_budget.Validator fd ~peer_id ~addr:name ~direction:N.Inbound in
    Hashtbl.add node.swarm.peers peer_id conn;
    name, conn) validators in
  let recipients () = List.filter_map (fun (name, conn) ->
    match Lwt_mvar.take_available conn.N.write_queue with
    | Some frame when frame.msg_type = Octra_net.P2p_frame.msg_query_catchup_range_full -> Some name
    | _ -> None) peers in
  receive_certificate node {qc with precommits = extra :: qc.precommits};
  let first = recipients () in
  let retry () = Lwt_main.run (C_driver.request_saved_parent node ~epoch:2L ~generation:node.engine.generation) in
  retry ();
  if recipients () <> [] then failwith "parent retry preceded deadline";
  (match node.finality_query with
   | C_finality_query.Sent s -> node.finality_query <- Sent {s with sent_at = Int64.sub s.sent_at C_finality_query.retry_ns}
   | Idle -> failwith "missing first parent query");
  retry ();
  let second = recipients () in
  if List.length first <> 3 || List.length second <> 3
     || List.sort_uniq String.compare (first @ second) <> validators then failwith "parent retries skipped a signer";
  Hashtbl.clear node.swarm.peers;
  Lwt_main.run (Lwt_list.iter_s (fun (_, conn) -> N.close conn) peers);
  Lwt_main.run (C_driver.stop node)

let test_parent_reset () =
  let chain = "octra-devnet-9871-cluster" in
  let height = Option.get (C_quorum_policy.round_epoch ~chain_id:chain) in
  let roster n = List.init n (fun i ->
    let address = "val" ^ string_of_int i in
    C_types.{address; pubkey = public_key address}, Z.one)
    |> C_types.make_weighted_validator_set |> Result.get_ok in
  let source = roster 7 and target = roster 6 in
  let plan = C_driver.{activate_epoch = Int64.add height 10L; validator_set = target;
    fingerprint = String.make 64 'a'; eviction = None} in
  List.iter (fun relief ->
    let base = driver ~start_height:height ~members:source ~address:"reader" chain in
    let node = {base with parent_pending = (fun () -> true)} in
    let slots = [height; Int64.succ height] in
    List.iter (fun epoch_id ->
      let f = certificate (proposal ~members:node.engine.vs chain ~epoch_id ~round:0) in
      let precommits = List.map (fun (v : C_types.validator_info) ->
        signed_vote chain ~epoch_id ~round:0 ~vote_type:Precommit ~proposal_id:f.proposal_id v.address) source.validators in
      receive_certificate node {f with precommits}) slots;
    if List.sort Int64.compare (List.map fst node.held_certificates) <> slots then
      failwith "missing current or adjacent certificate before reset";
    if relief then begin
      let proof = List.map (fun (v : C_types.validator_info) ->
        let r = C_codec.{chain_id = chain; epoch_id = height; round = C_relief.min_round;
          step = C_types.PrecommitStep; request = false; validator = v.address; signature = ""} in
        {r with signature = sign v.address (C_hash.round_sync_sign_bytes r)}) source.validators in
      match C_relief.decide ~chain_id:chain ~height ~current:node.engine.vs
        ~activate_epoch:plan.activate_epoch ~target ~fingerprint:plan.fingerprint ~proof with
      | C_relief.Apply mark ->
        (match Lwt_main.run (C_driver.apply_relief node plan mark target) with
         | Ok () when node.relief_plan = Some plan -> ()
         | Ok () -> failwith "relief was not installed" | Error reason -> failwith reason)
      | C_relief.Refuse reason -> failwith reason | C_relief.Wait -> failwith "relief not ready"
    end else C_driver.reset_height node (Int64.pred height);
    if node.held_certificates <> [] then failwith "reset retained previous certificate";
    Lwt_main.run (C_driver.stop node)) [true; false]

let test_attached_parent () =
  let chain = "octra-test-attached-parent" in
  let first = certificate (proposal chain ~epoch_id:1L ~round:0) in
  let parent = Some C_types.{certificate = certificate_of_finalize first; validator_set} in
  let p = proposal chain ~epoch_id:2L ~round:0 in
  let header = {p.header with prev_state_root = first.header.proposed_state_root;
    parent_commit_hash = C_hash.parent_commit_hash_opt parent} in
  let child = {(certificate {p with header}) with parent_commit = parent} in
  let check ready allowed expected =
    let base = driver ~address:"reader" chain and head = ref 0L and applied = ref [] in
    let node = {base with parent_pull_ready = (fun () -> ready);
      config = {base.config with local_head_epoch = (fun () -> !head);
        verify_parent_commit = (fun ~epoch_id evidence ->
          if epoch_id = 1L && allowed && evidence = None ||
             epoch_id = 2L && !head = 1L && evidence = parent then Ok () else Error "parent unavailable");
        on_finalized = (fun ~validator_set:_ f ->
          applied := f :: !applied; head := f.epoch_id; Lwt.return_unit)}} in
    receive_certificate node child;
    if List.rev !applied <> expected then failwith "attached parent did not follow local finality";
    Lwt_main.run (C_driver.stop node) in
  check false true []; check true false []; check true true [first; child]

let test_writing_duplicate () =
  let module N = Octra_net.P2p_conn in
  let module F = Octra_net.P2p_frame in
  let chain = "octra-test-writing" in
  let f = certificate (proposal chain ~epoch_id:2L ~round:0) in
  let extra = signed_vote chain ~epoch_id:2L ~round:0 ~vote_type:Precommit ~proposal_id:f.proposal_id "val0" in
  let copy = {f with precommits = extra :: f.precommits} in
  let base = driver ~address:"reader" ~start_height:2L chain in
  let wait, wake = Lwt.wait () and writes = ref 0 and head = ref 1L in
  let node = {base with parent_pending = (fun () -> true);
    config = {base.config with local_head_epoch = (fun () -> !head);
      on_finalized = (fun ~validator_set:_ _ -> incr writes; wait)}} in
  let fd = Lwt_main.run (Lwt_unix.openfile "/dev/null" [Unix.O_RDONLY] 0) in
  let peer_id = Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val2") in
  let observer = N.create ~peer_class:Octra_net.P2p_frame_budget.Validator fd ~peer_id ~addr:"copy" ~direction:N.Inbound in
  Hashtbl.add node.swarm.peers peer_id observer;
  let reordered = {copy with precommits = List.rev copy.precommits} in
  receive_certificate node reordered;
  if not (List.mem_assoc 2L node.held_certificates) || Lwt_mvar.take_available observer.write_queue <> None then
    failwith "waiting certificate was not held locally";
  let wire = C_codec.encode_finalize reordered in
  if not (C_driver.frame_known node F.msg_cons_finalize wire) then failwith "held final was not remembered";
  receive_certificate node reordered;
  if Lwt_mvar.take_available observer.write_queue <> None then failwith "held final sent before local decision";
  if not (C_engine.accept_finalize_batch node.engine f) then failwith "local finalize not pending";
  let work = deliver_certificate node reordered in
  settle ();
  if Lwt_mvar.take_available observer.write_queue <>
      Some F.{msg_type = msg_cons_finalize; payload = C_codec.encode_finalize reordered} then
    failwith "held copy hid a duplicate of an accepted finalize";
  receive_certificate node copy;
  let payload = C_codec.encode_finalize copy in
  if Lwt_mvar.take_available observer.write_queue <> Some F.{msg_type = msg_cons_finalize; payload} then
    failwith "writing duplicate was not forwarded";
  receive_certificate node copy;
  let known = C_driver.frame_known node F.msg_cons_finalize payload in
  if not known || not (Lwt.is_sleeping work) || !writes <> 1 || node.held_certificates <> []
     || Lwt_mvar.take_available observer.write_queue <> None || node.engine.pending_finalized <> Some f
     || Octra_net.P2p_swarm.peer_scores node.swarm <> [] then
    failwith "valid writing duplicate was not consumed once";
  let short = {f with precommits = List.tl f.precommits} in
  receive_certificate node short; receive_certificate node short;
  (match Octra_net.P2p_swarm.peer_scores node.swarm with
   | [s] when s.bad_count = 1 && s.last_reason = "invalid_frame_finalize_qc_quorum" -> ()
   | _ -> failwith "incomplete writing quorum did not get ordinary once-only scoring");
  if not (C_driver.frame_known node F.msg_cons_finalize (C_codec.encode_finalize short))
     || Lwt_mvar.take_available observer.write_queue <> None || node.finality_query <> Idle
     || node.held_certificates <> [] || node.engine.pending_finalized <> Some f then
    failwith "incomplete quorum changed writing state";
  Hashtbl.remove node.swarm.peers peer_id;
  Lwt_main.run (N.close observer);
  head := 2L; Lwt.wakeup wake (); Lwt_main.run work;
  if !writes <> 1 then failwith "duplicate repeated write";
  Lwt_main.run (C_driver.stop node)

let fill_publications (conn : Octra_net.P2p_conn.t) offer =
  let module N = Octra_net.P2p_conn in
  let rec fill count =
    if List.length conn.publications = N.publication_frames then count
    else if count >= N.queue_frames + N.publication_frames || Lwt.state (offer ()) <> Lwt.Return true then
      failwith "outgoing queues not full"
    else fill (count + 1) in
  let count = fill 0 in
  if conn.pending_writes = 0 || Option.is_some conn.pending_publication then failwith "unexpected pending frame";
  count

let test_full_final () =
  let module N = Octra_net.P2p_conn in
  let module F = Octra_net.P2p_frame in
  let chain = "octra-test-full-final" in
  let qc = certificate (proposal chain ~epoch_id:1L ~round:0) in
  let frame = F.{msg_type = msg_cons_finalize; payload = C_codec.encode_finalize qc} in
  let applied = ref [] and head = ref 0L in
  let base = driver ~address:"reader" chain in
  let node = {base with config = {base.config with local_head_epoch = (fun () -> !head);
    on_finalized = (fun ~validator_set:set final ->
      if set <> validator_set || final <> qc then failwith "wrong local final";
      head := final.epoch_id; applied := final :: !applied; Lwt.return_unit)}} in
  let fd, peer = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let conn = N.create ~peer_class:Octra_net.P2p_frame_budget.Validator fd
    ~peer_id:"other" ~addr:"full-final" ~direction:N.Outbound in
  Hashtbl.add node.swarm.peers conn.peer_id conn;
  let run = Lwt_main.run in
  Fun.protect ~finally:(fun () ->
    Hashtbl.remove node.swarm.peers conn.peer_id;
    run (N.close conn); run (Lwt_unix.close peer); run (C_driver.stop node)) (fun () ->
    let earlier = certificate (proposal chain ~epoch_id:1L ~round:1) in
    let filler = F.{msg_type = msg_cons_finalize; payload = C_codec.encode_finalize earlier} in
    let accepted = fill_publications conn (fun () ->
      N.publish ~caller:"fill" ~height:1L ~route:Copy ~proof:earlier.proposal_id conn filler) in
    (try run (Lwt_unix.with_timeout 1. (fun () -> deliver_frame node frame))
     with Lwt_unix.Timeout -> failwith "incoming final waited for outgoing capacity");
    if !applied <> [qc] then failwith "incoming final not applied";
    if Option.is_none conn.pending_publication || conn.msg_count_out <> 0 then failwith "forward did not wait for peer";
    let writer = N.write_loop conn in
    let rec read remaining =
      let open Lwt.Syntax in
      if remaining = 0 then Lwt.fail_with "forwarded final missing" else
      let* next = F.read_frame peer in
      if next = frame then Lwt.return_unit else read (remaining - 1) in
    run (Lwt_unix.with_timeout 4. (fun () -> read (accepted + 1)));
    if not (Hashtbl.mem conn.outbox.firsts qc.proposal_id) then failwith "written final lost proof identity";
    if not conn.connected || conn.outbox.finalize_skips <> 0 || !applied <> [qc] then
      failwith "forwarded final changed local result";
    run (N.close conn); run writer)

let test_held_after_reset () =
  let chain = "held-reset" in
  let final = certificate (proposal chain ~epoch_id:2L ~round:0) in
  let base = driver ~address:"reader" ~start_height:2L chain in
  let node = {base with parent_pending = (fun () -> true);
    config = {base.config with local_head_epoch = (fun () -> 1L)}} in
  let held () = match List.assoc_opt 2L node.held_certificates with
    | Some (saved, _) -> saved = final | None -> false in
  Fun.protect ~finally:(fun () -> Lwt_main.run (C_driver.stop node)) (fun () ->
    receive_certificate node final;
    if not (held ()) then failwith "first copy not held";
    C_driver.reset_height node 1L;
    C_driver.set_height node 2L;
    if held () then failwith "reset retained the old certificate";
    receive_certificate node final;
    if not (held ()) then failwith "old held marker hid the certificate after reset")

let test_early_certificate () =
  let chain_id = "octra-test-early-certificate" in
  let first = certificate (proposal chain_id ~epoch_id:1L ~round:0) in
  let parent = C_types.{certificate = certificate_of_finalize first; validator_set} in
  let value = proposal chain_id ~epoch_id:2L ~round:0 in
  let header = {value.header with prev_state_root = first.header.proposed_state_root;
    parent_commit_hash = C_hash.parent_commit_hash_opt (Some parent)} in
  let second = {(certificate {value with header}) with parent_commit = Some parent} in
  let changed = C_engine.make_validator_set
    (List.map (fun address -> C_types.{address; pubkey = public_key ("new-" ^ address)}) validators) in
  let schedule = C_driver.{activate_epoch = 2L; validator_set = changed; fingerprint = "new-keys"; eviction = None} in
  let run ~keep_parent ~rotation ~votes ~expected =
    let plan = ref (if rotation = `Scheduled then Some schedule else None) in
    let base = driver ~address:"reader" ~load_scheduled_validator_set_config:(fun () -> Lwt.return !plan) chain_id in
    let applied = ref [] and head = ref 0L in
    let config = {base.config with local_head_epoch = (fun () -> !head);
      verify_parent_commit = (fun ~epoch_id evidence ->
        if epoch_id = 1L && evidence = None
           || epoch_id = 2L && !head = 1L && keep_parent && evidence = Some parent then Ok ()
        else Error "parent differs from committed history");
      on_finalized = (fun ~validator_set:members (final : C_types.finalize) ->
        let key = if final.epoch_id = 1L || rotation = `Same then "val1" else "new-val1" in
        if C_types.pubkey_of_addr members "val1" <> Some (public_key key) then failwith "wrong signing set at application";
        if C_vote_log.round_votes base.vote_log ~chain_id ~validator:"reader"
             ~epoch_id:final.epoch_id ~round:final.commit_round <> Ok [] then failwith "reader supplied a vote";
        applied := final.epoch_id :: !applied;
        head := final.epoch_id;
        if !head = 1L && rotation = `AtParent then plan := Some schedule;
        Lwt.return_unit)} in
    let node = {base with config} in
    receive_finalize node (proposal chain_id ~epoch_id:3L ~round:0);
    receive_certificate node {second with precommits = votes};
    if !applied <> [] || node.engine.state.height <> 1L then failwith "successor applied before parent";
    receive_certificate node first;
    settle ();
    if rotation <> `Same && C_types.pubkey_of_addr node.engine.vs "val1" <> Some (public_key "new-val1") then
      failwith "scheduled signing keys did not change";
    Lwt_main.run (C_driver.stop node);
    if List.rev !applied <> expected then failwith "successor delivery did not follow committed parent and set" in
  let new_votes = List.map (fun (v : C_types.vote) ->
    {v with signature = sign ("new-" ^ v.validator) (C_hash.vote_sign_bytes v)}) second.precommits in
  run ~keep_parent:true ~rotation:`Same ~votes:second.precommits ~expected:[1L; 2L];
  run ~keep_parent:false ~rotation:`Same ~votes:second.precommits ~expected:[1L];
  run ~keep_parent:true ~rotation:`AtParent ~votes:second.precommits ~expected:[1L];
  run ~keep_parent:true ~rotation:`Scheduled ~votes:new_votes ~expected:[1L; 2L];
  run ~keep_parent:true ~rotation:`Same ~votes:(List.tl second.precommits) ~expected:[1L];
  let during_write ~keep_parent ~votes ~accepted =
    let head = ref 0L and applied = ref [] in
    let writing = ref true in
    let base = driver ~address:"reader" chain_id in
    let config = {base.config with local_head_epoch = (fun () -> !head);
      verify_parent_commit = (fun ~epoch_id p ->
        if epoch_id = 2L && !head = 1L && keep_parent && p = Some parent then Ok ()
        else Error "parent differs from committed history");
      on_finalized = (fun ~validator_set:_ (f : C_types.finalize) ->
        applied := f.epoch_id :: !applied; head := f.epoch_id; Lwt.return_unit)} in
    let node = {base with config; parent_pending = (fun () -> !writing)} in
    Lwt_main.run (C_driver.start_height node 2L);
    receive_certificate node {second with precommits = votes};
    if !applied <> [] then failwith "certificate applied before parent write";
    head := 1L;
    Lwt_main.run (C_driver.process_outputs node);
    if !applied <> [] then failwith "visible head consumed a certificate before journal promotion";
    writing := false;
    Lwt_main.run (C_driver.process_outputs node);
    settle ();
    Lwt_main.run (C_driver.stop node);
    if !applied <> accepted then failwith "certificate received during parent write was not rechecked" in
  during_write ~keep_parent:true ~votes:second.precommits ~accepted:[2L];
  during_write ~keep_parent:false ~votes:second.precommits ~accepted:[];
  during_write ~keep_parent:true ~votes:(List.tl second.precommits) ~accepted:[];
  List.iter (fun finish ->
    let waiting, release = Lwt.wait () in
    let entered = ref false and applied = ref [] and head = ref 0L in
    let load () = if !entered then Lwt.return_none else begin entered := true; waiting end in
    let base = driver ~address:"reader" ~load_scheduled_validator_set_config:load chain_id in
    let config = {base.config with local_head_epoch = (fun () -> !head);
      on_finalized = (fun ~validator_set:_ (f : C_types.finalize) ->
        applied := f.epoch_id :: !applied; head := f.epoch_id; Lwt.return_unit)} in
    let node = {base with config} in
    let delivery = deliver_certificate node second in
    if not (!entered && Lwt.is_sleeping delivery) then failwith "lookup did not hold future delivery";
    (match finish with
     | `Advance -> receive_certificate node first
     | `Stop -> Lwt_main.run (C_driver.stop node));
    Lwt.wakeup_later release None;
    Lwt_main.run delivery;
    let expected = if finish = `Advance then [2L; 1L] else [] in
    if !applied <> expected || node.held_certificates <> [] then failwith "late lookup crossed driver state";
    if node.running then Lwt_main.run (C_driver.stop node)) [`Advance; `Stop]

let test_work_slot () =
  let open C_work_slot in
  let first, effects = step empty (Submit "first") in
  let id = match effects with [Run (id, "first")] -> id | _ -> assert false in
  let repeat, effects = step first (Submit "second") in
  assert (repeat = first && effects = []);
  let wrong, effects = step first (Finish (id + 1, 9)) in
  assert (wrong = first && effects = []);
  let done_, effects = step first (Finish (id, 7)) in
  assert (ready done_ && effects = [Complete "first"]);
  let repeat, effects = step done_ (Finish (id, 9)) in
  assert (repeat = done_ && effects = []);
  let vacant, effects = step repeat Take in
  assert (idle vacant && effects = [Deliver ("first", 7)]);
  let vacant, effects = step vacant Take in
  assert (idle vacant && effects = []);
  let closed, effects = step first Close in
  assert (not (idle closed) && effects = []);
  let closed, effects = step closed (Finish (id, 8)) in
  assert (not (ready closed) && effects = []);
  let opened, _ = step closed Open in
  let next, effects = step opened (Submit "next") in
  assert (effects = [Run (id + 1, "next")]);
  let ignored, effects = step next (Finish (id, 8)) in
  assert (ignored = next && effects = [])

let test_frame_finality () =
  let chain_id = "octra-test-frame-finality" in
  let result, finish = Lwt.wait () in
  let calls = ref 0 in
  let driver = driver
    ~verify_proposal:(fun _ -> incr calls; Lwt.protected result) chain_id
  in
  let value = proposal chain_id ~epoch_id:1L ~round:0 in
  let local, peer = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let conn = Octra_net.P2p_conn.create
    ~peer_class:Octra_net.P2p_frame_budget.Validator local
    ~peer_id:(Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val1"))
    ~addr:"frame-finality" ~direction:Octra_net.P2p_conn.Inbound
  in
  let delivery =
    let open Lwt.Syntax in
    let* () = C_driver.on_p2p_message driver conn Octra_net.P2p_frame.{
      msg_type = msg_cons_propose;
      payload = C_codec.encode_propose value;
    } in
    C_driver.on_p2p_message driver conn Octra_net.P2p_frame.{
      msg_type = msg_cons_finalize;
      payload = C_codec.encode_finalize (certificate value);
    }
  in
  settle ();
  let progressed = driver.engine.state.height = 2L && not (Lwt.is_sleeping delivery) in
  let pending = !calls = 1 && Lwt.is_sleeping result in
  Lwt.wakeup_later finish C_driver.Proposal_accept;
  settle ();
  Lwt_main.run delivery;
  let voted = C_vote_log.find_statement driver.vote_log ~chain_id ~validator:"val0"
    ~epoch_id:1L ~round:0 ~vote_type:C_types.Prevote
    ~proposal_id:(C_hash.proposal_id value.header)
    |> Result.get_ok |> Option.is_some
  in
  Lwt_main.run (C_driver.stop driver);
  Lwt_main.run (Octra_net.P2p_conn.close conn);
  Lwt_main.run (Lwt_unix.close peer);
  if not progressed || not pending then
    failwith "first proposal check held following finality frame";
  if voted then failwith "late frame check emitted a vote after finality"

let test_frame_round () =
  let chain_id = "octra-test-frame-round" in
  let first, finish = Lwt.wait () in
  let calls = ref [] in
  let driver = driver ~verify_proposal:(fun value ->
    calls := value.C_types.round :: !calls;
    if List.length !calls = 1 then Lwt.protected first
    else Lwt.return C_driver.Proposal_accept) chain_id
  in
  let value = proposal chain_id ~epoch_id:1L ~round:0 in
  let round = List.init C_engine.max_round_ahead (fun index -> index + 1)
    |> List.find (fun round ->
      (C_engine.leader_of validator_set ~epoch_id:1L ~round).address = value.proposer)
  in
  let next = { value with round; valid_round = Some 0 } in
  let next = { next with signature = sign next.proposer (C_hash.propose_sign_bytes next) } in
  let local, peer = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let conn = Octra_net.P2p_conn.create
    ~peer_class:Octra_net.P2p_frame_budget.Validator local
    ~peer_id:(Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val1"))
    ~addr:"frame-round" ~direction:Octra_net.P2p_conn.Inbound
  in
  let send value = C_driver.on_p2p_message driver conn Octra_net.P2p_frame.{
    msg_type = msg_cons_propose;
    payload = C_codec.encode_propose value;
  } in
  Lwt_main.run (send value);
  Lwt_main.run (send value);
  let single = !calls = [0] && Lwt.is_sleeping first in
  let generation = driver.engine.generation in
  C_engine.realign_round driver.engine round;
  C_driver.clear_round_sync_jump driver ~height:1L ~round;
  if driver.engine.generation = generation then failwith "generation did not advance";
  Lwt_main.run (send next);
  let queued = match driver.proposal_wait with
    | Some wait -> wait.proposal.round = round
    | None -> false
  in
  Lwt.wakeup_later finish C_driver.Proposal_accept;
  settle ();
  let completed = !calls = [round; 0] && driver.proposal_wait = None in
  Lwt_main.run (C_driver.stop driver);
  Lwt_main.run (Octra_net.P2p_conn.close conn);
  Lwt_main.run (Lwt_unix.close peer);
  if not single then failwith "duplicate frame launched another check";
  if not queued || not completed then failwith "old reply removed next round check"

let test_wait_order () =
  let chain_id = "octra-test-wait-order" in
  let driver = driver chain_id in
  let route = C_driver.Publish_verified_proposal in
  let first = proposal chain_id ~epoch_id:1L ~round:0 in
  let next = proposal chain_id ~epoch_id:1L ~round:1 in
  C_driver.retain_proposal_wait driver ~route first;
  C_driver.retain_proposal_wait driver ~route first;
  let waiting = driver.proposal_wait in
  C_driver.retain_proposal_wait ~initial:true driver ~route first;
  if driver.proposal_wait <> waiting then
    failwith "duplicate frame reset check retry";
  C_driver.retain_proposal_wait ~initial:true driver ~route next;
  if driver.proposal_wait <> waiting then
    failwith "future round displaced current check";
  if Hashtbl.find_opt driver.pending_proposals
       (C_driver.proposal_round_key 1L 1) <> Some next then
    failwith "future round proposal lost";
  C_engine.start_round driver.engine 1;
  C_driver.retain_proposal_wait ~initial:true driver ~route next;
  (match driver.proposal_wait with
   | Some wait when wait.proposal = next && wait.attempt = 0 -> ()
   | _ -> failwith "old round blocked new proposal");
  C_driver.clear_proposal_wait driver first;
  if driver.proposal_wait = None then
    failwith "old completion erased next proposal";
  Lwt_main.run (C_driver.stop driver)

let test_wait_jump () =
  let chain_id = "octra-test-wait-jump" in
  let driver = driver chain_id in
  let route = C_driver.Publish_verified_proposal in
  let value = proposal chain_id ~epoch_id:1L ~round:1 in
  C_driver.retain_proposal_wait driver ~route value;
  C_driver.retain_proposal_wait driver ~route value;
  C_driver.retain_proposal_wait ~initial:true driver ~route value;
  if Hashtbl.length driver.pending_proposals <> 0 then
    failwith "waiting duplicate occupied another slot";
  let waiting = driver.proposal_wait in
  let generation = driver.engine.generation in
  C_engine.realign_round driver.engine 1;
  if driver.engine.generation = generation then failwith "wait generation did not advance";
  C_driver.clear_round_sync_jump driver ~height:1L ~round:1;
  let other = { value with header = { value.header with ts = 2.0 } } in
  C_driver.retain_proposal_wait ~initial:true driver ~route other;
  if driver.proposal_wait <> waiting then
    failwith "round jump displaced retained check";
  C_driver.retain_proposal_wait ~initial:true driver ~route value;
  if driver.proposal_wait <> waiting then
    failwith "round jump reset retained retry";
  Lwt_main.run (C_driver.stop driver)

let test_future_wait () =
  List.iter (fun future_first ->
    let chain_id = "octra-test-future-wait" in
    let calls = ref [] in
    let driver = driver ~verify_proposal:(fun value ->
      calls := value.C_types.round :: !calls;
      Lwt.return C_driver.Proposal_wait) chain_id in
    let current = proposal chain_id ~epoch_id:1L ~round:0 in
    let future = proposal chain_id ~epoch_id:1L ~round:1 in
    if future_first then receive_proposal driver future;
    receive_proposal driver current;
    receive_proposal driver future;
    let kept = Hashtbl.find_opt driver.pending_proposals
      (C_driver.proposal_round_key 1L 1) = Some future in
    C_engine.start_round driver.engine 1;
    C_driver.clear_round_sync_jump driver ~height:1L ~round:1;
    calls := [];
    Lwt_main.run (C_driver.process_outputs driver);
    settle ();
    let replayed = List.mem 1 !calls in
    Lwt_main.run (C_driver.stop driver);
    if not kept || not replayed then
      failwith "future proposal required a second frame") [false; true]

let test_wait_capacity () =
  let chain_id = "octra-test-wait-capacity" in
  let result, finish = Lwt.wait () in
  let driver = driver ~verify_proposal:(fun _ -> Lwt.protected result) chain_id in
  receive_proposal driver (proposal chain_id ~epoch_id:1L ~round:0);
  List.iter (fun round ->
    let value = proposal chain_id ~epoch_id:1L ~round in
    receive_proposal driver value;
    receive_proposal driver value)
    (List.init (C_engine.max_round_ahead + 4) (fun index -> index + 1));
  let limited = Hashtbl.length driver.pending_proposals = C_engine.max_round_ahead in
  C_engine.start_round driver.engine C_engine.max_round_ahead;
  C_driver.clear_round_sync_jump driver ~height:1L ~round:C_engine.max_round_ahead;
  receive_proposal driver
    (proposal chain_id ~epoch_id:1L ~round:(C_engine.max_round_ahead + 1));
  let pruned = Hashtbl.length driver.pending_proposals <= 2 in
  Lwt_main.run (C_driver.stop driver);
  Lwt.wakeup_later finish C_driver.Proposal_wait;
  settle ();
  if not limited || not pruned then failwith "round queue exceeded retention window"

let test_check_flow () =
  List.iter (fun mode ->
    let chain_id = "octra-test-check-flow" in
    let result, finish = Lwt.wait () in
    let calls = ref 0 in
    let verify_proposal _ = incr calls; Lwt.protected result in
    let driver = driver ~verify_proposal chain_id in
    let value = proposal chain_id ~epoch_id:1L ~round:0 in
    Hashtbl.replace driver.pending_proposals (C_driver.proposal_round_key 1L 0) value;
    Lwt_main.run (C_driver.process_outputs driver);
    assert (!calls = 1 && Lwt.is_sleeping result);
    List.iter (fun _ -> Lwt_main.run (C_driver.process_outputs driver)) (List.init 4 Fun.id);
    assert (!calls = 1);
    let passed = match mode with
      | `Finalize ->
        receive_finalize driver value;
        driver.engine.state.height = 2L
      | `Vote ->
        C_engine.on_timeout driver.engine ~step:C_types.ProposeStep ~round:0
          ~generation:driver.engine.generation ~sign_fn:(sign "val0");
        Lwt_main.run (C_driver.process_outputs driver);
        C_vote_log.find_statement driver.vote_log ~chain_id ~validator:"val0"
          ~epoch_id:1L ~round:0 ~vote_type:C_types.Prevote
          ~proposal_id:Octra_net.Hash_domain.nil_hash
        |> Result.get_ok |> Option.is_some
      | `Round ->
        let generation = driver.engine.generation in
        C_engine.start_round driver.engine 1;
        assert (driver.engine.generation = generation);
        true
      | `Stop ->
        Lwt_main.run (C_driver.stop driver);
        driver.proposal_verify = None
    in
    let height = driver.engine.state.height in
    let round = driver.engine.state.round in
    let waiting = Lwt.is_sleeping result in
    Lwt.wakeup_later finish C_driver.Proposal_accept;
    settle ();
    let pid = C_hash.proposal_id value.header in
    let voted = C_vote_log.find_statement driver.vote_log ~chain_id ~validator:"val0"
      ~epoch_id:1L ~round:0 ~vote_type:C_types.Prevote ~proposal_id:pid
      |> Result.get_ok |> Option.is_some
    in
    Lwt_main.run (C_driver.stop driver);
    if not passed || not waiting then failwith "proposal check held driver progress";
    if voted || driver.engine.state.height <> height || driver.engine.state.round <> round then
      failwith "late check changed driver state") [`Finalize; `Vote; `Round; `Stop]

let test_build_flow () =
  List.iter (fun mode ->
    let chain_id = "octra-test-build-flow" in
    let height = List.init 32 (fun i -> Int64.of_int (i + 1))
      |> List.find (fun epoch_id ->
        (C_engine.leader_of validator_set ~epoch_id ~round:0).address = "val0")
    in
    let result, finish = Lwt.wait () in
    let calls = ref 0 in
    let make_proposal requested =
      if requested = height then begin incr calls; Lwt.protected result end
      else Lwt.return_none
    in
    let driver = driver ~make_proposal chain_id in
    C_engine.start_height driver.engine height;
    Lwt_main.run (C_driver.process_outputs driver);
    assert (!calls = 1 && Lwt.is_sleeping result);
    let value = proposal chain_id ~epoch_id:height ~round:0 in
    let passed = match mode with
      | `Finalize ->
        receive_finalize driver value;
        driver.engine.state.height = Int64.succ height
      | `Round ->
        let generation = driver.engine.generation in
        C_engine.start_round driver.engine 1;
        assert (driver.engine.generation = generation);
        true
      | `Stop ->
        Lwt_main.run (C_driver.stop driver);
        driver.proposal_build = None
    in
    let generation = driver.engine.generation in
    let waiting = Lwt.is_sleeping result in
    Lwt.wakeup_later finish (Some C_driver.{
      header = value.header; tx_hashes = []; parent_commit = None });
    settle ();
    let voted = C_vote_log.find_statement driver.vote_log ~chain_id ~validator:"val0"
      ~epoch_id:height ~round:0 ~vote_type:C_types.Prevote
      ~proposal_id:(C_hash.proposal_id value.header)
      |> Result.get_ok |> Option.is_some
    in
    Lwt_main.run (C_driver.stop driver);
    if not passed || not waiting || voted || driver.engine.generation <> generation then
      failwith "proposal build held or changed driver progress") [`Finalize; `Round; `Stop]

let test_check_handoff () =
  let chain_id = "octra-test-check-handoff" in
  let first, finish_first = Lwt.wait () in
  let second, finish_second = Lwt.wait () in
  let calls = ref 0 in
  let verify_proposal _ =
    incr calls;
    Lwt.protected (if !calls = 1 then first else second)
  in
  let driver = driver ~verify_proposal chain_id in
  let value = proposal chain_id ~epoch_id:1L ~round:0 in
  receive_proposal driver value;
  assert (!calls = 1);
  receive_proposal driver value;
  assert (!calls = 1 && driver.proposal_verify <> None);
  Lwt.wakeup_later finish_first C_driver.Proposal_wait;
  settle ();
  let held = !calls = 2 && driver.proposal_verify <> None in
  Lwt_main.run (C_driver.stop driver);
  Lwt.wakeup_later finish_second C_driver.Proposal_wait;
  settle ();
  if not held then failwith "prior check cleared running work"

let test_check_invalid () =
  let chain_id = "octra-test-check-invalid" in
  let calls = ref 0 in
  let driver = driver ~verify_proposal:(fun _ -> incr calls; Lwt.return C_driver.Proposal_accept)
    chain_id
  in
  let value = proposal chain_id ~epoch_id:1L ~round:0 in
  let value = { value with signature = String.make 64 '\x00' } in
  C_driver.retain_proposal_wait driver ~route:C_driver.Publish_verified_proposal value;
  Lwt_main.run (C_driver.process_outputs driver);
  let cleared = driver.proposal_wait = None in
  Lwt_main.run (C_driver.stop driver);
  if not cleared || !calls <> 0 then failwith "invalid waiting proposal repeated"

let test_reply_grace () =
  let chain_id = "octra-test-reply-grace" in
  let result, finish = Lwt.wait () in
  let driver = driver ~verify_proposal:(fun _ -> Lwt.protected result) chain_id in
  let value = proposal chain_id ~epoch_id:1L ~round:0 in
  let job = C_driver.check_work driver value C_driver.Publish_verified_proposal in
  receive_proposal driver value;
  let mark = driver.proposal_verify in
  assert (mark <> None && Lwt.is_sleeping result);
  Lwt_main.run (C_driver.finish_proposal_work driver job
    (C_driver.Checked_proposal None));
  let kept = driver.proposal_verify = mark in
  Lwt_main.run (C_driver.stop driver);
  Lwt.wakeup_later finish C_driver.Proposal_wait;
  settle ();
  if not kept then failwith "delivered reply cleared another check"

let test_work_timer () =
  List.iter (fun mode ->
    let chain_id = "octra-test-work-timer" in
    let height = List.init 32 (fun i -> Int64.of_int (i + 1))
      |> List.find (fun epoch_id ->
        (C_engine.leader_of validator_set ~epoch_id ~round:0).address = "val0")
    in
    let check, finish_check = Lwt.wait () in
    let build, finish_build = Lwt.wait () in
    let driver = driver
      ~verify_proposal:(fun _ -> Lwt.protected check)
      ~make_proposal:(fun _ -> Lwt.protected build) chain_id
    in
    C_engine.start_height driver.engine height;
    if mode = `Check then
      Hashtbl.replace driver.pending_proposals (C_driver.proposal_round_key height 0)
        (proposal chain_id ~epoch_id:height ~round:0);
    Lwt_main.run (C_driver.process_outputs driver);
    let expire (work : C_driver.proposal_build) =
      { work with started_at = Int64.sub (Mtime_clock.elapsed_ns ()) 301_000_000_000L }
    in
    (match mode with
     | `Check ->
       assert (driver.proposal_verify <> None);
       driver.proposal_verify <- Option.map expire driver.proposal_verify
     | `Build ->
       assert (driver.proposal_build <> None);
       driver.proposal_build <- Option.map expire driver.proposal_build);
    C_engine.emit driver.engine (C_engine.ScheduleTimeout {
      step = C_types.ProposeStep; round = 0; delay_ms = 0;
      generation = driver.engine.generation });
    Lwt_main.run (C_driver.process_outputs driver);
    Lwt_main.run (Lwt_unix.sleep 0.02);
    let voted = C_vote_log.find_statement driver.vote_log ~chain_id ~validator:"val0"
      ~epoch_id:height ~round:0 ~vote_type:C_types.Prevote
      ~proposal_id:Octra_net.Hash_domain.nil_hash
      |> Result.get_ok |> Option.is_some
    in
    let waiting = Lwt.is_sleeping check && Lwt.is_sleeping build in
    Lwt_main.run (C_driver.stop driver);
    Lwt.wakeup_later finish_check C_driver.Proposal_accept;
    Lwt.wakeup_later finish_build None;
    settle ();
    if not voted || not waiting then failwith "running work held expired timer") [`Check; `Build]

let test_build_error () =
  let chain_id = "octra-test-build-error" in
  let height = List.init 32 (fun i -> Int64.of_int (i + 1))
    |> List.find (fun epoch_id ->
      (C_engine.leader_of validator_set ~epoch_id ~round:0).address = "val0")
  in
  let calls = ref 0 in
  let driver = driver ~make_proposal:(fun _ -> incr calls; Lwt.fail_with "local build error")
    chain_id
  in
  C_engine.start_height driver.engine height;
  Lwt_main.run (C_driver.process_outputs driver);
  let cleared = driver.proposal_build = None && driver.proposal_retry <> None in
  receive_finalize driver (proposal chain_id ~epoch_id:height ~round:0);
  let progressed = driver.engine.state.height = Int64.succ height in
  Lwt_main.run (C_driver.stop driver);
  if not cleared || not progressed || !calls = 0 then
    failwith "proposal error stopped driver progress"

let test_clock_pace () =
  let chain_id = "octra-mainnet" in
  let test height activation waiting =
    let time_for = C_epoch_time_policy.select ~chain_id ~activation in
    let node = driver ~time_for chain_id in
    C_engine.start_height node.engine height;
    node.epoch_start_mono <- Int64.sub (Mtime_clock.elapsed_ns ()) 250_000_000L;
    receive_finalize node (proposal chain_id ~epoch_id:height ~round:0);
    let advanced = node.engine.state.height = Int64.succ height in
    let delayed = C_driver.pace_left node > 0L in
    Lwt_main.run (C_driver.stop node);
    if not advanced then failwith "clock certificate did not advance driver";
    if delayed <> waiting then failwith "driver wait differs at next height"
  in
  let ready = Some C_epoch_time_policy.{anchor_epoch = 10;
    anchor_state_root = String.make 64 '0'; activation_epoch = 11} in
  test 9L ready true;
  test 10L ready false;
  test 11L ready false;
  test 10L None true

let test_pace_votes () =
  let chain_id = "octra-test-pace-votes" in
  let driver = driver chain_id in
  driver.running <- true;
  driver.epoch_start_mono <-
    Int64.add (Mtime_clock.elapsed_ns ()) 60_000_000_000L;
  let first = proposal chain_id ~epoch_id:1L ~round:0 in
  let value = C_types.{
    chain_id;
    epoch_id = 1L;
    commit_round = 0;
    header = first.header;
    proposal_id = C_hash.proposal_id first.header;
    precommits = [];
    parent_commit = None;
  } in
  assert (C_engine.emit_finalized ~send:false driver.engine value);
  let pending = C_driver.process_outputs driver in
  let next = proposal chain_id ~epoch_id:2L ~round:0 in
  let pid = C_hash.proposal_id next.header in
  receive_proposal driver next;
  Lwt_main.run (C_driver.process_outputs driver);
  Lwt_main.run (Lwt_list.iter_s (fun _ -> Lwt.pause ()) (List.init 4 Fun.id));
  let saved vote_type =
    C_vote_log.find_statement driver.vote_log ~chain_id ~validator:"val0"
      ~epoch_id:2L ~round:0 ~vote_type ~proposal_id:pid
    |> Result.get_ok
  in
  let prevote = saved C_types.Prevote in
  List.iter (fun address ->
    C_engine.on_vote driver.engine
      (signed_vote chain_id ~epoch_id:2L ~round:0
        ~vote_type:C_types.Prevote ~proposal_id:pid address)
      ~sign_fn:(sign "val0")) ["val1"; "val2"];
  Lwt_main.run (C_driver.process_outputs driver);
  let precommit = saved C_types.Precommit in
  let waiting = C_driver.pace_left driver > 0L in
  Lwt_main.run (C_driver.stop driver);
  Lwt.cancel pending;
  if not waiting then failwith "pace vote test lost its wait";
  List.iter (fun vote ->
    match vote with
    | Some value when C_hash.verify_vote ~pubkey_raw:(public_key "val0") value -> ()
    | _ -> failwith "pace held local durable vote") [prevote; precommit]

let capture_peer (node : C_driver.t) read action =
  let local, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let conn = Octra_net.P2p_conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator
    local ~peer_id:"commit-peer" ~addr:"local" ~direction:Octra_net.P2p_conn.Inbound in
  Hashtbl.add node.swarm.peers conn.peer_id conn;
  Lwt_main.run (Lwt.finalize (fun () -> read conn (fun () ->
    let open Lwt.Syntax in let* () = action () in Lwt.pause ())) (fun () ->
    Hashtbl.remove node.swarm.peers conn.peer_id;
    let open Lwt.Syntax in
    let* () = Octra_net.P2p_conn.close conn in Lwt_unix.close remote))

let test_qc_vote read =
  List.iter (fun (durable, collect) ->
    let chain_id = "octra-test-qc-vote" in
    let writes = ref 0 in
    let driver = driver ~persist:(fun () -> incr writes; Lwt.return durable) chain_id in
    C_driver.set_fold_handler ~collect:(fun _ -> collect) driver (fun ~next_epoch:_ _ -> ());
    driver.running <- true;
    driver.epoch_start_mono <-
      Int64.sub (Mtime_clock.elapsed_ns ()) 60_000_000_000L;
    let value = proposal chain_id ~epoch_id:1L ~round:0 in
    let pid = C_hash.proposal_id value.header in
    receive_proposal driver value;
    let vote vote_type address = signed_vote chain_id ~epoch_id:1L ~round:0
      ~vote_type ~proposal_id:pid address
    in
    List.iter (fun address -> C_engine.on_vote driver.engine
      (vote C_types.Prevote address) ~sign_fn:(sign "val0")) ["val1"; "val2"];
    let finalized = C_types.{
      chain_id;
      epoch_id = 1L;
      commit_round = 0;
      header = value.header;
      proposal_id = pid;
      precommits = List.map (vote Precommit) ["val1"; "val2"; "val3"];
      parent_commit = None;
    } in
    if not (C_engine.accept_finalize_batch driver.engine finalized) then
      failwith "valid peer certificate refused";
    let frames = capture_peer driver read (fun () -> C_driver.process_outputs driver) in
    let commits = List.filter_map (fun (f : Octra_net.P2p_frame.frame) ->
      if f.msg_type <> Octra_net.P2p_frame.msg_cons_vote then None else
      let v = C_codec.decode_vote f.payload in if v.vote_type = Precommit then Some v else None) frames in
    let want = if durable && collect then [vote Precommit "val0"] else [] in
    if commits <> want then failwith "peer did not receive exactly the saved precommit";
    let parent = C_types.{
      validator_set;
      certificate = certificate_of_finalize finalized;
    } in
    let proof = C_driver.fold_event driver { finalized with parent_commit = Some parent } in
    let chosen = C_driver.proposal_parent driver ~epoch_id:2L parent |> Result.get_ok in
    if List.mem "val0" (C_parent_commit.participants chosen) <> (collect && durable) then
      failwith "own parent vote differs from journal";
    let height = driver.engine.state.height in
    let pending = driver.engine.pending_finalized in
    Lwt_main.run (C_driver.stop driver);
    if height <> 2L || pending <> None then
      failwith "vote storage blocked accepted finality";
    if !writes <> 1 then failwith "finalized vote did not use durable path";
    match durable, proof with
    | true, Some (vote, parent) when
        vote.proposal_id = pid
        && vote.round = parent.certificate.commit_round
        && C_hash.verify_vote ~pubkey_raw:(public_key "val0") vote -> ()
    | false, None -> ()
    | _ -> failwith "finalized vote appeal did not match durability") [true, true; false, true; true, false]

let test_proposal_round_replay () =
  let chain_id = "octra-test-ready-replay" in
  let driver = driver chain_id in
  let proposal = proposal chain_id ~epoch_id:1L ~round:1 in
  C_driver.defer_verified_proposal driver proposal;
  C_engine.on_vote
    driver.engine
    (future_vote chain_id "val1")
    ~sign_fn:(sign "val0");
  C_engine.on_vote
    driver.engine
    (future_vote chain_id "val2")
    ~sign_fn:(sign "val0");
  if driver.engine.state.round <> 1 then
    failwith "round did not advance";
  Lwt_main.run (C_driver.process_outputs driver);
  let local_vote =
    Hashtbl.find_opt driver.engine.prevotes.votes "val0"
  in
  let expected = C_hash.proposal_id proposal.header in
  (match local_vote with
   | Some vote when vote.proposal_id = expected -> ()
   | _ -> failwith "deferred proposal was not prevoted");
  if Hashtbl.length driver.deferred_proposals <> 0 then
    failwith "deferred proposal was not consumed";
  let vote_count = Hashtbl.length driver.engine.prevotes.votes in
  Lwt_main.run (C_driver.process_outputs driver);
  if Hashtbl.length driver.engine.prevotes.votes <> vote_count then
    failwith "deferred proposal replayed more than once"

let test_proposal_height_replay () =
  let chain_id = "octra-test-pending-proposal" in
  let driver = driver chain_id in
  let next_proposal = proposal chain_id ~epoch_id:2L ~round:0 in
  if not (C_driver.defer_pending_proposal driver next_proposal) then
    failwith "next-height proposal was not retained";
  if
    C_driver.defer_pending_proposal
      driver
      (proposal chain_id ~epoch_id:3L ~round:0)
  then
    failwith "far-future proposal was retained";
  C_engine.start_height driver.engine 2L;
  Lwt_main.run (C_driver.process_outputs driver);
  let local_vote =
    Hashtbl.find_opt driver.engine.prevotes.votes "val0"
  in
  let expected = C_hash.proposal_id next_proposal.header in
  (match local_vote with
   | Some vote when vote.proposal_id = expected -> ()
   | _ -> failwith "pending proposal was not prevoted");
  if Hashtbl.length driver.pending_proposals <> 0 then
    failwith "pending proposal was not consumed"

let test_unretained_replay () =
  let chain_id = "octra-test-proposal-reentry" in
  let driver = driver chain_id in
  driver.running <- true;
  let early = proposal chain_id ~epoch_id:3L ~round:0 in
  let frame = Octra_net.P2p_frame.{
    msg_type = msg_cons_propose;
    payload = C_codec.encode_propose early;
  } in
  let local_fd, remote_fd =
    Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0
  in
  let conn =
    Octra_net.P2p_conn.create
      ~peer_class:Octra_net.P2p_frame_budget.Validator
      local_fd
      ~peer_id:(Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val1"))
      ~addr:"198.51.100.21:19000"
      ~direction:Octra_net.P2p_conn.Inbound
  in
  Lwt_main.run (C_driver.on_p2p_message driver conn frame);
  if Hashtbl.length driver.pending_proposals <> 0 then
    failwith "far-future proposal was retained";
  C_engine.start_height driver.engine 2L;
  Lwt_main.run (C_driver.on_p2p_message driver conn frame);
  if Hashtbl.length driver.pending_proposals <> 1 then
    failwith "proposal id was consumed before retention";
  C_engine.start_height driver.engine 3L;
  Lwt_main.run (C_driver.process_outputs driver);
  let expected = C_hash.proposal_id early.header in
  (match Hashtbl.find_opt driver.engine.prevotes.votes "val0" with
   | Some vote when vote.proposal_id = expected -> ()
   | _ -> failwith "reentered proposal was not prevoted");
  Lwt_main.run (Octra_net.P2p_conn.close conn);
  Lwt_main.run (Lwt_unix.close remote_fd)

let test_future_vote_replay ?(active = false) ~saved () =
  let chain_id = "octra-test-future-votes" in
  let members = if active then
      match C_types.make_weighted_validator_set
        (List.map (fun member -> member, Z.one) validator_set.validators) with
      | Ok value -> value | Error reason -> failwith reason
    else validator_set in
  let policy = if active then
      Some (C_quorum_policy.make ~count_epoch:0L ~stake_epoch:(Some 1L) ~round_epoch:(Some 1L))
    else None in
  let driver = driver ?policy ~members chain_id in
  let next_proposal = proposal ~members chain_id ~epoch_id:2L ~round:0 in
  let proposal_id = C_hash.proposal_id next_proposal.header in
  let prior = if saved then Some (signed_vote chain_id ~epoch_id:2L ~round:0
    ~vote_type:C_types.Precommit ~proposal_id "val0") else None in
  Option.iter (fun v -> ignore (Result.get_ok (C_vote_log.keep driver.vote_log v))) prior;
  if not (C_driver.defer_pending_proposal driver next_proposal) then
    failwith "next-height proposal was not retained";
  List.iter
    (fun vote_type ->
      List.iter
        (fun validator ->
          let vote =
            signed_vote
              chain_id
              ~epoch_id:2L
              ~round:0
              ~vote_type
              ~proposal_id
              validator
          in
          match C_driver.defer_future_vote driver vote with
          | C_driver.Future_vote_deferred -> ()
          | _ -> failwith "next-height vote was not retained")
        ["val1"; "val2"; "val3"])
    [C_types.Prevote; C_types.Precommit];
  (match
    C_driver.defer_future_vote
      driver
      (signed_vote
         chain_id
         ~epoch_id:3L
         ~round:0
         ~vote_type:C_types.Prevote
         ~proposal_id
         "val1")
   with
   | C_driver.Future_vote_not_applicable -> ()
   | _ -> failwith "far-future vote was retained");
  C_engine.start_height driver.engine 2L;
  Lwt_main.run (C_driver.process_outputs driver);
  if driver.engine.finalized_height <> 2L then
    failwith "retained votes did not finalize next height";
  if Hashtbl.length driver.future_votes <> 0 then
    failwith "retained votes were not consumed";
  match C_vote_log.find_statement driver.vote_log ~chain_id ~validator:"val0"
    ~epoch_id:2L ~round:0 ~vote_type:C_types.Precommit ~proposal_id with
  | Ok vote when vote = prior -> ()
  | _ -> failwith "cached finality changed the local precommit journal"

let test_vote_conflict_retained () =
  let chain_id = "octra-test-future-vote-conflict" in
  let queued_driver = driver chain_id in
  let first =
    signed_vote
      chain_id
      ~epoch_id:2L
      ~round:0
      ~vote_type:C_types.Prevote
      ~proposal_id:(String.make 32 '\x01')
      "val1"
  in
  let second =
    signed_vote
      chain_id
      ~epoch_id:2L
      ~round:0
      ~vote_type:C_types.Prevote
      ~proposal_id:(String.make 32 '\x02')
      "val1"
  in
  (match C_driver.defer_future_vote queued_driver first with
   | C_driver.Future_vote_deferred -> ()
   | _ -> failwith "first future vote was not retained");
  (match C_driver.defer_future_vote queued_driver first with
   | C_driver.Future_vote_same -> ()
   | _ -> failwith "same future vote was not classified");
  (match C_driver.defer_future_vote queued_driver second with
   | C_driver.Future_vote_conflict prior
     when prior.proposal_id = first.proposal_id -> ()
   | _ -> failwith "future vote conflict was not attributed");
  if Hashtbl.length queued_driver.future_votes <> 1 then
    failwith "future vote conflict changed retained votes";
  let replay_driver = driver chain_id in
  (match C_driver.defer_future_vote replay_driver first with
   | C_driver.Future_vote_deferred -> ()
   | _ -> failwith "replay future vote was not retained");
  C_engine.start_height replay_driver.engine 2L;
  C_engine.on_vote
    replay_driver.engine
    second
    ~sign_fn:replay_driver.config.sign_fn;
  let evidence = C_driver.replay_future_votes replay_driver in
  if List.length evidence <> 1 then
    failwith "replay conflict did not produce evidence";
  if List.length (C_driver.vote_evidence replay_driver) <> 1 then
    failwith "replay conflict evidence was not retained";
  if Hashtbl.length replay_driver.future_votes <> 0 then
    failwith "replayed conflict remained queued"

let test_activation_vote_replay () =
  let chain_id = "octra-test-activation-vote-reentry" in
  let next_set =
    C_engine.make_validator_set
      (List.map
         (fun address ->
           C_types.{ address; pubkey = public_key address })
         ["r0"; "r1"; "r2"; "r3"])
  in
  let scheduled = C_driver.{
    activate_epoch = 2L;
    validator_set = next_set;
    fingerprint = "activation-vote-reentry";
    eviction = None;
  } in
  let plan = ref None in
  let driver =
    driver
      ~load_scheduled_validator_set_config:(fun () -> Lwt.return !plan)
      chain_id
  in
  driver.running <- true;
  let value =
    signed_vote
      chain_id
      ~epoch_id:2L
      ~round:0
      ~vote_type:C_types.Prevote
      ~proposal_id:(String.make 32 '\x33')
      "r1"
  in
  let frame = Octra_net.P2p_frame.{
    msg_type = msg_cons_vote;
    payload = C_codec.encode_vote value;
  } in
  let local_fd, remote_fd =
    Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0
  in
  let conn =
    Octra_net.P2p_conn.create
      ~peer_class:Octra_net.P2p_frame_budget.Validator
      local_fd
      ~peer_id:(Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val2"))
      ~addr:"198.51.100.23:19000"
      ~direction:Octra_net.P2p_conn.Inbound
  in
  Lwt_main.run (C_driver.on_p2p_message driver conn frame);
  if Hashtbl.length driver.future_votes <> 0 then
    failwith "vote entered before its validator set resolved";
  if Octra_net.P2p_swarm.peer_scores driver.swarm <> [] then
    failwith "unresolved vote penalized its relay";
  plan := Some scheduled;
  Lwt_main.run (C_driver.on_p2p_message driver conn frame);
  if Hashtbl.length driver.future_votes <> 1 then
    failwith "vote id was consumed before validator set resolution";
  Lwt_main.run (Octra_net.P2p_conn.close conn);
  Lwt_main.run (Lwt_unix.close remote_fd)

let test_activation_vote_signer () =
  let chain_id = "octra-test-activation-evidence" in
  let next_addresses = ["n0"; "n1"; "n2"; "n3"] in
  let next_set =
    C_engine.make_validator_set
      (List.map
         (fun address ->
           C_types.{ address; pubkey = public_key address })
         next_addresses)
  in
  let scheduled_validator_set_config = C_driver.{
    activate_epoch = 2L;
    validator_set = next_set;
    fingerprint = "activation-evidence";
    eviction = None;
  } in
  let source = driver ~scheduled_validator_set_config chain_id in
  source.running <- true;
  let relay_id =
    Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val2")
  in
  let local_fd, remote_fd =
    Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0
  in
  let conn =
    Octra_net.P2p_conn.create
      ~peer_class:Octra_net.P2p_frame_budget.Validator
      local_fd
      ~peer_id:relay_id
      ~addr:"198.51.100.22:19000"
      ~direction:Octra_net.P2p_conn.Inbound
  in
  let vote proposal_id =
    signed_vote
      chain_id
      ~epoch_id:2L
      ~round:0
      ~vote_type:C_types.Prevote
      ~proposal_id
      "n1"
  in
  let send target value =
    C_driver.on_p2p_message
      target
      conn
      Octra_net.P2p_frame.{
        msg_type = msg_cons_vote;
        payload = C_codec.encode_vote value;
      }
  in
  Lwt_main.run (send source (vote (String.make 32 '\x11')));
  Lwt_main.run (send source (vote (String.make 32 '\x22')));
  let evidence =
    match C_driver.vote_evidence source with
    | [value] -> value
    | _ -> failwith "next-set equivocation evidence was not retained"
  in
  let signer_id =
    Octra_net.P2p_handshake.node_id_of_pubkey (public_key "n1")
  in
  let signer_key = Octra_net.P2p_peer_guard.identity_key signer_id in
  let relay_key = Octra_net.P2p_peer_guard.identity_key relay_id in
  let source_scores = Octra_net.P2p_swarm.peer_scores source.swarm in
  if not (List.exists (fun row -> row.Octra_net.P2p_peer_guard.key = signer_key) source_scores) then
    failwith "equivocation was not attributed to its signer";
  if List.exists (fun row -> row.Octra_net.P2p_peer_guard.key = relay_key) source_scores then
    failwith "equivocation was attributed to its relay";
  let receiver = driver ~scheduled_validator_set_config chain_id in
  receiver.running <- true;
  Lwt_main.run
    (C_driver.on_p2p_message
       receiver
       conn
       Octra_net.P2p_frame.{
         msg_type = msg_vote_evidence;
         payload = C_evidence.encode_vote_conflict evidence;
       });
  if List.length (C_driver.vote_evidence receiver) <> 1 then
    failwith "next-height evidence was rejected at the prior height";
  let receiver_scores = Octra_net.P2p_swarm.peer_scores receiver.swarm in
  if not (List.exists (fun row -> row.Octra_net.P2p_peer_guard.key = signer_key) receiver_scores) then
    failwith "received evidence did not identify its signer";
  if List.exists (fun row -> row.Octra_net.P2p_peer_guard.key = relay_key) receiver_scores then
    failwith "received evidence penalized its relay";
  Lwt_main.run (Octra_net.P2p_conn.close conn);
  Lwt_main.run (Lwt_unix.close remote_fd)

let test_waiting_proposal_retry () =
  let chain_id = "octra-test-proposal-wait" in
  let ready = ref false in
  let calls = ref 0 in
  let verify_proposal _ =
    incr calls;
    Lwt.return
      (if !ready then C_driver.Proposal_accept
       else C_driver.Proposal_wait)
  in
  let driver = driver ~verify_proposal chain_id in
  driver.running <- true;
  let value = proposal chain_id ~epoch_id:1L ~round:0 in
  let local_fd, remote_fd =
    Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0
  in
  let conn =
    Octra_net.P2p_conn.create
      ~peer_class:Octra_net.P2p_frame_budget.Observer
      local_fd
      ~peer_id:"proposal-wait-peer"
      ~addr:"198.51.100.28:19000"
      ~direction:Octra_net.P2p_conn.Inbound
  in
  Lwt_main.run
    (C_driver.on_p2p_message
       driver
       conn
       Octra_net.P2p_frame.{
         msg_type = msg_cons_propose;
         payload = C_codec.encode_propose value;
       });
  if !calls <> 2 then
    failwith "proposal wait did not run one immediate retry";
  if driver.proposal_wait = None then
    failwith "proposal wait was not retained";
  if Hashtbl.length driver.engine.prevotes.votes <> 0 then
    failwith "proposal wait emitted a vote";
  if Octra_net.P2p_swarm.peer_scores driver.swarm <> [] then
    failwith "proposal wait penalized its relay";
  ready := true;
  Lwt_main.run
    (let open Lwt.Syntax in
     let* () = Lwt_unix.sleep 0.6 in
     C_driver.process_outputs driver);
  if !calls <> 3 then
    failwith "proposal retry did not rerun verification";
  if driver.proposal_wait <> None then
    failwith "accepted proposal wait was retained";
  let expected = C_hash.proposal_id value.header in
  (match Hashtbl.find_opt driver.engine.prevotes.votes "val0" with
   | Some vote when vote.proposal_id = expected -> ()
   | _ -> failwith "proposal retry did not emit the local vote");
  if Octra_net.P2p_swarm.peer_scores driver.swarm <> [] then
    failwith "accepted proposal retry penalized its relay";
  Lwt_main.run (Octra_net.P2p_conn.close conn);
  Lwt_main.run (Lwt_unix.close remote_fd)

let test_verify_error_retry () =
  let chain_id = "octra-test-proposal-error" in
  let verify_proposal _ = Lwt.fail_with "local verify error" in
  let driver = driver ~verify_proposal chain_id in
  driver.running <- true;
  let value = proposal chain_id ~epoch_id:1L ~round:0 in
  let local_fd, remote_fd =
    Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0
  in
  let conn =
    Octra_net.P2p_conn.create
      ~peer_class:Octra_net.P2p_frame_budget.Observer
      local_fd
      ~peer_id:"proposal-error-peer"
      ~addr:"198.51.100.29:19000"
      ~direction:Octra_net.P2p_conn.Inbound
  in
  Lwt_main.run
    (C_driver.on_p2p_message
       driver
       conn
       Octra_net.P2p_frame.{
         msg_type = msg_cons_propose;
         payload = C_codec.encode_propose value;
       });
  if driver.proposal_wait = None then
    failwith "proposal verify error was not retained";
  if Hashtbl.length driver.engine.prevotes.votes <> 0 then
    failwith "proposal verify error emitted a vote";
  if Octra_net.P2p_swarm.peer_scores driver.swarm <> [] then
    failwith "proposal verify error penalized its relay";
  Lwt_main.run (Octra_net.P2p_conn.close conn);
  Lwt_main.run (Lwt_unix.close remote_fd)

let test_relay_backpressure () =
  let chain_id = "octra-test-relay-pressure" in
  let driver = driver chain_id in
  driver.running <- true;
  let local_fd, remote_fd = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let conn = Octra_net.P2p_conn.create
    ~peer_class:Octra_net.P2p_frame_budget.Observer local_fd
    ~peer_id:"blocked-peer" ~addr:"198.51.100.29:19000"
    ~direction:Octra_net.P2p_conn.Inbound in
  Hashtbl.add driver.swarm.peers conn.peer_id conn;
  Lwt_main.run (Lwt_mvar.put conn.write_queue
    Octra_net.P2p_frame.{ msg_type = msg_cons_propose; payload = "occupied" });
  let value = proposal chain_id ~epoch_id:1L ~round:0 in
  let delivery = C_driver.finish_check driver
    ~route:C_driver.Publish_verified_proposal value (Some C_driver.Proposal_accept) in
  let immediate = not (Lwt.is_sleeping delivery) in
  Lwt_main.run (C_driver.stop driver);
  Lwt.cancel delivery;
  Lwt_main.run (Octra_net.P2p_conn.close conn);
  Lwt_main.run (Lwt_unix.close remote_fd);
  if not immediate then failwith "verified proposal waited for blocked peer"

let test_first_round_notice () =
  let module N = Octra_net.P2p_conn in
  let module F = Octra_net.P2p_frame in
  let chain_id = "octra-test-notice" in
  let node = driver chain_id in
  let peer validator =
    let fd, other = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    let peer_id = Octra_net.P2p_handshake.node_id_of_pubkey (public_key validator) in
    N.create ~peer_class:Octra_net.P2p_frame_budget.Validator fd ~peer_id
      ~addr:validator ~direction:N.Inbound, other in
  let signer, a = peer "val1" and relay, b = peer "val2" and dest, c = peer "val3" in
  List.iter (fun (conn : N.t) -> Hashtbl.add node.swarm.peers conn.peer_id conn) [signer; relay; dest];
  let check round =
    let notice = C_codec.{chain_id; epoch_id = 1L; round; step = C_types.ProposeStep;
      validator = "val1"; request = false; signature = ""} in
    let notice = {notice with signature = sign "val1" (C_hash.round_sync_sign_bytes notice)} in
    let frame = C_driver.round_sync_frame notice in
    Lwt_main.run (C_driver.on_p2p_message node relay frame);
    if (Hashtbl.find node.round_peers "val1").round <> round then failwith "neighbor notice not recorded";
    if Lwt_mvar.take_available dest.write_queue <> Some frame then failwith "round notice missing on next hop";
    if Lwt_mvar.take_available relay.write_queue <> None then failwith "round notice returned to relay";
    if Lwt_mvar.take_available signer.write_queue <> None then failwith "round notice returned to signer" in
  let check_vote epoch_id vote_type =
    let proposal_id = if epoch_id = 1L then Octra_net.Hash_domain.nil_hash else String.make 32 'p' in
    let vote = signed_vote chain_id ~epoch_id ~round:0 ~vote_type ~proposal_id "val1" in
    let frame = F.{msg_type = msg_cons_vote; payload = C_codec.encode_vote vote} in
    Lwt_main.run (C_driver.on_p2p_message node relay frame);
    if Lwt_mvar.take_available dest.write_queue <> Some frame then failwith "vote missing on next hop";
    if Lwt_mvar.take_available relay.write_queue <> None then failwith "vote returned to relay";
    if Lwt_mvar.take_available signer.write_queue <> None then failwith "vote returned to signer" in
  Fun.protect ~finally:(fun () -> Lwt_main.run (Lwt.join
    (List.map N.close [signer; relay; dest] @ List.map Lwt_unix.close [a; b; c])))
    (fun () ->
      check 0;
      check 1;
      List.iter (fun epoch -> List.iter (check_vote epoch) [C_types.Prevote; C_types.Precommit]) [1L; 2L];
      Lwt_main.run (C_driver.broadcast_round_sync node ~request:false);
      match Lwt_mvar.take_available dest.write_queue with
      | Some frame when frame.msg_type = F.msg_cons_round_sync ->
        let notice = C_codec.decode_round_sync frame.payload in
        if notice.validator <> "val0" || notice.round <> 0
           || not (C_hash.verify_round_sync ~pubkey_raw:(public_key "val0") notice)
        then failwith "direct opening notice differs"
      | _ -> failwith "direct opening notice missing")

let test_future_relay () =
  List.iter (fun valid ->
    let chain_id = "octra-test-future-relay" in
    let sent = ref [] in
    let relay = C_relay.create ~now:(fun () -> 0.)
      ~send:(fun (_, frame) ->
        sent := frame :: !sent;
        fst (Lwt.task ()))
      ~wait:(fun _ -> fst (Lwt.task ())) ~warn:ignore
    in
    let driver = { (driver chain_id) with C_driver.proposal_relay = relay } in
    let value = proposal chain_id ~epoch_id:1L ~round:1 in
    Lwt_main.run (C_driver.finish_check driver
      ~route:C_driver.Publish_verified_proposal value (Some C_driver.Proposal_accept));
    settle ();
    let first = List.length !sent in
    if not valid then
      Hashtbl.replace driver.deferred_proposals (C_driver.proposal_round_key 1L 1)
        { value with signature = String.make 64 '\x00' };
    C_engine.realign_round driver.engine 1;
    C_relay.progress relay ~generation:driver.engine.generation;
    C_driver.replay_deferred_proposal driver;
    settle ();
    let expected = if valid then 2 else 1 in
    let repeated = List.length !sent in
    C_driver.replay_deferred_proposal driver;
    settle ();
    let once = List.length !sent = repeated in
    Lwt_main.run (C_driver.stop driver);
    if first <> 1 || repeated <> expected || not once then
      failwith "future proposal relay did not follow accepted round replay") [true; false]

let test_catchup_keeps_round () =
  List.iter (fun step ->
    let chain_id = "octra-test-catchup-clock" in
    let policy = C_quorum_policy.make ~count_epoch:0L ~stake_epoch:(Some 1L) ~round_epoch:(Some 1L) in
    let members = match C_types.make_weighted_validator_set
        (List.map (fun member -> member, Z.one) validator_set.validators) with
      | Ok value -> value | Error reason -> failwith reason in
    let driver = driver ~policy ~members chain_id in
    let engine = driver.engine in
    let locked = proposal ~members chain_id ~epoch_id:1L ~round:110 in
    if Result.is_error (C_engine.restore_precommit_lock engine locked) then
      failwith "catchup clock test could not restore its lock";
    C_engine.realign_round engine 117;
    engine.state <- {engine.state with step};
    (match step with
     | C_types.ProposeStep -> ()
     | C_types.PrevoteStep | C_types.PrecommitStep ->
       let kind = if step = C_types.PrevoteStep then C_types.Prevote else C_types.Precommit in
       List.iter (fun address ->
         let proposal_id = if address = "val0" then Octra_net.Hash_domain.nil_hash
           else Digestif.SHA256.(to_raw_string (digest_string address)) in
         C_engine.on_vote engine
           (signed_vote chain_id ~epoch_id:1L ~round:117 ~vote_type:kind
             ~proposal_id address)
           ~sign_fn:(sign "val0")) ["val0"; "val1"; "val2"]);
    Hashtbl.replace engine.higher_round_evidence "val1" 118;
    ignore (C_engine.drain_outputs engine);
    let generation = engine.generation in
    let state = engine.state in
    let io = Octra_node_runtime.Consensus_catchup_shell.driver_io_of_driver driver in
    List.iter (fun _ ->
      Lwt_main.run (io.advance_height 1L);
      Lwt_main.run (io.start_height 1L)) [28; 56; 84; 112];
    if engine.generation <> generation || engine.state <> state then
      failwith "same height range retry restarted the consensus clock";
    if Hashtbl.find_opt engine.higher_round_evidence "val1" <> Some 118 then
      failwith "same height range retry discarded round evidence";
    Lwt_main.run (io.advance_height 0L);
    if engine.generation <> generation || engine.state <> state then
      failwith "older range retry rewound the consensus clock";
    C_engine.on_timeout engine ~step ~round:117 ~generation ~sign_fn:(sign "val0");
    if engine.state = state then
      failwith (Printf.sprintf "original consensus timer stopped after range retries step = %s prevotes = %d precommits = %d"
        (match step with C_types.ProposeStep -> "propose" | C_types.PrevoteStep -> "prevote" | C_types.PrecommitStep -> "precommit")
        engine.prevotes.count_total engine.precommits.count_total);
    ignore (C_engine.drain_outputs engine);
    Lwt_main.run (io.advance_height 2L);
    if engine.state.height <> 2L || engine.state.round <> 0 then
      failwith "new finalized height did not advance consensus";
    Lwt_main.run (C_driver.stop driver))
    C_types.[ProposeStep; PrevoteStep; PrecommitStep]

let test_vote_round_restart () =
  List.iter (fun kind ->
    let chain_id = "octra-test-vote-round-restart" in
    let vote_log = C_vote_log.memory () in
    let vote = signed_vote chain_id ~epoch_id:1L ~round:7 ~vote_type:kind
      ~proposal_id:Octra_net.Hash_domain.nil_hash "val0" in
    if Result.is_error (C_vote_log.keep vote_log vote) then
      failwith "saved vote was refused";
    let policy = C_quorum_policy.make ~count_epoch:0L ~stake_epoch:(Some 1L) ~round_epoch:(Some 1L) in
    let driver = driver ~vote_log ~policy chain_id in
    C_driver.resume_local_vote driver;
    let expected = if kind = C_types.Prevote then C_types.PrevoteStep
      else C_types.PrecommitStep in
    if driver.engine.state.round <> 7 || driver.engine.state.step <> expected then
      failwith "restart skipped saved voting round";
    let votes = C_engine.vote_set_for driver.engine kind in
    if Hashtbl.find_opt votes.votes "val0" <> Some vote then
      failwith "restart lost exact signed vote";
    let invalid = {vote with signature = String.make 64 '\000'} in
    if Result.is_ok (C_engine.restore_local_votes driver.engine [invalid]) then
      failwith "restart accepted an invalid saved signature";
    if Result.is_ok (C_engine.restore_local_votes driver.engine [vote; vote]) then
      failwith "restart counted a saved vote twice";
    let state = driver.engine.state and generation = driver.engine.generation in
    C_driver.resume_local_vote driver;
    if state <> driver.engine.state || generation <> driver.engine.generation then
      failwith "repeated vote restore advanced the round";
    let conflict = {vote with proposal_id = String.make 32 '\001'} in
    if not (Result.is_error (C_vote_log.check vote_log conflict)) then
      failwith "restart allowed a conflicting vote";
    Lwt_main.run (C_driver.stop driver)) C_types.[Prevote; Precommit]

let test_past_vote_reply mode =
  let chain_id = "octra-test-past-vote-reply" in
  let policy = C_quorum_policy.make ~count_epoch:0L ~stake_epoch:(Some 1L) ~round_epoch:(Some 1L) in
  let vote_log = C_vote_log.memory () in
  let saved = List.filter_map (fun kind ->
    let vote = signed_vote chain_id ~epoch_id:1L ~round:7 ~vote_type:kind
      ~proposal_id:(String.make 32 '\001') "val0" in
    if mode = "absent" then None else
    let vote = if mode = "invalid" then {vote with signature = String.make 64 '\000'}
      else vote in
    match C_vote_log.keep vote_log vote with
    | Ok vote -> Some vote
    | Error reason -> failwith reason) C_types.[Prevote; Precommit] in
  let driver = driver ~vote_log ~policy chain_id in
  if mode = "failed" then C_driver.hold_vote_log driver "test write refused";
  if mode = "proof" then driver.finality_proof_needed := true;
  C_engine.realign_round driver.engine 8;
  let relayed = signed_vote chain_id ~epoch_id:1L ~round:7 ~vote_type:C_types.Prevote
    ~proposal_id:(String.make 32 '\002') "val1" in
  let second = signed_vote chain_id ~epoch_id:1L ~round:7 ~vote_type:C_types.Prevote
    ~proposal_id:(String.make 32 '\002') "val2" in
  let unsaved = signed_vote chain_id ~epoch_id:1L ~round:7 ~vote_type:C_types.Prevote
    ~proposal_id:(String.make 32 '\002') "val0" in
  let votes = C_engine.create_vote_set () in
  List.iter (fun vote -> ignore (C_engine.add_vote ~policy votes vote
    ~validator_set:driver.engine.vs)) [unsaved; relayed; second];
  Hashtbl.replace driver.engine.prevotes_by_round 7 votes;
  C_engine.record_polc driver.engine 7 unsaved.proposal_id;
  let precommit = signed_vote chain_id ~epoch_id:1L ~round:7 ~vote_type:C_types.Precommit
    ~proposal_id:relayed.proposal_id "val1" in
  let unsigned = signed_vote chain_id ~epoch_id:1L ~round:7 ~vote_type:C_types.Precommit
    ~proposal_id:unsaved.proposal_id "val0" in
  let precommits = C_engine.create_vote_set () in
  List.iter (fun vote -> ignore (C_engine.add_vote ~policy precommits vote
    ~validator_set:driver.engine.vs)) [precommit; unsigned];
  Hashtbl.replace driver.engine.precommits_by_round 7 precommits;
  let local, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let conn = Octra_net.P2p_conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator
    local ~peer_id:"past-round" ~addr:"local" ~direction:Octra_net.P2p_conn.Inbound in
  let received = ref [] in
  let rec consume () =
    let open Lwt.Syntax in
    let* frame = Lwt_mvar.take conn.write_queue in
    if frame.Octra_net.P2p_frame.msg_type = Octra_net.P2p_frame.msg_cons_vote then
      received := C_codec.decode_vote frame.payload :: !received;
    consume () in
  let reading = consume () in
  Lwt_main.run (Lwt_unix.with_timeout 120. (fun () ->
    C_driver.send_round_sync_response driver conn ~requested_round:7 ~with_witness:false));
  settle ();
  Lwt.cancel reading;
  Lwt_main.run (Octra_net.P2p_conn.close conn);
  Lwt_main.run (Lwt_unix.close remote);
  Lwt_main.run (C_driver.stop driver);
  let expected = precommit :: relayed :: second :: (if List.mem mode ["invalid"; "failed"; "proof"]
    then [] else saved) in
  if List.sort compare !received <> List.sort compare expected then
    failwith "past round reply did not use durable local votes";
  if mode = "invalid" && driver.vote_log_issue = None then
    failwith "invalid saved signature did not hold voting"

let progress_members () =
  let members = List.mapi (fun index address ->
    let key = Mirage_crypto_ec.Ed25519.priv_of_octets
      (String.make 32 (Char.chr (index + 1))) |> Result.get_ok in
    let pubkey = Mirage_crypto_ec.Ed25519.(pub_of_priv key |> pub_to_octets) in
    Hashtbl.replace keys address (key, pubkey);
    C_types.{address; pubkey}, Z.one)
    ["progress_a"; "progress_b"; "progress_c"; "progress_d"] in
  match C_types.make_weighted_validator_set members with
  | Ok value -> value
  | Error reason -> failwith reason

let progress_run pending =
  let rec run turns = match Lwt.state pending with
    | Lwt.Return value -> value
    | Lwt.Fail error -> raise error
    | Lwt.Sleep ->
      if Lwt.paused_count () = 0 then failwith "progress clock awaited an external event";
      if turns = 0 then failwith "progress clock pause limit exceeded";
      Lwt.wakeup_paused ();
      run (turns - 1) in
  Fun.protect ~finally:(fun () -> Lwt.cancel pending) (fun () -> run 32)

let progress_syncs (conn : Octra_net.P2p_conn.t) action =
  let open Lwt.Syntax in
  let marker = Octra_net.P2p_frame.{msg_type = 0; payload = ""} in
  let rec consume frames =
    let* frame = Lwt_mvar.take conn.write_queue in
    if frame == marker then Lwt.return (List.rev frames)
    else consume (frame :: frames) in
  let reading = consume [] in
  Lwt.finalize (fun () ->
    let* () = action () in
    let* () = Lwt_mvar.put conn.write_queue marker in
    reading)
    (fun () -> Lwt.cancel reading; Lwt.return_unit)

let parent_chain_offer chain members parent epoch round =
  let p = proposal ~members chain ~epoch_id:epoch ~round in
  let prev_state_root = Option.fold ~none:p.header.prev_state_root
    ~some:(fun c -> c.C_types.certificate.header.proposed_state_root) parent in
  let header = {p.header with prev_state_root; ts = Int64.to_float epoch;
    parent_commit_hash = C_hash.parent_commit_hash_opt parent} in
  let p = {p with header; parent_commit = parent} in
  {p with signature = sign p.proposer (C_hash.propose_sign_bytes p)}

let test_parent_chain () =
  let module Fold = Octra_core.Set_fold in
  let chain = "octra-test-parent-chain" in
  let fast = ["val1"; "val2"; "val3"; "val4"; "val5"] in
  let members = C_engine.make_validator_set (List.map (fun address ->
    C_types.{address; pubkey = public_key address}) ("val0" :: "val6" :: fast)) in
  let finish = ref None and stamp = ref 0L in
  let tick () = stamp := Int64.succ !stamp in
  let verify _ = let p, wake = Lwt.wait () in finish := Some wake; Lwt.protected p in
  let make address verify_proposal =
    let base = driver ~members ~address ~verify_proposal ~time_for:(fun ~epoch_id:_ -> Epoch_time.Ready) chain in
    let head = ref 0L in
    let node = {base with C_driver.proof_clock = (fun () -> !stamp);
      config = {base.config with local_head_epoch = (fun () -> !head);
        on_finalized = (fun ~validator_set:_ f -> head := f.epoch_id; Lwt.return_unit)}} in
    C_driver.set_fold_handler ~collect:(fun _ -> true) node (fun ~next_epoch:_ _ -> ()); node in
  let slow = make "val0" verify and author = make "val1" (fun _ -> Lwt.return C_driver.Proposal_accept) in
  let release () = match !finish with
    | None -> failwith "proposal verification did not start"
    | Some wake -> finish := None; tick (); Lwt.wakeup_later wake C_driver.Proposal_accept; settle () in
  let rec heights i parent state =
    if i > 1000 then () else
    let epoch = Int64.of_int i in
    let rec available r = if (C_engine.leader_of members ~epoch_id:epoch ~round:r).address = "val6"
      then available (r + 1) else r in
    let round = available 0 in
    if round > 0 then List.iter (fun (d : C_driver.t) -> C_engine.realign_round d.engine round) [slow; author];
    let offer = parent_chain_offer chain members parent epoch round in
    let pid = C_hash.proposal_id offer.header in
    let vote vote_type = signed_vote chain ~epoch_id:epoch ~round ~vote_type ~proposal_id:pid in
    let final = C_types.{chain_id = chain; epoch_id = epoch; commit_round = round; header = offer.header;
      proposal_id = pid; parent_commit = parent; precommits = List.map (vote Precommit) fast} in
    tick (); receive_proposal slow offer;
    let verified = i mod 4 <> 0 in
    if verified then begin
      release ();
      List.iter (fun who -> C_engine.on_vote slow.engine (vote Prevote who) ~sign_fn:slow.config.sign_fn) fast
    end;
    receive_certificate author final;
    let frames = capture_peer slow progress_syncs (fun () -> deliver_certificate slow final) in
    if not verified then release ();
    let at = Int64.succ epoch in
    if slow.engine.state.height <> at || author.engine.state.height <> at then failwith "peer did not advance";
    List.iter (fun (frame : Octra_net.P2p_frame.frame) ->
      if frame.msg_type = Octra_net.P2p_frame.msg_cons_vote then Lwt_main.run (deliver_frame author frame)) frames;
    let base = C_types.{validator_set = members; certificate = certificate_of_finalize final} in
    let chosen = Result.get_ok (C_driver.proposal_parent author ~epoch_id:at base) in
    if List.mem "val0" (C_parent_commit.participants chosen) <> verified then failwith "peer participation differs";
    match Fold.advance ~marks:true Fold.participating ~chain_id:chain ~start:2L ~at ~parent:(Some chosen) state with
    | Ok (next, None, true) ->
      let eligible address = Fold.allows Fold.participating ~start:2L ~source:at ~address next in
      if not (eligible "val0") || i = 1000 && eligible "val6" then failwith "peer eligibility differs";
      heights (i + 1) (Some chosen) next
    | Error why -> failwith why | _ -> failwith "missing participation record" in
  Fun.protect ~finally:(fun () -> List.iter (fun d -> Lwt_main.run (C_driver.stop d)) [slow; author])
    (fun () -> heights 1 None Fold.empty)

let test_saved_queue () =
  let chain = "octra-test-saved-queue" in
  let node = driver chain in
  let final = certificate (proposal chain ~epoch_id:1L ~round:0) in
  let vote = signed_vote chain ~epoch_id:1L ~round:0 ~vote_type:Precommit ~proposal_id:final.proposal_id "val0" in
  ignore (Result.get_ok (C_vote_log.keep node.vote_log vote));
  C_driver.set_fold_handler ~collect:(fun _ -> true) node (fun ~next_epoch:_ _ -> ());
  let action () = C_driver.local_commit node final; Lwt.return_unit in
  let read (conn : Octra_net.P2p_conn.t) run =
    let open Lwt.Syntax in
    let marker = Octra_net.P2p_frame.{msg_type = 0; payload = ""} in
    let* () = Lwt_mvar.put conn.write_queue marker in
    let* () = run () in
    let* first = Lwt_mvar.take conn.write_queue in
    let* frame = Lwt_unix.with_timeout 1. (fun () -> Lwt_mvar.take conn.write_queue) in
    if first <> marker || frame.msg_type <> Octra_net.P2p_frame.msg_cons_vote
      || C_codec.decode_vote frame.payload <> vote then failwith "saved vote lost at busy peer";
    Lwt.return_unit in
  Fun.protect ~finally:(fun () -> Lwt_main.run (C_driver.stop node)) (fun () -> capture_peer node read action)

let check_progress_syncs (node : C_driver.t) frames expected =
  let actual = List.map (fun (frame : Octra_net.P2p_frame.frame) ->
    if frame.msg_type <> Octra_net.P2p_frame.msg_cons_round_sync then
      failwith "progress clock emitted unexpected frame";
    let sync = C_codec.decode_round_sync frame.payload in
    if sync.chain_id <> node.config.chain_id || sync.epoch_id <> 1L
       || sync.validator <> node.config.my_addr
       || not (C_hash.verify_round_sync ~pubkey_raw:(public_key node.config.my_addr) sync) then
      failwith "progress clock emitted invalid signed sync";
    sync.round, sync.step, sync.request) frames in
  if actual <> expected then failwith "progress clock did not repeat signed requests"

let progress_queue at pending last events =
  let take pending last =
    let due = Option.fold ~none:true ~some:(fun sent ->
      at >= sent && Int64.sub at sent >= 1_100_000_000L) last in
    match pending with
    | target :: rest when due -> rest, Some at, [target, C_types.PrevoteStep, true]
    | _ -> pending, last, [] in
  List.fold_left (fun (pending, last, frames) event ->
    let pending, last, emitted = match event with
      | `Offer target ->
        take (if List.mem target pending then pending else pending @ [target]) last
      | `Take -> take pending last
      | `Notice sync -> pending, Some at, [sync] in
    pending, last, frames @ emitted) (pending, last, []) events

let progress_advance round retry search =
  (if search then [`Offer 0] else []) @
  [`Offer (round - 1); `Offer retry;
   `Notice (round, C_types.ProposeStep, false); `Take;
   `Notice (round, C_types.ProposeStep, true); `Take]

let progress_wake round search =
  List.map (fun target -> `Offer target) search @
  [`Take; `Notice (round, C_types.ProposeStep, true); `Take]

let progress_leaders = [7, "progress_a"; 8, "progress_c"; 10, "progress_d"; 20, "progress_d"; 21, "progress_c"]

let progress_leads address round = List.assoc round progress_leaders = address

let check_progress_retry (node : C_driver.t) ~floor tick =
  let leader = progress_leads node.config.my_addr in
  let at, target = if leader 8 then 362_099_999_999L, 2 else 362_100_000_000L, 1 in
  tick (Int64.pred at) 100 None (progress_wake floor []);
  tick at 100 None (progress_wake floor (if leader floor then [target] else []));
  if node.engine.state.round <> floor then failwith "proof retry changed the signed floor"

let check_progress_steps (node : C_driver.t) ~floor tick =
  let engine = node.engine in
  let reports = List.filter (fun (member : C_types.validator_info) ->
    member.address <> node.config.my_addr) engine.vs.validators in
  let leader = progress_leads node.config.my_addr in
  Hashtbl.replace engine.higher_round_evidence (List.nth reports 0).address 100;
  tick 179_999_999_999L 100 None (progress_wake 7 (if leader 7 then [1] else []));
  if engine.state.round <> 7 then failwith "single report bypassed stall interval";
  tick 180_000_000_000L 100 (Some 8) (progress_advance 8 6 (leader 8));
  if engine.state.round <> 8 then failwith "signed stall did not advance exactly one round";
  tick 180_000_000_000L 100 None (progress_wake 8 []);
  tick 359_999_999_999L 100 None (progress_wake 8 (if leader 8 then [1] else []));
  if engine.state.round <> 8 then failwith "repeated report bypassed step interval";
  Hashtbl.replace engine.higher_round_evidence (List.nth reports 1).address floor;
  C_engine.set_round_skip_ready engine (fun () -> false);
  tick 360_000_000_000L 100 None (progress_wake 8 []);
  if engine.state.round <> 8 then failwith "progress clock interrupted proposal work";
  C_engine.set_round_skip_ready engine (fun () -> true);
  tick 360_000_000_000L 100 (Some floor)
    (progress_advance floor 7 (leader floor && not (leader 8)));
  if engine.state.round <> floor then failwith "progress clock did not use signed floor";
  check_progress_retry node ~floor tick

let check_progress_case members ~round_wait ~address ~floor =
  let chain_id = "octra-test-progress-clock" in
  let policy = C_quorum_policy.make ~count_epoch:0L
    ~stake_epoch:(if round_wait then Some 1L else Some 2L)
    ~round_epoch:(if round_wait then Some 1L else Some 2L) in
  let rule = if round_wait then C_quorum_policy.Stake else C_quorum_policy.Capped in
  if C_quorum_policy.select policy 1L <> rule
     || C_quorum_policy.round_wait policy 1L <> round_wait then
    failwith "progress clock policy differs";
  let now = ref 0L in
  let base = driver ~members ~policy ~address chain_id in
  let node = {base with C_driver.proof_clock = (fun () -> !now); progress_step_at = !now} in
  let local, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let conn = Octra_net.P2p_conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator
    local ~peer_id:"progress-peer" ~addr:"local" ~direction:Octra_net.P2p_conn.Inbound in
  Hashtbl.add node.swarm.peers conn.peer_id conn;
  let prior = Lwt_engine.get () in
  let timers = new Lwt_engine.select in
  let timer_count = if round_wait then 2 else 3 in
  let completed = ref false in
  Lwt_engine.set ~transfer:false ~destroy:false timers;
  Fun.protect ~finally:(fun () ->
    Lwt_engine.set ~transfer:false ~destroy:false prior;
    Fun.protect ~finally:(fun () -> timers#destroy) (fun () ->
      Lwt_main.run (let open Lwt.Syntax in
        let* () = C_driver.stop node in
        let* () = Octra_net.P2p_conn.close conn in
        Lwt_unix.close remote);
      if !completed && timers#timer_count <> timer_count then
        failwith "progress clock stop changed scheduled timers")) (fun () ->
    let engine = node.engine in
    C_engine.realign_round engine 7;
    let leader = progress_leads address 7 in
    if C_engine.am_i_leader engine <> leader then failwith "progress clock leader differs";
    let offer = proposal ~members:engine.vs engine.chain_id ~epoch_id:1L ~round:6 in
    engine.state <- {engine.state with locked_round = 6; locked_value = Some offer.header};
    ignore (C_engine.drain_outputs engine);
    let generation = 1 in
    if engine.generation <> generation then failwith "progress clock initial generation differs";
    let expected_generation = ref generation and expected_round = ref 7 in
    let pending = ref [] and last_send = ref None in
    let check_state () =
      if engine.state.height <> 1L || engine.state.round <> !expected_round
         || engine.generation <> !expected_generation then
        failwith "progress clock transition differs";
      let scope : C_round_request.scope = {height = 1L; generation = !expected_generation} in
      let mark : C_round_request.token = {scope; life = 0} in
      if node.round_requests.scope <> scope || node.round_requests.life <> 0
         || node.round_requests.closed || node.round_requests.active <> None
         || node.round_requests.notices <> 0 || node.round_requests.last <> !last_send then
        failwith "progress clock request scope differs";
      let expected = List.map (fun round -> mark, round) !pending in
      let actual = List.map (fun (query : C_round_request.query) -> query.token, query.round)
        node.round_requests.queue in
      if actual <> expected then
        failwith "progress clock lost deferred requests" in
    let expect at events =
      let queue, last, frames = progress_queue at !pending !last_send events in
      pending := queue;
      last_send := last;
      frames in
    let tick at round advance events =
      if at < !now then failwith "progress clock moved backwards";
      now := at;
      (match advance with
       | None -> ()
       | Some target ->
         if target <= !expected_round then failwith "progress clock expected round did not advance";
         expected_round := target;
         incr expected_generation;
         pending := []);
      let expected = expect at events in
      let frames = progress_run (progress_syncs conn (fun () ->
        C_driver.realign_progress_at node ~now:!now ~height:1L ~round)) in
      check_progress_syncs node frames expected;
      check_state () in
    if round_wait then begin
      tick 0L 7 None (progress_wake 7 (if leader then [0] else []));
      tick 0L 7 None (progress_wake 7 []);
      tick 0L 7 None (progress_wake 7 [])
    end else List.iter (fun (round, retry) ->
      tick 0L 7 (Some round) (progress_advance round retry false)) [8, 6; 9, 7; 10, 6];
    let expected = if round_wait then 7 else 10 in
    if engine.state.round <> expected then failwith "progress clock advanced without evidence";
    if round_wait && engine.generation <> generation then failwith "progress clock restarted the round";
    if round_wait then check_progress_steps node ~floor tick;
    List.iter (fun target ->
      let before = Int64.sub (Int64.add !now 1_100_000_000L) 1L in
      now := before;
      let expected = expect !now [`Take] in
      if expected <> [] then failwith "progress clock expected an early request";
      let frames = progress_run (progress_syncs conn (fun () ->
        C_driver.drain_round_requests node)) in
      check_progress_syncs node frames [];
      check_state ();
      now := Int64.succ before;
      let expected = expect !now [`Take] in
      if expected <> [target, C_types.PrevoteStep, true] then
        failwith "progress clock expected drain order differs";
      let frames = progress_run (progress_syncs conn (fun () ->
        C_driver.drain_round_requests node)) in
      check_progress_syncs node frames [target, C_types.PrevoteStep, true];
      check_state ()) !pending;
    if node.round_requests.queue <> [] || node.round_requests.active <> None then
      failwith "progress clock did not drain deferred requests";
    if timers#timer_count <> timer_count then
      failwith "progress clock timer count differs";
    if engine.state.locked_round <> 6 || engine.state.locked_value <> Some offer.header then
      failwith "progress clock discarded the lock";
    completed := true)

let test_progress_clock () =
  let pending, last, frames = progress_queue 1_100_000_000L [2] (Some 0L)
    [`Offer 3; `Offer 2] in
  if pending <> [3; 2] || last <> Some 1_100_000_000L
     || frames <> [2, C_types.PrevoteStep, true] then
    failwith "progress queue repeated offer order differs";
  let members = progress_members () in
  List.iter (fun (round, address) ->
    if (C_engine.leader_of members ~epoch_id:1L ~round).address <> address then
      failwith "progress clock leader schedule differs")
    progress_leaders;
  List.iter (fun address ->
    check_progress_case members ~round_wait:false ~address ~floor:20)
    ["progress_a"; "progress_b"];
  List.iter (fun (address, floor) ->
    check_progress_case members ~round_wait:true ~address ~floor)
    ["progress_a", 20; "progress_b", 20; "progress_c", 20; "progress_d", 10;
     "progress_d", 20; "progress_c", 21]

let test_locked_round_restart () =
  let chain_id = "octra-test-locked-round" in
  let policy = C_quorum_policy.make ~count_epoch:0L ~stake_epoch:(Some 1L) ~round_epoch:(Some 1L) in
  let vote_log = C_vote_log.memory () in
  let node = driver ~vote_log ~policy chain_id in
  node.running <- false;
  let offer = proposal chain_id ~epoch_id:1L ~round:7 in
  if Result.is_error (C_driver.restore_precommit_lock node offer) then
    failwith "saved lock was not restored";
  let vote = signed_vote chain_id ~epoch_id:1L ~round:7 ~vote_type:C_types.Precommit
    ~proposal_id:(C_hash.proposal_id offer.header) "val0" in
  ignore (C_vote_log.keep vote_log vote);
  C_driver.resume_local_vote node;
  if node.engine.state.round <> 7 || node.engine.state.step <> C_types.PrecommitStep
     || node.engine.state.locked_value <> Some offer.header then
    failwith "saved lock restart skipped the voting round";
  if Result.is_error (C_driver.restore_precommit_lock node offer) then
    failwith "saved lock restore was not idempotent";
  Lwt_main.run (C_driver.stop node)

let test_polc_round_restart () =
  let chain_id = "octra-test-polc-round" in
  let policy = C_quorum_policy.make ~count_epoch:0L ~stake_epoch:(Some 1L) ~round_epoch:(Some 1L) in
  let members = match C_types.make_weighted_validator_set
    (List.map (fun member -> member, Z.one) validator_set.validators) with
    | Ok value -> value | Error reason -> failwith reason in
  let vote_log = C_vote_log.memory () in
  let offer = proposal ~members chain_id ~epoch_id:1L ~round:7 in
  let pid = C_hash.proposal_id offer.header in
  let votes = List.map (signed_vote chain_id ~epoch_id:1L ~round:7
    ~vote_type:C_types.Prevote ~proposal_id:pid) ["val0"; "val1"; "val2"] in
  (match C_vote_log.polc_keep ~policy vote_log ~chain_id ~epoch_id:1L
      ~validator_set:members ~locked_round:(-1) votes with
   | Ok () -> () | Error reason -> failwith reason);
  let node = driver ~members ~vote_log ~policy chain_id in
  (match C_driver.restore_polc node with
   | Ok () -> () | Error reason -> failwith reason);
  if node.engine.state.round <> 7 || List.length (C_engine.polc_votes_for_round node.engine 7) <> 3 then
    failwith "stored prevote proof skipped its round";
  if not (C_driver.proposal_verify_current node offer) then
    failwith "stored proof cannot fetch its proposal";
  receive_proposal node offer;
  if node.engine.state.locked_round <> 7 || node.engine.state.locked_value <> Some offer.header then
    failwith "stored proof did not restore its lock after fetching the proposal";
  Lwt_main.run (C_driver.stop node)

let test_late_quorum_offer () =
  let chain_id = "octra-test-late-quorum" in
  let policy = C_quorum_policy.make ~count_epoch:0L ~stake_epoch:(Some 1L) ~round_epoch:(Some 1L) in
  let members = match C_types.make_weighted_validator_set
    (List.map (fun member -> member, Z.one) validator_set.validators) with
    | Ok value -> value | Error reason -> failwith reason in
  let node = driver ~policy ~members chain_id in
  C_engine.start_height node.engine 1L;
  C_engine.on_timeout node.engine ~step:C_types.ProposeStep ~round:0
    ~generation:node.engine.generation ~sign_fn:(sign "val0");
  ignore (C_engine.drain_outputs node.engine);
  let offer = proposal ~members chain_id ~epoch_id:1L ~round:0 in
  let pid = C_hash.proposal_id offer.header in
  List.iter (fun address -> C_engine.on_vote node.engine
    (signed_vote chain_id ~epoch_id:1L ~round:0 ~vote_type:C_types.Prevote ~proposal_id:pid address)
    ~sign_fn:(sign "val0")) ["val1"; "val2"; "val3"];
  if not (C_driver.proposal_verify_current node offer) then
    failwith "late quorum proposal was not eligible for checking";
  receive_proposal node offer;
  if node.engine.state.locked_value <> Some offer.header then
    failwith "late quorum proposal did not restore progress";
  Lwt_main.run (C_driver.stop node)

let test_relief_wait_plan () =
  let chain_id = "octra-devnet-9871-cluster" in
  let epoch = Option.get (C_quorum_policy.round_epoch ~chain_id) in
  let make count = match C_types.make_weighted_validator_set (List.init count (fun i ->
    let address = "val" ^ string_of_int i in
    C_types.{address; pubkey = public_key address}, Z.one)) with
    | Ok value -> value | Error reason -> failwith reason in
  let plan = ref (Some C_driver.{activate_epoch = Int64.add epoch 10L;
    validator_set = make 6; fingerprint = String.make 64 'a'; eviction = None}) in
  let after = ref (fun () -> ()) in
  let base = driver ~load_scheduled_validator_set_config:(fun () ->
    (!after) (); Lwt.return !plan)
    chain_id in
  let node = C_driver.create ~config:base.config ~validator_set:(make 7)
    ~swarm:base.swarm ~start_height:epoch ~sync_log:(C_sync_log.memory ())
    ~relief_log:(C_relief_log.memory ()) ~vote_log:(C_vote_log.memory ()) in
  Lwt_main.run (C_driver.maybe_activate_relief node);
  if node.engine.relief_limit <> Some C_relief.min_round then
    failwith "checked set plan did not enable relief clock";
  after := (fun () -> C_engine.start_height node.engine (Int64.succ epoch));
  Lwt_main.run (C_driver.maybe_activate_relief node);
  if node.engine.relief_limit <> None then
    failwith "old height plan enabled relief clock";
  after := (fun () -> ());
  plan := None;
  Lwt_main.run (C_driver.maybe_activate_relief node);
  if node.engine.relief_limit <> None then
    failwith "removed set plan retained relief clock";
  Lwt_main.run (C_driver.stop node);
  Lwt_main.run (C_driver.stop base)

let test_relief_plan_race () =
  let chain_id = "octra-devnet-9871-cluster" in
  let make count = match C_types.make_weighted_validator_set (List.init count (fun i ->
    let address = "val" ^ string_of_int i in
    C_types.{address; pubkey = public_key address}, Z.one)) with
    | Ok value -> value | Error reason -> failwith reason in
  let first = Int64.of_int (Option.get (C_quorum_policy.stake_activation_for_chain chain_id)).activation_epoch in
  let second = Option.get (C_quorum_policy.round_epoch ~chain_id) in
  List.iter (fun epoch -> List.iter (fun change_set ->
    let pending, wake = Lwt.wait () in
    let base = driver ~load_scheduled_validator_set_config:(fun () -> pending) chain_id in
    let node = C_driver.create ~config:base.config ~validator_set:(make 7)
      ~swarm:base.swarm ~start_height:epoch ~sync_log:(C_sync_log.memory ())
      ~relief_log:(C_relief_log.memory ()) ~vote_log:(C_vote_log.memory ()) in
    node.engine.state <- {node.engine.state with round = C_relief.min_round};
    let work = C_driver.maybe_activate_relief node in
    if not (Lwt.is_sleeping work) then failwith "relief did not await plan";
    if change_set then C_engine.reconfigure_validator_set node.engine ~round:(C_relief.min_round + 1) (make 8)
    else C_engine.start_height node.engine (Int64.succ epoch);
    Lwt.wakeup wake (Some C_driver.{activate_epoch = Int64.add epoch 10L;
      validator_set = make 6; fingerprint = String.make 64 'a'; eviction = None});
    Lwt_main.run work;
    if node.engine.relief_limit <> None || node.relief_plan <> None then
      failwith "changed relief context installed old plan";
    Lwt_main.run (C_driver.stop node);
    Lwt_main.run (C_driver.stop base)) [false; true]) [Int64.pred first; first; Int64.pred second; second]

let test_reply_header () =
  let module O = Octra_net.Oce1 in
  let module F = Octra_net.P2p_frame in
  let chain_id = "octra-test-reply-header" in
  let make_payload request_id =
    let prefix = O.encode (fun b ->
      O.put_string b chain_id;
      O.put_string b request_id;
      O.put_string b "ok";
      O.put_option O.put_string b None;
      O.put_u32_int b 1;
      O.put_u64 b 1L;
      List.iter (O.put_hash32 b) (List.init 3 (fun _ -> String.make 32 '\000'));
      O.put_list O.put_hash32 b [];
      O.put_u32_int b 1) in
    prefix ^ O.encode (fun b ->
      O.put_string b (String.make (8 * 1024 * 1024 - String.length prefix - 4) ' ')) in
  List.iter (fun msg_type ->
    List.iter (fun mode ->
      let driver = driver chain_id in
      let local, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
      let peer_id = Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val1") in
      let conn = Octra_net.P2p_conn.create ~peer_class:Octra_net.P2p_frame_budget.Observer
        local ~peer_id ~addr:"reply-header-test" ~direction:Octra_net.P2p_conn.Inbound in
      let request_id = C_hash.mark_complete_catchup_request (String.make 32 'r') in
      let replies = C_reply_window.create
        ~deadline:(if mode = "expired" then 0L else Int64.max_int)
        (if mode = "other" then ["another-peer"] else [peer_id]) in
      let replies = if mode <> "repeat" then replies else
        match C_reply_window.take ~now:0L ~peer:peer_id replies with
        | C_reply_window.Read value -> value | _ -> assert false in
      if mode <> "unknown" then Hashtbl.add driver.catchup_query_windows request_id
        C_driver.{from_epoch = 1L; max_epochs = 1; replies};
      let payload = if mode = "malformed" then "\000\000\001\000"
        else if mode = "chain" then
        let value = make_payload request_id in
        let changed = Bytes.of_string value in
        Bytes.set changed 4 'X'; Bytes.to_string changed
        else make_payload request_id in
      let allocated = Gc.allocated_bytes () in
      let start = Sys.time () in
      Lwt_main.run (C_driver.on_p2p_message driver conn F.{msg_type; payload});
      let cpu = Sys.time () -. start in
      let allocated = Gc.allocated_bytes () -. allocated in
      if allocated > 65_536. then failwith "unrequested reply decoded its records";
      if Hashtbl.length driver.catchup_responses <> 0 then failwith "unexpected reply was retained";
      let scores = Octra_net.P2p_swarm.peer_scores driver.swarm in
      if (scores <> []) <> (mode = "other" || mode = "chain" || mode = "malformed") then
        failwith "reply peer penalty differs";
      Printf.printf "event = reply_header mode = %s wire = %d bytes = %d allocated = %.0f cpu_s = %.6f\n"
        mode msg_type (String.length payload) allocated cpu;
      Lwt_main.run (let open Lwt.Syntax in
        let* () = Octra_net.P2p_conn.close conn in Lwt_unix.close remote)
    ) ["unknown"; "other"; "expired"; "repeat"; "chain"; "malformed"]
  ) [F.msg_catchup_range_response; F.msg_catchup_range_response_full]

let range_row ?(members = validator_set) ?(signer = Fun.id) ?prev chain_id epoch_id =
  let value = proposal ~members chain_id ~epoch_id ~round:0 in
  let value = {value with header = {value.header with
    prev_state_root = Option.value prev ~default:value.header.prev_state_root}} in
  let final = certificate value in
  let final = {final with precommits = List.map (fun (v : C_types.vote) ->
    {v with signature = sign (signer v.validator) (C_hash.vote_sign_bytes v)}) final.precommits} in
  C_codec.{epoch_id; prev_state_root = value.header.prev_state_root;
    state_root = value.header.proposed_state_root; tx_list_hash = value.header.tx_list_hash;
    tx_hashes = []; txs_json = []; receipt_root = value.header.receipt_root;
    receipts_json = []; epoch_ts = value.header.ts; creator_addr = value.header.creator_addr;
    commit_round = 0; reward_source = Some C_types.{reward_proposer_addr = "val001";
      reward_proposer_public_key = Some (public_key "val1");
      reward_members = [{reward_address = "val001"; reward_public_key = Some (public_key "val1");
        reward_weight = Z.one}]};
    finality = Some {finalize = final; validator_set = members}}

let test_page_query () =
  let module F = Octra_net.P2p_frame in
  let module N = Octra_net.P2p_conn in
  let chain_id = "octra-test-page-query" in
  let rotated address = "page-" ^ address in
  let next_set = C_engine.make_validator_set (List.map (fun address ->
    C_types.{address; pubkey = public_key (rotated address)}) validators) in
  let plan = C_driver.{activate_epoch = 3L; validator_set = next_set; fingerprint = "activation"; eviction = None} in
  let node = driver ~load_scheduled_validator_set_config:(fun () -> Lwt.return_some plan) chain_id in
  let peers = List.map (fun name ->
    let fd = Lwt_main.run (Lwt_unix.openfile "/dev/null" [Unix.O_RDONLY] 0) in
    let peer_id = Octra_net.P2p_handshake.node_id_of_pubkey (public_key name) in
    let conn = N.create ~peer_class:Octra_net.P2p_frame_budget.Validator fd ~peer_id ~addr:name ~direction:N.Inbound in
    Hashtbl.add node.swarm.peers peer_id conn;
    name, conn) ["val1"; "val2"] in
  let check ?(signer = Fun.id) page_probe from_epoch limit replies expected =
    let pending = C_driver.query_catchup_range ~page_probe node ~from_epoch ~max_epochs:8
      ~timeout_seconds:1. ~validate:(fun _ -> true) ~prove:(fun _ -> false) in
    List.iter2 (fun (responder_addr, conn) (records, next_epoch) ->
      let frame = Option.get (Lwt_mvar.take_available conn.N.write_queue) in
      let q = C_codec.decode_catchup_query_range frame.payload in
      if frame.msg_type <> F.msg_query_catchup_range_full || q.from_epoch <> from_epoch || q.max_epochs <> limit then
        failwith "catchup page crossed activation";
      let unsigned = C_codec.{chain_id; request_id = q.request_id; responder_addr; records;
        next_epoch; status = "ok"; error_code = None; signature = ""} in
      let signature = sign (signer responder_addr) (C_hash.catchup_range_response_complete_sign_bytes ~from_epoch unsigned) in
      Lwt_main.run (C_driver.on_p2p_message node conn F.{msg_type = msg_catchup_range_response_full;
        payload = C_codec.encode_catchup_range_response_full {unsigned with signature}})
    ) peers replies;
    let answer = Lwt_main.run pending in
    if Option.map (fun (r : C_driver.catchup_range_response_record) -> r.records) answer <> expected then
      failwith "catchup page lost full response or used singleton prefix" in
  let row = range_row chain_id 2L in
  let complete = [row], Some 3L and tip = [row], None in
  check false 2L 1 [complete; tip] (Some [row]);
  check true 2L 1 [complete; tip] None;
  check true 2L 1 [complete; complete] (Some [row]);
  let next = range_row ~members:next_set ~signer:rotated ~prev:row.state_root chain_id 3L in
  check ~signer:rotated true 2L 1 [complete; complete] None;
  check ~signer:rotated true 2L 1 [[next], None; [next], None] None;
  check ~signer:rotated true 3L 8 [[next], None; [next], None] (Some [next]);
  let later = range_row ~members:next_set ~signer:rotated ~prev:next.state_root chain_id 4L in
  check ~signer:rotated true 3L 8 [[next], Some 4L; [next; later], None] None;
  check ~signer:rotated true 3L 8 [[next; later], Some 5L; [next; later], None] (Some [next; later]);
  Hashtbl.clear node.swarm.peers;
  Lwt_main.run (Lwt_list.iter_s (fun (_, conn) -> N.close conn) peers);
  Lwt_main.run (C_driver.stop node)

let test_reply_valid () =
  let chain_id = "octra-test-reply-valid" in
  let driver = driver chain_id in
  let request_id = C_hash.mark_complete_catchup_request (String.make 32 'v') in
  let peer_id = Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val1") in
  let local, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let conn = Octra_net.P2p_conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator
    local ~peer_id ~addr:"reply-valid-test" ~direction:Octra_net.P2p_conn.Inbound in
  let set_window () = Hashtbl.replace driver.catchup_query_windows request_id C_driver.{
    from_epoch = 1L; max_epochs = 1;
    replies = C_reply_window.create ~deadline:Int64.max_int [peer_id]} in
  let unsigned = C_codec.{chain_id; request_id; status = "not_found";
    error_code = Some "no_data"; records = []; next_epoch = None;
    responder_addr = "val1"; signature = ""} in
  let response = {unsigned with signature = sign "val1"
    (C_hash.catchup_range_response_complete_sign_bytes ~from_epoch:1L unsigned)} in
  let frame = Octra_net.P2p_frame.{msg_type = msg_catchup_range_response_full;
    payload = C_codec.encode_catchup_range_response_full response} in
  set_window ();
  Lwt_main.run (C_driver.on_p2p_message driver conn frame);
  if List.length (Hashtbl.find driver.catchup_responses request_id) <> 1 then
    failwith "signed expected reply was lost";
  Lwt_main.run (C_driver.on_p2p_message driver conn frame);
  if Octra_net.P2p_swarm.peer_scores driver.swarm <> [] then failwith "repeat reply penalized";
  let record = range_row chain_id 1L in
  List.iter (fun complete ->
    set_window ();
    Hashtbl.remove driver.catchup_responses request_id;
    let unsigned = {unsigned with status = "ok"; error_code = None;
      records = [record]; next_epoch = Some 2L} in
    let bytes = if complete then
      C_hash.catchup_range_response_complete_sign_bytes ~from_epoch:1L unsigned
      else C_hash.catchup_range_response_sign_bytes ~chain_id ~request_id
        ~responder_addr:"val1" ~from_epoch:1L ~records_root:(C_hash.catchup_records_root [record]) in
    let payload = C_codec.encode_catchup_range_response_full
      {unsigned with signature = sign "val1" bytes} in
    Lwt_main.run (C_driver.on_p2p_message driver conn {frame with payload});
    if not (Hashtbl.mem driver.catchup_responses request_id) then
      failwith "old or new signed record was lost"
  ) [false; true];
  set_window ();
  Hashtbl.remove driver.catchup_responses request_id;
  let invalid = {frame with payload = C_codec.encode_catchup_range_response_full
    {response with signature = String.make 64 '\000'}} in
  Lwt_main.run (C_driver.on_p2p_message driver conn invalid);
  if Hashtbl.mem driver.catchup_responses request_id then failwith "bad signature reply accepted";
  if Octra_net.P2p_swarm.peer_scores driver.swarm = [] then failwith "bad signature not reported";
  Lwt_main.run (let open Lwt.Syntax in
    let* () = Octra_net.P2p_conn.close conn in Lwt_unix.close remote)

let test_reply_owners () =
  let chain_id = "octra-test-reply-owners" in
  let driver = driver chain_id in
  let records = [C_driver.{responder_addr = "val1";
    state_root = Some (String.make 32 '\001'); responder_head_epoch = 1L}] in
  let peer_id = Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val1") in
  let check_owner requests =
    if Hashtbl.length requests <> 1 then failwith "finality request was not registered";
    Hashtbl.iter (fun id _ ->
      let window = Hashtbl.find driver.catchup_query_windows id in
      match C_reply_window.take ~now:0L ~peer:peer_id window.replies with
      | C_reply_window.Read _ -> ()
      | _ -> failwith "finality request lost its peer") requests in
  Lwt_main.run (C_driver.request_missing_finalize driver ~epoch_id:1L records);
  check_owner driver.finality_query_requests;
  C_driver.close_finality_query_windows driver;
  if Hashtbl.length driver.catchup_query_windows <> 0 then failwith "closed finality request retained";
  Lwt_main.run (C_driver.request_finality_proof driver ~epoch_id:1L records);
  check_owner driver.finality_proof_requests;
  C_driver.clear_finality_proof_requests driver;
  if Hashtbl.length driver.catchup_query_windows <> 0 then failwith "closed proof request retained"

let test_reply_local_error () =
  List.iter (fun (close_window, fail_lookup) ->
    let chain_id = "octra-test-reply-store" in
    let lookup, complete = Lwt.task () in
    let driver = driver ~load_scheduled_validator_set_config:(fun () -> lookup) chain_id in
    let request_id = C_hash.mark_complete_catchup_request (String.make 32 'l') in
    let peer_id = Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val1") in
    let local, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    let conn = Octra_net.P2p_conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator
      local ~peer_id ~addr:"reply-store-test" ~direction:Octra_net.P2p_conn.Inbound in
    Hashtbl.add driver.catchup_query_windows request_id C_driver.{
      from_epoch = 2L; max_epochs = 1;
      replies = C_reply_window.create ~deadline:Int64.max_int [peer_id]};
    let unsigned = C_codec.{chain_id; request_id; status = "not_found";
      error_code = Some "no_data"; records = []; next_epoch = None;
      responder_addr = "val1"; signature = ""} in
    let response = {unsigned with signature = sign "val1"
      (C_hash.catchup_range_response_complete_sign_bytes ~from_epoch:2L unsigned)} in
    let handled = C_driver.on_p2p_message driver conn Octra_net.P2p_frame.{
      msg_type = msg_catchup_range_response_full;
      payload = C_codec.encode_catchup_range_response_full response} in
    if not (Lwt.is_sleeping handled) then failwith "reply did not await local lookup";
    if close_window then Hashtbl.remove driver.catchup_query_windows request_id;
    if fail_lookup then Lwt.wakeup_later_exn complete (Failure "local store unavailable")
    else Lwt.wakeup_later complete None;
    Lwt_main.run handled;
    if Octra_net.P2p_swarm.peer_scores driver.swarm <> [] then
      failwith "local read failure penalized the peer";
    if Hashtbl.mem driver.catchup_responses request_id <> (not fail_lookup && not close_window) then
      failwith "reply after lookup did not honor its window";
    Lwt_main.run (let open Lwt.Syntax in
      let* () = Octra_net.P2p_conn.close conn in Lwt_unix.close remote)
  ) [false, true; true, true; false, false; true, false]

let test_reply_query_cancel () =
  let chain_id = "octra-test-reply-cancel" in
  let driver = driver chain_id in
  let peer_id = Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val1") in
  let local, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let conn = Octra_net.P2p_conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator
    local ~peer_id ~addr:"reply-cancel-test" ~direction:Octra_net.P2p_conn.Inbound in
  Hashtbl.add driver.swarm.peers peer_id conn;
  let pending = C_driver.query_catchup_range driver ~from_epoch:1L ~max_epochs:1
    ~timeout_seconds:120. ~validate:(fun _ -> true) ~prove:(fun _ -> false) in
  if Lwt_mvar.is_empty conn.write_queue then failwith "range query was not sent";
  let frame = Lwt_main.run (Lwt_mvar.take conn.write_queue) in
  let query = C_codec.decode_catchup_query_range frame.payload in
  let window = Hashtbl.find driver.catchup_query_windows query.request_id in
  (match C_reply_window.take ~now:(Mtime_clock.elapsed_ns ()) ~peer:peer_id window.replies with
   | C_reply_window.Read _ -> () | _ -> failwith "sent range query did not register peer");
  Lwt.cancel pending;
  Lwt_main.run (Lwt.catch
    (fun () -> let open Lwt.Syntax in let* _ = pending in Lwt.return_unit)
    (function Lwt.Canceled -> Lwt.return_unit | error -> Lwt.fail error));
  if Hashtbl.length driver.catchup_query_windows <> 0
    || Hashtbl.length driver.catchup_responses <> 0 then failwith "cancelled range query retained state";
  Lwt_main.run (let open Lwt.Syntax in
    let* () = Octra_net.P2p_conn.close conn in Lwt_unix.close remote)

let test_catchup_keeps_reports active =
  let chain_id = "octra-test-round-reports" in
  let members = List.init 34 (fun index ->
    let address = "val" ^ string_of_int index in
    C_types.{address; pubkey = public_key address}) in
  let members = match C_types.make_weighted_validator_set (List.map (fun member -> member, Z.one) members) with
    | Ok value -> value | Error reason -> failwith reason in
  let policy = C_quorum_policy.make ~count_epoch:0L ~stake_epoch:(if active then Some 1L else None)
    ~round_epoch:(if active then Some 1L else None) in
  let base = driver chain_id in
  let driver = C_driver.create_for_policy policy ~config:base.config ~validator_set:members
    ~swarm:base.swarm ~start_height:1L ~sync_log:(C_sync_log.memory ())
    ~relief_log:(C_relief_log.memory ()) ~vote_log:(C_vote_log.memory ()) in
  driver.running <- true;
  C_engine.start_height driver.engine 1L;
  C_engine.realign_round driver.engine 117;
  let io = Octra_node_runtime.Consensus_catchup_shell.driver_io_of_driver driver in
  let local_fd, remote_fd = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let conn = Octra_net.P2p_conn.create
    ~peer_class:Octra_net.P2p_frame_budget.Observer local_fd
    ~peer_id:"round-reports" ~addr:"198.51.100.29:19000"
    ~direction:Octra_net.P2p_conn.Inbound in
  for index = 1 to 12 do
    if not active && driver.engine.state.round < 117 then C_engine.realign_round driver.engine 117;
    let before_round = driver.engine.state.round in
    let validator = "val" ^ string_of_int index in
    let sync = C_codec.{chain_id; epoch_id = 1L; round = 140;
      step = C_types.ProposeStep; validator; request = false; signature = ""} in
    let sync = {sync with signature = sign validator (C_hash.round_sync_sign_bytes sync)} in
    if index = 12 then begin
      let invalid = {sync with signature = String.make 64 '\x00'} in
      Lwt_main.run (C_driver.on_p2p_message driver conn Octra_net.P2p_frame.{
        msg_type = msg_cons_round_sync; payload = C_codec.encode_round_sync invalid});
      if driver.engine.state.round <> before_round then
        failwith "invalid signature advanced the consensus round"
    end;
    Lwt_main.run (C_driver.on_p2p_message driver conn Octra_net.P2p_frame.{
      msg_type = msg_cons_round_sync; payload = C_codec.encode_round_sync sync});
    let expected = if index < 12 then 117 else 140 in
    if active && driver.engine.state.round <> expected then
      failwith (Printf.sprintf "round reports = %d got = %d expected = %d weight = %s"
        index driver.engine.state.round expected
        (Z.to_string (C_types.round_skip_weight driver.engine.vs)));
    let generation = driver.engine.generation in
    Lwt_main.run (io.advance_height 1L);
    Lwt_main.run (io.start_height 1L);
    if not active && driver.engine.generation <= generation then
      failwith "published catchup clock changed before activation"
  done;
  if members.quorum <> 23 || active && driver.engine.state.round <> 140 then
    failwith "round convergence changed the validator quorum";
  Lwt_main.run (C_driver.stop driver);
  Lwt_main.run (Octra_net.P2p_conn.close conn);
  Lwt_main.run (Lwt_unix.close remote_fd)

let test_query_service () =
  let module F = Octra_net.P2p_frame in
  let module N = Octra_net.P2p_conn in
  List.iter (fun msg_type -> List.iter (fun member ->
    let chain_id = "octra-test-query-service" in
    let base = driver chain_id in
    let reads = ref 0 and signs = ref 0 and epochs = ref 0 in
    let config = C_driver.{base.config with
      sign_fn = (fun bytes -> incr signs; sign "val0" bytes);
      lookup_bundle = (fun _ -> incr reads; Some ([], [], []));
      lookup_catchup_range = (fun ~from_epoch:_ ~max_epochs ->
        incr reads; epochs := max_epochs; `NotFound)} in
    let driver = {base with C_driver.config} in
    let local, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    let peer_id = if member then Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val1")
      else "observer" in
    let conn = N.create ~peer_class:Octra_net.P2p_frame_budget.Observer local
      ~peer_id ~addr:"local" ~direction:N.Inbound in
    let request_id = C_hash.mark_complete_catchup_request (String.make 32 's') in
    let proposal_id = String.make 32 'b' in
    let query tag = F.{msg_type = tag; payload =
      if tag = msg_query_bundle then C_codec.encode_bundle_query
        C_codec.{chain_id; epoch_id = 1L; proposal_id}
      else C_codec.encode_catchup_query_range C_codec.{chain_id; request_id;
        from_epoch = 1L; max_epochs = 16}} in
    let pending = C_driver.on_p2p_message driver conn (query msg_type) in
    if !reads <> 1 || !signs <> 1 || not (Lwt.is_sleeping pending) then
      failwith "initial service did not retain write permit";
    for _ = 1 to 20 do
      List.iter (fun tag -> Lwt_main.run (C_driver.on_p2p_message driver conn (query tag)))
        [F.msg_query_bundle; F.msg_query_catchup_range; F.msg_query_catchup_range_full]
    done;
    if !reads <> 1 || !signs <> 1 || List.length driver.query_work.active <> 1 then
      failwith "busy service performed lookup or signing";
    if msg_type <> F.msg_query_bundle && !epochs <> 16 then
      failwith "range request work differs";
    Lwt_main.run (let open Lwt.Syntax in
      let writer = N.write_loop conn in
      let* () = pending in
      let* frame = F.read_frame remote in
      if driver.query_work.active <> [] then failwith "written reply retained permit";
      if msg_type = F.msg_query_bundle then begin
        let reply = C_codec.decode_bundle_response frame.payload in
        if reply.proposal_id <> proposal_id || reply.txs_json <> []
           || not (verify "val0" (C_hash.bundle_response_sign_bytes reply) reply.signature)
        then failwith "bundle reply changed"
      end else begin
        let modern = msg_type = F.msg_query_catchup_range_full in
        let reply = (if modern then C_codec.decode_catchup_range_response_full
          else C_codec.decode_catchup_range_response_basic) frame.payload in
        let bytes = if modern then C_hash.catchup_range_response_complete_sign_bytes
          ~from_epoch:1L reply else C_hash.catchup_range_response_sign_bytes
          ~chain_id ~request_id ~responder_addr:"val0" ~from_epoch:1L
          ~records_root:(C_hash.catchup_records_root_basic []) in
        if reply.status <> "not_found" || reply.request_id <> request_id
           || not (verify "val0" bytes reply.signature)
        then failwith "range reply changed"
      end;
      let* () = N.close conn in let* () = writer in Lwt_unix.close remote)
  ) [false; true]) [F.msg_query_bundle; F.msg_query_catchup_range; F.msg_query_catchup_range_full]

let test_query_readers () =
  let module F = Octra_net.P2p_frame in
  let module N = Octra_net.P2p_conn in
  let chain_id = "octra-test-query-readers" in
  let base = driver chain_id in
  let reads = ref 0 in
  let config = C_driver.{base.config with lookup_bundle = (fun id ->
    incr reads;
    if id = String.make 32 'h' then Some ([], [], [])
    else Some ([String.make 32 'x'], [String.make (1024 * 1024) 'x'], []))} in
  let driver = {base with C_driver.config} in
  let connection name =
    let fd, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    Lwt_unix.setsockopt_int fd Unix.SO_SNDBUF 4096;
    N.create ~peer_class:Octra_net.P2p_frame_budget.Observer fd
      ~peer_id:name ~addr:"local" ~direction:N.Inbound, remote in
  let a, ar = connection "a" and b, br = connection "b" and c, cr = connection "c" in
  let request conn symbol = C_driver.on_p2p_message driver conn F.{
    msg_type = msg_query_bundle; payload = C_codec.encode_bundle_query
      C_codec.{chain_id; epoch_id = 1L; proposal_id = String.make 32 symbol}} in
  Lwt_main.run (let open Lwt.Syntax in
    let aw = N.write_loop a and bw = N.write_loop b in
    let ap = request a 'a' and bp = request b 'b' in
    let* () = Lwt.pause () in
    if not (Lwt.is_sleeping ap && Lwt.is_sleeping bp) then failwith "slow sockets completed";
    let notice = F.{msg_type = msg_tx_gossip; payload = "notice"} in
    let* () = N.send c notice in
    let cp = request c 'h' in
    if !reads <> 2 || not (Lwt.is_sleeping cp) then
      failwith "query did not wait for ordinary write";
    let cw = N.write_loop c in
    let* prior = F.read_frame cr in
    if prior.payload <> notice.payload then failwith "ordinary frame changed";
    let* () = cp in
    if !reads <> 3 then failwith "slow readers captured query lane";
    let* reply = F.read_frame cr in
    if (C_codec.decode_bundle_response reply.payload).txs_json <> [] then
      failwith "honest reader got different reply";
    let* () = N.close a in let* () = N.close b in let* () = N.close c in
    let* () = Lwt.join [ap; bp; aw; bw; cw] in
    if driver.query_work.active <> [] then failwith "closed readers retained query bytes";
    Lwt_list.iter_s Lwt_unix.close [ar; br; cr])

let test_query_exceptions () =
  List.iter (fun at_sign ->
    let base = driver "octra-test-query-errors" in
    let config = C_driver.{base.config with
      lookup_bundle = (fun _ -> if at_sign then Some ([], [], []) else failwith "lookup failed");
      sign_fn = (fun _ -> failwith "sign failed")} in
    let driver = {base with C_driver.config} in
    let fd, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    let conn = Octra_net.P2p_conn.create ~peer_class:Octra_net.P2p_frame_budget.Observer fd
      ~peer_id:"error-reader" ~addr:"local" ~direction:Octra_net.P2p_conn.Inbound in
    Lwt_main.run (let open Lwt.Syntax in
      let* () = C_driver.on_p2p_message driver conn Octra_net.P2p_frame.{
        msg_type = msg_query_bundle; payload = C_codec.encode_bundle_query
          C_codec.{chain_id = config.chain_id; epoch_id = 1L; proposal_id = String.make 32 'e'}} in
      if driver.query_work.active <> [] then failwith "query exception retained reservation";
      let* () = Octra_net.P2p_conn.close conn in Lwt_unix.close remote)) [false; true]

let range_record chain_id epoch_id =
  let value = proposal chain_id ~epoch_id ~round:0 in
  C_codec.{epoch_id; prev_state_root = value.header.prev_state_root;
    state_root = value.header.proposed_state_root; tx_list_hash = value.header.tx_list_hash;
    tx_hashes = []; txs_json = []; receipt_root = value.header.receipt_root;
    receipts_json = []; epoch_ts = 1.; creator_addr = value.header.creator_addr;
    commit_round = 0; reward_source = Some C_types.{reward_proposer_addr = "val001";
      reward_proposer_public_key = Some (public_key "val1");
      reward_members = [{reward_address = "val001"; reward_public_key = Some (public_key "val1");
        reward_weight = Z.one}]};
    finality = Some {finalize = certificate value; validator_set}}

let test_range_page ~member ~busy ~requested ~available ~returned ~reserved =
  let module F = Octra_net.P2p_frame in
  let module N = Octra_net.P2p_conn in
  let module O = Octra_net.P2p_outbox in
  let module Q = C_query_work in
  let chain_id = "octra-test-range-page" in
  let base = driver chain_id in
  let local, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let peer = if member then Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val1")
    else "observer" in
  let clock = ref 1. in
  let conn = N.create ~peer_class:Octra_net.P2p_frame_budget.Observer ~window_clock:(fun () -> !clock)
    local ~peer_id:peer ~addr:"range" ~direction:N.Inbound in
  let limit = N.send_limit conn in
  let final = F.{msg_type = msg_cons_finalize; payload = C_codec.encode_finalize
    (certificate (proposal chain_id ~epoch_id:19L ~round:0))} in
  let records = List.init returned (fun i -> range_record chain_id (Int64.of_int (i + 1))) in
  let reads = ref [] in
  let rec node : C_driver.t = {base with config = {base.config with
    lookup_catchup_range = (fun ~from_epoch ~max_epochs ->
      let charged = (Q.Peers.find peer node.query_work.peers).bucket.credit in
      reads := (from_epoch, max_epochs, charged) :: !reads;
      let page = List.filteri (fun i _ -> i < max_epochs) records in
      `Ok (page, Some (Int64.add from_epoch (Int64.of_int (List.length page)))))}} in
  let prior = Q.{bucket = initial Int64.max_int available; seen = Int64.max_int; validator = member} in
  node.query_work <- { (Q.create Int64.max_int) with peers = Q.Peers.singleton peer prior };
  let request_id = C_hash.mark_complete_catchup_request (String.make 32 'p') in
  let packet = F.{msg_type = msg_query_catchup_range_full;
    payload = C_codec.encode_catchup_query_range C_codec.{chain_id; request_id;
      from_epoch = 1L; max_epochs = requested}} in
  let run = Lwt_main.run in
  Fun.protect ~finally:(fun () -> run (N.close conn); run (Lwt_unix.close remote)) (fun () ->
    if busy then begin
      let used = O.{route = Original; final = true; bytes = 32} in
      for _ = 1 to limit.max_frames do
        O.change conn.outbox.used used 1;
        O.sent conn.outbox ~now:!clock used
      done;
      if not (run (N.enqueue conn final)) then failwith "finalize not retained"
    end;
    let writer = N.write_loop conn in
    run (Lwt.pause ());
    if busy && not conn.credit_wait then failwith "missing consensus wait";
    let job = C_driver.on_p2p_message node conn packet in
    if reserved = 0 then begin
      if !reads <> [] || Lwt.is_sleeping job || conn.msg_count_out <> 0 then
        failwith "empty range credit performed work"
    end else begin
      if !reads = [] then failwith "range lookup blocked";
      if !reads <> [1L, reserved, Q.credit (available - reserved)] then failwith "wrong range reservation";
      let (), first = run (Lwt_unix.with_timeout 2. (fun () -> Lwt.both job (F.read_frame remote))) in
      if first.msg_type <> F.msg_catchup_range_response_full then failwith "range frame missing";
      let reply = C_codec.decode_catchup_range_response_full first.payload in
      if reply.request_id <> request_id || reply.records <> records ||
         reply.next_epoch <> Some (Int64.of_int (returned + 1)) ||
         not (verify "val0" (C_hash.catchup_range_response_complete_sign_bytes ~from_epoch:1L reply) reply.signature)
      then failwith "range reply differs"
    end;
    let remaining = (Q.Peers.find peer node.query_work.peers).bucket.credit in
    if remaining <> Q.credit (available - returned) || node.query_work.active <> [] then
      failwith "wrong range charge";
    if busy then begin
      if conn.outbox.written.all.frames <> limit.max_frames || conn.pending_writes <> 1 then
        failwith "range consumed consensus credit";
      clock := !clock +. limit.window_s +. 1.;
      Lwt_condition.broadcast conn.credit_changed ();
      if run (F.read_frame ~timeout_s:2. remote) <> final then failwith "lost retained finalize"
    end;
    run (N.close conn);
    run writer)

let test_range_pages () =
  let page = test_range_page ~member:false in
  page ~busy:true ~requested:4 ~available:16 ~returned:4 ~reserved:4;
  page ~busy:false ~requested:16 ~available:16 ~returned:16 ~reserved:16;
  page ~busy:true ~requested:16 ~available:16 ~returned:16 ~reserved:16;
  page ~busy:false ~requested:16 ~available:8 ~returned:8 ~reserved:8;
  page ~busy:false ~requested:16 ~available:4 ~returned:4 ~reserved:4;
  page ~busy:true ~requested:16 ~available:3 ~returned:0 ~reserved:0;
  page ~busy:false ~requested:16 ~available:0 ~returned:0 ~reserved:0;
  page ~busy:false ~requested:16 ~available:16 ~returned:2 ~reserved:16;
  page ~busy:false ~requested:2 ~available:16 ~returned:2 ~reserved:2;
  test_range_page ~member:true ~busy:false ~requested:16 ~available:8 ~returned:0 ~reserved:0;
  test_range_page ~member:true ~busy:false ~requested:16 ~available:32 ~returned:16 ~reserved:16

let test_query_cache () =
  let module F = Octra_net.P2p_frame in
  let module N = Octra_net.P2p_conn in
  let chain_id = "octra-test-query-cache" in
  let base = driver chain_id in
  let head = ref 1L and reads = ref 0 in
  let record = range_record chain_id 1L in
  let config = C_driver.{base.config with local_head_epoch = (fun () -> !head);
    lookup_catchup_range = (fun ~from_epoch:_ ~max_epochs:_ ->
      incr reads; `Ok ([record], Some 2L))} in
  let driver = {base with C_driver.config} in
  let local, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let conn = N.create ~peer_class:Octra_net.P2p_frame_budget.Validator local
    ~peer_id:(Octra_net.P2p_handshake.node_id_of_pubkey (public_key "val1"))
    ~addr:"local" ~direction:N.Inbound in
  Lwt_main.run (let open Lwt.Syntax in
    let writer = N.write_loop conn in
    let request index modern =
      let request_id = C_hash.mark_complete_catchup_request (String.make 31 'c' ^ string_of_int index) in
      let payload = C_codec.encode_catchup_query_range
        C_codec.{chain_id; request_id; from_epoch = 1L; max_epochs = 1} in
      let* () = C_driver.on_p2p_message driver conn F.{payload;
        msg_type = if modern then msg_query_catchup_range_full else msg_query_catchup_range} in
      let* reply = F.read_frame remote in
      let decoded = (if modern then C_codec.decode_catchup_range_response_full
        else C_codec.decode_catchup_range_response_basic) reply.payload in
      if decoded.request_id <> request_id || decoded.status <> "ok"
         || List.length decoded.records <> 1 then failwith "cached query changed reply";
      Lwt.return_unit in
    let* () = request 1 true in let* () = request 2 true in
    if !reads <> 1 then failwith "range cache did not reuse immutable records";
    let* () = request 3 false in
    if !reads <> 2 then failwith "range cache crossed wire mode";
    head := 2L;
    let* () = request 4 true in
    if !reads <> 3 || List.length driver.query_cache > 2 then failwith "range cache ignored head";
    let* () = N.close conn in let* () = writer in Lwt_unix.close remote)

let test_reply_generation () =
  let module N = Octra_net.P2p_conn in
  let module F = Octra_net.P2p_frame in
  List.iter (fun same_height ->
    let chain_id = "octra-test-reply-generation" in
    let writes = ref 0 in
    let base = driver ~persist:(fun () -> incr writes; Lwt.return_true) chain_id in
    let node = {base with C_driver.config = {base.config with can_vote = (fun () -> false)}} in
    let value = proposal chain_id ~epoch_id:1L ~round:0 in
    C_engine.cache_proposal_message node.engine value;
    let pid = C_hash.proposal_id value.header in
    List.iter (fun validator ->
      let vote = signed_vote chain_id ~epoch_id:1L ~round:0 ~vote_type:C_types.Prevote
        ~proposal_id:pid validator in
      ignore (C_engine.add_vote ~policy:node.policy node.engine.prevotes vote
        ~validator_set:node.engine.vs)) ["val1"; "val2"];
    let vote = signed_vote chain_id ~epoch_id:1L ~round:0 ~vote_type:C_types.Precommit
      ~proposal_id:pid "val0" in
    ignore (C_engine.add_vote ~policy:node.policy node.engine.precommits vote
      ~validator_set:node.engine.vs);
    let local, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    let conn = Octra_net.P2p_conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator
      local ~peer_id:"reply-generation" ~addr:"local" ~direction:Octra_net.P2p_conn.Inbound in
    Fun.protect ~finally:(fun () -> Lwt_main.run (let open Lwt.Syntax in
      let* () = Octra_net.P2p_conn.close conn in
      let* () = Lwt_unix.close remote in C_driver.stop node)) (fun () ->
      let peer_vote = signed_vote chain_id ~epoch_id:1L ~round:0 ~vote_type:C_types.Prevote ~proposal_id:pid "val2" in
      let filler = F.{msg_type = msg_cons_vote; payload = C_codec.encode_vote peer_vote} in
      let queued = fill_publications conn (fun () -> N.enqueue conn filler) in
      let response = C_driver.send_round_sync_response node conn ~requested_round:0 ~with_witness:false in
      if not (Lwt.is_sleeping response) then failwith "reply did not suspend on queue";
      let pending = match conn.pending_publication with
        | Some (p, _) when p.packet.msg_type = F.msg_cons_vote -> p.packet
        | _ -> failwith "peer vote did not wait for capacity" in
      if (C_codec.decode_vote pending.payload).validator <> "val1" then failwith "wrong waiting peer vote";
      if !writes <> 0 then failwith "test suspension occurred after persistence";
      if same_height then C_engine.realign_round node.engine 1
      else C_engine.start_height node.engine 2L;
      let fault = Some C_driver.{epoch_id = node.engine.state.height; round = 1; reason = "current fault"} in
      node.vote_fault <- fault;
      let proof = Some (node.engine.state.height, 1) in
      node.proof_lock <- proof;
      let writer = N.write_loop conn in
      let rec drain left =
        let open Lwt.Syntax in
        if left = 0 then response else
        let* frame = F.read_frame remote in
        if frame <> (if left = 1 then pending else filler) then failwith "unexpected generation reply";
        drain (left - 1) in
      Lwt_main.run (Lwt_unix.with_timeout 4. (fun () -> drain (queued + 1)));
      if !writes <> 0 || node.vote_fault <> fault || node.proof_lock <> proof
         || Hashtbl.length node.durable_votes <> 0 then
        failwith (Printf.sprintf "old reply changed current vote state same_height = %b writes = %d fault = %b proof = %b durable = %d"
          same_height !writes (node.vote_fault = fault) (node.proof_lock = proof)
          (Hashtbl.length node.durable_votes));
      if conn.msg_count_out <> queued + 1 || conn.pending_writes <> 0
         || conn.publications <> [] || Option.is_some conn.pending_publication then
        failwith "old reply emitted another vote";
      Lwt_main.run (N.close conn);
      Lwt_main.run writer)) [false; true]

let test_precommit_generation () =
  List.iter (fun same_height -> List.iter (fun result ->
    let chain_id = "octra-test-precommit-generation" in
    let pending, finish = Lwt.wait () in
    let calls = ref 0 in
    let node = driver ~persist:(fun () -> incr calls; pending) chain_id in
    let value = proposal chain_id ~epoch_id:1L ~round:0 in
    C_engine.cache_proposal_message node.engine value;
    let vote = signed_vote chain_id ~epoch_id:1L ~round:0 ~vote_type:C_types.Precommit
      ~proposal_id:(C_hash.proposal_id value.header) "val0" in
    let saving = C_driver.saved_vote node vote in
    if not (Lwt.is_sleeping saving) || !calls <> 1 then failwith "save did not suspend";
    if same_height then C_engine.realign_round node.engine 1 else C_engine.start_height node.engine 2L;
    let fault = Some C_driver.{epoch_id = node.engine.state.height; round = 1; reason = "new fault"} in
    let proof = Some (node.engine.state.height, 1) in
    node.vote_fault <- fault;
    node.proof_lock <- proof;
    Lwt.wakeup finish result;
    if Lwt_main.run saving <> None then failwith "old save returned a live vote";
    if node.vote_fault <> fault || node.proof_lock <> proof
       || Hashtbl.length node.durable_votes <> 0 then
      failwith "old save changed current vote state";
    if C_vote_log.max_round node.vote_log ~chain_id ~validator:"val0" ~epoch_id:1L <> Ok None then
      failwith "old continuation wrote the vote journal";
    Lwt_main.run (C_driver.stop node)) [false; true]) [false; true]

let test_precommit_order () =
  List.iter (fun old_result -> List.iter (fun next_result ->
    let chain_id = "octra-devnet-9871-cluster" in
    let epoch_id = Option.get (C_quorum_policy.linear_epoch ~chain_id) in
    let members = C_types.make_weighted_validator_set
      (List.map (fun member -> member, Z.one) validator_set.validators) |> Result.get_ok in
    let pending = Queue.create () in
    let node = driver ~members ~persist:(fun () ->
      let waiting, finish = Lwt.wait () in Queue.add finish pending; waiting) chain_id in
    C_engine.start_height node.engine epoch_id;
    let generation = node.engine.generation in
    let save round =
      C_engine.start_round node.engine round;
      if node.engine.generation <> generation then failwith "ordinary round changed generation";
      let offer = proposal ~members chain_id ~epoch_id ~round in
      C_engine.cache_proposal_message node.engine offer;
      let pid = C_hash.proposal_id offer.header in
      List.iter (fun validator -> ignore (C_engine.add_vote ~policy:node.policy
        node.engine.prevotes (signed_vote chain_id ~epoch_id ~round
          ~vote_type:C_types.Prevote ~proposal_id:pid validator)
        ~validator_set:node.engine.vs)) ["val0"; "val1"; "val2"];
      Hashtbl.replace node.engine.polc_by_round round pid;
      let vote = signed_vote chain_id ~epoch_id ~round
        ~vote_type:C_types.Precommit ~proposal_id:pid "val0" in
      let saving = C_driver.saved_vote node vote in
      if not (Lwt.is_sleeping saving) then failwith "round save did not suspend";
      saving, Queue.take pending in
    let first, finish_first = save 0 in
    let next, finish_next = save 1 in
    Lwt.wakeup finish_next next_result;
    if Option.is_some (Lwt_main.run next) <> next_result then failwith "new save result differs";
    let fault = node.vote_fault in
    Lwt.wakeup finish_first old_result;
    if Option.is_some (Lwt_main.run first) <> old_result then failwith "historical save result differs";
    if node.vote_fault <> fault then failwith "old completion changed newer-round fault";
    let expected = if next_result then Some (epoch_id, 1)
      else if old_result then Some (epoch_id, 0) else None in
    if node.proof_lock <> expected then failwith "old completion replaced newer proof";
    List.iter (fun (round, durable) ->
      let votes = C_vote_log.round_votes node.vote_log ~chain_id ~validator:"val0" ~epoch_id ~round |> Result.get_ok in
      if (votes <> []) <> durable then failwith "journal differs from completed persistence")
      [0, old_result; 1, next_result];
    let latest, finish_latest = save 2 in
    let proofs = C_vote_log.polc_load ~policy:node.policy node.vote_log ~chain_id
      ~epoch_id ~validator_set:node.engine.vs |> Result.get_ok in
    Option.iter (fun (_, round) ->
      if not (List.exists (fun (vote : C_types.vote) -> vote.round = round) proofs) then
        failwith "incomplete save removed durable proof") expected;
    Lwt.wakeup finish_latest true;
    if Option.is_none (Lwt_main.run latest) then failwith "latest save failed";
    if Hashtbl.length node.pending_polc <> 0 then failwith "completed saves retained proof reservations";
    Lwt_main.run (C_driver.stop node)) [false; true]) [false; true]

let test_precommit_repeat () =
  List.iter (fun changed -> List.iter (fun (first_result, second_result) ->
    let chain_id = "octra-test-precommit-repeat" in
    let pending = Queue.create () in
    let node = driver ~persist:(fun () ->
      let waiting, finish = Lwt.wait () in Queue.add finish pending; waiting) chain_id in
    let offer = proposal chain_id ~epoch_id:1L ~round:0 in
    C_engine.cache_proposal_message node.engine offer;
    let vote = signed_vote chain_id ~epoch_id:1L ~round:0 ~vote_type:C_types.Precommit
      ~proposal_id:(C_hash.proposal_id offer.header) "val0" in
    let first = C_driver.saved_vote node vote in
    let finish_first = Queue.take pending in
    if changed then C_engine.realign_round node.engine 1;
    let second = C_driver.saved_vote node vote in
    let finish_second = Queue.take pending in
    Lwt.wakeup finish_second second_result;
    if Option.is_some (Lwt_main.run second) <> second_result then failwith "repeat save result differs";
    Lwt.wakeup finish_first first_result;
    let durable = second_result || first_result && not changed in
    if Option.is_some (Lwt_main.run first) <> (not changed && durable) then
      failwith "reordered save ignored generation or durable copy";
    if Hashtbl.length node.pending_polc <> 0 then failwith "repeat retained proof reservations";
    if durable then begin
      if node.vote_fault <> None then failwith "failed repeat replaced durable success";
      C_engine.start_round node.engine 2;
      let fault = Some C_driver.{epoch_id = 1L; round = 2; reason = "newer fault"} in
      node.vote_fault <- fault;
      if Lwt_main.run (C_driver.saved_vote node vote) <> Some vote then
        failwith "saved historical vote lost";
      if node.vote_fault <> fault then failwith "saved historical vote cleared newer fault"
    end;
    Lwt_main.run (C_driver.stop node)) [true, false; false, true; true, true]) [false; true]

let test_opening_delivery () =
  let chain = "octra-test-opening-delivery" in
  let offer = proposal chain ~epoch_id:1L ~round:0 in
  Test_workspace.with_dir "opening-position" (fun dir ->
    let log = C_vote_log.disk ~data_dir:dir in
    let fresh () = driver ~opening_height:1L ~vote_log:log chain in
    let node = fresh () in
    let vote kind = signed_vote chain ~epoch_id:1L ~round:0 ~vote_type:kind
      ~proposal_id:(C_hash.proposal_id offer.header) "val0" in
    let prior = vote C_types.Prevote and last = vote C_types.Precommit in
    let position = C_opening_pipe.{latest = prior; locked = None} in
    let need = Opening_delivery.need in
    need "unrecorded ballot restored" (not (C_driver.restored_position node position));
    ignore (Result.get_ok (C_vote_log.keep log prior));
    need "disk ballot replaced engine recovery" (not (C_driver.restored_position node position));
    C_engine.restore_local_votes node.engine [prior] |> Result.get_ok;
    need "restored prevote refused" (C_driver.restored_position node position);
    let locked = C_opening_pipe.{latest = last; locked = Some last} in
    let other = fresh () in
    other.running <- false;
    C_driver.restore_precommit_lock other offer |> Result.get_ok;
    need "engine lock replaced durable ballot" (not (C_driver.restored_position other locked));
    ignore (Result.get_ok (C_vote_log.keep log last));
    C_driver.resume_local_vote other;
    need "missing lock accepted" (not (C_driver.restored_position node locked));
    need "restored precommit refused" (C_driver.restored_position other locked);
    need "unexpected lock accepted" (not (C_driver.restored_position other {locked with locked = None}));
    need "different lock round accepted" (not (C_driver.restored_position other
      {locked with locked = Some {last with round = 1}}));
    need "different locked block accepted" (not (C_driver.restored_position other
      {locked with locked = Some {last with proposal_id = Octra_net.Hash_domain.nil_hash}}));
    need "restart created a vote floor" (C_vote_log.floor log = Ok None);
    Lwt_main.run (C_driver.stop node);
    Lwt_main.run (C_driver.stop other));
  let make signer log before =
    let node = driver ~opening_signer:signer ~opening_height:1L ~vote_log:log chain in
    {node with config = {node.config with before_precommit_broadcast = before;
      lookup_bundle = (fun pid -> if pid = C_hash.proposal_id offer.header then Some ([], [], []) else None)}} in
  Opening_delivery.check make offer (fun kind who -> signed_vote chain ~epoch_id:1L ~round:0
    ~vote_type:kind ~proposal_id:(C_hash.proposal_id offer.header) who) verify

let test_join_clock () =
  let chain = "octra-test-join-clock" in
  let node = driver chain in
  let engine = node.engine in
  let peers = List.filter (fun address -> address <> node.config.my_addr) validators
    |> List.filteri (fun index _ -> index < 2) in
  let votes = List.map (signed_vote chain ~epoch_id:1L ~round:0 ~vote_type:C_types.Prevote
    ~proposal_id:Octra_net.Hash_domain.nil_hash) peers in
  let sleep seconds =
    if seconds = 3. then begin
      List.iter (fun vote -> C_engine.on_vote engine vote ~sign_fn:node.config.sign_fn) votes;
      Lwt.return_unit
    end else if seconds = 1. then Lwt.return_unit else Lwt_unix.sleep seconds in
  Lwt_main.run (C_driver.start ~sleep node);
  let key = C_proposal_work_gate.{gen = engine.generation; height = engine.state.height; round = engine.state.round} in
  let clock = Lwt_main.run (C_proposal_work_gate.run node.proposal_work_gate ~key ~relevant:(fun () -> true)
    (fun () -> Lwt.return (C_proposal_work_gate.window ()))) in
  let unchanged = engine.state.height = 1L && engine.state.round = 0
    && engine.state.step = C_types.ProposeStep && engine.prevotes.count_total = 2
    && List.for_all (fun (v : C_types.vote) -> Hashtbl.find_opt engine.prevotes.votes v.validator = Some v) votes
    && engine.precommits.count_total = 0 && engine.pending_finalized = None in
  Lwt_main.run (C_driver.stop node);
  if not unchanged then failwith "join changed the existing ballots or phase";
  if clock = None then failwith "join has no running proposal clock"

let test_next_window () =
  let chain = "octra-test-next-window" in
  let leader epoch_id = (C_engine.leader_of validator_set ~epoch_id ~round:0).address = "val0" in
  let height = List.init 64 (fun i -> Int64.of_int (i + 1))
    |> List.find (fun epoch_id -> leader (Int64.succ epoch_id) && not (leader epoch_id)) in
  let next = Int64.succ height and seen = ref [] in
  let make_proposal requested =
    seen := (requested, C_proposal_work_gate.window ()) :: !seen;
    Lwt.return_none in
  let node = driver ~make_proposal ~time_for:(fun ~epoch_id:_ -> Epoch_time.Ready) chain in
  let now () = Int64.to_float (Mtime_clock.elapsed_ns ()) /. 1e9 in
  C_engine.start_height node.engine height;
  Lwt_main.run (C_driver.process_outputs node);
  Lwt_main.run (Lwt_unix.sleep 0.05);
  let finalized = now () in
  receive_finalize node (proposal chain ~epoch_id:height ~round:0);
  settle ();
  Lwt_main.run (C_driver.stop node);
  let first = List.rev !seen |> List.find_opt (fun (requested, _) -> requested = next) in
  if node.engine.state.height <> next then failwith "next height did not start";
  match first with
  | None -> failwith "next height was not proposed"
  | Some (_, Some (started, _)) when started < finalized -> failwith "next height used the window of the finalized height"
  | Some _ -> ()

let () = if Array.to_list Sys.argv = [Sys.argv.(0); "--join-clock"] then test_join_clock ()
else if Array.to_list Sys.argv = [Sys.argv.(0); "--receive-final"] then begin
  test_full_final (); test_writing_duplicate ()
end
else if Array.to_list Sys.argv = [Sys.argv.(0); "--parent-request"] then begin
  let failures = List.filter_map (fun (name, run) ->
    try run (); None with Failure reason -> Some (name ^ ": " ^ reason))
    ["request", test_parent_request; "early", test_early_certificate; "owners", test_reply_owners;
     "relay", test_adjacent_relay; "page", test_page_query; "turns", test_parent_turns;
     "reset", test_parent_reset; "writing", test_writing_duplicate; "full", test_full_final;
     "held reset", test_held_after_reset; "attachment", test_attached_parent] in
  if failures <> [] then failwith (String.concat "; " failures)
end
else if Array.to_list Sys.argv = [Sys.argv.(0); "--opening"] then test_opening_delivery ()
else if Array.to_list Sys.argv = [Sys.argv.(0); "--parent-votes"] then begin
  test_qc_vote progress_syncs; test_saved_queue (); test_parent_chain ()
end
else if Array.to_list Sys.argv = [Sys.argv.(0); "--clock"] then test_clock_pace ()
else if Array.length Sys.argv = 2 && Sys.argv.(1) = "generation" then begin
  test_reply_generation ();
  test_precommit_generation ();
  test_precommit_order ();
  test_precommit_repeat ();
  print_endline "status = pass test = reply_generation"
end else begin
  test_join_clock ();
  test_next_window ();
  test_opening_delivery ();
  test_reply_generation ();
  test_precommit_generation ();
  test_precommit_order ();
  test_precommit_repeat ();
  test_query_readers ();
  test_query_exceptions ();
  test_range_pages ();
  test_query_service ();
  test_query_cache ();
  test_vote_round_restart ();
  List.iter test_past_vote_reply ["saved"; "absent"; "failed"; "invalid"; "proof"];
  test_progress_clock ();
  test_locked_round_restart ();
  test_polc_round_restart ();
  test_late_quorum_offer ();
  List.iter (fun saved -> test_future_vote_replay ~active:true ~saved ()) [false; true];
  test_relief_wait_plan ();
  test_relief_plan_race ();
  test_catchup_keeps_round ();
  List.iter test_catchup_keeps_reports [false; true];
  test_reply_header ();
  test_reply_valid ();
  test_reply_owners ();
  test_reply_local_error ();
  test_reply_query_cancel ();
  test_future_relay ();
  test_first_round_notice ();
  test_relay_backpressure ();
  test_wait_order ();
  test_wait_jump ();
  test_future_wait ();
  test_wait_capacity ();
  test_frame_finality ();
  test_parent_vote_frame ();
  test_early_certificate ();
  test_parent_request ();
  test_adjacent_relay ();
  test_frame_round ();
  test_work_slot ();
  test_check_handoff ();
  test_reply_grace ();
  test_check_flow ();
  test_build_flow ();
  test_work_timer ();
  test_check_invalid ();
  test_build_error ();
  test_clock_pace ();
  test_pace_votes ();
  test_qc_vote progress_syncs;
  test_saved_queue ();
  test_parent_chain ();
  test_proposal_round_replay ();
  test_proposal_height_replay ();
  test_unretained_replay ();
  List.iter (fun saved -> test_future_vote_replay ~saved ()) [false; true];
  test_vote_conflict_retained ();
  test_activation_vote_replay ();
  test_activation_vote_signer ();
  test_waiting_proposal_retry ();
  test_verify_error_retry ();
  Printf.printf "status = pass test = bft_ready_replay\n%!"
end