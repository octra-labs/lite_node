(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Octra_consensus
module D = C_driver
module E = C_engine
module F = Octra_net.P2p_frame
module Conn = Octra_net.P2p_conn

let check reason ok = if not ok then failwith reason

let read_writes (conn : Conn.t) fd accept =
  let seen = ref conn.msg_count_out and received = Lwt_condition.create () in
  let rec read () =
    let open Lwt.Syntax in
    let* () = Lwt_unix.wait_read fd in
    let* frame = F.read_frame fd in
    accept frame;
    incr seen;
    Lwt_condition.signal received ();
    read () in
  let rec drained () =
    let open Lwt.Syntax in
    if conn.pending_writes > 0 || conn.publications <> [] then
      let* () = Lwt_condition.wait conn.write_changed in drained ()
    else if !seen < conn.msg_count_out then
      let* () = Lwt_condition.wait received in drained ()
    else Lwt.return_unit in
  let reader = read () in
  let finish job = Lwt_unix.with_timeout 8. (fun () ->
    Lwt.pick [Lwt.bind job drained; Lwt.protected reader]) in
  finish, reader

let record ~addr ~peer_id =
  let fd, peer = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let conn = Conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator fd ~peer_id ~addr
    ~direction:Conn.Inbound in
  let frames = ref [] in
  let finish, reader = read_writes conn peer (fun frame -> frames := frame :: !frames) in
  let writer = lazy (Conn.write_loop conn) in
  let start () = ignore (Lazy.force writer : unit Lwt.t) in
  let close () =
    Lwt.cancel reader;
    Lwt_main.run (Conn.close conn);
    if Lazy.is_val writer then Lwt_main.run (Lazy.force writer);
    Lwt_main.run (Lwt_unix.close peer) in
  conn, frames, start, finish, close

let exchange a b on_a on_b =
  let changed = Lwt_condition.create () in
  let reader conn (other : Conn.t) fn =
    let seen = ref other.msg_count_out in
    let job = Conn.read_loop conn ~on_message:(fun c frame ->
      let open Lwt.Syntax in
      let+ () = fn c frame in
      incr seen; Lwt_condition.broadcast changed ()) in
    seen, job in
  let from_b, ra = reader a b on_a and from_a, rb = reader b a on_b in
  let jobs = [ra; rb] in
  let quiet (c : Conn.t) seen = c.pending_writes = 0 && c.publications = [] && c.msg_count_out = !seen in
  let rec drain () =
    if quiet a from_a && quiet b from_b then Lwt.return_unit else
    let open Lwt.Syntax in
    let* () = Lwt.pick (List.map Lwt_condition.wait [a.write_changed; b.write_changed; changed]) in drain () in
  jobs, (fun () -> Lwt_unix.with_timeout 8. drain)

let with_channel ?window_clock sender receiver keys action =
  let module W = Octra_net.P2p_swarm in
  let module H = Octra_net.P2p_handshake in
  let run = Lwt_main.run in
  let swarm (cfg : W.config) =
    let g = W.create {cfg with max_peers = 1; listen_port = 1} in
    W.set_validator_pubkeys g keys |> Result.get_ok;
    g.running <- true; g in
  let a = swarm sender and b = swarm receiver in
  let x, y = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let ah = W.make_my_hello a and bh = W.make_my_hello b in
  let dial, inbound = run (Lwt.both
    (H.dial_handshake x ~my_hello:ah ~allowed_pubkeys:keys ~sign_fn:sender.sign_fn)
    (H.accept_handshake y ~my_hello:bh ~allowed_pubkeys:keys ~sign_fn:receiver.sign_fn)) in
  let install (g : W.t) local_hello fd direction = function
    | H.Ok h ->
      let c = Conn.create ?window_clock ~peer_class:Octra_net.P2p_frame_budget.Observer fd ~peer_id:h.node_id
        ~addr:"proof" ~direction in
      check "validator connection refused" (W.add_peer ~local_hello g ~generation:g.generation c h); c
    | H.Error reason -> failwith reason in
  let ab = install a ah x Conn.Outbound dial and ba = install b bh y Conn.Inbound inbound in
  let wx = Conn.write_loop ab and wy = Conn.write_loop ba in
  Fun.protect ~finally:(fun () -> List.iter Lwt.cancel [wx;wy]; run (Conn.close ab); run (Conn.close ba)) (fun () ->
    let handle g c = run (W.handle_frame g (fun _ _ -> failwith "expected link credit") c
      (run (F.read_frame c.Conn.fd))) in
    let grant g (c : Conn.t) h d =
      let probe = Octra_net.P2p_credit.probe c.lease ~now:(Conn.monotonic_seconds ()) |> Option.get in
      run (Conn.send c probe); handle h d; handle g c;
      check "validator credit not confirmed" (Conn.send_limit c = Octra_net.P2p_frame_budget.validator_consensus_limit) in
    grant a ab b ba; grant b ba a ab;
    action ab ba)

let connect fd peer = Conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator fd
  ~peer_id:peer.D.swarm.config.node_id ~addr:"local" ~direction:Conn.Inbound

let rec flush n = if n = 0 then Lwt.return_unit else Lwt.bind (Lwt.pause ()) (fun () -> flush (n - 1))

let receive holder receiver (proposal : C_types.propose) =
  let now = ref 0L in
  let clock () = !now in
  let holder = {holder with D.proof_clock = clock} in
  let receiver = {receiver with D.proof_clock = clock} in
  let target = Option.get proposal.valid_round in
  let pid = C_hash.proposal_id proposal.header in
  let recovered () = E.polc_matches receiver.engine ~round:target ~proposal_id:pid in
  let left, right = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let outbound = connect left holder and inbound = connect right receiver in
  Hashtbl.add receiver.swarm.peers outbound.peer_id outbound;
  Hashtbl.add holder.swarm.peers inbound.peer_id inbound;
  let delivered = ref false and asked = ref false and votes = ref [] in
  let proof = Lwt_condition.create () in
  let on_holder _ frame =
    if frame.F.msg_type = F.msg_cons_round_sync then begin
      let sync = C_codec.decode_round_sync frame.payload in
      if sync.request && sync.round = target then asked := true
    end;
    D.on_p2p_message holder inbound frame in
  let on_receiver _ frame =
    if frame.F.msg_type = F.msg_cons_propose && not !delivered then Lwt.return_unit
    else begin
      if frame.msg_type = F.msg_cons_vote then begin
        let vote = C_codec.decode_vote frame.payload in
        if vote.round = target && vote.vote_type = C_types.Prevote then votes := vote :: !votes
      end;
      let open Lwt.Syntax in
      let+ () = D.on_p2p_message receiver outbound frame in
      if recovered () then Lwt_condition.broadcast proof ()
    end in
  let jobs = [Conn.write_loop outbound; Conn.write_loop inbound;
    Conn.read_loop inbound ~on_message:on_holder; Conn.read_loop outbound ~on_message:on_receiver] in
  let tick n =
    now := Int64.mul (Int64.of_int n) 1_100_000_000L;
    Lwt_main.run (D.process_outputs receiver);
    Lwt_main.run (flush 400) in
  Fun.protect ~finally:(fun () ->
    List.iter Lwt.cancel jobs;
    Lwt_main.run (D.stop receiver);
    Lwt_main.run (D.stop holder);
    Lwt_main.run (Conn.close outbound);
    Lwt_main.run (Conn.close inbound)) (fun () ->
    receiver.running <- true;
    check "receiver already has target" (not (E.am_i_leader receiver.engine)
      && not (E.polc_request_pending receiver.engine target) && not (recovered ()));
    List.iter tick [0; 1; 2];
    check "receiver discovered an unadvertised round" (not !asked && not (recovered ()));
    delivered := true;
    Lwt_main.run (Conn.send inbound {msg_type = F.msg_cons_propose; payload = C_codec.encode_propose proposal});
    List.iter tick [3; 4; 5; 6; 7; 8];
    check "receiver did not ask for advertised proof" !asked;
    if not (recovered ()) then
      Lwt_main.run (Lwt.pick [Lwt_condition.wait proof; Lwt_unix.sleep 2.]);
    check "receiver did not recover advertised proof" (recovered ());
    let distinct = List.sort_uniq (fun (a : C_types.vote) (b : C_types.vote) ->
      String.compare a.validator b.validator) !votes in
    check "wire quorum differs" (Result.is_ok (C_vote_log.polc_check ~policy:receiver.policy
      ~chain_id:receiver.config.chain_id ~epoch_id:proposal.epoch_id ~validator_set:receiver.engine.vs distinct)
      && List.for_all (fun (v : C_types.vote) -> v.proposal_id = pid) distinct))

let shares receiver peers ~round ~pid =
  let now = ref 0L and waiting = ref None and heard = ref [] and asked = ref [] in
  let receiver = {receiver with D.proof_clock = (fun () -> !now)} in
  let setup index peer =
    let peer = {peer with D.proof_clock = receiver.proof_clock} in
    let left, right = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    let a = connect left peer and b = connect right receiver in
    Hashtbl.add receiver.swarm.peers a.peer_id a;
    Hashtbl.add peer.swarm.peers b.peer_id b;
    let on_peer _ (frame : F.frame) =
      if frame.msg_type <> F.msg_cons_round_sync then Lwt.return_unit else
      let sync = C_codec.decode_round_sync frame.payload in
      if sync.request && sync.round = round then asked := peer.config.my_addr :: !asked;
      D.on_p2p_message peer b frame in
    let on_receiver _ (frame : F.frame) =
      if frame.msg_type <> F.msg_cons_vote then Lwt.return_unit else
      let vote = C_codec.decode_vote frame.payload in
      if vote.round <> round || vote.validator <> peer.config.my_addr then Lwt.return_unit else begin
        heard := vote.validator :: !heard;
        if index = 0 then D.on_p2p_message receiver a frame
        else (waiting := Some (fun () -> D.on_p2p_message receiver a frame); Lwt.return_unit)
      end in
    let jobs = [Conn.write_loop a; Conn.write_loop b; Conn.read_loop b ~on_message:on_peer;
      Conn.read_loop a ~on_message:on_receiver] in
    fun () -> List.iter Lwt.cancel jobs; Lwt_main.run (D.stop peer);
      Lwt_main.run (Conn.close a); Lwt_main.run (Conn.close b) in
  let close = List.mapi setup peers in
  Fun.protect ~finally:(fun () -> List.iter (fun stop -> stop ()) close; Lwt_main.run (D.stop receiver)) (fun () ->
    receiver.running <- true;
    let engine = receiver.engine in
    let lock () = engine.state.locked_round, engine.state.locked_value in
    let prior = lock () in
    let proved () = E.polc_matches engine ~round ~proposal_id:pid in
    check "unexpected prior proof" (not (proved ()) && not (E.am_i_leader engine));
    for tick = 0 to 7 do
      now := Int64.mul (Int64.of_int tick) 1_100_000_000L;
      Lwt_main.run (D.process_outputs receiver);
      Lwt_main.run (flush 400)
    done;
    check "missing journal query" (List.length (List.sort_uniq String.compare !asked) = 2);
    check "missing separate replies" (List.length (List.sort_uniq String.compare !heard) = 2);
    check "two shares made a proof" (not (proved ()) && lock () = prior);
    let deliver = Option.get !waiting in
    Lwt_main.run (deliver ());
    Lwt_main.run (deliver ());
    let votes = E.polc_votes_for_round engine round in
    check "journal quorum differs" (proved () && lock () = prior && List.length votes = 3
      && Result.is_ok (C_vote_log.polc_check ~policy:receiver.policy ~chain_id:receiver.config.chain_id
        ~epoch_id:engine.state.height ~validator_set:engine.vs votes)))