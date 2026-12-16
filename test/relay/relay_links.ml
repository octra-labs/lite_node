(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Octra_net
open Octra_consensus
module W = P2p_swarm
module N = P2p_conn
module F = P2p_frame
module B = P2p_frame_budget
module S = Relay_schedule

let () = Mirage_crypto_rng_unix.use_default ()
let chain_id = "octra-test-relay"
let members = ["val0"; "val1"; "val2"; "val3"]
let observers = List.init 8 (fun i -> "observer-" ^ string_of_int i)
let keys = List.map (fun name -> name, Mirage_crypto_ec.Ed25519.generate ()) ("reader" :: members @ observers)
let public_key name = Mirage_crypto_ec.Ed25519.pub_to_octets (snd (List.assoc name keys))
let id name = P2p_handshake.node_id_of_pubkey (public_key name)
let sign name = Mirage_crypto_ec.Ed25519.sign ~key:(fst (List.assoc name keys))
let validator_set = C_engine.make_validator_set
  (List.map (fun address -> C_types.{address; pubkey = public_key address}) members)
let check ok why = if not ok then failwith why
let run = Lwt_main.run

let swarm ?(port = 0) ?(profile_plan = []) ?(bootstrap_peers = []) name = W.create W.{listen_port = port; chain_id; node_id = id name; node_addr = name;
  pubkey_raw = public_key name; consensus_config_hash = String.make 32 'c'; binary_hash = String.make 32 'b';
  require_binary_hash = false; upgrade_plan = None; profile_plan; allowed_pubkeys = [];
  bootstrap_peers; max_peers = 4; sign_fn = sign name;
  best_epoch_fn = (fun () -> 0L); best_root_fn = (fun () -> Hash_domain.nil_hash)}

let signed_vote epoch_id proposal_id vote_type validator =
  let v = C_types.{chain_id; epoch_id; round = 0; vote_type; proposal_id; validator; signature = ""} in
  {v with signature = sign validator (C_hash.vote_sign_bytes v)}

let finalize parent epoch_id =
  let parent_commit = Option.map (fun f -> C_types.{certificate = certificate_of_finalize f; validator_set}) parent in
  let header = C_types.{proto_version = C_protocol.version_for_epoch epoch_id; chain_id; epoch_id;
    prev_state_root = Option.fold ~none:Hash_domain.nil_hash ~some:(fun (f : finalize) -> f.header.proposed_state_root) parent;
    tx_list_hash = C_engine.tx_list_hash_for_header []; receipt_root = C_hash.receipt_root [];
    proposed_state_root = Hash_domain.hash "test:relay:root" (Int64.to_string epoch_id);
    parent_commit_hash = C_hash.parent_commit_hash_opt parent_commit;
    creator_addr = (C_engine.leader_of validator_set ~epoch_id ~round:0).address; txid_hi = 0L; ts = Int64.to_float epoch_id} in
  let proposal_id = C_hash.proposal_id header in
  C_types.{chain_id; epoch_id; commit_round = 0; header; proposal_id; parent_commit;
    precommits = List.map (signed_vote epoch_id proposal_id Precommit) ["val0"; "val1"; "val2"]}

type edge = {conn : N.t; input : Lwt_unix.file_descr; receiver : B.t}

let link ?addr (graph : W.t) name =
  let input, output = Lwt_unix.pipe () in
  let conn = N.create ~peer_class:B.Validator output ~peer_id:(id name) ~addr:(Option.value addr ~default:name) ~direction:N.Outbound in
  Hashtbl.add graph.peers conn.peer_id conn;
  let peer_class = if graph.config.node_addr = "reader" then B.Observer else Validator in
  {conn; input; receiver = B.create ~now:0. ~peer_class}

let verify_vote (v : C_types.vote) = C_hash.verify_vote ~pubkey_raw:(public_key v.validator) v

let receive edge expected =
  let packet = run (F.read_frame ~timeout_s:1. edge.input) in
  check (packet = expected) "wire frame changed";
  check (B.admit edge.receiver ~now:1. ~msg_type:packet.msg_type ~bytes:(String.length packet.payload) = Accept)
    "receive window refused frame";
  if packet.msg_type = F.msg_cons_vote then check (verify_vote (C_codec.decode_vote packet.payload)) "vote signature"
  else if packet.msg_type = F.msg_cons_finalize then
    check (C_qc.validate_finalize ~chain_id ~validator_set ~verify_vote (C_codec.decode_finalize packet.payload) = Valid)
      "finalize certificate"
  else check ((C_codec.decode_epoch_root_query packet.payload).chain_id = chain_id) "epoch query";
  packet

let frame_wire mode =
  let reader, fd = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let c = N.create ~peer_class:B.Observer fd ~peer_id:(id "reader") ~addr:"reader" ~direction:N.Outbound in
  let writer = N.write_loop c in
  Fun.protect ~finally:(fun () -> run (N.close c); run writer; run (Lwt_unix.close reader)) (fun () ->
    let route = if mode = "--frames-copy" then P2p_outbox.Copy else Original in
    let f = finalize None 1L in
    let vote = signed_vote 1L f.proposal_id Prevote "val0" in
    let v = F.{msg_type = msg_cons_vote; payload = C_codec.encode_vote vote} in
    let q = F.{msg_type = msg_cons_finalize; payload = C_codec.encode_finalize f} in
    let edge = {input = reader; conn = c; receiver = B.create ~now:0. ~peer_class:B.Observer} in
    let exchange packet =
      let sent = run (W.enqueue_with_timeout ~route c packet W.send_deadline) in
      if not sent then begin
        let absent = run (Lwt.catch
          (fun () -> Lwt.map (fun _ -> false) (F.read_frame ~timeout_s:0.05 reader))
          (function Lwt_unix.Timeout -> Lwt.return_true | exn -> Lwt.fail exn)) in
        check (not absent) "socket frame absent"
      end;
      ignore (receive edge packet) in
    for _ = 1 to 96 do exchange v done;
    if mode = "--frames-own" then exchange v else begin
      for _ = 1 to 24 do exchange q done;
      exchange q;
      let other = {f with precommits = List.map (signed_vote 1L f.proposal_id Precommit) ["val1";"val2";"val3"]} in
      exchange {q with payload = C_codec.encode_finalize other}
    end;
    let label = if mode = "--frames-copy" then "copy" else if mode = "--frames-own" then "own" else "direct" in
    Printf.printf "status = pass mode = %s written = %d accepted = %d\n" label c.msg_count_out edge.receiver.consensus.frames)

let relay_links () =
  let source = swarm "val0" and first = swarm "val1" and middle = swarm "reader" in
  let one = link source "val1" and two = link first "reader" and back = link first "val0" in
  let incoming = link middle "val1" and origin = link middle "val0" in
  let leaves = List.map (link middle) ["val2"; "val3"] in
  let edges = [one; two; back; incoming; origin] @ leaves in
  List.iter (fun g -> W.set_validator_pubkeys g (List.map public_key members) |> Result.get_ok) [source; first; middle];
  let writers = List.map (fun e -> N.write_loop e.conn) edges in
  Fun.protect ~finally:(fun () ->
    List.iter (fun e -> run (N.close e.conn); run (Lwt_unix.close e.input)) edges; run (Lwt.join writers)) (fun () ->
    let current = ref None in
    S.epochs (fun epoch msg ->
      let epoch_id = Int64.of_int epoch in
      if msg = Query then begin
        current := Some (finalize !current epoch_id);
        let q = F.{msg_type = msg_query_epoch_root; payload = C_codec.encode_epoch_root_query C_codec.{chain_id; epoch_id}} in
        List.iter (fun e ->
          run (W.send_to middle ~peer_id:e.conn.peer_id q); ignore (receive e q)) leaves
      end else begin
        let f = Option.get !current in
        let packet = if msg = Finalize then F.{msg_type = msg_cons_finalize; payload = C_codec.encode_finalize f}
          else F.{msg_type = msg_cons_vote; payload = C_codec.encode_vote
            (signed_vote epoch_id f.proposal_id (if msg = Prevote then Prevote else Precommit) "val0")} in
        run (W.broadcast ~required:true source packet);
        let at_first = receive one packet in
        run (W.broadcast_except first ~except:back.conn.peer_id at_first);
        let at_middle = receive two packet in
        run (W.broadcast_except middle ~except:incoming.conn.peer_id ~origin:origin.conn.peer_id at_middle);
        List.iter (fun e -> ignore (receive e packet)) leaves
      end;
      true);
    List.iter (fun e -> check (e.conn.msg_count_out = 0 && N.write_idle e.conn) "returned to sender or origin")
      [back; incoming; origin];
    List.iter (fun e -> check (e.conn.msg_count_out = 160 && e.conn.outbox.used.copies.frames = 120
      && e.conn.outbox.relay_skips = 0 && e.conn.outbox.finalize_skips = 0) "leaf delivery") leaves;
    W.set_validator_pubkeys middle [public_key "reader"; public_key "val0"] |> Result.get_ok;
    List.iter (fun e -> check (e.conn.local_class = B.Validator && N.peer_class e.conn = B.Observer
      && e.conn.outbox.used.all.frames = 160) "membership reset the send window") leaves);
  print_endline "status = pass test = relay_links epochs = 40 leaves = 2 votes_per_leaf = 80 finalizes_per_leaf = 40 queries_per_leaf = 40"

let pressure () =
  let input, fd = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let c = N.create ~peer_class:B.Observer fd ~peer_id:(id "reader") ~addr:"queue" ~direction:N.Outbound in
  Fun.protect ~finally:(fun () -> run (N.close c); run (Lwt_unix.close input)) (fun () ->
    let packet i =
      let f = finalize None (Int64.of_int (i+1)) in
      F.{msg_type = msg_cons_finalize; payload = C_codec.encode_finalize f} in
    let frames = List.init (N.regular_frames + 1) packet in
    let sends = List.map (fun p -> W.enqueue_with_timeout c p W.send_deadline) frames in
    check (List.for_all (fun s -> Lwt.state s = Lwt.Return true) sends
      && List.length c.writes = N.queue_frames / 2 && List.length c.publications = List.length frames - List.length c.writes)
      "reliable retention displaced the other route";
    let limit = B.observer_consensus_limit in
    let at = N.monotonic_seconds () -. limit.window_s +. 0.25 in
    let charge = P2p_outbox.{route = Original; final = true; bytes = 32} in
    for _ = 1 to limit.max_frames do
      P2p_outbox.change c.outbox.used charge 1; P2p_outbox.sent c.outbox ~now:at charge
    done;
    let writer = N.write_loop c in
    run (Lwt.pause ());
    check (c.msg_count_out = 0 && not (Lwt_unix.readable input)) "writer exceeded aggregate window";
    let edge = {input; conn = c; receiver = B.create ~now:0. ~peer_class:B.Observer} in
    List.iter (fun p -> ignore (receive edge p)) frames;
    check (List.for_all run sends && c.pending_writes = 0 && c.outbox.finalize_skips = 0
      && c.outbox.written.all.frames = List.length frames) "queue did not drain exactly";
    run (N.close c); run writer;
    Printf.printf "status = pass regular = %d retained = %d drained = %d\n" N.regular_frames (List.length frames) c.msg_count_out)

let role ?(switch = false) () =
  let module H = P2p_handshake in
  let profile = W.{epoch = 10L; config_hash = String.make 32 'd'; profile_hash = String.make 32 'e'} in
  let profile_plan = if switch then [profile] else [] in
  let a = swarm ~profile_plan ~port:11001 "val0" and b = swarm ~profile_plan ~port:11002 "reader" in
  let active = [public_key "val0"] and planned = [public_key "val0"; public_key "reader"] in
  List.iter (fun g -> W.set_validator_pubkeys g active |> Result.get_ok; g.running <- true) [a;b];
  let x,y = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let ah = W.make_my_hello a and bh = W.make_my_hello b in
  let dial, accept = run (Lwt.both
    (H.dial_handshake x ~my_hello:ah ~allowed_pubkeys:[] ~sign_fn:(sign "val0"))
    (H.accept_handshake y ~my_hello:bh ~allowed_pubkeys:active ~sign_fn:(sign "reader"))) in
  let install g local_hello fd direction = function
    | H.Ok h ->
      let c = N.create ~peer_class:B.Observer fd ~peer_id:h.node_id ~addr:"verified" ~direction in
      check (W.add_peer ~local_hello g ~generation:g.generation c h) "authenticated link refused"; c
    | _ -> failwith "local handshake failed" in
  let ab = install a ah x Outbound dial and ba = install b bh y Inbound accept in
  let wx = N.write_loop ab and wy = N.write_loop ba in
  let read fd = run (F.read_frame ~timeout_s:2. fd) in
  let handle g c f = run (W.handle_frame g (fun _ _ -> failwith "credit reached application") c f) in
  let negotiate ga ca gb cb =
    let probe = Option.get (P2p_credit.probe ca.N.lease ~now:(N.monotonic_seconds ())) in
    run (N.send ca probe);
    handle gb cb (read cb.N.fd);
    let reply = read ca.fd in handle ga ca reply; reply in
  Fun.protect ~finally:(fun () -> run (N.close ab); run (N.close ba)) (fun () ->
    let limits () = N.send_limit ab, N.send_limit ba in
    let expect l = check (limits () = (l,l)) "asymmetric transport limits" in
    let rx () = snd (B.select ab.frame_budget Consensus) in
    check (rx () = B.observer_consensus_limit) "unplanned peer promoted";
    expect B.observer_consensus_limit;
    let old_reply = negotiate a ab b ba in
    ignore (negotiate b ba a ab);
    check (limits () = (B.validator_consensus_limit,B.observer_consensus_limit)) "wrong directed credit";
    let at = N.monotonic_seconds () and used = P2p_outbox.{route=Original;final=true;bytes=32} in
    for _ = 1 to B.observer_consensus_limit.max_frames do
      P2p_outbox.change ab.outbox.used used 1; P2p_outbox.sent ab.outbox ~now:at used
    done;
    let qc = finalize None 101L in
    let encode f = F.{msg_type=msg_cons_finalize;payload=C_codec.encode_finalize f} in
    let vote = F.{msg_type=msg_cons_vote;payload=C_codec.encode_vote (signed_vote 101L qc.proposal_id Prevote "val0")} in
    let frames = [vote; encode qc; encode {qc with precommits=List.map
      (signed_vote 101L qc.proposal_id Precommit) ["val1";"val2";"val3"]}] in
    List.iter (fun f ->
      check (run (N.enqueue ~route:(if f.F.msg_type=F.msg_cons_finalize then Copy else Original) ab f)) "obligation refused";
      let got = read y in check (got = f && B.admit ba.frame_budget ~now:at ~msg_type:got.msg_type
        ~bytes:(String.length got.payload) = B.Accept) "obligation lost or over ingress") frames;
    check (ab.outbox.written.all.frames = 259) "renewal reset accounting";
    ignore (B.admit ab.frame_budget ~now:(N.monotonic_seconds ()) ~msg_type:F.msg_cons_vote ~bytes:42);
    W.set_validator_pubkeys ~planned b active |> Result.get_ok;
    handle a ab (read x);
    expect B.observer_consensus_limit;
    handle a ab old_reply;
    expect B.observer_consensus_limit;
    run (Lwt_unix.sleep 1.01);
    ignore (negotiate a ab b ba);
    expect B.observer_consensus_limit;
    W.set_validator_pubkeys ~planned a active |> Result.get_ok;
    check (W.peer_role a ab.peer_id = Observer && not (W.local_is_validator b)
      && rx () = B.validator_consensus_limit) "transport elevation changed participation";
    run (Lwt_unix.sleep 1.01);
    ignore (negotiate a ab b ba); ignore (negotiate b ba a ab);
    expect B.validator_consensus_limit;
    if switch then begin
      let tick () = run (Lwt_unix.sleep 1.01) in
      run (W.send_profile a ab); handle b ba (read y);
      run (W.send_profile b ba); handle a ab (read x);
      tick ();
      let before = Option.get (P2p_credit.probe ab.lease ~now:(N.monotonic_seconds ())) in
      run (N.send ab before); handle b ba (read y);
      let prior_reply = read x in
      let transition g = ignore (run (W.switch_profile g ~epoch:profile.epoch) |> Result.get_ok) in
      transition a;
      handle b ba (read y);
      handle a ab prior_reply;
      expect B.observer_consensus_limit;
      check (Option.is_some ab.lease.session) "kept session cannot renew after profile switch";
      tick (); ignore (negotiate a ab b ba);
      expect B.observer_consensus_limit;
      transition b;
      handle a ab (read x);
      tick (); ignore (negotiate a ab b ba); ignore (negotiate b ba a ab);
      expect B.validator_consensus_limit;
      check (Option.fold ~none:false ~some:((==) ab) (W.find_peer a ab.peer_id)
        && Option.fold ~none:false ~some:((==) ba) (W.find_peer b ba.peer_id))
        "renewal replaced authenticated socket";
      print_endline "status = pass old_reply = ignored mixed_profile = observer kept_socket = regranted"
    end;
    let probe = Option.get (P2p_credit.probe ab.lease ~now:100.) in
    let late = Option.get (P2p_credit.answer ba.lease ~now:(N.monotonic_seconds () +. 2.)
      ~sign:(sign "reader") ~allow:true ~view:b.credit_view probe.payload) in
    check (not (P2p_credit.receive ab.lease ~now:(100. +. P2p_credit.lifetime)
      ~pubkey:(public_key "reader") ~allow:true ~view:a.credit_view late.payload)) "expired request was renewed";
    List.iter (fun g -> W.set_validator_pubkeys ~planned:[public_key "val3"] g active |> Result.get_ok) [a;b];
    check (rx () = B.observer_consensus_limit && ab.frame_budget.consensus.bytes = 42)
      "revocation reset usage";
    expect B.observer_consensus_limit;
    run (N.close ab); run (N.close ba); run wx; run wy;
    print_endline "status = pass directed = validator_observer votes = 1 certificates = 2 revoked = observer replay = ignored planned = verified")

let service_credit early =
  let input, fd = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let c = N.create ~peer_class:B.Observer fd ~peer_id:(id "reader") ~addr:"service" ~direction:N.Outbound in
  let f = finalize None 1L in
  let final = F.{msg_type = msg_cons_finalize; payload = C_codec.encode_finalize f} in
  let reply = C_codec.{chain_id; epoch_id = f.epoch_id; proposal_id = f.proposal_id;
    responder_addr = "val0"; tx_hashes = []; txs_json = []; receipts_json = []; signature = ""} in
  let reply = {reply with signature = sign "val0" (C_hash.bundle_response_sign_bytes reply)} in
  let bundle = F.{msg_type = msg_bundle_response; payload = C_codec.encode_bundle_response reply} in
  Fun.protect ~finally:(fun () -> run (N.close c); run (Lwt_unix.close input)) (fun () ->
    let limit = B.observer_consensus_limit in
    let at = N.monotonic_seconds () -. limit.window_s +. 0.8 in
    let used = P2p_outbox.{route = Original; final = true; bytes = 32} in
    for _ = 1 to limit.max_frames do
      P2p_outbox.change c.outbox.used used 1; P2p_outbox.sent c.outbox ~now:at used
    done;
    check (run (N.enqueue c final)) "missing retained finalize";
    let pending = if early then Some (C_driver.send_query c bundle) else None in
    let writer = N.write_loop c in
    run (Lwt.pause ());
    let job = match pending with Some job -> job | None -> C_driver.send_query c bundle in
    let first = run (F.read_frame ~timeout_s:2. input) in
    check (first = bundle) "bundle reply waited behind consensus credit";
    let received = C_codec.decode_bundle_response first.payload in
    check (Mirage_crypto_ec.Ed25519.verify ~key:(snd (List.assoc "val0" keys))
      received.signature ~msg:(C_hash.bundle_response_sign_bytes received)) "bundle signature differs";
    run job;
    check (c.msg_count_out = 1 && c.outbox.written.all.frames = limit.max_frames &&
      c.pending_writes = 1) "bundle used consensus credit";
    check (run (F.read_frame ~timeout_s:2. input) = final && c.msg_count_out = 2
      && c.pending_writes = 0 && c.outbox.written.all.frames = 1) "retained finalize did not follow expiry";
    run (N.close c); run writer;
    print_endline "status = pass signed_bundle = first consensus_credit = unchanged retained_finalize = second")

let choose_wire bytes =
  let input, fd = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let c = N.create ~peer_class:B.Validator fd ~peer_id:(id "reader") ~addr:"choice" ~direction:N.Outbound in
  let f = finalize None 1L in
  let qc vs = F.{msg_type = msg_cons_finalize; payload = C_codec.encode_finalize
    {f with precommits = List.map (signed_vote 1L f.proposal_id Precommit) vs}} in
  let small = qc ["val1";"val2";"val3"] and large = qc members in
  let vote = F.{msg_type = msg_cons_vote; payload = C_codec.encode_vote (signed_vote 1L f.proposal_id Prevote "val0")} in
  let inv n = F.{msg_type = msg_tx_gossip; payload = P2p_tx_gossip.encode
    (P2p_tx_gossip.Inv [Digestif.SHA256.(to_hex (digest_string n))])} in
  Fun.protect ~finally:(fun () -> run (N.close c); run (Lwt_unix.close input)) (fun () ->
    let limit = B.observer_consensus_limit in
    let stamp = N.monotonic_seconds () -. limit.window_s +. 1. in
    let book size =
      let q=P2p_outbox.{route=Original; final=true; bytes=size} in
      P2p_outbox.change c.outbox.used q 1; P2p_outbox.sent c.outbox ~now:stamp q in
    if bytes then begin
      let rec fill n = if n > 0 then begin
        let k=min F.finalize_payload_max n in book k; fill (n-k) end in
      fill (limit.max_bytes - String.length small.payload)
    end else for _ = 1 to limit.max_frames do book 32 done;
    let origin = if bytes then large else vote in
    check (run (N.enqueue c origin) && run (N.enqueue c small) && run (N.enqueue ~route:Copy c small))
      "retained queue missing";
    N.set_peer_class c Observer;
    let a,b = inv "a", inv "b" in
    let tx = if bytes then [] else [a;b] |> List.map (N.send_tx c) in
    let writer = N.write_loop c in
    let get () = run (F.read_frame ~timeout_s:2. input) in
    if bytes then begin
      check (get () = small && c.outbox.written.copies.frames = 1) "runnable copy waited behind original";
      check (get () = large && get () = small) "original class order differs"
    end else begin
      check (get () = a && get () = b) "runnable tx waited behind consensus";
      run (Lwt.join tx);
      check (c.outbox.written.all.frames = limit.max_frames && c.tx_bytes = 0 && c.pending_writes = 3)
        "tx changed consensus ownership";
      check (get () = vote && get () = small && get () = small) "consensus order differs"
    end;
    check (c.pending_writes = 0 && c.writes = [] && c.waiting.all.bytes = 0 && c.outbox.finalize_skips = 0 &&
      c.msg_count_out = (if bytes then 3 else 5)) "writer did not release exactly once";
    run (N.close c); run writer;
    Printf.printf "status = pass choose = %s downgraded = true writes = %d\n" (if bytes then "bytes" else "frames") c.msg_count_out)

let choose_close () =
  let input,fd = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let c = N.create ~peer_class:B.Observer fd ~peer_id:(id "reader") ~addr:"credit" ~direction:N.Inbound in
  let final = F.{msg_type=msg_cons_finalize; payload=C_codec.encode_finalize (finalize None 1L)} in
  let used = P2p_outbox.{route=Original;final=true;bytes=32} in
  let now=N.monotonic_seconds () in
  for _ = 1 to B.observer_consensus_limit.max_frames do
    P2p_outbox.change c.outbox.used used 1; P2p_outbox.sent c.outbox ~now used
  done;
  check (run (N.enqueue c final)) "credit setup failed";
  let writer=N.write_loop c in
  run (Lwt.pause ());
  check (c.credit_wait && not (Lwt_unix.readable input)) "exhausted peer wrote";
  let remote_lease = P2p_credit.create () in
  let local = W.make_my_hello (swarm ~port:11001 "val0") and remote = W.make_my_hello (swarm ~port:11002 "reader") in
  P2p_credit.bind c.lease ~local ~remote;
  P2p_credit.bind remote_lease ~local:remote ~remote:local;
  let probe = Option.get (P2p_credit.probe c.lease ~now) in
  let view = P2p_credit.view [public_key "val0"] [] in
  let reply = Option.get (P2p_credit.answer remote_lease ~now ~sign:(sign "reader") ~allow:true ~view probe.payload) in
  check (P2p_credit.receive c.lease ~now ~pubkey:(public_key "reader") ~allow:true ~view reply.payload) "no receiver grant";
  N.set_peer_class c Validator;
  check (run (F.read_frame ~timeout_s:1. input) = final && c.outbox.written.all.frames = 257)
    "change did not wake retained sender";
  P2p_credit.clear c.lease;
  N.set_peer_class c Observer;
  check (run (N.enqueue c final) && run (N.enqueue ~route:Copy c final)) "retention failed";
  run (Lwt.pause ());
  check (c.credit_wait && c.pending_writes = 2 && not (Lwt_unix.readable input)) "downgrade refunded credit";
  run (N.close c); run writer; run (Lwt_unix.close input);
  check (c.pending_writes = 0 && c.writes = [] && c.waiting.all.bytes = 0 &&
    c.outbox.finalize_skips = 2 && c.outbox.relay_skips = 1) "close ownership differs";
  let input,fd=Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let c=N.create ~peer_class:B.Observer fd ~peer_id:(id "reader") ~addr:"closed" ~direction:N.Inbound in
  run (Lwt_unix.close input);
  check (run (N.enqueue c final)) "write error setup failed";
  let pipe = Sys.signal Sys.sigpipe Sys.Signal_ignore in
  Fun.protect ~finally:(fun () -> Sys.set_signal Sys.sigpipe pipe) (fun () -> run (N.write_loop c));
  check (not c.connected && c.msg_count_out = 0 && c.pending_writes = 0 && c.outbox.finalize_skips = 1)
    "failed socket write became a receipt";
  print_endline "status = pass change = live close = once write_error = not_written"

let flow_round () =
  let graph = swarm "val0" in
  let slow = List.map (link graph) observers and fast = link graph "val1" in
  let close e = run (N.close e.conn); run (Lwt_unix.close e.input) in
  let final epoch = F.{msg_type = msg_cons_finalize; payload = C_codec.encode_finalize (finalize None epoch)} in
  let seed = final 11L in
  let fill e =
    N.set_peer_class e.conn B.Observer;
    let rec put i =
      if List.length e.conn.publications < N.publication_frames then begin
        check (i < N.queue_frames + N.publication_frames) "queue did not fill";
        let route = if i mod 2 = 0 then P2p_outbox.Original else Copy in
        check (run (W.publish ~route ~caller:"round" e.conn seed)) "queue refused seed";
        put (i + 1)
      end in
    put 0 in
  Fun.protect ~finally:(fun () -> List.iter close (fast :: slow)) (fun () ->
    List.iter fill slow;
    let writer = N.write_loop fast.conn in
    let before_tick offer =
      let progress = Lwt.map (fun () -> true) offer in
      check (run (Lwt.choose [progress; Lwt.map (fun () -> false) (Lwt.pause ())]))
        "round publication waited for a stalled observer" in
    let first = final 12L and next = final 13L in
    before_tick (W.broadcast ~required:true graph first);
    ignore (receive fast first);
    check (List.for_all (fun e -> e.conn.connected && e.conn.msg_count_out = 0) slow)
      "first held frame closed an observer";
    let before = List.map (fun e -> List.length e.conn.writes + List.length e.conn.publications) slow in
    before_tick (W.broadcast_except graph ~except:"upstream" next);
    ignore (receive fast next);
    List.iter2 (fun e queued -> check (not e.conn.connected && e.conn.msg_count_out = 0
      && e.conn.outbox.finalize_skips = queued + 2) "mixed overflow lost an unwritten finalize") slow before;
    check (fast.conn.connected && fast.conn.msg_count_out = 2) "healthy peer missed the next round";
    run (N.close fast.conn); run writer);
  print_endline "status = pass test = flow_round observers = 8 healthy_writes = 2 timeout_turns = 0"

let pending_deadline () =
  let host = "127.0.0.1" and port = 11002 in
  let endpoint p = P2p_endpoint.to_string {host; port = p} in
  let graph = swarm ~port:11001 ~bootstrap_peers:[endpoint port] "val0" in
  graph.running <- true;
  W.set_validator_pubkeys graph (List.map public_key members) |> Result.get_ok;
  let links = ref [] in
  let attach name =
    let remote = swarm ~port:11002 name in
    let e = link ~addr:(endpoint (if name = "observer-0" then port else port + 1)) graph name in
    Hashtbl.remove graph.peers e.conn.peer_id;
    links := e :: !links;
    e, W.add_peer ~local_hello:(W.make_my_hello graph) graph ~generation:graph.generation e.conn (W.make_my_hello remote) in
  let close e = run (N.close e.conn); run (Lwt_unix.close e.input) in
  let frame i = F.{msg_type = msg_cons_finalize; payload = C_codec.encode_finalize (finalize None (Int64.of_int i))} in
  Fun.protect ~finally:(fun () -> List.iter close !links) (fun () ->
    let exercise recover name =
      let e, joined = attach name in
      check (joined && N.peer_class e.conn = B.Observer) "observer did not join";
      let first = frame 12 and last = frame 13 in
      let n = N.queue_frames / 2 + N.publication_frames in
      for _ = 1 to n do check (run (N.enqueue e.conn first)) "queue fill" done;
      let timer, expire = Lwt.task () in
      let sleep seconds = check (seconds = W.send_deadline) "wrong peer deadline"; timer in
      check (run (N.publish ~sleep ~caller:"round" ~height:13L ~route:Original e.conn last)
        && Option.is_some e.conn.pending_publication) "missing last handoff";
      if recover then begin
        let writer = N.write_loop e.conn in
        for _ = 1 to n do ignore (receive e first) done;
        ignore (receive e last);
        check (Lwt.state timer = Lwt.Fail Lwt.Canceled && e.conn.pending_publication = None
          && e.conn.connected && e.conn.outbox.finalize_skips = 0 && e.conn.msg_count_out = n + 1)
          "promoted handoff kept timer or lost bytes";
        run (N.close e.conn); run writer
      end else begin
        let start = Unix.gettimeofday () in
        Lwt.wakeup expire ();
        let stop = Unix.gettimeofday () in
        check (not e.conn.connected && e.conn.pending_publication = None
          && e.conn.msg_count_out = 0 && e.conn.outbox.finalize_skips = n + 1) "deadline lost held finalize";
        check (W.cooling graph ~now:(start +. W.send_deadline -. 0.01) e.conn.peer_id
          && not (W.cooling graph ~now:(stop +. W.send_deadline) e.conn.peer_id)) "wrong cooldown window";
        let attempts = ref [] in
        let lookup _ h p = attempts := (h, p) :: !attempts; Lwt.return [] in
        ignore (run (W.dial ~lookup graph host port));
        run (W.dial_bootstrap ~lookup graph);
        let record = P2p_peer_record.make ~chain_id ~node_addr:name ~pubkey:(public_key name)
          ~binary_hash:graph.config.binary_hash ~config_hash:graph.active_hash ~host ~port:(port + 2)
          ~features:[] ~ts:(Int64.of_float stop) ~sign_fn:(sign name) in
        W.maybe_dial_record_at ~lookup graph ~now:stop record;
        check (!attempts = [] && not (Hashtbl.mem graph.record_due (P2p_peer_record.endpoint record)))
          "cooldown started an outbound attempt";
        ignore (run (W.dial ~lookup graph host (port + 1)));
        check (!attempts = [host, port + 1]) "cooldown covered another port";
        check (not (snd (attach name))) "slow identity immediately rejoined";
        print_endline "status = pass case = cooldown known_dials = 0 neighbor_lookups = 1 record_scheduled = 0"
      end in
    exercise false "observer-0"; exercise true "observer-1")

let route_reserves () =
  let module O = P2p_outbox in
  let frame = F.{msg_type = msg_cons_finalize; payload = C_codec.encode_finalize (finalize None 3L)} in
  List.iter (fun (route, other) -> List.iter (fun bytes ->
    let e = link (swarm "val0") "reader" in
    let c = e.conn and limit = N.send_limit e.conn in
    Fun.protect ~finally:(fun () -> run (N.close c); run (Lwt_unix.close e.input)) (fun () ->
      let seed = N.charge route frame in
      let charge = if bytes then {seed with bytes = F.finalize_payload_max} else seed in
      let count = if bytes then limit.max_bytes / 2 / charge.bytes else limit.max_frames / 2 in
      for _ = 1 to count do O.change c.outbox.used charge 1; O.sent c.outbox ~now:0. charge done;
      let action route =
        check (run (N.enqueue ~route c frame)) "reserve refused ownership";
        N.write_action c ~now:1. limit B.Consensus (Some (List.hd (List.rev c.writes))) in
      check (action route = `Wait (limit.window_s -. 1.) && action other = `Send) "writer spent the other route's share";
      let fill = if bytes then N.queue_bytes / 2 / charge.bytes else N.queue_frames / 2 in
      let waiting = O.usage () in
      for _ = 1 to fill do O.change waiting charge 1 done;
      let queue = {c with waiting; credit_wait = true} in
      let room route = N.write_room queue ~consensus:true ~keep:true ~proof:None (N.charge route frame) limit in
      check (not (room route) && room other) "credit wait bypassed the other queue share")) [false; true])
    [O.Original, O.Copy; O.Copy, O.Original]

let fanout () =
  route_reserves ();
  flow_round ();
  pending_deadline ();
  let graph = swarm "val0" in
  let slow = link graph "reader" and fast = link graph "val1" in
  let voter i = F.{msg_type = msg_cons_vote; payload = C_codec.encode_vote
    (signed_vote (Int64.of_int i) Hash_domain.nil_hash Prevote "val0")} in
  let prefill = List.init N.regular_frames voter in
  let close edge = run (N.close edge.conn); run (Lwt_unix.close edge.input) in
  Fun.protect ~finally:(fun () -> close fast; close slow) (fun () ->
    List.iter (fun p -> check (run (N.enqueue slow.conn p)) "prefill") prefill;
    let fast_writer = N.write_loop fast.conn in
    let vote = voter 201 in
    let published = W.broadcast ~required:true graph vote in
    ignore (receive fast vote);
    check (not (Lwt.is_sleeping published)) "one congested peer retained the consensus caller";
    run published;
    let qc = finalize None 202L in
    let encode f = F.{msg_type = msg_cons_finalize; payload = C_codec.encode_finalize f} in
    let proofs = [encode qc; encode {qc with precommits = List.map
      (signed_vote qc.epoch_id qc.proposal_id Precommit) ["val0"; "val1"; "val3"]}] in
    check (List.hd proofs <> List.hd (List.rev proofs)) "proofs must differ";
    List.iter (fun p ->
      let relay = W.broadcast_except ~proof:qc.proposal_id graph ~except:"absent" p in
      ignore (receive fast p);
      check (not (Lwt.is_sleeping relay)) "slow forwarded finalize retained caller"; run relay) proofs;
    check (slow.conn.msg_count_out = 0) "ownership is not a socket write";
    let slow_writer = N.write_loop slow.conn in
    let actual = List.init (List.length prefill + 3) (fun _ -> run (F.read_frame ~timeout_s:1. slow.input)) in
    let votes, finals = List.partition (fun p -> p.F.msg_type = F.msg_cons_vote) actual in
    check (votes = prefill @ [vote] && finals = proofs) "wire order differs within route";
    check (slow.conn.msg_count_out = List.length prefill + 3) "unique frames were not written exactly once";
    run (N.close slow.conn); run slow_writer; run (N.close fast.conn); run fast_writer);
  print_endline "status = pass test = fanout caller = released two_proofs = written close = accounted"

let renew_credit wall =
  let module C = P2p_credit in
  let a = swarm ~port:11001 "val0" and b = swarm ~port:11002 "reader" in
  let left = link a "reader" and right = link b "val0" in
  Fun.protect ~finally:(fun () -> List.iter (fun e -> run (N.close e.conn); run (Lwt_unix.close e.input)) [left; right]) (fun () ->
    let active = List.map public_key members and sender = public_key "val0" in
    let update g planned = W.set_validator_pubkeys ~planned g active |> Result.get_ok in
    update a []; update b [];
    let x = left.conn.lease and y = right.conn.lease in
    let ah = W.make_my_hello a and bh = W.make_my_hello b in
    C.bind x ~local:ah ~remote:bh; C.bind y ~local:bh ~remote:ah;
    let legacy planned = Hash_domain.hash_encoded "octra:p2p_credit_roster" (fun buf ->
      List.iter (fun keys -> Oce1.put_list Oce1.put_hash32 buf (List.sort String.compare keys)) [active; planned]) in
    let pong ?(view = b.credit_view) at =
      let ping = Option.get (C.probe x ~now:at) in
      check (String.starts_with ~prefix:"octra/credit:" ping.payload && String.length ping.payload = 45)
        "credit probe tag differs";
      Option.get (C.answer y ~now:at ~sign:(sign "reader")
        ~allow:(W.credit_member b sender && N.peer_class right.conn = B.Validator) ~view ping.payload) in
    let receive ?(key = public_key "reader") at frame =
      C.receive x ~now:at ~pubkey:key ~allow:(W.credit_member a sender) ~view:a.credit_view frame.F.payload in
    let high () = N.send_limit left.conn = B.validator_consensus_limit in
    let t = N.monotonic_seconds () -. 16. in
    check (a.credit_view = legacy [] && receive t (pong t) && high ()) "legacy empty plan did not grant";
    let prior = x.deadline in
    update b (List.rev active);
    check (x.deadline = prior && y.issued) "schedule alone revoked grant";
    let at = t +. 2. in
    check (receive at (pong at) && high () && x.deadline = at +. C.lifetime)
      "signed renewal lost grant across equivalent schedules";
    check (b.credit_view = legacy []) "equivalent plan changed legacy empty-plan bytes";
    let mixed = t +. 4. in
    check (receive mixed (pong ~view:(legacy active) mixed) && not (high ())) "legacy differing view elevated";
    let at = t +. 6. in
    check (receive at (pong at) && high ()) "reissue failed";
    let pending = pong (t +. 8.) in
    update b (List.tl active);
    let revoked = run (Lwt_mvar.take right.conn.write_queue) in
    check (receive (t +. 8.) revoked && not (high ()) && not (receive (t +. 8.) pending)) "signed revoke failed";
    update b [sender];
    let at = t +. 10. in
    check (b.credit_view = legacy [sender] && receive at (pong at) && not (high ())) "different plan elevated";
    update b [];
    let at = t +. 12. in
    let signed = pong at in
    check (C.probe (C.create ()) ~now:at = None && not (receive ~key:(public_key "val2") at signed)
      && not (high ())) "peer without an authenticated session elevated";
    check (not (receive (at +. C.lifetime) signed) && not (high ())) "expired challenge revived";
    let ping = Option.get (C.probe y ~now:at) in
    let answer = Option.get (C.answer x ~now:at ~sign:(sign "val0")
      ~allow:(W.credit_member a (public_key "reader")) ~view:a.credit_view ping.payload) in
    check (C.receive y ~now:at ~pubkey:sender ~allow:true ~view:b.credit_view answer.payload
      && y.deadline = neg_infinity && N.send_limit right.conn = B.observer_consensus_limit)
      "authenticated nonmember obtained credit";
    if wall then begin
      let start = N.monotonic_seconds () in
      check (receive start (pong start) && high ()) "live expiry setup failed";
      run (Lwt_unix.sleep (max 0. (x.deadline -. N.monotonic_seconds ()) +. 0.01));
      check (not (high ())) "live grant survived deadline"
    end;
    Printf.printf "status = pass test = credit_renew wall_expiry = %b\n" wall)

let () = match Array.to_list Sys.argv with
  | [_; "--flow-round"] -> flow_round ()
  | [_; "--credit-renew"] -> renew_credit false
  | [_; "--credit-expiry"] -> renew_credit true
  | [_; "--no-grant"] ->
    let r,w = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    let c = N.create ~peer_class:B.Validator w ~peer_id:(id "val1") ~addr:"legacy" ~direction:N.Outbound in
    N.set_peer_class c ~local:B.Validator B.Validator;
    Fun.protect ~finally:(fun () -> run (N.close c); run (Lwt_unix.close r)) (fun () ->
      check (N.send_limit c = B.observer_consensus_limit) "quota elevated without receiver confirmation")
  | [_; "--fanout"] -> fanout ()
  | [_] -> relay_links ()
  | [_; "--frames-pressure"] -> pressure ()
  | [_; "--frames-role"] -> role ()
  | [_; "--frames-switch"] -> role ~switch:true ()
  | [_; "--service-credit"] -> service_credit false; service_credit true
  | [_; "--choose-frames"] -> choose_wire false
  | [_; "--choose-bytes"] -> choose_wire true
  | [_; "--choose-close"] -> choose_close ()
  | [_; ("--frames-own" | "--frames-direct" | "--frames-copy" as mode)] -> frame_wire mode
  | _ -> exit 64