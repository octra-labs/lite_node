(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Frame = Octra_net.P2p_frame
module Guard = Octra_net.P2p_peer_guard
module Handshake = Octra_net.P2p_handshake
module Swarm = Octra_net.P2p_swarm

let () = Mirage_crypto_rng_unix.use_default ()

let require condition message =
  if not condition then failwith message

let contains text part =
  let text_len = String.length text in
  let part_len = String.length part in
  let rec loop index =
    if part_len = 0 then true
    else if index + part_len > text_len then false
    else if String.sub text index part_len = part then true
    else loop (index + 1)
  in
  loop 0

let header msg_type payload_len =
  let frame_len = payload_len + 1 in
  let raw = Bytes.create 5 in
  Bytes.set raw 0 (Char.chr ((frame_len lsr 24) land 0xff));
  Bytes.set raw 1 (Char.chr ((frame_len lsr 16) land 0xff));
  Bytes.set raw 2 (Char.chr ((frame_len lsr 8) land 0xff));
  Bytes.set raw 3 (Char.chr (frame_len land 0xff));
  Bytes.set raw 4 (Char.chr msg_type);
  Bytes.unsafe_to_string raw

let close fd =
  Lwt.catch (fun () -> Lwt_unix.close fd) (fun _ -> Lwt.return_unit)

let pair run =
  let left, right =
    Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0
  in
  Lwt.finalize (fun () -> run left right) (fun () ->
    let open Lwt.Syntax in
    let* () = close left in
    close right)

let preauth_refusal () =
  let payload_len = Frame.handshake_payload_max + 1 in
  let raw = header Frame.msg_bundle_response payload_len in
  pair (fun writer reader ->
    let open Lwt.Syntax in
    let* () = Frame.write_all writer raw in
    Lwt.catch
      (fun () ->
        let* _ = Frame.read_handshake_frame ~timeout_s:0.1 reader in
        Lwt.return_false)
      (function
        | Failure reason ->
          Lwt.return
            (String.equal reason
               "frame_payload_limit size = 65537 max = 65536")
        | _ -> Lwt.return_false))

let identity port =
  let private_key, public_key = Mirage_crypto_ec.Ed25519.generate () in
  let pubkey = Mirage_crypto_ec.Ed25519.pub_to_octets public_key in
  let sign value = Mirage_crypto_ec.Ed25519.sign ~key:private_key value in
  let hello =
    Handshake.make_hello
      ~chain_id:"preauth-test"
      ~node_addr:"127.0.0.1"
      ~pubkey_raw:pubkey
      ~consensus_config_hash:(String.make 32 '\x11')
      ~listen_port:port
      ~best_epoch:0L
      ~best_root:(String.make 32 '\x22')
      ~sign_fn:sign
  in
  hello, sign

let refused = function
  | Handshake.Error reason ->
    contains reason "frame_payload_limit size = 65537 max = 65536"
  | Handshake.Ok _ -> false

let oversized () =
  header Frame.msg_bundle_response (Frame.handshake_payload_max + 1)

let accept_refusal () =
  let hello, sign = identity 9101 in
  pair (fun writer reader ->
    let open Lwt.Syntax in
    let* () = Frame.write_all writer (oversized ()) in
    let* result =
      Handshake.accept_handshake reader
        ~my_hello:hello
        ~allowed_pubkeys:[]
        ~sign_fn:sign
    in
    Lwt.return (refused result))

let dial_refusal () =
  let hello, sign = identity 9102 in
  pair (fun client peer ->
    let open Lwt.Syntax in
    let reject =
      let* frame = Frame.read_frame peer in
      if frame.Frame.msg_type <> Frame.msg_hello then
        Lwt.fail (Failure "dial HELLO is absent")
      else
        Frame.write_all peer (oversized ())
    in
    let* result, () =
      Lwt.both
        (Handshake.dial_handshake client
           ~my_hello:hello
           ~allowed_pubkeys:[]
           ~sign_fn:sign)
        reject
    in
    Lwt.return (refused result))

let finish_refusal () =
  let peer_hello, _ = identity 9103 in
  let local_hello, sign = identity 9104 in
  pair (fun client server ->
    let open Lwt.Syntax in
    let reject =
      let* () =
        Frame.write_frame client
          {
            Frame.msg_type = Frame.msg_hello;
            payload = Handshake.encode_hello peer_hello;
          }
      in
      let* frame = Frame.read_frame client in
      if frame.Frame.msg_type <> Frame.msg_hello_ack then
        Lwt.fail (Failure "HELLO_ACK is absent")
      else
        Frame.write_all client (oversized ())
    in
    let* result, () =
      Lwt.both
        (Handshake.accept_handshake server
           ~my_hello:local_hello
           ~allowed_pubkeys:[]
           ~sign_fn:sign)
        reject
    in
    Lwt.return (refused result))

let handshake_roundtrip () =
  let dial_hello, dial_sign = identity 9105 in
  let accept_hello, accept_sign = identity 9106 in
  pair (fun dial_fd accept_fd ->
    let open Lwt.Syntax in
    let* dial_result, accept_result =
      Lwt.both
        (Handshake.dial_handshake dial_fd
           ~my_hello:dial_hello
           ~allowed_pubkeys:[]
           ~sign_fn:dial_sign)
        (Handshake.accept_handshake accept_fd
           ~my_hello:accept_hello
           ~allowed_pubkeys:[]
           ~sign_fn:accept_sign)
    in
    Lwt.return
      (match dial_result, accept_result with
       | Handshake.Ok dial_peer, Handshake.Ok accept_peer ->
         String.equal dial_peer.Handshake.node_id accept_hello.node_id
         && String.equal accept_peer.Handshake.node_id dial_hello.node_id
       | _ -> false))

let roundtrip read msg_type payload =
  let raw = Frame.encode_frame { Frame.msg_type; payload } in
  pair (fun writer reader ->
    let open Lwt.Syntax in
    let* _, frame =
      Lwt.both
        (Frame.write_all writer raw)
        (read reader)
    in
    Lwt.return
      (frame.Frame.msg_type = msg_type
       && String.equal frame.payload payload))

let timeout_ban () =
  let guard = Guard.create () in
  let key = "127.0.0.1" in
  for index = 0 to 2 do
    ignore
      (Guard.report_bad guard
         ~now:(float_of_int index)
         ~key
         ~reason:"timeout_handshake")
  done;
  Guard.is_banned guard ~now:3.0 ~key

let frame_mix () =
  let module B = Octra_net.P2p_frame_budget in
  let state = B.create ~now:0. ~peer_class:B.Validator in
  let take now code bytes = B.admit state ~now ~msg_type:code ~bytes in
  List.iter (fun code -> require (take 1. code 20 = B.Accept) "frame refused")
    [Frame.msg_cons_vote; Frame.msg_cons_finalize; Frame.msg_tx_gossip; Frame.msg_cons_vote];
  begin match take 2. Frame.msg_cons_propose (-1) with
  | B.Drop reason -> require (reason.frames = 3 && reason.action = B.Close) "consensus refusal changed"
  | B.Accept -> failwith "invalid size accepted"
  end;
  require (B.consensus_mix state = "31:2,32:1") "accepted frame mix differs";
  require (take 60. Frame.msg_ping 1 = B.Accept && B.consensus_mix state = "31:2,32:1")
    "another lane cleared the consensus window";
  require (take 60. Frame.msg_cons_vote 1 = B.Accept && B.consensus_mix state = "31:1")
    "previous consensus window retained"

let close_waiters () =
  let module Conn = Octra_net.P2p_conn in
  pair (fun fd _ ->
    let open Lwt.Syntax in
    let conn = Conn.create ~peer_class:Octra_net.P2p_frame_budget.Observer
      fd ~peer_id:"waiting-peer" ~addr:"local" ~direction:Conn.Inbound in
    let frame = Frame.{ msg_type = msg_ping; payload = "queued" } in
    let* () = Conn.send conn frame in
    let cancelled = Conn.send conn frame in
    require (Lwt.is_sleeping cancelled) "first sender did not wait";
    Lwt.cancel cancelled;
    require (Conn.is_connected conn) "sender cancellation closed the peer";
    let waiting = Conn.send conn frame in
    require (Lwt.is_sleeping waiting) "sender did not wait for the queue";
    Lwt.finalize
      (fun () ->
        let* () = Conn.close conn in
        let* () = Lwt.pause () in
        Lwt.return (match Lwt.state waiting with
          | Lwt.Return () -> true
          | Lwt.Sleep | Lwt.Fail _ -> false))
      (fun () ->
        Lwt.cancel waiting;
        Conn.close conn))

let close_idle () =
  let module Conn = Octra_net.P2p_conn in
  pair (fun fd _ ->
    let open Lwt.Syntax in
    let conn = Conn.create ~peer_class:Octra_net.P2p_frame_budget.Observer
      fd ~peer_id:"idle-peer" ~addr:"local" ~direction:Conn.Inbound in
    let writing = Conn.write_loop conn in
    require (Lwt.is_sleeping writing) "writer did not wait for a frame";
    Lwt.finalize
      (fun () ->
        let* () = Conn.close conn in
        let* () = Lwt_unix.with_timeout 120. (fun () -> Lwt.protected writing) in
        Lwt.return (not (Conn.is_connected conn)))
      (fun () ->
        Lwt.cancel writing;
        Conn.close conn))

let write_idle () =
  let module Conn = Octra_net.P2p_conn in
  pair (fun fd peer ->
    let open Lwt.Syntax in
    Lwt_unix.setsockopt_int fd Unix.SO_SNDBUF 4096;
    Lwt_unix.setsockopt_int peer Unix.SO_RCVBUF 4096;
    let conn = Conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator
      fd ~peer_id:"paused-peer" ~addr:"local" ~direction:Conn.Inbound in
    let writing = Conn.write_loop ~idle_s:0.05 conn in
    Lwt.finalize
      (fun () ->
        let frame = Frame.{ msg_type = msg_bundle_response;
          payload = String.make (2 * 1024 * 1024) 'p' } in
        let* () = Conn.send conn frame in
        let* () = Lwt_unix.with_timeout 120. (fun () -> Lwt.protected writing) in
        require (not (Conn.is_connected conn)) "idle write kept the peer open";
        require (conn.msg_count_out = 0) "partial frame counted as sent";
        let* () = Conn.send conn frame in
        require (Lwt_mvar.is_empty conn.write_queue) "closed peer queued a frame";
        Lwt.catch
          (fun () ->
            let* _ = Frame.read_frame ~timeout_s:1.0 peer in
            Lwt.return_false)
          (function
            | Failure reason -> Lwt.return (reason = "connection_closed")
            | _ -> Lwt.return_false))
      (fun () ->
        Lwt.cancel writing;
        Conn.close conn))

let write_progress () =
  pair (fun writer reader ->
    let open Lwt.Syntax in
    Lwt_unix.setsockopt_int writer Unix.SO_SNDBUF 4096;
    Lwt_unix.setsockopt_int reader Unix.SO_RCVBUF 4096;
    let payload = String.make (256 * 1024) 'r' in
    let received = Bytes.create (String.length payload) in
    let rec read off =
      if off = Bytes.length received then Lwt.return_unit
      else
        let* count = Lwt_unix.read reader received off
          (min 4096 (Bytes.length received - off)) in
        require (count > 0) "progressing writer closed early";
        let* () = Lwt_unix.sleep 0.02 in
        read (off + count)
    in
    let started = Mtime_clock.elapsed_ns () in
    let writing =
      let* () = Frame.write_all ~idle_s:0.3 writer payload in
      Lwt.return (Int64.sub (Mtime_clock.elapsed_ns ()) started)
    in
    let* elapsed, () = Lwt.both writing (read 0) in
    Lwt.return (Int64.compare elapsed 300_000_000L > 0
      && Bytes.to_string received = payload))

let write_interval () =
  pair (fun writer _ ->
    Lwt.return (List.for_all (fun idle_s ->
      try
        ignore (Frame.write_all ~idle_s writer "");
        false
      with Invalid_argument reason -> reason = "invalid write idle interval")
      [0.; -1.; Float.nan; Float.infinity]))

let wait_release () =
  let module Conn = Octra_net.P2p_conn in
  pair (fun fd _ ->
    let open Lwt.Syntax in
    let conn = Conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator
      fd ~peer_id:"queue-peer" ~addr:"local" ~direction:Conn.Inbound in
    let proxies = Weak.create 3 in
    let run n =
      let wait, wake = Lwt.task () in
      if n = 0 then Lwt.wakeup wake ();
      let proxy = Lwt.protected conn.closed in
      Weak.set proxies n (Some proxy);
      let selected = Lwt.pick [
        Lwt.map Option.some wait;
        Lwt.map (fun () -> None) proxy;
      ] in
      if n = 1 then Lwt.wakeup wake ();
      if n = 2 then Lwt.cancel selected;
      Lwt.catch (fun () -> Lwt.map (fun _ -> ()) selected) (function
        | Lwt.Canceled when n = 2 -> Lwt.return_unit
        | error -> Lwt.fail error)
    in
    Lwt.finalize
      (fun () ->
        let* () = Lwt_list.iter_s run [0; 1; 2] in
        Gc.full_major ();
        Gc.full_major ();
        Lwt.return (List.for_all (fun n -> not (Weak.check proxies n)) [0; 1; 2]
          && Conn.is_connected conn
          && Lwt.state conn.closed = Lwt.Sleep))
      (fun () -> Conn.close conn))

let swarm port =
  let port = if port <> 0 then port else
    let socket = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
    Fun.protect ~finally:(fun () -> Unix.close socket) (fun () ->
      Unix.bind socket (Unix.ADDR_INET (Unix.inet_addr_loopback, 0));
      match Unix.getsockname socket with
      | Unix.ADDR_INET (_, port) -> port
      | _ -> failwith "listener address differs") in
  let hello, sign_fn = identity port in
  let state = Swarm.create {
    listen_port = port;
    chain_id = hello.chain_id;
    node_id = hello.node_id;
    node_addr = "127.0.0.1";
    pubkey_raw = hello.pubkey;
    consensus_config_hash = hello.consensus_config_hash;
    binary_hash = String.make 32 '\000';
    require_binary_hash = false;
    upgrade_plan = None;
    profile_plan = [];
    allowed_pubkeys = [];
    bootstrap_peers = [];
    max_peers = 8;
    sign_fn;
    best_epoch_fn = (fun () -> 0L);
    best_root_fn = (fun () -> hello.best_root);
  } in
  state.running <- true;
  state

let accept_delays () =
  let retry = [Unix.EINTR; Unix.EAGAIN; Unix.EWOULDBLOCK;
    Unix.ECONNABORTED; Unix.ENETDOWN; Unix.ENETUNREACH; Unix.EHOSTDOWN;
    Unix.EHOSTUNREACH; Unix.ENOPROTOOPT; Unix.EOPNOTSUPP; Unix.EMFILE;
    Unix.ENFILE; Unix.ENOBUFS; Unix.ENOMEM]
    @ List.map (fun code -> Unix.EUNKNOWNERR code) Octra_net.P2p_conn.accept_codes in
  List.iter (fun reason ->
    let error = Unix.Unix_error (reason, "accept", "") in
    require (Octra_net.P2p_conn.accept_delay min_int error = Some 0.01
      && Octra_net.P2p_conn.accept_delay 0 error = Some 0.01
      && Octra_net.P2p_conn.accept_delay 7 error = Some 1.
      && Octra_net.P2p_conn.accept_delay max_int error = Some 1.)
      "accept delay differs") retry;
  List.iter (fun error ->
    require (Octra_net.P2p_conn.accept_delay 0 error = None) "fatal accept retried")
    [Lwt.Canceled; Failure "accept";
     Unix.Unix_error (Unix.EBADF, "accept", "");
     Unix.Unix_error (Unix.EINVAL, "accept", "");
     Unix.Unix_error (Unix.ENOTSOCK, "accept", "");
     Unix.Unix_error (Unix.EUNKNOWNERR (-1), "accept", "")]

let accept_resume () =
  let open Lwt.Syntax in
  let state = swarm 0 in
  let socket = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  let first, first_fd = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let second, second_fd = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let pending, _ = Lwt.task () in
  let calls = ref 0 in
  let delays = ref [] in
  let take _ =
    incr calls;
    match !calls with
    | 1 | 5 -> raise (Unix.Unix_error (Unix.EMFILE, "accept", ""))
    | 2 | 3 | 6 -> Lwt.fail (Unix.Unix_error (Unix.ENOBUFS, "accept", ""))
    | 4 -> Lwt.return (first_fd, Unix.ADDR_UNIX "first")
    | 7 -> Lwt.return (second_fd, Unix.ADDR_UNIX "second")
    | _ -> pending in
  let sleep delay = delays := delay :: !delays; Lwt.pause () in
  let received, deliver = Lwt.task () in
  Swarm.set_handler state (fun _ frame ->
    if frame.Frame.msg_type = Frame.msg_tx_gossip
      && frame.payload = "recovered" && Lwt.is_sleeping received then
      Lwt.wakeup_later deliver ();
    Lwt.return_unit);
  let listening = Swarm.listen ~socket ~take ~sleep state in
  let connect client port =
    let hello, sign = identity port in
    let* result = Handshake.dial_handshake client ~my_hello:hello
      ~allowed_pubkeys:[] ~sign_fn:sign in
    require (match result with Handshake.Ok _ -> true | _ -> false)
      "recovered listener rejected handshake";
    Lwt.return_unit in
  Lwt.finalize
    (fun () ->
      let* () = connect first 9107 in
      let* () = connect second 9108 in
      let* () = Frame.write_frame second
        { Frame.msg_type = Frame.msg_tx_gossip; payload = "recovered" } in
      let* () = Lwt_unix.with_timeout 120. (fun () -> received) in
      require (Swarm.connected_count state = 2) "recovered peers missing";
      require (List.rev !delays = [0.01; 0.02; 0.04; 0.01; 0.02])
        "accept retry did not reset";
      let* () = Swarm.stop state in
      let* () = listening in
      require (Lwt_unix.state socket = Lwt_unix.Closed) "listener socket retained";
      require (Swarm.connected_count state = 0) "stopped peers remain connected";
      Lwt.return_unit)
    (fun () ->
      let* () = Swarm.stop state in
      Lwt_list.iter_s close [first; second; first_fd; second_fd; socket])

let accept_cancel ~halt sleeping =
  let open Lwt.Syntax in
  let state = swarm 0 in
  let socket = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  let paused, _ = Lwt.task () in
  let entered, enter = Lwt.task () in
  let take _ =
    if sleeping then Lwt.fail (Unix.Unix_error (Unix.EMFILE, "accept", ""))
    else begin
      Lwt.wakeup_later enter ();
      Lwt.map (fun () -> failwith "cancelled accept resumed") paused
    end in
  let sleep _ = Lwt.wakeup_later enter (); paused in
  let listening = Swarm.listen ~socket ~take ~sleep state in
  Lwt.finalize
    (fun () ->
      let* () = entered in
      let* () = if halt then Swarm.stop state else begin
        Lwt.cancel listening;
        Lwt.catch
          (fun () ->
            let* () = listening in
            Lwt.fail_with "listener cancellation was swallowed")
          (function Lwt.Canceled -> Lwt.return_unit | error -> Lwt.fail error)
      end in
      let* () = if halt then listening else Lwt.return_unit in
      let* () = Swarm.stop state in
      require (Lwt.state paused = Lwt.Fail Lwt.Canceled)
        "listener stop left pending work";
      require (Lwt_unix.state socket = Lwt_unix.Closed)
        "listener stop left socket open";
      Lwt.return_unit)
    (fun () -> Swarm.stop state)

let accept_fatal () =
  let open Lwt.Syntax in
  let state = swarm 0 in
  let socket = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  let error = Unix.Unix_error (Unix.EINVAL, "accept", "") in
  let entered, enter = Lwt.task () in
  let take _ = Lwt.wakeup_later enter (); Lwt.fail error in
  let listener = Swarm.listen ~socket ~take state in
  let idle, _ = Lwt.task () in
  let tasks = Swarm.run_tasks listener [Lwt.return_unit; idle] in
  let* () = entered in
  let* () = Lwt.catch
    (fun () ->
      let* () = Lwt_unix.with_timeout 120. (fun () -> tasks) in
      Lwt.fail_with "fatal accept was hidden")
    (fun found -> if found = error then Lwt.return_unit else Lwt.fail found) in
  require (Lwt_unix.state socket = Lwt_unix.Closed) "fatal accept retained socket";
  require (Lwt.state idle = Lwt.Fail Lwt.Canceled) "fatal accept retained service";
  Swarm.stop state

let bootstrap_finish () =
  let open Lwt.Syntax in
  let listening, finish = Lwt.task () in
  let idle, _ = Lwt.task () in
  let tasks = Swarm.run_tasks listening [Lwt.return_unit; idle] in
  let* () = Lwt.pause () in
  require (Lwt.is_sleeping tasks) "bootstrap completion stopped listener";
  Lwt.wakeup_later finish ();
  let* () = tasks in
  require (Lwt.state idle = Lwt.Fail Lwt.Canceled) "listener completion retained service";
  Lwt.return_unit

let listen_busy () =
  let open Lwt.Syntax in
  let occupied = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  let socket = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  let* () = Lwt_unix.bind occupied (Unix.ADDR_INET (Unix.inet_addr_any, 0)) in
  Lwt_unix.listen occupied 1;
  let port = match Lwt_unix.getsockname occupied with
    | Unix.ADDR_INET (_, port) -> port
    | _ -> failwith "listener address differs" in
  let state = swarm port in
  Lwt.finalize
    (fun () ->
      let* () = Lwt.catch
        (fun () ->
          let* () = Swarm.listen ~socket state in
          Lwt.fail_with "occupied listener accepted")
        (function
          | Unix.Unix_error (Unix.EADDRINUSE, _, _) -> Lwt.return_unit
          | error -> Lwt.fail error) in
      require (Lwt_unix.state socket = Lwt_unix.Closed) "bind failure retained socket";
      Lwt.return_unit)
    (fun () -> let* () = Swarm.stop state in close occupied)

let late_handshake () =
  let open Lwt.Syntax in
  let state = swarm 0 in
  let client, server = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let waiting, _ = Lwt.task () in
  let handed = ref false in
  let take _ =
    if !handed then waiting else begin
      handed := true;
      Lwt.return (server, Unix.ADDR_UNIX "late")
    end in
  let listening = Swarm.listen ~take state in
  Lwt.finalize
    (fun () ->
      let* () = Lwt.pause () in
      require !handed "late handshake not started";
      let* () = Swarm.stop state in
      let* () = listening in
      require (Lwt_unix.state server = Lwt_unix.Closed)
        "stopped swarm retained handshake socket";
      require (state.pending = []) "stopped swarm retained handshake task";
      state.running <- true;
      require (Swarm.connected_count state = 0) "late handshake registered peer";
      Lwt.return_unit)
    (fun () ->
      let* () = Swarm.stop state in
      let* () = close client in
      close server)

let submit_frame () =
  let module Life = Octra_node_runtime.P2p_swarm_lifecycle in
  let module Pool = Octra_core.Tx_staging in
  let module P = Octra_node_runtime.P2p_tx_handler in
  let module T = Octra_core.Transaction in
  let module Sig = Octra_core.Tx_signature in
  let module G = Octra_net.P2p_tx_gossip in
  let module Conn = Octra_net.P2p_conn in
  let open Lwt.Syntax in
  let state = swarm 0 and hello, sign = identity 9111 in
  let pk = Base64.encode_exn hello.pubkey in
  let address = Octra_core.Crypto.Address.address_from_pubkey pk in
  let scope = Sig.Scoped ("preauth-test", "local-test") in
  let order = T.{from = address; to_ = address; nonce = 1; timestamp = 1.; amount = Z.zero;
    ou = {max_fee = Z.of_int 1000; vm_budget = Z.of_int 50}; signature = ""; public_key = Some pk;
    op_type = ProgramExec; encrypted_data = Some "read"; message = Some "[]"} in
  let order = {order with T.signature = Sig.order_bytes scope order |> Result.get_ok |> sign |> Base64.encode_exn} in
  let member = T.Budgeted order in
  let hash = T.request_id member and json = T.request_bytes member in
  let guard = Octra_net.P2p_tx_gossip_guard.create () in
  let tx = Life.{guard; timed = (fun () -> false); signing = (fun () -> scope);
    has_tx = (fun _ -> false); find_tx = (fun _ -> None); sender_pk = (fun _ -> None);
    find_account = (fun _ -> None); add_tx = (fun _ -> failwith "priced order entered fixed queue");
    now = (fun () -> 1.); max_drift = 300.} in
  let deps = Life.{tx; observer = true; on_consensus = (fun _ _ -> Lwt.return_unit);
    on_resource_compute = (fun _ _ -> ())} in
  let source = ref true and checks = ref [] and stages = ref [] in
  let pool voter = P.{find = (fun id -> if !source && id = hash then Some order else None);
    stage = (fun value -> require (value = order) "signed order changed"; stages := voter :: !stages;
      Lwt.return_error ("pre_verify_unavailable", "validator relay unavailable"))} in
  let budget ~voter ~peer:_ ~now:_ ~hash:_ ~bytes:_ = checks := voter :: !checks; true in
  pair (fun fd peer ->
    let conn = Conn.create ~peer_class:Octra_net.P2p_frame_budget.Observer fd
      ~peer_id:hello.node_id ~addr:"local" ~direction:Conn.Inbound in
    require (Swarm.add_peer state ~generation:state.generation conn hello) "peer not registered";
    let writer = Conn.write_loop conn in
    let handle msg = Life.handle_frame ~relay:(budget, Some (pool true)) ~orders:(pool false)
      deps state conn Frame.{msg_type = msg_tx_gossip; payload = G.encode msg} in
    let fetch voter =
      let* () = handle (Get [hash]) in
      let+ frame = Frame.read_frame peer in
      require (Pool.relay_body hash = Some (order.op_type, String.length json)
        && Octra_node_runtime.Submit_relay.heavy_body hash =
          (if G.is_light frame.payload then None else Some (String.length frame.payload)))
        "priced reply queue differs from receiver";
      require (List.hd !checks = voter && G.decode frame.payload = Tx {hash; tx_json = json})
        "reply membership or bytes differ";
      frame in
    let held = ref None and attempts = ref 0 and announced = ref [] in
    let receiver = {tx with Life.guard = Octra_net.P2p_tx_gossip_guard.create ()} in
    let accept ~busy frame =
      let orders = P.{find = (fun id -> if id = hash then !held else None);
        stage = (fun item -> incr attempts; require (item = order) "receiver got different order";
          if busy then Lwt.return_error ("pre_verify_busy", "queue busy")
          else (held := Some item; Lwt.return_ok hash))} in
      let transport = Life.{send_tx_gossip = (fun _ -> failwith "unexpected reply");
        send_batch = (fun _ -> failwith "unexpected body request");
        broadcast_tx_gossip = (fun raw -> announced := G.decode raw :: !announced);
        report_bad_peer = failwith; close_peer = (fun () -> failwith "unexpected close")} in
      Life.handle_frame_with_transport ~orders ~observer:false ~peer_id:"local-observer" ~tx:receiver ~transport
        ~on_consensus:(fun () -> failwith "unexpected consensus") ~on_resource_compute:(fun () -> failwith "unexpected compute") frame in
    let due () = List.mem hash (Pool.Notices.due ~now:1. ~limit:64) in
    Lwt.finalize (fun () ->
      Pool.clear ();
      let staged = {order with T.ou = Pool.Reserved {limits = order.ou; held = order.ou.max_fee; parent = "paid"}} in
      ignore (Result.get_ok (Pool.stage ~hash ~bytes:(String.length json) ~ou:order.ou.vm_budget
        ~accept:(fun () -> Ok ()) ~lookup:(fun _ -> Some (Z.of_int 100_000,0)) staged));
      Pool.Notices.offer hash;
      require (due ()) "order not offered";
      let* _ = fetch false in
      let* () = handle (Inv [hash]) in
      require (due ()) "unlisted peer retired order";
      Swarm.set_validator_pubkeys state [hello.pubkey] |> Result.get_ok;
      let* body = fetch true in
      let* () = accept ~busy:true body in
      require (!attempts = 1 && !held = None && !announced = [] && due ()) "socket write retired order";
      let* body = fetch true in
      let* () = accept ~busy:false body in
      require (!attempts = 2 && !held = Some order && !announced = [Inv [hash]] && due ()) "receiver did not stage order";
      let* () = handle (List.hd !announced) in
      require (not (due ())) "voter inventory did not retire order";
      source := false;
      let* () = handle (Tx {hash; tx_json = json}) in
      require (!stages = [true] && !checks = [true; true; false]) "voter order skipped observer intake";
      Lwt.return_unit) (fun () -> Pool.clear (); let* () = Conn.close conn in let* () = writer in Swarm.stop state))

let submit_peers () =
  let module Conn = Octra_net.P2p_conn in
  let module Relay = Octra_node_runtime.Submit_relay in
  let module G = Octra_net.P2p_tx_gossip in
  let open Lwt.Syntax in
  let state = swarm 0 in
  let hello, _ = identity 9110 in
  let* () = pair (fun left _ -> pair (fun right _ ->
    let s = swarm 0 and other, _ = identity 9112 in
    let add fd (row : Handshake.hello) =
      let c = Conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator fd
        ~peer_id:row.node_id ~addr:"local" ~direction:Conn.Inbound in
      require (Swarm.add_peer s ~generation:s.generation c row) "voter not registered"; c in
    let a = add left hello and b = add right other in
    Swarm.set_validator_pubkeys s [hello.pubkey;other.pubkey] |> Result.get_ok;
    let send () = Swarm.announce_to_voters s [String.make 64 'b'] in
    Lwt.finalize (fun () ->
      let* sent = send () in
      require (sent && List.length a.writes + List.length b.writes = 1) "inventory not sent to exactly one voter";
      let+ sent = send () in
      require (sent && List.length a.writes = 1 && List.length b.writes = 1) "inventory did not rotate")
      (fun () -> Swarm.stop s))) in
  let available () = Relay.following ~recovery:false ~quarantine:false ~head:(Some 10)
    ~finalized:11 ~queued:None ~linked:(fun () -> Swarm.has_voter state) in
  pair (fun fd peer ->
    let conn = Conn.create ~peer_class:Octra_net.P2p_frame_budget.Observer
      fd ~peer_id:hello.node_id ~addr:"local" ~direction:Conn.Inbound in
    require (Swarm.add_peer state ~generation:state.generation conn hello) "test peer not added";
    let hashes = [String.make 64 'a'] in
    Lwt.finalize (fun () ->
      require (not (available ())) "observer trusted peer before membership";
      let* sent = Swarm.announce_to_voters state hashes in
      require (not sent && conn.writes = []) "announcement without membership";
      Swarm.set_validator_pubkeys state [state.config.pubkey_raw] |> Result.get_ok;
      require (not (available ())) "observer treated unlisted peer as voter";
      let* sent = Swarm.announce_to_voters state hashes in
      require (not sent && conn.writes = []) "announcement to unlisted peer";
      Swarm.set_validator_pubkeys state [hello.pubkey] |> Result.get_ok;
      require (available ()) "observer ignored listed peer";
      let* sent = Swarm.announce_to_voters state hashes in
      require sent "announcement not accepted by voter link";
      let writer = Conn.write_loop conn in
      let* frame = Frame.read_frame peer in
      require (frame.msg_type = Frame.msg_tx_gossip && G.decode frame.payload = Inv hashes)
        "voter received another inventory";
      let* () = Conn.close conn in
      let* () = writer in
      require (not (available ())) "closed voter link available";
      Lwt.return_unit) (fun () -> Swarm.stop state))

let old_peer () =
  let module Conn = Octra_net.P2p_conn in
  let open Lwt.Syntax in
  let state = swarm 0 in
  let generation = state.generation in
  let hello, _ = identity 9110 in
  pair (fun fd _ ->
    let conn = Conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator
      fd ~peer_id:hello.node_id ~addr:"old" ~direction:Conn.Inbound in
    let* () = Swarm.stop state in
    state.running <- true;
    require (not (Swarm.add_peer state ~generation conn hello))
      "previous generation registered peer";
    let* () = Lwt.pause () in
    require (Swarm.connected_count state = 0 && not (Conn.is_connected conn))
      "previous generation retained peer";
    Lwt.return true)

let bootstrap_stop () =
  let open Lwt.Syntax in
  let base = swarm 0 in
  let remote = swarm 0 in
  let endpoint = Printf.sprintf "127.0.0.1:%d" remote.config.listen_port in
  let state = Swarm.create { base.config with bootstrap_peers = [endpoint] } in
  let rec wait () =
    if Hashtbl.mem state.dialing endpoint && List.length state.pending = 1 then
      Lwt.return_unit
    else let* () = Lwt_unix.sleep 0.001 in wait () in
  let run () =
    let task = Swarm.start state ~on_message:(fun _ _ -> Lwt.return_unit) in
    Lwt.finalize
      (fun () ->
        let* () = wait () in
        let* () = Swarm.stop state in
        let* () = task in
        require (state.pending = [] && Hashtbl.length state.dialing = 0)
          "stopped bootstrap retained work";
        Lwt.return_unit)
      (fun () -> Lwt.cancel task; Swarm.stop state) in
  let* () = run () in
  run ()

let dial_stop () =
  let open Lwt.Syntax in
  let state = swarm 0 in
  let listener = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  let* () = Lwt_unix.bind listener (Unix.ADDR_INET (Unix.inet_addr_loopback, 0)) in
  Lwt_unix.listen listener 1;
  let port = match Lwt_unix.getsockname listener with
    | Unix.ADDR_INET (_, port) -> port
    | _ -> failwith "dial address differs" in
  let task = Swarm.dial state "127.0.0.1" port in
  Lwt.finalize
    (fun () ->
      let* server, _ = Lwt_unix.accept listener in
      Lwt.finalize
        (fun () ->
          let* _ = Frame.read_handshake_frame ~timeout_s:1.0 server in
          let error = Failure "listener failed" in
          let* () = Lwt.catch
            (fun () -> Swarm.run_tasks ~stop:(fun () -> Swarm.stop state)
              (Lwt.fail error) [Lwt.map (fun _ -> ()) task])
            (fun caught -> if caught == error then Lwt.return_unit else Lwt.fail caught) in
          require (state.pending = [] &&
            (Lwt.state task = Lwt.Fail Lwt.Canceled || Lwt.state task = Lwt.Return None))
            "stopped dial retained work";
          Lwt.catch
            (fun () ->
              let* _ = Frame.read_handshake_frame ~timeout_s:1.0 server in
              Lwt.fail_with "stopped dial retained socket")
            (function
              | Failure reason when reason = "connection_closed" -> Lwt.return_unit
              | error -> Lwt.fail error))
        (fun () -> close server))
    (fun () ->
      let* () = Swarm.stop state in
      close listener)

let swarm_stop () =
  let open Lwt.Syntax in
  let state = swarm 0 in
  let run () =
    let task = Swarm.start state ~on_message:(fun _ _ -> Lwt.return_unit) in
    let duplicate = try
      ignore (Swarm.start state ~on_message:(fun _ _ -> Lwt.return_unit));
      false
    with Invalid_argument _ -> true in
    require duplicate "duplicate swarm start accepted";
    let client = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
    Lwt.finalize
      (fun () ->
        let* () = Lwt_unix.connect client
          (Unix.ADDR_INET (Unix.inet_addr_loopback, state.config.listen_port)) in
        let hello, sign_fn = identity 9111 in
        let* result = Handshake.dial_handshake client ~my_hello:hello
          ~allowed_pubkeys:[] ~sign_fn in
        require (match result with Handshake.Ok _ -> true | _ -> false)
          "real listener rejected handshake";
        let* () = Lwt.pause () in
        let* () = Swarm.stop state in
        let* () = Lwt_unix.with_timeout 120. (fun () -> task) in
        require (not state.running && Swarm.connected_count state = 0)
          "swarm shutdown incomplete";
        Lwt.return_unit)
      (fun () ->
        Lwt.cancel task;
        let* () = Swarm.stop state in
        close client) in
  let* () = run () in
  run ()

let run_case name run =
  try Lwt_main.run (Lwt_unix.with_timeout 120. run)
  with error -> failwith (name ^ ": " ^ Printexc.to_string error)

let () =
  List.iter (fun reason ->
    require (Guard.handshake_penalty reason = None)
      "honest handshake refusal penalized")
    ["unknown validator pubkey"; "consensus_config_hash mismatch";
     "chain_id mismatch"; "p2p proto mismatch"];
  List.iter (fun reason ->
    require (Guard.handshake_penalty reason <> None)
      "unfinished handshake unscored")
    ["frame_payload_too_large"; "HELLO_FINISH challenge mismatch"];
  let held = Guard.create () in
  for _ = 1 to 3 do Guard.report_hold held ~now:5. ~key:"held" ~held_s:4.9 done;
  require (Guard.admit_conn held ~now:5. ~key:"held" = Guard.Drop "handshake_budget")
    "held sockets uncounted";
  require (Guard.admit_conn ~known:true held ~now:5. ~key:"held" = Guard.Drop "handshake_budget")
    "known holding pause bypassed";
  let score = List.find (fun (row : Guard.score_record) -> row.key = "held") (Guard.snapshot ~now:5. held) in
  require (score.held_s > 10. && score.pause_until = 15.) "holding pause absent from scores";
  let reports = List.filter_map (fun _ -> Guard.note_drop held ~now:5. ~key:"held"
    ~reason:"handshake_budget") (List.init 16 Fun.id) in
  require (reports = [1; 2; 4; 8; 16]) "refusal log rate differs";
  require (Guard.note_drop held ~now:15. ~key:"held" ~reason:"handshake_budget" = Some 1)
    "new refusal window hidden";
  require (Guard.note_drop held ~now:15. ~key:"held" ~reason:"peer_capacity" = Some 1)
    "changed refusal reason hidden";
  let score = List.find (fun (row : Guard.score_record) -> row.key = "held") (Guard.snapshot ~now:15. held) in
  require (score.held_s = 0. && score.pause_until = 15.) "expired hold budget exposed";
  ignore (Guard.report_bad held ~now:15. ~key:"held" ~reason:"bad_signature");
  ignore (Guard.note_drop held ~now:15. ~key:"held" ~reason:"handshake_capacity");
  let score = List.find (fun (row : Guard.score_record) -> row.key = "held") (Guard.snapshot ~now:15. held) in
  require (score.last_reason = "bad_signature" && score.bad_count = 1
    && score.drop_reason = "handshake_capacity" && score.drop_count = 1)
    "local refusal replaced penalty reason";
  List.iter (fun known ->
    let guard = Guard.create () in
    let cfg = {Guard.default with max_conn = 1} in
    ignore (Guard.report_bad guard ~now:0. ~key:"host" ~reason:"bad_signature");
    require (Guard.admit_conn ~cfg ~known guard ~now:0. ~key:"host" = Guard.Accept)
      "first connection refused";
    require (Guard.admit_conn ~cfg ~known guard ~now:1. ~key:"host" = Guard.Drop "connection_budget")
      "connection limit ignored";
    let row = List.hd (Guard.snapshot ~now:1. guard) in
    require (row.last_reason = (if known then "bad_signature" else "connection_budget")
      && row.ban_until = (if known then 0. else 121.) && row.bad_count = 1)
      "connection refusal changed penalty reason") [false; true];
  for _ = 1 to 12 do Guard.report_hold held ~now:5. ~key:"short" ~held_s:0.9 done;
  require (Guard.admit_conn held ~now:5. ~key:"short" = Guard.Drop "handshake_budget")
    "short sockets uncounted";
  require (not (Guard.is_banned held ~now:5. ~key:"held")) "work limit banned address";
  require (Guard.admit_conn held ~now:16. ~key:"held" = Guard.Accept) "work pause did not expire";
  let guarded = Guard.create () in
  for _ = 1 to 3 do ignore (Guard.report_bad guarded ~now:0. ~key:"host" ~reason:"bad_signature") done;
  require (Guard.admit_conn guarded ~now:1. ~key:"host" <> Guard.Accept) "host ban ignored";
  require (Guard.admit_conn ~known:true guarded ~now:1. ~key:"host" = Guard.Accept)
    "known host blocked before authentication";
  require (Lwt_main.run (preauth_refusal ())) "pre-auth payload accepted";
  require (Lwt_main.run (accept_refusal ())) "accept path payload accepted";
  require (Lwt_main.run (dial_refusal ())) "dial path payload accepted";
  require (Lwt_main.run (finish_refusal ())) "finish path payload accepted";
  require (Lwt_main.run (handshake_roundtrip ())) "handshake roundtrip failed";
  require
    (Lwt_main.run
       (roundtrip
          (Frame.read_handshake_frame ~timeout_s:1.0)
          Frame.msg_hello
          "hello"))
    "HELLO frame refused";
  require
    (Lwt_main.run
       (roundtrip
          (Frame.read_frame ~timeout_s:1.0)
          Frame.msg_bundle_response
          (String.make (Frame.handshake_payload_max + 1) 'x')))
    "post-auth frame refused";
  require
    (Guard.handshake_penalty "handshake timeout"
      = Some "timeout_handshake")
    "handshake timeout is unscored";
  require
    (Guard.handshake_penalty
       "handshake failed: frame_payload_limit size = 65537 max = 65536"
      = Some "invalid_frame_handshake")
    "pre-auth payload refusal is unscored";
  frame_mix ();
  require (timeout_ban ()) "handshake timeout ban is absent";
  require (Lwt_main.run (close_waiters ())) "closed peer retains pending sender";
  require (Lwt_main.run (close_idle ())) "closed peer retains idle writer";
  require (Lwt_main.run (write_idle ())) "idle write did not close cleanly";
  require (Lwt_main.run (Lwt_unix.with_timeout 120. write_progress))
    "write progress did not renew the interval";
  require (Lwt_main.run (write_interval ())) "invalid write interval accepted";
  require (Lwt_main.run (wait_release ())) "peer queue retained completed waits";
  accept_delays ();
  run_case "accept_resume" accept_resume;
  run_case "accept_stop" (fun () -> accept_cancel ~halt:true false);
  run_case "backoff_stop" (fun () -> accept_cancel ~halt:true true);
  run_case "accept_cancel" (fun () -> accept_cancel ~halt:false false);
  run_case "backoff_cancel" (fun () -> accept_cancel ~halt:false true);
  run_case "accept_fatal" accept_fatal;
  run_case "bootstrap_finish" bootstrap_finish;
  run_case "listen_busy" listen_busy;
  run_case "late_handshake" late_handshake;
  run_case "swarm_stop" swarm_stop;
  run_case "submit_peers" submit_peers;
  run_case "submit_frame" submit_frame;
  run_case "old_peer" (fun () ->
    let open Lwt.Syntax in
    let* result = old_peer () in
    require result "previous generation accepted";
    Lwt.return_unit);
  run_case "bootstrap_stop" bootstrap_stop;
  run_case "dial_stop" dial_stop;
  Printf.printf "p2p_preauth = pass cases = 33\n%!"