(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Tx = Octra_core.Transaction
module Swarm = Octra_net.P2p_swarm
module Conn = Octra_net.P2p_conn
module Pool = Octra_core.Tx_staging
module Ledger = Octra_core.Ledger
module Store = Octra_core.Store_irmin
module Rest = Octra_node_runtime.Node_rest_facade
module Payload = Octra_core.Tx_payload
module Delivery = Octra_node_runtime.Set_delivery
module Relay = Delivery.Relay
module Post = Octra_node_runtime.Set_post
module Wiring = Octra_node_runtime.Consensus_driver_wiring

let expect label value = if not value then failwith label

let private_key =
  Mirage_crypto_ec.Ed25519.priv_of_octets (String.make 32 'd') |> Result.get_ok

let secret =
  Mirage_crypto_ec.Ed25519.priv_to_octets private_key |> Base64.encode_exn

let public_key =
  Mirage_crypto_ec.Ed25519.pub_of_priv private_key
  |> Mirage_crypto_ec.Ed25519.pub_to_octets |> Base64.encode_exn

let signing_scope = Octra_core.Tx_signature.Network "duty-wire"

let signed ?(key = private_key) ?(nonce = 1) ?(op = Tx.ValidatorReady) message =
  let public_key = Mirage_crypto_ec.Ed25519.pub_of_priv key
    |> Mirage_crypto_ec.Ed25519.pub_to_octets |> Base64.encode_exn in
  let address = Octra_core.Crypto.Address.address_from_pubkey public_key in
  let tx = Tx.{
    from = address; to_ = address; amount = Z.zero; nonce;
    ou = Z.of_int 1000; timestamp = 1.; signature = "";
    public_key = Some public_key; message = Some message;
    op_type = op; encrypted_data = None;
  } in
  let key = Mirage_crypto_ec.Ed25519.priv_to_octets key |> Base64.encode_exn in
  Octra_core.Tx_signature.sign signing_scope tx key

let pulse padding =
  Yojson.Safe.to_string (`Assoc [
    "consensus_pubkey", `String public_key;
    "head_epoch", `String "10";
    "state_root", `String (String.make 64 'a');
    "padding", `String padding;
  ])

let at_size size =
  signed (pulse (String.make (size - String.length (pulse "")) 'a'))

let with_runtime run =
  Test_workspace.with_dir "duty_wire" (fun dir ->
    let store = Lwt_main.run (Store.open_store (Filename.concat dir "store")) in
    Fun.protect
      ~finally:(fun () -> Pool.clear (); Lwt_main.run (Store.close store))
      (fun () ->
        Pool.clear ();
        let checked, drops = ref [], ref [] in
        let runtime = Rest.{
          swarm_ref = ref None;
          reward_state = (fun () -> Ok None);
          proof_mode = (fun _ -> Ok Octra_core.Rule_graph.Prior);
          pin_duty = Test_workspace.no_duty_read;
          check_ingress = Test_workspace.without_table (Octra_core.Tx_envelope.check_compute ~settle:Prior Prior);
          signing = (fun () -> signing_scope); queue_head = (fun () -> None);
          duty = (fun () -> Ok {cfg = Octra_core.Set_fold.participating; point = Some (10L, Octra_core.Rule_graph.Prior); marks = false});
          preverify_admit = (fun tx -> checked := tx :: !checked; Ok ());
          save_drops = (fun rows -> drops := rows @ !drops);
          find_drop = (fun _ -> None);
          drops_by_addr = (fun _ ~limit:_ ~offset:_ -> []);
        } in
        let ledger = Ledger.create store in
        Ledger.add_account_with_pubkey ledger (at_size 256).from
          (Z.of_int 1_000_000) public_key |> Result.get_ok;
        run runtime ledger checked drops))

let check_local () = with_runtime (fun runtime ledger checked _ ->
  let limit = Payload.standard.message_validator_len in
  List.iter (fun bft_mode ->
    Pool.clear ();
    checked := [];
    let oversized = at_size (limit + 1) in
    expect "network rejects oversized duty" (Result.is_error (Payload.admit oversized));
    expect "local queue rejects oversized duty"
      (Result.is_error (Rest.add_tx_to_staging ~relay:false ~bft_mode runtime ledger oversized));
    expect "oversized duty has no effects" (Pool.staging_size () = 0 && !checked = []);
    let exact = at_size limit in
    expect "network accepts exact limit" (Payload.admit exact = Ok ());
    expect "local queue accepts exact limit"
      (Rest.add_tx_to_staging ~relay:false ~bft_mode runtime ledger exact = Ok (Tx.hash exact));
    expect "accepted duty checked once" (!checked = [exact])) [false; true])

let insert tx =
  Pool.add_smart ~lookup:(fun _ -> Some (Z.of_int 1_000_000, 0)) tx
  |> Result.get_ok |> ignore

let check_cleanup () = with_runtime (fun runtime _ _ drops ->
  let oversized = at_size 16_847 in
  let valid = signed ~nonce:2 (pulse "") in
  insert oversized;
  insert valid;
  expect "restored duty occupies nonce" (Pool.duty_nonce oversized.from 0 = None);
  Rest.expire_duty ~sender:oversized.from runtime ();
  expect "invalid restored duty removed" (Pool.find_by_hash (Tx.hash oversized) = None);
  expect "valid restored duty retained" (Pool.find_by_hash (Tx.hash valid) = Some valid);
  expect "invalid restored duty releases nonce" (Pool.duty_nonce oversized.from 0 = Some 1);
  expect "removal records reason"
    (match !drops with
     | [row] -> row.Pool.d_hash = Tx.hash oversized
       && row.d_reason = Pool.Evicted
       && row.d_detail = "encrypted_data or message exceeds size limit"
     | _ -> false))

let check_retry () = with_runtime (fun runtime ledger checked _ ->
  let calls = ref 0 in
  let deliver _ _ = incr calls; Lwt.return_ok () in
  let oversized = at_size 16_847 in
  expect "oversized stage refused"
    (Result.is_error (Lwt_main.run (Delivery.stage ~bft_mode:true runtime ledger oversized)));
  expect "oversized retry refused"
    (Result.is_error (Lwt_main.run (Delivery.retry ~bft_mode:true runtime ledger ~deliver oversized)));
  expect "oversized retry has no effects" (!calls = 0 && !checked = [] && Pool.staging_size () = 0))

let check_selection () =
  Pool.clear ();
  Fun.protect ~finally:Pool.clear (fun () ->
    let oversized = at_size 16_847 in
    let successor = signed ~nonce:2 ~op:Tx.Standard "next" in
    let key = Mirage_crypto_ec.Ed25519.priv_of_octets (String.make 32 'e') |> Result.get_ok in
    let other = signed ~key ~op:Tx.Standard "other" in
    let adapters = Wiring.node_standard_adapters Wiring.{
      chain_id = "duty-wire"; getenv = (fun _ -> None); get_meta = (fun _ -> None);
      duty_state = (fun _ -> Ok Octra_core.Set_fold.empty);
      wallet_addr = other.from; wallet_pub = Option.get other.public_key;
      find_account = (fun _ -> Some {Ledger.empty_account with balance = Z.of_int 1_000_000});
      cached_head = (fun () -> None); read_prev_ledger_root = (fun () -> Lwt.return_none);
      next_txid = (fun () -> 0L);
      proposal_state = Octra_node_runtime.Consensus_proposal_state.create ();
      catchup_active = ref false; staging_epoch_capacity = Z.of_int 1_000_000;
      save_drops = ignore; write_pending = ignore;
      validator_pubkeys_for_epoch = (fun ~wallet_addr:_ ~wallet_pub:_ ~epoch:_ -> []);
    } in
    List.iter insert [oversized; successor; other];
    expect "saved oversized duty excluded from proposal" (adapters.staging_epoch_txs () = [other]);
    expect "selection preserves queue evidence" (Pool.staging_size () = 3))

let check_http_retry () = with_runtime (fun runtime ledger _ _ ->
  let tx = signed (pulse "") in
  Lwt_main.run (Delivery.stage ~bft_mode:true runtime ledger tx) |> Result.get_ok |> ignore;
  let hash = Tx.hash tx in
  let reply, finish = Lwt.wait () in
  let frames = ref [] and posts = ref [] in
  let deliver result frame value =
    frames := frame :: !frames;
    posts := value :: !posts;
    result in
  let retry result = Delivery.retry ~bft_mode:true runtime ledger ~deliver:(deliver result) tx in
  let pending = retry reply in
  expect "HTTP wait lost local duty" (Pool.find_by_hash hash = Some tx);
  expect "HTTP wait delayed peer delivery" (List.length !frames = 1 && !posts = [tx]);
  expect "HTTP wait did not suspend" (Lwt.is_sleeping pending);
  let failure = Octra_node_runtime.Set_post.http_failure 429 in
  Lwt.wakeup finish (Error failure);
  expect "HTTP capacity refusal is retryable"
    (match Lwt_main.run pending with Error (Octra_node_runtime.Set_post.Retry _) -> true | _ -> false);
  expect "HTTP refusal removed staged duty" (Pool.find_by_hash hash = Some tx);
  expect "HTTP retry failed" (Lwt_main.run (retry (Lwt.return_ok ())) = Ok ());
  expect "retry changed signed duty" (!posts = [tx; tx] && List.length !frames = 2);
  expect "retry duplicated queue item" (Pool.staging_size () = 1))

let enroll () = signed (Yojson.Safe.to_string (`Assoc [
  "consensus_pubkey", `String public_key; "head_epoch", `String "10";
  "catchup_head_epoch", `String "10"; "state_root", `String (String.make 64 'a');
  "chain_id", `String "octra-mainnet"; "config_hash", `String (String.make 64 'b')]))

let waiting job = match Lwt.state job with
  | Lwt.Return (Error (Post.Wait _)) -> true
  | _ -> false

let check_relay_join () = with_runtime (fun runtime ledger checked _ ->
  let tx = enroll () in
  List.iter (fun peer_first ->
    let frames = ref [] and posts = ref [] in
    let peer, enqueue = Lwt.task () and http, respond = Lwt.task () in
    let relay = Relay.create ~warn:failwith
      ~broadcast:(fun frame -> frames := frame :: !frames; peer)
      ~post:(fun value -> posts := value :: !posts; http) () in
    let retry = Relay.retry ~bft_mode:true runtime ledger relay in
    expect "refused staging started transport"
      (waiting (retry (at_size 16_847)) && !frames = [] && !posts = []);
    let job = retry tx in
    expect "HTTP and peer enqueue start together" (!posts = [tx] &&
      match !frames with
      | [frame] when frame.msg_type = Octra_net.P2p_frame.msg_tx_gossip ->
        begin match Octra_net.P2p_tx_gossip.decode frame.payload with
        | Tx wire -> wire.hash = Tx.hash tx && Pool.find_by_hash wire.hash = Some tx
          && wire.tx_json = Yojson.Safe.to_string (Tx.to_yojson tx)
        | _ -> false end
      | _ -> false);
    let reply = if peer_first then Error (Post.Refused "RPC refusal") else Ok () in
    if peer_first then Lwt.wakeup enqueue () else Lwt.wakeup respond reply;
    expect "both transport completions required" (Lwt.is_sleeping job);
    let before = !checked in
    expect "overlap does not restage or send"
      (waiting (retry tx) && !checked = before && List.length !frames = 1 && !posts = [tx]);
    if peer_first then Lwt.wakeup respond reply else Lwt.wakeup enqueue ();
    let expected = if peer_first then Error (Post.Retry "RPC refusal") else Ok () in
    expect "transport result preserved" (Lwt_main.run job = expected);
    expect "finished attempt releases relay" (Lwt_main.run (retry tx) = expected && !posts = [tx; tx]);
    Lwt_main.run (Relay.shutdown relay)) [false; true])

let peers () =
  Swarm.create {listen_port = 0; chain_id = "queue-test"; node_id = "local";
    node_addr = ""; pubkey_raw = ""; consensus_config_hash = ""; binary_hash = "";
    require_binary_hash = false; upgrade_plan = None; profile_plan = []; allowed_pubkeys = [];
    bootstrap_peers = []; max_peers = 2; sign_fn = (fun _ -> failwith "unexpected signing");
    best_epoch_fn = (fun () -> 0L); best_root_fn = (fun () -> "")}

let add_peer swarm fd id =
  let conn = Conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator fd ~peer_id:id ~addr:""
    ~direction:(Swarm.preferred_direction swarm id) in
  Hashtbl.add swarm.Swarm.peers id conn;
  conn

let with_peer_queues run =
  let swarm = peers () in
  let left, right = Lwt_unix.pipe () in
  Fun.protect ~finally:(fun () -> Lwt_main.run (Lwt.join [Lwt_unix.close left; Lwt_unix.close right]))
    (fun () ->
      let full fd id =
        let queue = (add_peer swarm fd id).write_queue in
        let prior = Octra_net.P2p_frame.{msg_type = msg_tx_gossip; payload = id} in
        Lwt_main.run (Lwt_mvar.put queue prior);
        fun () ->
          expect "preexisting queue entry retained" (Lwt_mvar.take_available queue = Some prior);
          match Lwt_mvar.take_available queue with
          | Some frame -> frame | None -> failwith "admitted enqueue lost" in
      let first = full left "left" and last = full right "right" in
      run (fun frame -> Swarm.broadcast swarm frame) first last)

let check_relay_cancel () = with_runtime (fun runtime ledger _ _ ->
  let tx = enroll () in
  List.iter (fun stop -> with_peer_queues (fun broadcast first last ->
    let http, _ = Lwt.task () in
    let sends = ref 0 in
    let relay = Relay.create ~warn:failwith ~broadcast:(fun frame -> incr sends; broadcast frame)
      ~post:(fun _ -> incr sends; http) () in
    let retry = Relay.retry ~bft_mode:true runtime ledger relay in
    let job = retry tx in
    let closing = if stop then begin
      let closing = Relay.shutdown relay in
      expect "stop fences retry" (waiting job && waiting (retry tx) && Lwt.is_sleeping closing);
      closing
    end else begin
      Lwt.cancel job;
      expect "caller cancelled" (Lwt.state job = Lwt.Fail Lwt.Canceled);
      expect "cancel must retain fanout" (waiting (retry tx));
      Lwt.return_unit
    end in
    expect "HTTP cancellation requested" (Lwt.state http = Lwt.Fail Lwt.Canceled);
    let frame = last () in
    expect "one peer still pending" (waiting (retry tx) && (not stop || Lwt.is_sleeping closing));
    expect "both enqueues kept the admitted bytes" (first () = frame &&
      match Octra_net.P2p_tx_gossip.decode frame.payload with
      | Tx wire -> wire.hash = Tx.hash tx && wire.tx_json = Yojson.Safe.to_string (Tx.to_yojson tx)
      | _ -> false);
    expect "all peer enqueues drained" (Lwt.state closing = Lwt.Return () && !sends = 2);
    Lwt_main.run (Relay.shutdown relay))) [false; true])

let check_relay_drain () = with_runtime (fun runtime ledger _ _ ->
  let tx = enroll () in
  let peer, finish = Lwt.wait () and http, _ = Lwt.task () in
  let alarms = ref [] and sends = ref 0 and warnings = ref [] in
  let wait seconds = let task, ring = Lwt.task () in
    alarms := (seconds, ring) :: !alarms; task in
  let relay = Relay.create ~wait ~warn:(fun msg -> warnings := msg :: !warnings)
    ~broadcast:(fun _ -> incr sends; peer) ~post:(fun _ -> incr sends; http) () in
  let retry = Relay.retry ~bft_mode:true runtime ledger relay in
  let job = retry tx in
  Lwt.wakeup (List.assoc 6. !alarms) ();
  expect "deadline releases caller" (match Lwt.state job with
    | Lwt.Return (Error (Post.Retry _)) -> true | _ -> false);
  expect "uncancelled work prevents overlap"
    (Lwt.is_sleeping peer && Lwt.state http = Lwt.Fail Lwt.Canceled && waiting (retry tx));
  let closing = Relay.shutdown relay and again = Relay.shutdown relay in
  expect "shutdown waits for drain" (Lwt.is_sleeping closing && Lwt.is_sleeping again);
  Lwt.cancel again;
  Lwt.wakeup (List.assoc 2. !alarms) ();
  expect "shutdown deadline without peer cooperation"
    (Lwt.state closing = Lwt.Return () && Lwt.is_sleeping peer && List.length !warnings = 1);
  Lwt.wakeup finish ();
  expect "late completion cannot reopen relay"
    (waiting (retry tx) && !sends = 2 && List.length !alarms = 2))

let check_relay_wire () = with_runtime (fun runtime ledger _ _ ->
  let module Frame = Octra_net.P2p_frame in
  let tx = enroll () in
  let fd, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let swarm = peers () in
  let conn = add_peer swarm fd "operator" in
  let http, _ = Lwt.task () in
  let relay = Relay.create ~broadcast:(fun frame -> Swarm.broadcast swarm frame)
    ~post:(fun _ -> http) ~warn:failwith () in
  let retry = Relay.retry ~bft_mode:true runtime ledger relay in
  let ping payload = Frame.{msg_type = msg_ping; payload} in
  let step = ping "first" and fence = ping "last" in
  let run = Lwt_main.run in
  Fun.protect ~finally:(fun () -> run (Lwt.join [Conn.close conn; Lwt_unix.close remote]))
    (fun () ->
      run (Conn.send conn step);
      let job = retry tx in
      let stop = Relay.shutdown relay in
      expect "closed relay rejects a second send" (waiting job && waiting (retry tx) && Lwt.is_sleeping stop);
      let writer = Conn.write_loop conn in
      run stop;
      run (Conn.send conn fence);
      let read () = run (Frame.read_frame ~timeout_s:2. remote) in
      expect "wire order starts with queued frame" (read () = step);
      let frame = read () in
      expect "wire carries the signed enrollment" (frame.msg_type = Frame.msg_tx_gossip &&
        match Octra_net.P2p_tx_gossip.decode frame.payload with
        | Tx wire ->
          let received = Tx.of_yojson (Yojson.Safe.from_string wire.tx_json) |> Result.get_ok in
          wire.hash = Tx.hash tx && received = tx && Octra_core.Tx_signature.verify signing_scope received public_key
        | _ -> false);
      expect "wire has no second enrollment before fence" (read () = fence);
      run (Conn.close conn);
      run writer))

let fresh_enroll () = Octra_core.Tx_signature.sign signing_scope
  {(enroll ()) with timestamp = Float.floor (Unix.gettimeofday ()); signature = ""} secret

let submit_wire runtime ledger tx =
  let module N = Octra_node_runtime in
  let body = Yojson.Safe.to_string (`Assoc ["jsonrpc", `String "2.0"; "id", `Int 1;
    "method", `String "octra_submit"; "params", `List [Tx.to_yojson tx]]) in
  let meta = N.Rpc_http.{rpc_peer = "local"; rpc_user_agent = ""; rpc_body_bytes = String.length body} in
  let submit params () = N.Submit_rpc.submit ~validate:(Rest.validate_and_submit_tx runtime ledger) params in
  Lwt_main.run (N.Rpc_dispatch.process_body meta body () ["octra_submit", submit])

let check_submit_reply () = with_runtime (fun runtime ledger _ _ ->
  let tx = fresh_enroll () in
  let wire = submit_wire runtime ledger tx in
  let check ?(status = 200) value = Delivery.submit_reply ~id:1 ~status tx (Yojson.Safe.to_string value) in
  expect "official single submit accepted" (check wire = Ok () && Pool.find_by_hash (Tx.hash tx) = Some tx);
  expect "submit is not confirmation" ((Ledger.find ledger tx.from).nonce = 0);
  let envelope = Yojson.Safe.Util.to_assoc wire in
  let result = List.assoc "result" envelope |> Yojson.Safe.Util.to_assoc in
  let replace k v fields = (k, v) :: List.remove_assoc k fields in
  let wrap result = `Assoc (replace "result" result envelope) in
  let retry value = match check value with Error (Post.Retry _) -> true | _ -> false in
  let extra = "extension", `Bool true in
  expect "submit accepts unrelated metadata"
    (check (`Assoc (extra :: replace "result" (`Assoc (extra :: List.remove_assoc "ou_cost" result)) envelope)) = Ok ());
  expect "submit refused a null charge or a quote epoch"
    (check (wrap (`Assoc (replace "ou_cost" `Null result))) = Ok ()
      && check (wrap (`Assoc (result @ ["parent_epoch", `Int 7]))) = Ok ());
  List.iter (fun (name, value) -> expect name (retry value)) [
    "null result", wrap `Null;
    "wrong response id", `Assoc (replace "id" (`Int 2) envelope);
    "wrong response version", `Assoc (replace "jsonrpc" (`String "1.0") envelope);
    "duplicate result", `Assoc (("result", `Null) :: envelope);
    "result alongside error", `Assoc (("error", `Null) :: envelope);
    "mismatched hash", wrap (`Assoc (replace "tx_hash" (`String (String.make 64 '0')) result));
    "duplicate hash", wrap (`Assoc (result @ ["tx_hash", `String "other"]));
    "pending is not submit acceptance", wrap (`Assoc (replace "status" (`String "pending") result));
    "confirmation is not submit acceptance", wrap (`Assoc (replace "status" (`String "confirmed") result));
    "wrong nonce", wrap (`Assoc (replace "nonce" (`Int (tx.nonce + 1)) result));
    "nonce must be an integer", wrap (`Assoc (replace "nonce" (`String (string_of_int tx.nonce)) result))];
  List.iter (fun name -> expect ("missing " ^ name) (retry (`Assoc (List.remove_assoc name envelope))))
    ["jsonrpc"; "id"; "result"];
  List.iter (fun name -> expect ("missing " ^ name) (retry (wrap (`Assoc (List.remove_assoc name result)))))
    ["status"; "nonce"; "tx_hash"];
  expect "HTTP status wins" (check ~status:429 wire = Error (Post.http_failure 429));
  let refused error = `Assoc (("error", error) :: List.remove_assoc "result" envelope) in
  let code = "code", `Int 103 and message = "message", `String "invalid nonce" in
  let err = `Assoc [code; message] in
  expect "correlated RPC error preserves policy" (check (refused err) = Error (Post.rpc_failure err));
  List.iter (fun (name, error) -> expect name (retry (refused error))) [
    "empty refusal", `Null;
    "missing error code", `Assoc [message];
    "missing error message", `Assoc [code];
    "noninteger error code", `Assoc ["code", `String "103"; message];
    "nontext error message", `Assoc [code; "message", `Null];
    "repeated error code", `Assoc [code; code; message];
    "repeated error message", `Assoc [code; message; message];
    "repeated error data", `Assoc [code; message; "data", `Null; "data", `Null]])

let check_submit_retry retain () = with_runtime (fun runtime ledger _ _ ->
  let tx = fresh_enroll () in
  let good = submit_wire runtime ledger tx in
  let envelope = Yojson.Safe.Util.to_assoc good in
  let result = List.assoc "result" envelope |> Yojson.Safe.Util.to_assoc in
  let wrong = `Assoc (("tx_hash", `String (String.make 64 '0')) :: List.remove_assoc "tx_hash" result) in
  let bad = if retain then wrong else `Null in
  let clock = ref 0. and sends = ref [] in
  let relay = Relay.create ~broadcast:(fun _ -> Lwt.return_unit) ~warn:failwith ~post:(fun value ->
    let reply = if !sends = [] then `Assoc (("result", bad) :: List.remove_assoc "result" envelope) else good in
    sends := value :: !sends;
    Lwt.return (Delivery.submit_reply ~id:1 ~status:200 value (Yojson.Safe.to_string reply))) () in
  let post = Post.create {now = (fun () -> !clock); wait = (fun _ -> fst (Lwt.task ()));
    staged = (fun hash -> Option.is_some (Pool.find_by_hash hash));
    landed = (fun value -> (Ledger.find ledger value.Tx.from).nonce >= value.nonce);
    post = (fun _ -> failwith "unexpected post"); warn = ignore} in
  Fun.protect ~finally:(fun () -> Post.stop post; Lwt_main.run (Relay.shutdown relay)) (fun () ->
    let policy = Post.{retain; eligible = (fun _ -> Eligible); post = (fun ~current value ->
      expect "current retry" (current ()); Relay.retry ~bft_mode:true runtime ledger relay value)} in
    Delivery.put ~retry:policy post (Result.get_ok (Lwt_main.run (Delivery.stage ~bft_mode:true runtime ledger tx)));
    expect "bad reply retained the signed item" (Post.pending post && !sends = [tx]);
    clock := 1.; Post.tick post;
    expect "bad reply scheduled early identical retry" (!sends = [tx; tx]);
    expect "matched receipt follows retention policy" (Post.pending post = retain);
    clock := 2.; Post.tick post;
    expect "no early retry after acceptance" (!sends = [tx; tx]);
    clock := 31.; Post.tick post;
    expect "retained acceptance retries at period" (List.length !sends = if retain then 3 else 2)))

let check_relay_parent () = with_runtime (fun runtime ledger _ _ ->
  let tx = signed (pulse "") in
  let parent = ref false and sends = ref 0 in
  let relay = Relay.create ~post:(fun _ -> incr sends; Lwt.return_ok ())
    ~broadcast:(fun _ -> incr sends; Lwt.return_unit) ~warn:failwith () in
  Fun.protect ~finally:(fun () -> Lwt_main.run (Relay.shutdown relay)) (fun () ->
    let post runtime = Lwt_main.run (Relay.retry ~current:(fun () -> !parent)
      ~bft_mode:true runtime ledger relay tx) in
    let wait = Error (Post.Wait "validator duty head changed") in
    expect "replaced parent staged a duty" (post runtime = wait && Pool.staging_size () = 0 && !sends = 0);
    parent := true;
    let moving = {runtime with Rest.preverify_admit = (fun value -> parent := false; runtime.preverify_admit value)} in
    expect "relay sent after parent changed during staging" (post moving = wait
      && Pool.find_by_hash (Tx.hash tx) = Some tx && !sends = 0);
    parent := true;
    expect "rechecked parent did not deliver" (post runtime = Ok () && !sends = 2)))

let check_sign () =
  let limit = Payload.standard.message_validator_len in
  let oversized = at_size (limit + 1) in
  let refused =
    try Result.is_error (Delivery.sign ~at:None ~signing:signing_scope ~key:"not a key" {oversized with signature = ""})
    with _ -> false in
  expect "oversized message refused before reading key"
    refused;
  let exact = at_size limit in
  let draft = {exact with Tx.signature = ""} in
  let expected = Octra_core.Tx_signature.sign signing_scope {draft with ou = Tx.ou_cost draft} secret in
  let actual = Delivery.sign ~at:None ~signing:signing_scope ~key:secret draft |> Result.get_ok in
  expect "valid signing bytes unchanged" (actual = expected);
  expect "valid signature verified" (Octra_core.Tx_signature.verify signing_scope actual public_key)

let () =
  let cases = ["local", check_local; "cleanup", check_cleanup;
    "retry", check_retry; "selection", check_selection; "http", check_http_retry; "sign", check_sign;
    "relay_join", check_relay_join; "relay_cancel", check_relay_cancel; "relay_drain", check_relay_drain;
    "relay_wire", check_relay_wire; "relay_parent", check_relay_parent; "submit_reply", check_submit_reply;
    "submit_prior", check_submit_retry false; "submit_retained", check_submit_retry true] in
  let selected = match Array.to_list Sys.argv with
    | [_] -> cases
    | [_; name] -> [name, List.assoc name cases]
    | _ -> invalid_arg "duty wire test arguments" in
  List.iter (fun (name, run) ->
    run ();
    Printf.printf "event = duty_wire case = %s status = passed\n%!" name) selected