(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Duty_station
module H = Core.Head_manifest
module J = N.Consensus_finality_journal
module C = Octra_consensus.C_types
module Codec = Octra_consensus.C_codec
module G = Octra_net.P2p_tx_gossip
module Frame = Octra_net.P2p_frame
module Conn = Octra_net.P2p_conn

let runtime site count =
  {site.runtime with pin_duty = N.Status_read_rpc.pin_duty ~source:site.source
     ~chain_id ~head:H.get_cached ~history:(fun head -> R.run_s (N.Status_read_rpc.duty_state ~store:site.store ~head));
   preverify_admit = (fun _ -> incr count; Ok ())}

let finalize (parent : C.parent_commit) =
  let cert = parent.certificate in
  C.{chain_id; epoch_id = cert.epoch_id; commit_round = cert.commit_round;
    header = cert.header; proposal_id = cert.proposal_id; precommits = cert.precommits; parent_commit = None}

let bundle = J.{tx_hashes = []; txs = []; receipts_json = []}

let publish site (parent : C.parent_commit) =
  ignore (J.stage ~rules:site.rules site.dir ~chain_id ~validator_set:parent.validator_set ~bundle (finalize parent))

let committed_write kind site =
  let head = site.original and prior = H.get_cached () and count = ref 0 in
  let final = finalize site.parent and validator_set = site.parent.validator_set in
  let epoch = final.epoch_id and rules = site.rules and base = site.dir in
  let seed finalize = J.seed ~rules ~chain_id ~validator_set ~finalize base in
  let rewind () = J.rewind_committed ~rules ~chain_id ~entry:(Octra_consensus.Finality_log.of_finalize final) base in
  let restore () = J.restore_committed_from_history ~rules ~chain_id ~validator_set ~epoch base in
  let current = Filename.concat base "finality/committed_finalized.json" in
  let history = Filename.concat base ("finality/committed/" ^ Int64.to_string epoch ^ ".json") in
  Fun.protect ~finally:(fun () -> H.cached := prior) (fun () ->
    H.atomic_write base head;
    expect "physical HEAD differs" (H.load_to_cache base = Some head);
    expect "checkpoint setup failed" (seed final = Ok J.Seeded);
    Sys.remove current;
    Sys.rename history (history ^ ".saved");
    let tx = sign site [] in
    let pending = R.stage_pinned ~relay:false ~bft_mode:true (runtime site count) site.ledger tx in
    Fun.protect ~finally:(fun () -> Lwt.cancel pending) (fun () ->
      expect "missing checkpoint did not wait" (Lwt.is_sleeping pending);
      expect "missing or unsigned checkpoint accepted" (match kind with
        | `Seed -> Result.is_error (seed {final with precommits = []})
        | `Rewind -> Result.is_error (rewind ())
        | `Restore -> Result.is_error (restore ()));
      run (Lwt.pause ());
      expect "failed write woke Ready" (Lwt.is_sleeping pending && !count = 0);
      Sys.rename (history ^ ".saved") history;
      let label = match kind with
        | `Seed -> expect "checkpoint not seeded" (seed final = Ok J.Seeded); "seed"
        | `Rewind -> ok (rewind ()); "rewind"
        | `Restore -> expect "wrong restored QC" ((ok (restore ())).finalize = final); "restore" in
      expect "committed checkpoint missing" (Sys.file_exists current);
      let result = try run (Lwt_unix.with_timeout 1. (fun () -> pending))
        with Lwt_unix.Timeout -> failwith (label ^ " did not wake Ready") in
      expect "wrong Ready after committed write"
        (Result.map fst result = Ok (T.hash tx) && Pool.all () = [tx] && !count = 1)))

let prepared_gap site stage count tx (final : C.finalize) group bundle =
  let head = site.original in
  let prepare () = J.prepare ~rules:site.rules site.dir ~chain_id ~validator_set:group final in
  let refused body = match Lwt.state (stage body) with
    | Lwt.Return (Error _) -> Pool.staging_size () = 0 && !count = 0
    | _ -> false in
  ignore (prepare ());
  let strict = J.read_at_head ~rules:site.rules ~chain_id ~epoch:final.epoch_id
    ~state_root:head.state_root ~txid_hi:head.txid_hi site.dir in
  expect "prepared QC exposed as a complete journal" (match strict with J.Invalid _ -> true | _ -> false);
  let cert = {site.parent.certificate with proposal_id = String.make 32 'x'} in
  expect "wrong signed proposal waited for bundle" (refused (sign ~reference:{site.parent with certificate = cert} site []));
  let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_file (J.path site.dir)) in
  let unsigned = Codec.encode_finalize {final with precommits = []} |> Base64.encode_exn in
  Yojson.Safe.to_file (J.path site.dir) (`Assoc (("finalize", `String unsigned) :: List.remove_assoc "finalize" fields));
  expect "corrupt prepared QC waited for bundle" (refused tx);
  J.remove site.dir;
  let saved = prepare () in
  let pending = stage tx in
  expect "verified prepared QC did not wait for bundle"
    (Lwt.is_sleeping pending && Pool.staging_size () = 0 && !count = 0);
  J.persist_bundle ~rules:site.rules site.dir saved bundle;
  expect "bundle did not stage original Ready exactly once"
    (Result.map fst (run pending) = Ok (T.hash tx) && Pool.all () = [tx] && !count = 1);
  Pool.clear ();
  J.remove site.dir;
  count := 0

let check site =
  let saved = H.get_cached () and count = ref 0 in
  let head = site.original in
  let tx = sign site [] in
  let hash = T.hash tx in
  let make () = runtime site count in
  let stage tx = R.stage_pinned ~relay:false ~bft_mode:true (make ()) site.ledger tx in
  let final = finalize site.parent in
  let group = site.parent.validator_set in
  let empty () = Pool.staging_size () = 0 && !count = 0 && !(site.drops) = [] in
  Fun.protect ~finally:(fun () -> H.cached := saved) (fun () ->
    H.atomic_write site.dir head;
    expect "physical HEAD differs" (H.load_to_cache site.dir = Some head);
    let rpc = stage tx in
    (match Lwt.state rpc with
     | Lwt.Return (Error why) -> failwith ("Ready refused before publication: " ^ why)
     | _ -> expect "missing certificate acknowledged" (Lwt.is_sleeping rpc && empty ()));
    expect "duplicate RPC took another wait slot" (run (stage tx) = Error "validator ready publication already awaited");
    let distinct i = sign ~timestamp:(1001. +. float_of_int i) site [] in
    let capacity = Core.Validator_policy.max_validators in
    let waiting = List.init (capacity - 1) (fun i -> stage (distinct i)) in
    expect "distinct Ready lost capacity" (List.for_all Lwt.is_sleeping waiting);
    expect "Ready wait limit ignored" (run (stage (distinct capacity)) = Error "validator ready publication queue is full");
    List.iter Lwt.cancel waiting;
    publish site (signed_parent 47L);
    J.remove site.dir;
    publish site site.parent;
    expect "publication ran queue inline" (empty ());
    expect "single RPC did not stage exact Ready" (Result.map fst (run rpc) = Ok hash && Pool.all () = [tx] && !count = 1);
    Pool.clear ();
    J.remove site.dir;
    count := 0;
    prepared_gap site stage count tx final group bundle;
    let peer, remote = Lwt_unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    let conn = Conn.create ~peer_class:Octra_net.P2p_frame_budget.Validator peer
      ~peer_id:"duty" ~addr:"local" ~direction:Conn.Inbound in
    let requested, start = Lwt.wait () and announced, finish = Lwt.wait () in
    let inventories = ref 0 in
    let payload = G.encode (G.Tx {hash; tx_json = Yojson.Safe.to_string (T.to_yojson tx)}) in
    expect "Ready not on direct lane" (G.is_light payload);
    let io = N.P2p_tx_handler.{payload; peer_id = "duty"; timed = (fun () -> false);
      signing = site.runtime.signing; guard = Octra_net.P2p_tx_gossip_guard.create ();
      has_tx = (fun id -> Option.is_some (Pool.find_by_hash id)); find_tx = Pool.find_by_hash;
      sender_pk = (fun _ -> Some (Base64.encode_exn member.public)); find_account = L.find_opt site.ledger;
      add_tx = (fun body ->
        expect "Ready wire changed" (T.hash body = hash);
        let result = R.stage_tx ~relay:false ~bft_mode:true (make ()) site.ledger body in
        if Lwt.is_sleeping requested then Lwt.wakeup_later start (); result);
      send_payload = (fun _ -> failwith "unexpected reply"); send_batch = ignore;
      broadcast_payload = (fun wire -> expect "wrong inventory" (G.decode wire = G.Inv [hash]);
        incr inventories; if Lwt.is_sleeping announced then Lwt.wakeup_later finish ());
      report_bad_peer = (fun _ -> failwith "peer refused"); close_peer = (fun () -> failwith "peer closed");
      now = (fun () -> tx.timestamp); max_drift = 300.} in
    let reader = Conn.read_loop conn ~on_message:(fun _ frame ->
      if frame.msg_type = Frame.msg_tx_gossip then
        N.P2p_tx_handler.handle ~duty:(ok (site.runtime.duty ())).point
          ~ingress:site.runtime.check_ingress ~bft_mode:true {io with payload = frame.payload}
      else begin
        expect "wrong publication frame" (frame.msg_type = Frame.msg_cons_finalize);
        let received = Codec.decode_finalize frame.payload in
        ignore (J.stage ~rules:site.rules site.dir ~chain_id ~validator_set:group ~bundle received);
        expect "publication ran queue inline" (empty ());
        Lwt.return_unit
      end) in
    let open Lwt.Syntax in
    run (Lwt.finalize (fun () -> Lwt_unix.with_timeout 5. (fun () ->
      let* () = Frame.write_frame remote Frame.{msg_type = msg_tx_gossip; payload} in
      let* () = requested in
      let calls = List.init 7 (fun i ->
        let io = {io with peer_id = string_of_int i; guard = Octra_net.P2p_tx_gossip_guard.create ()} in
        N.P2p_tx_handler.handle ~duty:(ok (site.runtime.duty ())).point
          ~ingress:site.runtime.check_ingress ~bft_mode:true io) in
      let* () = Lwt.join calls in
      let allow = ref true in
      let guard insert = if !allow then insert () else Error "local caller no longer authorized" in
      let other = R.stage_pinned ~guard ~relay:false ~bft_mode:true (make ()) site.ledger tx in
      expect "duplicate gossip used RPC capacity" (Lwt.is_sleeping other);
      allow := false;
      expect "early inventory or pool entry" (Lwt.is_sleeping announced && empty ());
      let* () = Frame.write_frame remote Frame.{msg_type = msg_cons_finalize; payload = Codec.encode_finalize final} in
      let* () = announced in
      let+ result = other in
      expect "RPC borrowed gossip success" (result = Error "local caller no longer authorized");
      expect "duplicate frames staged Ready twice" (Pool.all () = [tx] && !count = 1 && !inventories = 1)))
      (fun () -> Lwt.cancel reader; let* () = Conn.close conn in Lwt_unix.close remote));
    Pool.clear ();
    let denied label body =
      match Lwt.state (stage body) with
      | Lwt.Return (Error _) -> expect label (Pool.staging_size () = 0 && !count = 1)
      | _ -> failwith label in
    denied "wrong proposal admitted" (sign ~reference:(signed_parent ~state_root:(String.make 32 'e') 48L) site []);
    denied "expired reference admitted" (sign ~reference:(signed_parent 44L) site []);
    H.atomic_write site.dir {head with generation = head.generation + 1};
    denied "replaced disk HEAD admitted" tx;
    H.atomic_write site.dir head;
    let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_file (J.path site.dir)) in
    let unsigned = Codec.encode_finalize {final with precommits = []} |> Base64.encode_exn in
    Yojson.Safe.to_file (J.path site.dir) (`Assoc (("finalize", `String unsigned) :: List.remove_assoc "finalize" fields));
    denied "unsigned certificate admitted" tx;
    Yojson.Safe.to_file (J.path site.dir) (`Assoc []);
    denied "corrupt journal admitted" tx;
    J.remove site.dir;
    let moved = stage tx in
    expect "new missing publication not retained" (Lwt.is_sleeping moved);
    H.atomic_write site.dir {head with txid_hi = Int64.succ head.txid_hi};
    ignore (J.stage ~rules:site.rules site.dir ~chain_id ~validator_set:group ~bundle final);
    expect "replaced HEAD accepted on wake"
      (run moved = Error "validator duty differs from durable head" && Pool.staging_size () = 0 && !count = 1);
    let account = L.find site.ledger member.address in
    expect "queue changed sender funds" (account.nonce = 0 && Z.equal account.balance funds && !(site.drops) = []))

let note parent state =
  let final, signers, active = ok (F.read_parent ~marks:true ~chain_id parent) in
  ok (F.note_final F.participating ~at:(Int64.succ final.epoch) ~active ~final ~signers state)

let successor steps kind site =
  let head = site.original and saved = H.get_cached () and count = ref 0 in
  let tx = sign site [] in
  Fun.protect ~finally:(fun () -> H.cached := saved) (fun () ->
    H.atomic_write site.dir head;
    expect "physical HEAD differs" (H.load_to_cache site.dir = Some head);
    let pending = R.stage_pinned ~relay:false ~bft_mode:true (runtime site count) site.ledger tx in
    (match Lwt.state pending with
     | Lwt.Return (Error why) -> failwith ("Ready refused before publication: " ^ why)
     | _ -> expect "missing certificate acknowledged" (Lwt.is_sleeping pending && Pool.staging_size () = 0));
    let state = match kind with
      | `Missing -> history
      | `Wrong -> note (signed_parent ~state_root:(String.make 32 'e') 48L) history
      | _ -> note site.parent history in
    let epoch = head.epoch_id + steps in
    run (S.set_meta site.store F.meta_key (F.to_string state));
    run (S.set_meta site.store "last_epoch" (string_of_int epoch));
    run (S.tag_epoch site.store epoch);
    let ledger = run (S.state_hash site.store) in
    let state_root = Core.Epoch_index_commitment.folded_state_root ~ledger_state_root:ledger
      ~epoch_index_root:(Option.get head.epoch_index_root) in
    let tip = {head with epoch_id = epoch; generation = head.generation + 1; state_root; ledger_state_root = Some ledger} in
    H.atomic_write site.dir tip;
    expect "successor cache differs" (H.load_to_cache site.dir = Some tip);
    site.tip := Some tip;
    if kind = `Split then H.atomic_write site.dir head;
    run (Lwt_preemptive.detach (fun () -> publish site site.parent) ());
    let result = Result.map fst (run (Lwt_unix.with_timeout 5. (fun () -> pending))) in
    match kind, result with
    | `Valid, Error why -> failwith ("valid successor refused: " ^ why)
    | `Valid, Ok hash -> expect "successor lost signed Ready" (hash = T.hash tx && Pool.all () = [tx] && !count = 1)
    | _ ->
      let reason = match kind with
        | `Missing -> "head_proposal_id reference unavailable"
        | `Wrong -> "head_proposal_id mismatch"
        | `Expired -> "validator ready head has expired"
        | `Fork | `Split -> "validator duty differs from durable head"
        | `Valid -> assert false in
      expect reason (result = Error reason && Pool.staging_size () = 0 && !count = 0 && !(site.drops) = []))